package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

// SQLite is a durable Store backed by a SQLite database file. Jobs survive a
// process restart. It implements the same Store interface as Memory, so it is a
// drop-in replacement selected at startup.
//
// Jobs and runners are stored as JSON documents keyed by id/hostname, with the
// few fields the queue needs to sort and filter (status, created_at) promoted to
// columns. A single mutex serializes access; the queue's throughput needs are
// modest and this keeps the SQLite access free of "database is locked" races.
// A PostgreSQL implementation of Store can replace this without touching callers.
type SQLite struct {
	mu  sync.Mutex
	db  *sql.DB
	now func() time.Time
}

// NewSQLite opens (creating if needed) a SQLite-backed store at path.
// Use ":memory:" for an ephemeral database.
func NewSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Serialize access; SQLite allows one writer at a time.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable WAL: %w", err)
	}
	if _, err := db.Exec(`PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("set SQLite busy timeout: %w", err)
	}
	schema := `
CREATE TABLE IF NOT EXISTS jobs (
	id         TEXT PRIMARY KEY,
	status     TEXT NOT NULL,
	created_at TEXT NOT NULL,
	data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
CREATE INDEX IF NOT EXISTS idx_jobs_tenant ON jobs(COALESCE(json_extract(data, '$.tenant'), ''));
CREATE TABLE IF NOT EXISTS runners (
	hostname TEXT PRIMARY KEY,
	data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runners_tenant ON runners(COALESCE(json_extract(data, '$.tenant'), ''));
CREATE TABLE IF NOT EXISTS audit (
	seq    INTEGER PRIMARY KEY AUTOINCREMENT,
	at     TEXT NOT NULL,
	tenant TEXT,
	action TEXT NOT NULL,
	job_id TEXT,
	actor  TEXT,
	detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit(COALESCE(tenant, ''), seq);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	if err := redactStoredResultHeaders(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("redact stored result headers: %w", err)
	}
	return &SQLite{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// Older databases can contain Gate results written before header values were redacted.
// Keep the result structure and rewrite only records with values still present.
func redactStoredResultHeaders(db *sql.DB) error {
	_, err := db.Exec(`UPDATE jobs
		SET data = json_set(data, '$.result.executions', json((
			SELECT json_group_array(json(CASE
				WHEN json_type(jobs.data, execution.fullkey || '.headers') = 'object'
				THEN json_set(execution.value, '$.headers', json((
					SELECT json_group_object(header.key, '[redacted]')
					FROM json_each(jobs.data, execution.fullkey || '.headers') AS header)))
				ELSE jobs.data -> execution.fullkey END))
			FROM json_each(jobs.data, '$.result.executions') AS execution)))
		WHERE json_type(data, '$.result.executions') = 'array' AND EXISTS (
			SELECT 1 FROM json_each(jobs.data, '$.result.executions') AS execution
			JOIN json_each(jobs.data, execution.fullkey || '.headers') AS header
			WHERE json_type(jobs.data, execution.fullkey || '.headers') = 'object'
			  AND header.value IS NOT '[redacted]')`)
	return err
}

// Close releases the underlying database handle.
func (s *SQLite) Close() error { return s.db.Close() }

func (s *SQLite) Create(job Job) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if job.ID == "" {
		job.ID = newID()
	}
	var exists int
	if err := s.db.QueryRow(`SELECT 1 FROM jobs WHERE id = ?`, job.ID).Scan(&exists); err != sql.ErrNoRows {
		if err == nil {
			return Job{}, fmt.Errorf("job id already exists")
		}
		return Job{}, err
	}
	now := s.now()
	if err := s.pruneJobs(now); err != nil {
		return Job{}, err
	}
	job.Status = StatusPending
	job.ClaimedBy = ""
	job.LeaseUntil = time.Time{}
	job.CreatedAt = now
	job.UpdatedAt = now
	if err := s.insert(job); err != nil {
		return Job{}, err
	}
	return job, nil
}

func (s *SQLite) Get(id string) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, err := s.load(id)
	if err != nil {
		return Job{}, false
	}
	return job, true
}

func (s *SQLite) Pending() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT data FROM jobs WHERE status = ? ORDER BY created_at, id`, StatusPending)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			continue
		}
		var j Job
		if err := json.Unmarshal([]byte(data), &j); err == nil {
			out = append(out, j)
		}
	}
	return out
}

func (s *SQLite) Claim(id, runner string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(id, func(job *Job, now time.Time) error {
		if job.Status != StatusPending {
			return ErrAlreadyClaimed
		}
		if runner == "" {
			return ErrClaimMismatch
		}
		job.Status = StatusClaimed
		job.ClaimedBy = runner
		job.UpdatedAt = now
		job.LeaseUntil = now.Add(ClaimLeaseDuration)
		return nil
	})
}

func (s *SQLite) Renew(id, runner string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(id, func(job *Job, now time.Time) error {
		if err := claimActive(job, runner, now); err != nil {
			return err
		}
		job.LeaseUntil = now.Add(ClaimLeaseDuration)
		job.UpdatedAt = now
		return nil
	})
}

func (s *SQLite) AppendEvent(id, runner string, ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.change(id, func(job *Job, now time.Time) error {
		if err := claimActive(job, runner, now); err != nil {
			return err
		}
		return appendEvent(job, ev, now)
	})
	return err
}

func (s *SQLite) SetResult(id, runner string, result json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.change(id, func(job *Job, now time.Time) error {
		if err := claimActive(job, runner, now); err != nil {
			return err
		}
		job.Result = withoutResponseHeaderValues(result)
		job.UpdatedAt = now
		return nil
	})
	return err
}

func (s *SQLite) Complete(id, runner, status, errMsg string) error {
	if status != StatusDone && status != StatusFailed {
		return ErrInvalidStatus
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.change(id, func(job *Job, now time.Time) error {
		if err := claimActive(job, runner, now); err != nil {
			return err
		}
		job.Status = status
		job.ErrorMessage = errMsg
		job.LeaseUntil = time.Time{}
		job.UpdatedAt = now
		return nil
	})
	return err
}

func (s *SQLite) Heartbeat(info RunnerInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if info.LastSeen.IsZero() {
		info.LastSeen = s.now()
	}
	data, err := encodeHeartbeat(info)
	if err != nil {
		return err
	}
	result, err := s.db.Exec(
		`INSERT INTO runners(hostname, data)
		 SELECT json_array(?, ?), ?
		 WHERE (SELECT COUNT(*) FROM runners WHERE COALESCE(json_extract(data, '$.tenant'), '') = ?) < ?
		    OR EXISTS (SELECT 1 FROM runners WHERE hostname = json_array(?, ?))
		 ON CONFLICT(hostname) DO UPDATE SET data = excluded.data
		 WHERE COALESCE(json_extract(runners.data, '$.tenant'), '') = ?`,
		info.Tenant, info.Hostname, string(data), info.Tenant, maxRunnersPerTenant, info.Tenant, info.Hostname, info.Tenant,
	)
	return checkQuotaInsert(result, err)
}

func (s *SQLite) Runners(tenant string) []RunnerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT data FROM runners
		WHERE COALESCE(json_extract(data, '$.tenant'), '') = ? ORDER BY json_extract(data, '$.hostname')`, tenant)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []RunnerInfo{}
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			continue
		}
		var r RunnerInfo
		if err := json.Unmarshal([]byte(data), &r); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func (s *SQLite) Audit(entry AuditEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.At.IsZero() {
		entry.At = s.now()
	}
	entry = boundAuditEntry(entry)
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`INSERT INTO audit(at, tenant, action, job_id, actor, detail) VALUES(?, ?, ?, ?, ?, ?)`,
		entry.At.Format(time.RFC3339Nano), entry.Tenant, entry.Action, entry.JobID, entry.Actor, entry.Detail,
	); err != nil {
		return
	}
	if _, err := tx.Exec(`DELETE FROM audit WHERE seq IN (
		SELECT seq FROM audit WHERE COALESCE(tenant, '') = ?
		ORDER BY seq DESC LIMIT -1 OFFSET ?)`, entry.Tenant, maxAuditPerTenant); err != nil {
		return
	}
	_ = tx.Commit()
}

func (s *SQLite) AuditLog(tenant string, limit int) []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Fetch the newest rows, then reverse to oldest→newest for a stable timeline.
	query := `SELECT at, tenant, action, job_id, actor, detail FROM audit WHERE COALESCE(tenant, '') = ? ORDER BY seq DESC`
	args := []any{tenant}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var desc []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at string
		var tenant, jobID, actor, detail sql.NullString
		if err := rows.Scan(&at, &tenant, &e.Action, &jobID, &actor, &detail); err != nil {
			continue
		}
		e.At, _ = time.Parse(time.RFC3339Nano, at)
		e.Tenant, e.JobID, e.Actor, e.Detail = tenant.String, jobID.String, actor.String, detail.String
		desc = append(desc, e)
	}
	// Reverse to oldest→newest.
	for i, j := 0, len(desc)-1; i < j; i, j = i+1, j-1 {
		desc[i], desc[j] = desc[j], desc[i]
	}
	return desc
}

func (s *SQLite) Prune() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if err := s.pruneJobs(now); err != nil {
		return err
	}
	cutoff := now.Add(-retentionPeriod).Format(time.RFC3339Nano)
	if _, err := s.db.Exec(`DELETE FROM runners WHERE julianday(json_extract(data, '$.last_seen')) < julianday(?)`, cutoff); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM audit WHERE julianday(at) < julianday(?) OR seq IN (
		SELECT seq FROM (SELECT seq, ROW_NUMBER() OVER (PARTITION BY COALESCE(tenant, '') ORDER BY seq DESC) AS n FROM audit)
		WHERE n > ?)`, cutoff, maxAuditPerTenant)
	return err
}

func (s *SQLite) pruneJobs(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM jobs WHERE status IN (?, ?)
		AND julianday(json_extract(data, '$.updated_at')) < julianday(?)`,
		StatusDone, StatusFailed, now.Add(-retentionPeriod).Format(time.RFC3339Nano))
	return err
}

// load reads and decodes a job. Returns sql.ErrNoRows when absent.
func (s *SQLite) load(id string) (Job, error) {
	job, _, err := s.loadRaw(id)
	return job, err
}

func (s *SQLite) loadRaw(id string) (Job, string, error) {
	var data string
	if err := s.db.QueryRow(`SELECT data FROM jobs WHERE id = ?`, id).Scan(&data); err != nil {
		return Job{}, "", err
	}
	var j Job
	if err := json.Unmarshal([]byte(data), &j); err != nil {
		return Job{}, "", err
	}
	j.Result = withoutResponseHeaderValues(j.Result)
	return j, data, nil
}

func (s *SQLite) insert(job Job) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	result, err := s.db.Exec(
		`INSERT INTO jobs(id, status, created_at, data) SELECT ?, ?, ?, ?
		 WHERE (SELECT COUNT(*) FROM jobs WHERE COALESCE(json_extract(data, '$.tenant'), '') = ?) < ?`,
		job.ID, job.Status, job.CreatedAt.Format(time.RFC3339Nano), string(data), job.Tenant, maxJobsPerTenant,
	)
	return checkQuotaInsert(result, err)
}

func checkQuotaInsert(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrQuotaExceeded
	}
	return err
}

// change retries a compare-and-swap update if another server process changed
// the same SQLite row. This preserves claim ownership and terminal state even
// when multiple Gate processes share one database file.
func (s *SQLite) change(id string, mutate func(*Job, time.Time) error) (Job, error) {
	for attempt := 0; attempt < 32; attempt++ {
		job, previous, err := s.loadRaw(id)
		if err == sql.ErrNoRows {
			return Job{}, ErrNotFound
		}
		if err != nil {
			return Job{}, err
		}
		if err := mutate(&job, s.now()); err != nil {
			return Job{}, err
		}
		updated, err := s.updateIfUnchanged(job, previous)
		if err != nil {
			return Job{}, err
		}
		if updated {
			return job, nil
		}
	}
	return Job{}, fmt.Errorf("concurrent job update retry limit exceeded")
}

func (s *SQLite) updateIfUnchanged(job Job, previous string) (bool, error) {
	data, err := json.Marshal(job)
	if err != nil {
		return false, err
	}
	result, err := s.db.Exec(
		`UPDATE jobs SET status = ?, data = ? WHERE id = ? AND data = ?`,
		job.Status, string(data), job.ID, previous,
	)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}
