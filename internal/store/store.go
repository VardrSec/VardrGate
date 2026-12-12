// Package store holds the job queue that VardrRunner drives: jobs are enqueued,
// runners poll and claim them, stream events, upload results, and mark them
// done or failed.
//
// The data model is defined here behind a Store interface with an in-memory
// implementation. Persistence (PostgreSQL) is a later Phase 3 step; modeling
// the queue first — as the platform plan directs ("add storage only after
// the data model is clear enough to survive enterprise use") — lets the runner
// lifecycle be built and tested end to end before a database is introduced.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"
)

// Job lifecycle statuses.
const (
	StatusPending = "pending"
	StatusClaimed = "claimed"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusFailed  = "failed"
)

// Sentinel errors returned by Store operations.
var (
	ErrNotFound       = errors.New("job not found")
	ErrAlreadyClaimed = errors.New("job already claimed")
	ErrInvalidStatus  = errors.New("invalid status")
	ErrClaimMismatch  = errors.New("job belongs to another runner")
	ErrLeaseExpired   = errors.New("job claim lease expired")
	ErrInvalidState   = errors.New("job is not active")
	ErrQuotaExceeded  = errors.New("storage quota exceeded")
)

const (
	maxJobsPerTenant    = 128
	maxEventsPerJob     = 256
	maxEventBytes       = 16 << 10
	maxRunnersPerTenant = 64
	maxAuditPerTenant   = 4096
	retentionPeriod     = 30 * 24 * time.Hour
)

// A lease bounds how long an absent runner may continue changing a job. Expiry
// never requeues work automatically: an operator must review uncertain effects.
const ClaimLeaseDuration = 30 * time.Minute

// Event is a single lifecycle event streamed by a runner.
type Event struct {
	Kind string    `json:"kind"`
	Text string    `json:"text,omitempty"`
	At   time.Time `json:"at"`
}

// Job is a unit of work for a runner. Config carries the opaque tool config
// (for vardrgate_api_test jobs, a job.Config with test_case and execution).
type Job struct {
	ID           string          `json:"id"`
	Tenant       string          `json:"tenant,omitempty"`
	ToolType     string          `json:"tool_type"`
	TargetSource string          `json:"target_source"`
	ProgramID    string          `json:"program_id"`
	Config       json.RawMessage `json:"config,omitempty"`
	Status       string          `json:"status"`
	ErrorMessage string          `json:"error_message,omitempty"`
	ClaimedBy    string          `json:"claimed_by,omitempty"`
	LeaseUntil   time.Time       `json:"lease_until,omitempty"`
	Events       []Event         `json:"events,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// RunnerInfo is the last-reported status of a runner (from heartbeats).
type RunnerInfo struct {
	Tenant   string    `json:"tenant,omitempty"`
	Hostname string    `json:"hostname"`
	Version  string    `json:"version,omitempty"`
	OS       string    `json:"os,omitempty"`
	Tools    []string  `json:"tools,omitempty"`
	LastSeen time.Time `json:"last_seen"`
}

// AuditEntry is one record of a significant queue action. Entries are immutable
// while retained.
type AuditEntry struct {
	At     time.Time `json:"at"`
	Tenant string    `json:"tenant,omitempty"`
	Action string    `json:"action"`
	JobID  string    `json:"job_id,omitempty"`
	Actor  string    `json:"actor,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// Store is the job queue and runner registry.
type Store interface {
	Create(job Job) (Job, error)
	Get(id string) (Job, bool)
	Pending() []Job
	Claim(id, runner string) (Job, error)
	Renew(id, runner string) (Job, error)
	AppendEvent(id, runner string, ev Event) error
	SetResult(id, runner string, result json.RawMessage) error
	Complete(id, runner, status, errMsg string) error
	Heartbeat(info RunnerInfo) error
	Runners(tenant string) []RunnerInfo
	Audit(entry AuditEntry)
	AuditLog(tenant string, limit int) []AuditEntry
	Prune() error
}

// Memory is a thread-safe in-memory Store. It is the default backend until a
// persistent implementation is added.
type Memory struct {
	mu      sync.Mutex
	jobs    map[string]*Job
	runners map[string]map[string]RunnerInfo
	audit   map[string][]AuditEntry
	now     func() time.Time
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		jobs:    make(map[string]*Job),
		runners: make(map[string]map[string]RunnerInfo),
		audit:   make(map[string][]AuditEntry),
		now:     func() time.Time { return time.Now().UTC() },
	}
}

func (m *Memory) Create(job Job) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if job.ID == "" {
		job.ID = newID()
	}
	if _, exists := m.jobs[job.ID]; exists {
		return Job{}, errors.New("job id already exists")
	}
	now := m.now()
	m.pruneJobs(now)
	count := 0
	for _, existing := range m.jobs {
		if existing.Tenant == job.Tenant {
			count++
		}
	}
	if count >= maxJobsPerTenant {
		return Job{}, ErrQuotaExceeded
	}
	job.Status = StatusPending
	job.ClaimedBy = ""
	job.LeaseUntil = time.Time{}
	job.CreatedAt = now
	job.UpdatedAt = now
	stored := job
	m.jobs[job.ID] = &stored
	return stored, nil
}

func (m *Memory) Get(id string) (Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, false
	}
	return *j, true
}

func (m *Memory) Pending() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Job
	for _, j := range m.jobs {
		if j.Status == StatusPending {
			out = append(out, *j)
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].CreatedAt.Before(out[k].CreatedAt) })
	return out
}

func (m *Memory) Claim(id, runner string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, ErrNotFound
	}
	if j.Status != StatusPending {
		return Job{}, ErrAlreadyClaimed
	}
	if runner == "" {
		return Job{}, ErrClaimMismatch
	}
	j.Status = StatusClaimed
	j.ClaimedBy = runner
	j.UpdatedAt = m.now()
	j.LeaseUntil = j.UpdatedAt.Add(ClaimLeaseDuration)
	return *j, nil
}

func claimActive(j *Job, runner string, now time.Time) error {
	if j.Status != StatusClaimed && j.Status != StatusRunning {
		return ErrInvalidState
	}
	if runner == "" || j.ClaimedBy != runner {
		return ErrClaimMismatch
	}
	if !j.LeaseUntil.After(now) {
		return ErrLeaseExpired
	}
	return nil
}

func (m *Memory) Renew(id, runner string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, ErrNotFound
	}
	now := m.now()
	if err := claimActive(j, runner, now); err != nil {
		return Job{}, err
	}
	j.LeaseUntil = now.Add(ClaimLeaseDuration)
	j.UpdatedAt = now
	return *j, nil
}

func (m *Memory) AppendEvent(id, runner string, ev Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return ErrNotFound
	}
	now := m.now()
	if err := claimActive(j, runner, now); err != nil {
		return err
	}
	return appendEvent(j, ev, now)
}

func appendEvent(j *Job, ev Event, now time.Time) error {
	if len(j.Events) >= maxEventsPerJob || len(ev.Kind)+len(ev.Text) > maxEventBytes {
		return ErrQuotaExceeded
	}
	if ev.At.IsZero() {
		ev.At = now
	}
	j.Events = append(j.Events, ev)
	if ev.Kind == "running" && j.Status == StatusClaimed {
		j.Status = StatusRunning
	}
	j.UpdatedAt = now
	return nil
}

func (m *Memory) SetResult(id, runner string, result json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return ErrNotFound
	}
	if err := claimActive(j, runner, m.now()); err != nil {
		return err
	}
	j.Result = withoutResponseHeaderValues(result)
	j.UpdatedAt = m.now()
	return nil
}

func (m *Memory) Complete(id, runner, status, errMsg string) error {
	if status != StatusDone && status != StatusFailed {
		return ErrInvalidStatus
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return ErrNotFound
	}
	if err := claimActive(j, runner, m.now()); err != nil {
		return err
	}
	j.Status = status
	j.ErrorMessage = errMsg
	j.LeaseUntil = time.Time{}
	j.UpdatedAt = m.now()
	return nil
}

func (m *Memory) Heartbeat(info RunnerInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if info.LastSeen.IsZero() {
		info.LastSeen = m.now()
	}
	if _, err := encodeHeartbeat(info); err != nil {
		return err
	}
	runners := m.runners[info.Tenant]
	if runners == nil {
		runners = make(map[string]RunnerInfo)
		m.runners[info.Tenant] = runners
	}
	if _, exists := runners[info.Hostname]; !exists && len(runners) >= maxRunnersPerTenant {
		return ErrQuotaExceeded
	}
	runners[info.Hostname] = info
	return nil
}

func encodeHeartbeat(info RunnerInfo) ([]byte, error) {
	data, err := json.Marshal(info)
	if len(data) > maxEventBytes {
		return nil, ErrQuotaExceeded
	}
	return data, err
}

func (m *Memory) Runners(tenant string) []RunnerInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	runners := m.runners[tenant]
	out := make([]RunnerInfo, 0, len(runners))
	for _, r := range runners {
		out = append(out, r)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Hostname < out[k].Hostname })
	return out
}

func (m *Memory) Audit(entry AuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry.At.IsZero() {
		entry.At = m.now()
	}
	entry = boundAuditEntry(entry)
	entries := m.audit[entry.Tenant]
	if len(entries) == maxAuditPerTenant {
		copy(entries, entries[1:])
		entries = entries[:len(entries)-1]
	}
	m.audit[entry.Tenant] = append(entries, entry)
}

func (m *Memory) AuditLog(tenant string, limit int) []AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return tailEntries(m.audit[tenant], limit)
}

func boundAuditEntry(entry AuditEntry) AuditEntry {
	if len(entry.Detail) > maxEventBytes {
		entry.Detail = "[detail too large]"
	}
	return entry
}

func (m *Memory) Prune() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.pruneJobs(now)
	cutoff := now.Add(-retentionPeriod)
	for tenant, runners := range m.runners {
		for hostname, runner := range runners {
			if runner.LastSeen.Before(cutoff) {
				delete(runners, hostname)
			}
		}
		if len(runners) == 0 {
			delete(m.runners, tenant)
		}
	}
	for tenant, entries := range m.audit {
		kept := entries[:0]
		for _, entry := range entries {
			if !entry.At.Before(cutoff) {
				kept = append(kept, entry)
			}
		}
		clear(entries[len(kept):])
		if len(kept) == 0 {
			delete(m.audit, tenant)
		} else {
			m.audit[tenant] = kept
		}
	}
	return nil
}

func (m *Memory) pruneJobs(now time.Time) {
	cutoff := now.Add(-retentionPeriod)
	for id, job := range m.jobs {
		if (job.Status == StatusDone || job.Status == StatusFailed) && job.UpdatedAt.Before(cutoff) {
			delete(m.jobs, id)
		}
	}
}

// tailEntries returns the most recent limit entries (oldest→newest). limit <= 0
// returns all entries.
func tailEntries(all []AuditEntry, limit int) []AuditEntry {
	start := 0
	if limit > 0 && len(all) > limit {
		start = len(all) - limit
	}
	out := make([]AuditEntry, len(all)-start)
	copy(out, all[start:])
	return out
}

// newID returns a random 128-bit hex identifier prefixed for readability.
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is not recoverable in practice; fall back to time.
		return "job_" + hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return "job_" + hex.EncodeToString(b[:])
}
