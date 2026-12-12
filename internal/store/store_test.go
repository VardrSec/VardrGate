package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stores returns the Store implementations every conformance test runs against,
// so Memory and SQLite are guaranteed to behave identically.
func stores(t *testing.T) map[string]Store {
	t.Helper()
	sq, err := NewSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { sq.Close() })
	return map[string]Store{
		"memory": NewMemory(),
		"sqlite": sq,
	}
}

func TestCreate_AssignsIDAndPending(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, err := m.Create(Job{ToolType: "vardrgate_api_test", ProgramID: "p1"})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if j.ID == "" {
				t.Error("expected generated id")
			}
			if j.Status != StatusPending {
				t.Errorf("expected pending, got %q", j.Status)
			}
			if j.CreatedAt.IsZero() {
				t.Error("expected created_at set")
			}
		})
	}
}

func TestPending_OnlyPendingSortedByCreation(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			a, _ := m.Create(Job{ProgramID: "p"})
			b, _ := m.Create(Job{ProgramID: "p"})
			if _, err := m.Claim(a.ID, "r1"); err != nil {
				t.Fatalf("claim: %v", err)
			}
			pending := m.Pending()
			if len(pending) != 1 || pending[0].ID != b.ID {
				t.Fatalf("expected only b pending, got %+v", pending)
			}
		})
	}
}

func TestClaim_AtomicAndRejectsDouble(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := m.Create(Job{ProgramID: "p"})
			if _, err := m.Claim(j.ID, "r1"); err != nil {
				t.Fatalf("first claim should succeed: %v", err)
			}
			if _, err := m.Claim(j.ID, "r2"); err != ErrAlreadyClaimed {
				t.Fatalf("expected ErrAlreadyClaimed, got %v", err)
			}
		})
	}
}

func TestClaim_NotFound(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := m.Claim("ghost", "r"); err != ErrNotFound {
				t.Fatalf("expected ErrNotFound, got %v", err)
			}
		})
	}
}

func setStoreClock(m Store, now *time.Time) {
	switch s := m.(type) {
	case *Memory:
		s.now = func() time.Time { return *now }
	case *SQLite:
		s.now = func() time.Time { return *now }
	}
}

func TestStorageQuotaAndRetentionAreTenantScoped(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			setStoreClock(m, &now)
			newJob := func(tenant string) Job {
				t.Helper()
				job, err := m.Create(Job{Tenant: tenant})
				if err != nil {
					t.Fatal(err)
				}
				return job
			}
			done := newJob("a")
			active := newJob("a")
			if _, err := m.Claim(done.ID, "runner"); err != nil {
				t.Fatal(err)
			}
			if err := m.Complete(done.ID, "runner", StatusDone, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Claim(active.ID, "runner"); err != nil {
				t.Fatal(err)
			}
			for range maxJobsPerTenant - 2 {
				newJob("a")
			}
			if _, err := m.Create(Job{Tenant: "a"}); err != ErrQuotaExceeded {
				t.Fatalf("tenant a at capacity: %v", err)
			}
			other := newJob("b")
			now = now.Add(retentionPeriod + time.Second)
			if err := m.Prune(); err != nil {
				t.Fatal(err)
			}
			if _, ok := m.Get(done.ID); ok {
				t.Fatal("expired terminal job still retained")
			}
			if _, ok := m.Get(active.ID); !ok {
				t.Fatal("claimed job was removed after its lease expired")
			}
			if _, ok := m.Get(other.ID); !ok {
				t.Fatal("another tenant's pending job was removed")
			}
			newJob("a")
		})
	}
}

func TestEventAndRunnerQuota(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			job, err := m.Create(Job{Tenant: "a"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Claim(job.ID, "runner"); err != nil {
				t.Fatal(err)
			}
			if err := m.AppendEvent(job.ID, "runner", Event{Kind: "update", Text: strings.Repeat("x", maxEventBytes)}); err != ErrQuotaExceeded {
				t.Fatalf("oversize event: %v", err)
			}
			for range maxEventsPerJob {
				if err := m.AppendEvent(job.ID, "runner", Event{Kind: "update"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.AppendEvent(job.ID, "runner", Event{Kind: "update"}); err != ErrQuotaExceeded {
				t.Fatalf("event capacity: %v", err)
			}
			if err := m.Complete(job.ID, "runner", StatusDone, ""); err != nil {
				t.Fatal(err)
			}
			for i := range maxRunnersPerTenant {
				if err := m.Heartbeat(RunnerInfo{Tenant: "a", Hostname: fmt.Sprint(i)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Heartbeat(RunnerInfo{Tenant: "a", Hostname: "extra"}); err != ErrQuotaExceeded {
				t.Fatalf("runner capacity: %v", err)
			}
			if err := m.Heartbeat(RunnerInfo{Tenant: "a", Hostname: "0", Version: "updated"}); err != nil {
				t.Fatal(err)
			}
			if err := m.Heartbeat(RunnerInfo{Tenant: "b", Hostname: "0", Version: "other"}); err != nil {
				t.Fatal(err)
			}
			if a, b := m.Runners("a"), m.Runners("b"); a[0].Version != "updated" || len(b) != 1 || b[0].Version != "other" {
				t.Fatalf("runner heartbeats were not tenant-scoped")
			}
		})
	}
}

func TestSQLiteRedactsOlderStoredResultsOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gate.db")
	original, err := NewSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	job, err := original.Create(Job{Tenant: "a"})
	if err != nil {
		original.Close()
		t.Fatal(err)
	}
	old := `{"executions":[{"headers":{"X-Request-Id":"synthetic-private"},"status_code":200}],"extra":true}`
	_, err = original.db.Exec(`UPDATE jobs SET data=json_set(data, '$.result', json(?)) WHERE id=?`, old, job.ID)
	original.Close()
	if err != nil {
		t.Fatal(err)
	}

	reopened, err := NewSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	var stored string
	if err := reopened.db.QueryRow(`SELECT json_extract(data, '$.result') FROM jobs WHERE id=?`, job.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != `{"executions":[{"headers":{"X-Request-Id":"[redacted]"},"status_code":200}],"extra":true}` {
		t.Fatalf("stored result = %s", stored)
	}
}

func TestClaimLease_RequiresOriginalRunnerAndActiveLease(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			setStoreClock(m, &now)
			j, _ := m.Create(Job{ProgramID: "p"})
			if _, err := m.Renew(j.ID, "runner-a"); err != ErrInvalidState {
				t.Fatalf("unclaimed renewal: %v", err)
			}
			claimed, err := m.Claim(j.ID, "runner-a")
			if err != nil || claimed.ClaimedBy != "runner-a" || !claimed.LeaseUntil.Equal(now.Add(ClaimLeaseDuration)) {
				t.Fatalf("claim with lease: %+v, %v", claimed, err)
			}
			if _, err := m.Renew(j.ID, "runner-b"); err != ErrClaimMismatch {
				t.Fatalf("other runner renewal: %v", err)
			}
			if err := m.AppendEvent(j.ID, "runner-b", Event{Kind: "running"}); err != ErrClaimMismatch {
				t.Fatalf("other runner event: %v", err)
			}
			if err := m.SetResult(j.ID, "runner-b", json.RawMessage(`{}`)); err != ErrClaimMismatch {
				t.Fatalf("other runner result: %v", err)
			}
			if err := m.Complete(j.ID, "runner-b", StatusDone, ""); err != ErrClaimMismatch {
				t.Fatalf("other runner completion: %v", err)
			}
			now = now.Add(ClaimLeaseDuration - time.Minute)
			renewed, err := m.Renew(j.ID, "runner-a")
			if err != nil || !renewed.LeaseUntil.Equal(now.Add(ClaimLeaseDuration)) {
				t.Fatalf("owner renewal: %+v, %v", renewed, err)
			}
			now = renewed.LeaseUntil
			if _, err := m.Renew(j.ID, "runner-a"); err != ErrLeaseExpired {
				t.Fatalf("expired renewal: %v", err)
			}
			if err := m.AppendEvent(j.ID, "runner-a", Event{Kind: "running"}); err != ErrLeaseExpired {
				t.Fatalf("expired event: %v", err)
			}
			if err := m.SetResult(j.ID, "runner-a", json.RawMessage(`{}`)); err != ErrLeaseExpired {
				t.Fatalf("expired result: %v", err)
			}
			if err := m.Complete(j.ID, "runner-a", StatusDone, ""); err != ErrLeaseExpired {
				t.Fatalf("expired completion: %v", err)
			}
			if _, err := m.Claim(j.ID, "runner-b"); err != ErrAlreadyClaimed {
				t.Fatalf("expired claim must not replay: %v", err)
			}
			got, _ := m.Get(j.ID)
			if got.Status != StatusClaimed || got.ClaimedBy != "runner-a" || len(got.Events) != 0 || len(got.Result) != 0 {
				t.Fatalf("rejected mutations changed job: %+v", got)
			}
		})
	}
}

func TestAppendEvent_RunningAdvancesStatus(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := m.Create(Job{ProgramID: "p"})
			_, _ = m.Claim(j.ID, "r1")
			if err := m.AppendEvent(j.ID, "r1", Event{Kind: "running", Text: "go"}); err != nil {
				t.Fatalf("append: %v", err)
			}
			got, _ := m.Get(j.ID)
			if got.Status != StatusRunning {
				t.Errorf("expected running, got %q", got.Status)
			}
			if len(got.Events) != 1 || got.Events[0].At.IsZero() {
				t.Errorf("event not recorded with timestamp: %+v", got.Events)
			}
		})
	}
}

func TestSetResultAndComplete(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := m.Create(Job{ProgramID: "p"})
			_, _ = m.Claim(j.ID, "r1")
			if err := m.SetResult(j.ID, "r1", json.RawMessage(`{"findings":[]}`)); err != nil {
				t.Fatalf("set result: %v", err)
			}
			if err := m.Complete(j.ID, "r1", StatusDone, ""); err != nil {
				t.Fatalf("complete: %v", err)
			}
			got, _ := m.Get(j.ID)
			if got.Status != StatusDone {
				t.Errorf("expected done, got %q", got.Status)
			}
			if string(got.Result) != `{"findings":[]}` {
				t.Errorf("result not stored: %s", got.Result)
			}
		})
	}
}

func TestComplete_RejectsInvalidStatus(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := m.Create(Job{ProgramID: "p"})
			if err := m.Complete(j.ID, "r1", "banana", ""); err != ErrInvalidStatus {
				t.Fatalf("expected ErrInvalidStatus, got %v", err)
			}
		})
	}
}

func TestComplete_Failed_CarriesError(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			j, _ := m.Create(Job{ProgramID: "p"})
			_, _ = m.Claim(j.ID, "r1")
			if err := m.Complete(j.ID, "r1", StatusFailed, "boom"); err != nil {
				t.Fatalf("complete: %v", err)
			}
			got, _ := m.Get(j.ID)
			if got.ErrorMessage != "boom" {
				t.Errorf("expected error message, got %q", got.ErrorMessage)
			}
		})
	}
}

func TestHeartbeat_UpsertsAndLists(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			m.Heartbeat(RunnerInfo{Hostname: "box-1", Version: "1.0", Tools: []string{"vardrgate"}})
			m.Heartbeat(RunnerInfo{Hostname: "box-1", Version: "1.1"}) // upsert
			m.Heartbeat(RunnerInfo{Hostname: "box-2"})
			runners := m.Runners("")
			if len(runners) != 2 {
				t.Fatalf("expected 2 runners, got %d", len(runners))
			}
			if runners[0].Hostname != "box-1" || runners[0].Version != "1.1" {
				t.Errorf("expected upserted box-1 v1.1 first, got %+v", runners[0])
			}
			if runners[0].LastSeen.IsZero() {
				t.Error("expected last_seen set")
			}
		})
	}
}

func TestAudit_AppendsAndTailsByLimit(t *testing.T) {
	for name, m := range stores(t) {
		t.Run(name, func(t *testing.T) {
			m.Audit(AuditEntry{Action: "job_created", JobID: "a"})
			m.Audit(AuditEntry{Action: "job_claimed", JobID: "a", Actor: "r1"})
			m.Audit(AuditEntry{Action: "job_completed", JobID: "a", Detail: "done"})

			all := m.AuditLog("", 0)
			if len(all) != 3 {
				t.Fatalf("expected 3 entries, got %d", len(all))
			}
			// Oldest → newest ordering.
			if all[0].Action != "job_created" || all[2].Action != "job_completed" {
				t.Errorf("unexpected order: %+v", all)
			}
			if all[0].At.IsZero() {
				t.Error("expected timestamp set")
			}

			last2 := m.AuditLog("", 2)
			if len(last2) != 2 || last2[0].Action != "job_claimed" || last2[1].Action != "job_completed" {
				t.Errorf("limit did not return the newest 2 in order: %+v", last2)
			}
		})
	}
}

func TestAudit_SurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	first, err := NewSQLite(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	first.Audit(AuditEntry{Action: "job_created", JobID: "x"})
	first.Close()

	second, err := NewSQLite(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	if entries := second.AuditLog("", 0); len(entries) != 1 || entries[0].Action != "job_created" {
		t.Errorf("audit entry did not survive reopen: %+v", entries)
	}
}

// TestSQLite_SurvivesReopen is the whole point of a persistent store: a job
// enqueued before a restart is still there afterward.
func TestSQLite_SurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.db")

	first, err := NewSQLite(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	job, err := first.Create(Job{ToolType: "vardrgate_api_test", ProgramID: "p1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_, _ = first.Claim(job.ID, "r1")
	if err := first.AppendEvent(job.ID, "r1", Event{Kind: "started"}); err != nil {
		t.Fatalf("event: %v", err)
	}
	first.Close()

	second, err := NewSQLite(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()

	got, ok := second.Get(job.ID)
	if !ok {
		t.Fatal("job did not survive reopen")
	}
	if got.ID != job.ID || got.ToolType != "vardrgate_api_test" || len(got.Events) != 1 {
		t.Errorf("job not fully persisted: %+v", got)
	}
}

func TestSQLite_ClaimAtomicAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	first, err := NewSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	job, err := first.Create(Job{ProgramID: "p"})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, contender := range []struct {
		store  *SQLite
		runner string
	}{{first, "runner-a"}, {second, "runner-b"}} {
		go func(s *SQLite, runner string) {
			<-start
			_, err := s.Claim(job.ID, runner)
			results <- err
		}(contender.store, contender.runner)
	}
	close(start)
	successes, conflicts := 0, 0
	for range 2 {
		switch err := <-results; err {
		case nil:
			successes++
		case ErrAlreadyClaimed:
			conflicts++
		default:
			t.Fatalf("unexpected concurrent claim error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("claim results: %d success, %d conflict", successes, conflicts)
	}
	stored, ok := first.Get(job.ID)
	if !ok || (stored.ClaimedBy != "runner-a" && stored.ClaimedBy != "runner-b") {
		t.Fatalf("invalid persisted claim: %+v", stored)
	}
	start = make(chan struct{})
	for _, contender := range []struct {
		store *SQLite
		kind  string
	}{{first, "one"}, {second, "two"}} {
		go func(s *SQLite, kind string) {
			<-start
			results <- s.AppendEvent(job.ID, stored.ClaimedBy, Event{Kind: kind})
		}(contender.store, contender.kind)
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent owner event: %v", err)
		}
	}
	stored, _ = first.Get(job.ID)
	if len(stored.Events) != 2 {
		t.Fatalf("cross-connection updates lost an event: %+v", stored.Events)
	}
}
