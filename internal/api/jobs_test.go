package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/store"
)

func newJobHandler(apiKey string) (*Handler, store.Store) {
	var keys map[string]string
	if apiKey != "" {
		keys = map[string]string{apiKey: "default"}
	}
	return newJobHandlerKeys(keys)
}

func newJobHandlerKeys(keys map[string]string) (*Handler, store.Store) {
	st := store.NewMemory()
	eng := engine.New(&stubExecutor{responses: map[string]int{}})
	credentials := map[string]Credential{}
	for key, tenant := range keys {
		credentials[key] = Credential{Tenant: tenant, Role: RoleProducer}
		credentials[key+"-runner"] = Credential{Tenant: tenant, Role: RoleRunner}
	}
	h := New(slog.New(slog.NewTextHandler(io.Discard, nil)), eng, st, credentials)
	return h, st
}

func do(h *Handler, method, path, auth string, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	return rr
}

func createJob(t *testing.T, h *Handler, auth string) store.Job {
	t.Helper()
	body := `{"tool_type":"vardrgate_api_test","program_id":"p1","config":{"test_case":{"id":"x"}}}`
	rr := do(h, http.MethodPost, "/jobs", auth, body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create job: expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var job store.Job
	if err := json.NewDecoder(rr.Body).Decode(&job); err != nil {
		t.Fatalf("decode job: %v", err)
	}
	return job
}

func TestJobs_FullLifecycle(t *testing.T) {
	h, _ := newJobHandler("")

	job := createJob(t, h, "")
	if job.Status != store.StatusPending {
		t.Fatalf("expected pending, got %q", job.Status)
	}

	// Pending list contains it.
	rr := do(h, http.MethodGet, "/jobs/pending", "", "")
	var pending struct {
		Jobs []store.Job `json:"jobs"`
	}
	json.NewDecoder(rr.Body).Decode(&pending)
	if len(pending.Jobs) != 1 || pending.Jobs[0].ID != job.ID {
		t.Fatalf("expected job in pending list, got %+v", pending.Jobs)
	}

	// Claim succeeds, second claim conflicts.
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", ""); rr.Code != http.StatusOK {
		t.Fatalf("claim: expected 200, got %d", rr.Code)
	}
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", ""); rr.Code != http.StatusConflict {
		t.Fatalf("second claim: expected 409, got %d", rr.Code)
	}

	// Event, upload result, mark done.
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/events", "", `{"kind":"running","text":"go"}`); rr.Code != http.StatusOK {
		t.Fatalf("event: expected 200, got %d", rr.Code)
	}
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/upload", "", `{"test_case_id":"x","findings":[]}`); rr.Code != http.StatusOK {
		t.Fatalf("upload: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/done", "", ""); rr.Code != http.StatusOK {
		t.Fatalf("done: expected 200, got %d", rr.Code)
	}

	// Fetch reflects final state.
	rr = do(h, http.MethodGet, "/jobs/"+job.ID, "", "")
	var got store.Job
	json.NewDecoder(rr.Body).Decode(&got)
	if got.Status != store.StatusDone {
		t.Errorf("expected done, got %q", got.Status)
	}
	if string(got.Result) != `{"test_case_id":"x","findings":[]}` {
		t.Errorf("result not stored: %s", got.Result)
	}
	if len(got.Events) != 1 {
		t.Errorf("expected 1 event, got %d", len(got.Events))
	}
}

func TestJobs_PatchCompletion(t *testing.T) {
	h, _ := newJobHandler("")
	job := createJob(t, h, "")
	do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", "")
	rr := do(h, http.MethodPatch, "/jobs/"+job.ID, "", `{"status":"failed","error_message":"boom"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("patch: expected 200, got %d", rr.Code)
	}
	got, _ := storeGet(h, job.ID)
	if got.Status != store.StatusFailed || got.ErrorMessage != "boom" {
		t.Errorf("expected failed/boom, got %q/%q", got.Status, got.ErrorMessage)
	}
}

func TestJobs_PatchInvalidStatus(t *testing.T) {
	h, _ := newJobHandler("")
	job := createJob(t, h, "")
	rr := do(h, http.MethodPatch, "/jobs/"+job.ID, "", `{"status":"banana"}`)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rr.Code)
	}
}

func TestJobs_ClaimNotFound(t *testing.T) {
	h, _ := newJobHandler("")
	rr := do(h, http.MethodPost, "/jobs/ghost/claim", "", "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rr.Code)
	}
}

func TestJobs_UploadRejectsNonJSON(t *testing.T) {
	h, _ := newJobHandler("")
	job := createJob(t, h, "")
	rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/upload", "", "not json")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
}

func TestJobs_CreateRequiresToolType(t *testing.T) {
	h, _ := newJobHandler("")
	rr := do(h, http.MethodPost, "/jobs", "", `{"program_id":"p"}`)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rr.Code)
	}
}

func TestHeartbeat(t *testing.T) {
	h, st := newJobHandler("")
	rr := do(h, http.MethodPost, "/runner/heartbeat", "", `{"hostname":"box-1","version":"1.0","tools":["vardrgate"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if len(st.Runners(defaultTenant)) != 1 {
		t.Errorf("expected runner registered")
	}
}

func TestHeartbeat_RequiresHostname(t *testing.T) {
	h, _ := newJobHandler("")
	rr := do(h, http.MethodPost, "/runner/heartbeat", "", `{"version":"1.0"}`)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rr.Code)
	}
}

func TestAuth_RequiredWhenKeySet(t *testing.T) {
	h, _ := newJobHandler("s3cr3t")

	// No token → 401.
	if rr := do(h, http.MethodGet, "/jobs/pending", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("no token: expected 401, got %d", rr.Code)
	}
	// Wrong token → 401.
	if rr := do(h, http.MethodGet, "/jobs/pending", "wrong", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: expected 401, got %d", rr.Code)
	}
	// Correct runner token → 200.
	if rr := do(h, http.MethodGet, "/jobs/pending", "s3cr3t-runner", ""); rr.Code != http.StatusOK {
		t.Fatalf("correct token: expected 200, got %d", rr.Code)
	}
}

func TestAuth_OpenEndpointsUnaffectedByKey(t *testing.T) {
	h, _ := newJobHandler("s3cr3t")
	// /health needs no token even when a key is configured.
	if rr := do(h, http.MethodGet, "/health", "", ""); rr.Code != http.StatusOK {
		t.Fatalf("/health: expected 200, got %d", rr.Code)
	}
}

func TestCallerWithoutProtectedContextFailsClosed(t *testing.T) {
	h, _ := newJobHandler("")
	if caller := h.caller(httptest.NewRequest(http.MethodGet, "/health", nil)); caller.Tenant != "" || caller.Role != "" || caller.ID != "" {
		t.Fatalf("missing authenticated context gained a principal: %+v", caller)
	}
}

func TestConfiguredDevelopmentRoleCannotBypassQueueRoles(t *testing.T) {
	st := store.NewMemory()
	h := New(slog.New(slog.NewTextHandler(io.Discard, nil)), engine.New(&stubExecutor{}), st, map[string]Credential{
		"dev-token": {Tenant: "default", Role: roleDev},
	})
	if rr := do(h, http.MethodPost, "/jobs", "dev-token", `{"tool_type":"x"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("configured development role bypassed auth: %d", rr.Code)
	}
}

func TestQueueRolesAndClaimantBoundMutations(t *testing.T) {
	st := store.NewMemory()
	eng := engine.New(&stubExecutor{responses: map[string]int{}})
	h := New(slog.New(slog.NewTextHandler(io.Discard, nil)), eng, st, map[string]Credential{
		"producer": {Tenant: "same-tenant", Role: RoleProducer},
		"runner-a": {Tenant: "same-tenant", Role: RoleRunner},
		"runner-b": {Tenant: "same-tenant", Role: RoleRunner},
	})
	job := createJob(t, h, "producer")
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/tests/execute", validTestCaseJSON()},
		{http.MethodGet, "/jobs/pending", ""},
		{http.MethodPost, "/jobs/" + job.ID + "/claim", ""},
		{http.MethodPost, "/jobs/" + job.ID + "/lease", ""},
		{http.MethodPost, "/jobs/" + job.ID + "/events", `{"kind":"running"}`},
		{http.MethodPost, "/jobs/" + job.ID + "/upload", `{}`},
		{http.MethodPost, "/jobs/" + job.ID + "/done", ""},
		{http.MethodPost, "/runner/heartbeat", `{"hostname":"box"}`},
	} {
		if rr := do(h, tc.method, tc.path, "producer", tc.body); rr.Code != http.StatusForbidden {
			t.Errorf("producer %s %s = %d, want 403", tc.method, tc.path, rr.Code)
		}
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/jobs", `{"tool_type":"vardrgate_api_test"}`},
		{http.MethodGet, "/audit", ""},
	} {
		if rr := do(h, tc.method, tc.path, "runner-a", tc.body); rr.Code != http.StatusForbidden {
			t.Errorf("runner %s %s = %d, want 403", tc.method, tc.path, rr.Code)
		}
	}
	claimed := do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "runner-a", "")
	if claimed.Code != http.StatusOK {
		t.Fatalf("owner claim = %d: %s", claimed.Code, claimed.Body.String())
	}
	stored, _ := st.Get(job.ID)
	if stored.ClaimedBy == "runner-a" || len(stored.ClaimedBy) != 64 || stored.LeaseUntil.IsZero() {
		t.Fatalf("claim lacks fingerprint or lease: %+v", stored)
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/jobs/" + job.ID + "/lease", ""},
		{http.MethodPost, "/jobs/" + job.ID + "/events", `{"kind":"running"}`},
		{http.MethodPost, "/jobs/" + job.ID + "/upload", `{}`},
		{http.MethodPatch, "/jobs/" + job.ID, `{"status":"done"}`},
		{http.MethodPost, "/jobs/" + job.ID + "/done", ""},
		{http.MethodPost, "/jobs/" + job.ID + "/failed", `{}`},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer runner-b")
		r.Header.Set("User-Agent", "runner-a") // Untrusted header must not change ownership.
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		if rr.Code != http.StatusForbidden {
			t.Errorf("second runner %s %s = %d, want 403", tc.method, tc.path, rr.Code)
		}
	}
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/lease", "runner-a", ""); rr.Code != http.StatusOK {
		t.Fatalf("owner lease renewal = %d: %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/done", "runner-a", ""); rr.Code != http.StatusOK {
		t.Fatalf("owner completion = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestJobs_UploadMultipart(t *testing.T) {
	h, _ := newJobHandler("")
	job := createJob(t, h, "")
	do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", "")

	var buf bytes.Buffer
	boundary := "BOUND"
	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Disposition: form-data; name=\"file\"; filename=\"result.json\"\r\n")
	buf.WriteString("Content-Type: application/json\r\n\r\n")
	buf.WriteString(`{"executions":[{"headers":{"X-Request-Id":"synthetic-private-header"}}],"findings":[]}`)
	buf.WriteString("\r\n--" + boundary + "--\r\n")

	r := httptest.NewRequest(http.MethodPost, "/jobs/"+job.ID+"/upload", &buf)
	r.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("multipart upload: expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	got, _ := storeGet(h, job.ID)
	if string(got.Result) != `{"executions":[{"headers":{"X-Request-Id":"[redacted]"}}],"findings":[]}` {
		t.Errorf("multipart result still contains header values: %s", got.Result)
	}
}

func TestJobs_UploadRejectsOversize(t *testing.T) {
	h, _ := newJobHandler("")
	job := createJob(t, h, "")
	do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", "")
	const start = "--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"result.json\"\r\n\r\n"
	const end = "\r\n--BOUND--\r\n"
	for _, tc := range []struct {
		name, contentType string
		body              io.Reader
	}{
		{"raw JSON", "application/json", strings.NewReader("{}" + strings.Repeat(" ", maxUploadBytes))},
		{"file", "multipart/form-data; boundary=BOUND", io.MultiReader(strings.NewReader(start), strings.NewReader("{}"+strings.Repeat(" ", maxUploadBytes)), strings.NewReader(end))},
		{"epilogue", "multipart/form-data; boundary=BOUND", io.MultiReader(strings.NewReader(start+"{}"+end), strings.NewReader(strings.Repeat("x", maxMultipartBodyBytes)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/jobs/"+job.ID+"/upload", tc.body)
			r.ContentLength = -1
			r.Header.Set("Content-Type", tc.contentType)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)
			if rr.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("upload = %d, want 413: %s", rr.Code, rr.Body.String())
			}
			if got, _ := storeGet(h, job.ID); len(got.Result) != 0 {
				t.Fatal("oversize upload changed the stored result")
			}
		})
	}
}

// storeGet reaches the handler's store for assertions.
func storeGet(h *Handler, id string) (store.Job, bool) {
	return h.store.Get(id)
}

func TestAudit_RecordsLifecycleAndEndpointReturnsIt(t *testing.T) {
	h, _ := newJobHandler("")

	job := createJob(t, h, "")
	do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "", "")
	do(h, http.MethodPost, "/jobs/"+job.ID+"/upload", "", `{"findings":[]}`)
	do(h, http.MethodPost, "/jobs/"+job.ID+"/done", "", "")
	do(h, http.MethodPost, "/runner/heartbeat", "", `{"hostname":"box-1"}`)

	rr := do(h, http.MethodGet, "/audit", "", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("audit: expected 200, got %d", rr.Code)
	}
	var resp struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}

	got := make(map[string]bool)
	for _, e := range resp.Audit {
		got[e.Action] = true
	}
	for _, want := range []string{
		"job_created", "job_claimed", "job_result_uploaded", "job_completed", "runner_heartbeat",
	} {
		if !got[want] {
			t.Errorf("audit log missing action %q; got %+v", want, resp.Audit)
		}
	}
}

func TestAudit_LimitParam(t *testing.T) {
	h, _ := newJobHandler("")
	createJob(t, h, "")
	createJob(t, h, "")
	createJob(t, h, "")

	rr := do(h, http.MethodGet, "/audit?limit=2", "", "")
	var resp struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	json.NewDecoder(rr.Body).Decode(&resp)
	if len(resp.Audit) != 2 {
		t.Fatalf("expected 2 entries with limit=2, got %d", len(resp.Audit))
	}
}

func TestAudit_RequiresAuthWhenKeySet(t *testing.T) {
	h, _ := newJobHandler("s3cr3t")
	if rr := do(h, http.MethodGet, "/audit", "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr.Code)
	}
}

// --- tenant isolation ---

func TestTenantIsolation_JobsAndAudit(t *testing.T) {
	h, _ := newJobHandlerKeys(map[string]string{"key-a": "tenant-a", "key-b": "tenant-b"})

	// tenant-a creates a job.
	rr := do(h, http.MethodPost, "/jobs", "key-a",
		`{"tool_type":"vardrgate_api_test","program_id":"p","config":{"test_case":{"id":"x"}}}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d", rr.Code)
	}
	var job store.Job
	json.NewDecoder(rr.Body).Decode(&job)
	if job.Tenant != "tenant-a" {
		t.Fatalf("expected job tenant tenant-a, got %q", job.Tenant)
	}

	// tenant-b must not see it in pending.
	rr = do(h, http.MethodGet, "/jobs/pending", "key-b-runner", "")
	var pending struct {
		Jobs []store.Job `json:"jobs"`
	}
	json.NewDecoder(rr.Body).Decode(&pending)
	if len(pending.Jobs) != 0 {
		t.Errorf("tenant-b saw %d jobs; expected 0", len(pending.Jobs))
	}

	// tenant-a does see it.
	rr = do(h, http.MethodGet, "/jobs/pending", "key-a-runner", "")
	json.NewDecoder(rr.Body).Decode(&pending)
	if len(pending.Jobs) != 1 {
		t.Errorf("tenant-a saw %d jobs; expected 1", len(pending.Jobs))
	}

	// tenant-b cannot GET, claim, or complete tenant-a's job — all 404
	// (existence is never revealed across tenants).
	for _, tc := range []struct {
		method, path string
		body, auth   string
	}{
		{http.MethodGet, "/jobs/" + job.ID, "", "key-b"},
		{http.MethodPost, "/jobs/" + job.ID + "/claim", "", "key-b-runner"},
		{http.MethodPost, "/jobs/" + job.ID + "/done", "", "key-b-runner"},
		{http.MethodPost, "/jobs/" + job.ID + "/events", `{"kind":"running"}`, "key-b-runner"},
		{http.MethodPost, "/jobs/" + job.ID + "/upload", `{"findings":[]}`, "key-b-runner"},
	} {
		rr := do(h, tc.method, tc.path, tc.auth, tc.body)
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s %s as tenant-b: expected 404, got %d", tc.method, tc.path, rr.Code)
		}
	}

	// tenant-a's audit shows its own action; tenant-b's audit is empty.
	rr = do(h, http.MethodGet, "/audit", "key-a", "")
	var auditA struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	json.NewDecoder(rr.Body).Decode(&auditA)
	if len(auditA.Audit) == 0 {
		t.Error("tenant-a audit should not be empty")
	}
	for _, e := range auditA.Audit {
		if e.Tenant != "tenant-a" {
			t.Errorf("tenant-a audit leaked entry for %q", e.Tenant)
		}
	}

	rr = do(h, http.MethodGet, "/audit", "key-b", "")
	var auditB struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	json.NewDecoder(rr.Body).Decode(&auditB)
	if len(auditB.Audit) != 0 {
		t.Errorf("tenant-b audit should be empty, got %d entries", len(auditB.Audit))
	}
}

func TestTenantIsolation_OwnerCanClaim(t *testing.T) {
	h, _ := newJobHandlerKeys(map[string]string{"key-a": "tenant-a"})
	rr := do(h, http.MethodPost, "/jobs", "key-a",
		`{"tool_type":"vardrgate_api_test","program_id":"p","config":{"test_case":{"id":"x"}}}`)
	var job store.Job
	json.NewDecoder(rr.Body).Decode(&job)
	if rr := do(h, http.MethodPost, "/jobs/"+job.ID+"/claim", "key-a-runner", ""); rr.Code != http.StatusOK {
		t.Fatalf("owner claim: expected 200, got %d", rr.Code)
	}
}

// The synchronous executor sends caller-supplied credentials to any public
// target, so configured keys protect it like the queue.
func TestTestsExecute_RequiresAKeyWhenKeysAreConfigured(t *testing.T) {
	h, _ := newJobHandler("secret-key")
	for _, auth := range []string{"", "wrong-key"} {
		if rr := do(h, http.MethodPost, "/tests/execute", auth, validTestCaseJSON()); rr.Code != http.StatusUnauthorized {
			t.Errorf("auth %q: got %d, want 401", auth, rr.Code)
		}
	}
	if rr := do(h, http.MethodPost, "/tests/execute", "secret-key", validTestCaseJSON()); rr.Code != http.StatusForbidden {
		t.Errorf("producer key could execute a case: %s", rr.Body.String())
	}
	if rr := do(h, http.MethodPost, "/tests/execute", "secret-key-runner", validTestCaseJSON()); rr.Code == http.StatusUnauthorized || rr.Code == http.StatusForbidden {
		t.Errorf("a valid key was refused: %s", rr.Body.String())
	}
}

func TestTestsExecute_StaysOpenWithoutKeys(t *testing.T) {
	h, _ := newJobHandler("")
	if rr := do(h, http.MethodPost, "/tests/execute", "", validTestCaseJSON()); rr.Code == http.StatusUnauthorized {
		t.Errorf("development mode must not require a key: %s", rr.Body.String())
	}
}

func TestHealth_StaysOpenWithKeys(t *testing.T) {
	h, _ := newJobHandler("secret-key")
	if rr := do(h, http.MethodGet, "/health", "", ""); rr.Code != http.StatusOK {
		t.Errorf("health got %d, want 200", rr.Code)
	}
}
