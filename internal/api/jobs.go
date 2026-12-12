package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"

	"github.com/VardrSec/vardrgate/internal/store"
)

const (
	maxUploadBytes        = 10 << 20 // 10 MiB per result
	maxMultipartBodyBytes = maxUploadBytes + 64<<10
)

// handleCreateJob enqueues a new job for runners to poll.
func (h *Handler) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ToolType     string          `json:"tool_type"`
		TargetSource string          `json:"target_source"`
		ProgramID    string          `json:"program_id"`
		Config       json.RawMessage `json:"config"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	if req.ToolType == "" {
		h.writeError(w, codeValidationFailed, "tool_type is required", http.StatusUnprocessableEntity)
		return
	}
	if req.TargetSource == "" {
		req.TargetSource = "config"
	}
	job, err := h.store.Create(store.Job{
		Tenant:       h.tenant(r),
		ToolType:     req.ToolType,
		TargetSource: req.TargetSource,
		ProgramID:    req.ProgramID,
		Config:       req.Config,
	})
	if err != nil {
		if errors.Is(err, store.ErrQuotaExceeded) {
			h.writeMutationError(w, err)
			return
		}
		h.writeError(w, codeValidationFailed, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	h.audit(r, "job_created", job.ID, job.ToolType)
	h.writeJSON(w, http.StatusCreated, job)
}

// handlePendingJobs returns the queue of pending jobs for the caller's tenant.
func (h *Handler) handlePendingJobs(w http.ResponseWriter, r *http.Request) {
	tenant := h.tenant(r)
	jobs := []store.Job{}
	for _, j := range h.store.Pending() {
		if j.Tenant == tenant {
			jobs = append(jobs, j)
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

// handleGetJob returns a single job, including its result once uploaded.
func (h *Handler) handleGetJob(w http.ResponseWriter, r *http.Request) {
	job, ok := h.requireOwned(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	h.writeJSON(w, http.StatusOK, job)
}

// handleClaimJob atomically claims a pending job for the calling runner.
func (h *Handler) handleClaimJob(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	runner := h.caller(r).ID
	job, err := h.store.Claim(r.PathValue("id"), runner)
	switch err {
	case nil:
		h.audit(r, "job_claimed", job.ID, runner)
		h.writeJSON(w, http.StatusOK, job)
	case store.ErrNotFound:
		h.writeError(w, codeNotFound, "job not found", http.StatusNotFound)
	case store.ErrAlreadyClaimed:
		h.writeError(w, codeConflict, "job already claimed", http.StatusConflict)
	default:
		h.writeError(w, codeValidationFailed, err.Error(), http.StatusInternalServerError)
	}
}

// handleRenewLease extends an active claim for its original authenticated runner.
func (h *Handler) handleRenewLease(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	job, err := h.store.Renew(r.PathValue("id"), h.caller(r).ID)
	if err != nil {
		h.writeMutationError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, job)
}

// requireOwned fetches a job and confirms it belongs to the caller's tenant.
// A missing job and a cross-tenant job are both reported as 404 so the queue
// never reveals the existence of another tenant's jobs.
func (h *Handler) requireOwned(w http.ResponseWriter, r *http.Request, id string) (store.Job, bool) {
	job, ok := h.store.Get(id)
	if !ok || job.Tenant != h.tenant(r) {
		h.writeError(w, codeNotFound, "job not found", http.StatusNotFound)
		return store.Job{}, false
	}
	return job, true
}

// handleCompleteJob is the PATCH /jobs/{id} completion path VardrRunner uses.
func (h *Handler) handleCompleteJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"error_message"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	h.complete(w, r, r.PathValue("id"), req.Status, req.ErrorMessage)
}

// handleDoneJob marks a job done (POST /jobs/{id}/done).
func (h *Handler) handleDoneJob(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	h.complete(w, r, r.PathValue("id"), store.StatusDone, "")
}

// handleFailedJob marks a job failed with a reason (POST /jobs/{id}/failed).
func (h *Handler) handleFailedJob(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	// Body is optional; ignore decode errors and fall back to empty reason.
	_ = json.NewDecoder(io.LimitReader(r.Body, maxRequestBodyBytes)).Decode(&req)
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	reason := req.Error
	if reason == "" {
		reason = req.Reason
	}
	h.complete(w, r, r.PathValue("id"), store.StatusFailed, reason)
}

func (h *Handler) complete(w http.ResponseWriter, r *http.Request, id, status, errMsg string) {
	err := h.store.Complete(id, h.caller(r).ID, status, errMsg)
	switch err {
	case nil:
		job, _ := h.store.Get(id)
		h.audit(r, "job_completed", id, status)
		h.writeJSON(w, http.StatusOK, job)
	case store.ErrInvalidStatus:
		h.writeError(w, codeValidationFailed, "status must be done or failed", http.StatusUnprocessableEntity)
	default:
		h.writeMutationError(w, err)
	}
}

func (h *Handler) writeMutationError(w http.ResponseWriter, err error) {
	switch err {
	case store.ErrNotFound:
		h.writeError(w, codeNotFound, "job not found", http.StatusNotFound)
	case store.ErrClaimMismatch:
		h.writeError(w, codeForbidden, "job claimed by another runner", http.StatusForbidden)
	case store.ErrLeaseExpired:
		h.writeError(w, codeConflict, "job claim lease expired; operator review required", http.StatusConflict)
	case store.ErrInvalidState:
		h.writeError(w, codeConflict, "job is not active", http.StatusConflict)
	case store.ErrQuotaExceeded:
		h.writeError(w, "storage_quota_exceeded", err.Error(), http.StatusTooManyRequests)
	default:
		h.writeError(w, codeValidationFailed, err.Error(), http.StatusInternalServerError)
	}
}

// handleJobEvent records a lifecycle event streamed by a runner.
func (h *Handler) handleJobEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
		Text string `json:"text"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	if req.Kind == "" {
		h.writeError(w, codeValidationFailed, "kind is required", http.StatusUnprocessableEntity)
		return
	}
	if _, ok := h.requireOwned(w, r, r.PathValue("id")); !ok {
		return
	}
	if err := h.store.AppendEvent(r.PathValue("id"), h.caller(r).ID, store.Event{Kind: req.Kind, Text: req.Text}); err != nil {
		h.writeMutationError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleJobUpload stores the sanitized result artifact for a job. It accepts
// either a raw JSON body or a multipart form with a "file" field, so both a
// direct POST and VardrRunner's file-upload style work.
func (h *Handler) handleJobUpload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := h.requireOwned(w, r, id); !ok {
		return
	}

	var result []byte
	isMultipart := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/")
	limit := int64(maxUploadBytes)
	if isMultipart {
		limit = maxMultipartBodyBytes
	}
	if r.ContentLength > limit {
		h.writeUploadError(w, &http.MaxBytesError{Limit: limit})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if isMultipart {
		if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
			h.writeUploadError(w, err)
			return
		}
		defer r.MultipartForm.RemoveAll()
		// ParseMultipartForm stops at the final boundary. Count the epilogue
		// too, including when the client did not send a Content-Length.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			h.writeUploadError(w, err)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			h.writeError(w, codeValidationFailed, "missing file field", http.StatusUnprocessableEntity)
			return
		}
		defer file.Close()
		if header.Size > maxUploadBytes {
			h.writeUploadError(w, &http.MaxBytesError{Limit: maxUploadBytes})
			return
		}
		result, err = io.ReadAll(file)
		if err != nil {
			h.writeUploadError(w, err)
			return
		}
	} else {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			h.writeUploadError(w, err)
			return
		}
		result = body
	}

	if !json.Valid(result) {
		h.writeError(w, codeInvalidJSON, "result must be valid JSON", http.StatusBadRequest)
		return
	}
	if err := h.store.SetResult(id, h.caller(r).ID, result); err != nil {
		h.writeMutationError(w, err)
		return
	}
	h.audit(r, "job_result_uploaded", id, "")
	h.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) writeUploadError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) || errors.Is(err, multipart.ErrMessageTooLarge) {
		h.writeError(w, codeBodyTooLarge, "result upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	h.writeError(w, codeInvalidJSON, "invalid result upload", http.StatusBadRequest)
}

// handleHeartbeat records a runner's reported status and capabilities.
func (h *Handler) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string   `json:"hostname"`
		Version  string   `json:"version"`
		OS       string   `json:"os"`
		Tools    []string `json:"tools"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	if req.Hostname == "" {
		h.writeError(w, codeValidationFailed, "hostname is required", http.StatusUnprocessableEntity)
		return
	}
	if err := h.store.Heartbeat(store.RunnerInfo{
		Tenant:   h.tenant(r),
		Hostname: req.Hostname,
		Version:  req.Version,
		OS:       req.OS,
		Tools:    req.Tools,
	}); err != nil {
		h.writeMutationError(w, err)
		return
	}
	h.audit(r, "runner_heartbeat", "", req.Hostname)
	h.writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleAuditLog returns the append-only audit trail, newest last. An optional
// ?limit=N caps the number of most-recent entries returned.
func (h *Handler) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	entries := h.store.AuditLog(h.tenant(r), limit)
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"audit": entries})
}

// audit records one append-only action, tagged with the caller's tenant. actor
// falls back to the caller's User-Agent when detail does not identify who acted.
func (h *Handler) audit(r *http.Request, action, jobID, detail string) {
	h.store.Audit(store.AuditEntry{
		Tenant: h.tenant(r),
		Action: action,
		JobID:  jobID,
		Actor:  h.caller(r).ID,
		Detail: detail,
	})
}

// decodeJSON reads exactly one JSON value from a size-limited body into v.
// It writes the appropriate error response and returns false on failure.
func (h *Handler) decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			h.writeError(w, codeBodyTooLarge, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		h.writeError(w, codeInvalidJSON, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}
