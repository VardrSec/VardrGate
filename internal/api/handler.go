package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/store"
)

// maxRequestBodyBytes limits the size of a POST /tests/execute request body.
const maxRequestBodyBytes = 1 << 20 // 1 MB

// Stable error codes. These are part of the API contract: clients may branch on
// them, so they must not change without a version bump.
const (
	codeMethodNotAllowed = "method_not_allowed"
	codeBodyTooLarge     = "body_too_large"
	codeInvalidJSON      = "invalid_json"
	codeTrailingContent  = "trailing_content"
	codeValidationFailed = "validation_failed"
	codeUnauthorized     = "unauthorized"
	codeForbidden        = "forbidden"
	codeNotFound         = "not_found"
	codeConflict         = "conflict"
)

// defaultTenant owns all jobs when authentication is disabled or a single key is
// configured without an explicit tenant.
const defaultTenant = "default"

type ctxKey int

const principalCtxKey ctxKey = 0

type Role string

const (
	RoleProducer Role = "producer"
	RoleRunner   Role = "runner"
	roleDev      Role = "development"
)

// Credential assigns one bearer token to one tenant and one queue role.
type Credential struct {
	Tenant string
	Role   Role
}

type principal struct {
	Credential
	ID string // Stable token fingerprint; the bearer token is never stored in a job.
}

// Handler owns the ServeMux and all route registrations.
type Handler struct {
	log    *slog.Logger
	mux    *http.ServeMux
	engine *engine.Engine
	store  store.Store
	direct chan struct{}
	// credentials map each token to exactly one tenant and queue role. Empty
	// disables auth for loopback development only.
	credentials map[string]Credential
}

// New wires routes and returns a ready-to-serve Handler.
//
// st backs the queue. Configured tokens carry either producer or runner role;
// an empty map is reserved for local development. /health is always open.
func New(log *slog.Logger, eng *engine.Engine, st store.Store, credentials map[string]Credential) *Handler {
	h := &Handler{log: log, mux: http.NewServeMux(), engine: eng, store: st, credentials: credentials, direct: make(chan struct{}, 2)}

	h.mux.HandleFunc("/health", h.handleHealth)
	// The executor sends requests with caller-supplied credentials to any public
	// target, so it is protected like the queue whenever keys are configured.
	h.mux.HandleFunc("/tests/execute", h.protected(h.handleTestsExecute, RoleRunner))

	// Runner job queue (Bearer-protected). Method+path patterns require Go 1.22+.
	h.mux.HandleFunc("POST /jobs", h.protected(h.handleCreateJob, RoleProducer))
	h.mux.HandleFunc("GET /jobs/pending", h.protected(h.handlePendingJobs, RoleRunner))
	h.mux.HandleFunc("GET /jobs/{id}", h.protected(h.handleGetJob, RoleProducer, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/claim", h.protected(h.handleClaimJob, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/lease", h.protected(h.handleRenewLease, RoleRunner))
	h.mux.HandleFunc("PATCH /jobs/{id}", h.protected(h.handleCompleteJob, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/done", h.protected(h.handleDoneJob, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/failed", h.protected(h.handleFailedJob, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/events", h.protected(h.handleJobEvent, RoleRunner))
	h.mux.HandleFunc("POST /jobs/{id}/upload", h.protected(h.handleJobUpload, RoleRunner))
	h.mux.HandleFunc("POST /runner/heartbeat", h.protected(h.handleHeartbeat, RoleRunner))
	h.mux.HandleFunc("GET /audit", h.protected(h.handleAuditLog, RoleProducer))

	return h
}

// protected binds the authenticated tenant, role and stable key identity.
func (h *Handler) protected(next http.HandlerFunc, roles ...Role) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(h.credentials) == 0 && (r.Header.Get("Origin") != "" ||
			r.Header.Get("Sec-Fetch-Site") != "") {
			h.writeError(w, codeForbidden, "browser requests require API key authentication", http.StatusForbidden)
			return
		}
		caller, ok := h.resolvePrincipal(r)
		if !ok {
			h.writeError(w, codeUnauthorized, "missing or invalid API key", http.StatusUnauthorized)
			return
		}
		if caller.Role != roleDev {
			allowed := false
			for _, role := range roles {
				allowed = allowed || caller.Role == role
			}
			if !allowed {
				h.writeError(w, codeForbidden, "API key lacks required role", http.StatusForbidden)
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), principalCtxKey, caller)))
	}
}

// resolvePrincipal compares every configured bearer in constant time.
func (h *Handler) resolvePrincipal(r *http.Request) (principal, bool) {
	if len(h.credentials) == 0 {
		return principal{Credential: Credential{Tenant: defaultTenant, Role: roleDev}, ID: "development"}, true
	}
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return principal{}, false
	}
	token := []byte(strings.TrimPrefix(auth, prefix))
	caller, matched := principal{}, false
	for key, credential := range h.credentials {
		if subtle.ConstantTimeCompare(token, []byte(key)) == 1 {
			if credential.Tenant == "" || (credential.Role != RoleProducer && credential.Role != RoleRunner) {
				continue
			}
			sum := sha256.Sum256([]byte(key))
			caller = principal{Credential: credential, ID: hex.EncodeToString(sum[:])}
			matched = true
		}
	}
	return caller, matched
}

func (h *Handler) caller(r *http.Request) principal {
	if caller, ok := r.Context().Value(principalCtxKey).(principal); ok {
		return caller
	}
	return principal{}
}

// tenant returns the tenant tagged onto the request by protected.
func (h *Handler) tenant(r *http.Request) string {
	return h.caller(r).Tenant
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.writeError(w, codeMethodNotAllowed, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) handleTestsExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.writeError(w, codeMethodNotAllowed, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	select {
	case h.direct <- struct{}{}:
		defer func() { <-h.direct }()
	default:
		h.writeError(w, "execution_busy", "direct execution capacity is busy", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)

	var tc model.AuthorizationTestCase
	if err := dec.Decode(&tc); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			h.writeError(w, codeBodyTooLarge, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		h.writeError(w, codeInvalidJSON, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Require exactly one JSON value; trailing content is rejected.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		h.writeError(w, codeTrailingContent, "request body must contain exactly one JSON value", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	result, err := h.engine.Run(ctx, tc)
	if err != nil {
		h.writeError(w, codeValidationFailed, err.Error(), http.StatusUnprocessableEntity)
		return
	}

	h.writeJSON(w, http.StatusOK, result)
}

func (h *Handler) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.log.Error("encode response", "error", err)
	}
}

// writeError emits the stable error envelope {"code","error"}.
func (h *Handler) writeError(w http.ResponseWriter, code, msg string, status int) {
	h.writeJSON(w, status, map[string]string{"code": code, "error": msg})
}
