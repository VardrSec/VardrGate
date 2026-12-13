package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VardrSec/vardrgate/internal/api"
	"github.com/VardrSec/vardrgate/internal/client"
	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/store"
)

func serve() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	port, err := resolvePort()
	if err != nil {
		log.Error("invalid PORT", "error", err)
		os.Exit(exitUsage)
	}
	host, err := resolveHost()
	if err != nil {
		log.Error("invalid VARDRGATE_HOST", "error", err)
		os.Exit(exitUsage)
	}
	keys, err := resolveAPIKeys()
	if err != nil {
		log.Error("invalid API key configuration", "error", err)
		os.Exit(exitUsage)
	}
	if len(keys) == 0 && !isLoopback(host) {
		log.Error("non-loopback bind requires VARDRGATE_PRODUCER_KEYS and VARDRGATE_RUNNER_KEYS")
		os.Exit(exitUsage)
	}
	certFile := os.Getenv("VARDRGATE_TLS_CERT")
	keyFile := os.Getenv("VARDRGATE_TLS_KEY")
	if (certFile == "") != (keyFile == "") || (certFile == "" && !isLoopback(host)) {
		log.Error("TLS requires both VARDRGATE_TLS_CERT and VARDRGATE_TLS_KEY; non-loopback binds require TLS")
		os.Exit(exitUsage)
	}

	allowPrivate, err := resolveAllowPrivateTargets()
	if err != nil {
		log.Error("invalid ALLOW_PRIVATE_TARGETS", "error", err)
		os.Exit(exitUsage)
	}
	if allowPrivate {
		log.Warn("ALLOW_PRIVATE_TARGETS is enabled; loopback and private-network targets are permitted")
	}

	c := client.NewWithConfig(nil, client.Config{AllowPrivateTargets: allowPrivate})
	eng := engine.New(c)

	if len(keys) == 0 {
		log.Warn("no API keys configured; /tests/execute and the /jobs, /runner, and /audit endpoints are unauthenticated (development only)")
	} else {
		log.Info("API key authentication enabled", "tenants", len(distinctTenants(keys)))
	}

	st, closeStore, err := resolveStore(log)
	if err != nil {
		log.Error("failed to open job store", "error", err)
		os.Exit(exitUsage)
	}
	defer closeStore()
	if err := st.Prune(); err != nil {
		log.Error("failed to prune job store", "error", err)
		os.Exit(exitUsage)
	}

	var handler http.Handler = api.New(log, eng, st, keys)
	if len(keys) == 0 {
		handler = localAuthorityOnly(handler)
	}

	srv := &http.Server{
		Addr:              net.JoinHostPort(host, strconv.Itoa(port)),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Info("server starting", "addr", srv.Addr, "version", versionString())
		var err error
		if certFile != "" {
			err = srv.ListenAndServeTLS(certFile, keyFile)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server error", "error", err)
			os.Exit(exitUsage)
		}
	}()

	retention := time.NewTicker(time.Hour)
	defer retention.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-retention.C:
			if err := st.Prune(); err != nil {
				log.Error("failed to prune job store", "error", err)
			}
		}
	}
	stop()
	log.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("shutdown error", "error", err)
		os.Exit(exitUsage)
	}

	log.Info("server stopped")
}

func resolvePort() (int, error) {
	raw := os.Getenv("PORT")
	if raw == "" {
		return 8080, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("PORT must be an integer between 1 and 65535, got %q", raw)
	}
	return n, nil
}

// resolveHost returns the address to listen on: VARDRGATE_HOST, or loopback
// when unset, so a bare `vardrgate` is reachable only from this machine. Set it
// to 0.0.0.0 (or ::) to listen on every interface, with API keys and TLS.
func localAuthorityOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if !isLoopback(strings.Trim(host, "[]")) {
			http.Error(w, "local Host required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func resolveHost() (string, error) {
	raw := os.Getenv("VARDRGATE_HOST")
	if raw == "" || raw == "localhost" {
		return "127.0.0.1", nil
	}
	if net.ParseIP(raw) == nil {
		return "", fmt.Errorf("VARDRGATE_HOST must be an IP address or localhost, got %q", raw)
	}
	return raw, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// resolveStore selects the job store from the environment. VARDRGATE_DB, when
// set, opens a durable SQLite store at that path (jobs survive restart);
// otherwise an ephemeral in-memory store is used. The returned func closes the
// store on shutdown.
func resolveStore(log *slog.Logger) (store.Store, func(), error) {
	path := os.Getenv("VARDRGATE_DB")
	if path == "" {
		log.Warn("VARDRGATE_DB is not set; using an in-memory job store (jobs do not survive restart)")
		return store.NewMemory(), func() {}, nil
	}
	sq, err := store.NewSQLite(path)
	if err != nil {
		return nil, nil, err
	}
	log.Info("using durable job store", "path", path)
	return sq, func() { sq.Close() }, nil
}

// resolveAPIKeys requires separate producer and runner bearers per tenant.
// Legacy shared-key variables fail closed; an empty result is loopback dev mode.
func resolveAPIKeys() (map[string]api.Credential, error) {
	if os.Getenv("VARDRGATE_API_KEY") != "" || os.Getenv("VARDRGATE_API_KEYS") != "" {
		return nil, errors.New("shared VARDRGATE_API_KEY(S) is unsupported; configure separate VARDRGATE_PRODUCER_KEYS and VARDRGATE_RUNNER_KEYS")
	}
	producer := os.Getenv("VARDRGATE_PRODUCER_KEYS")
	runner := os.Getenv("VARDRGATE_RUNNER_KEYS")
	if producer == "" && runner == "" {
		return map[string]api.Credential{}, nil
	}
	if producer == "" || runner == "" {
		return nil, errors.New("both VARDRGATE_PRODUCER_KEYS and VARDRGATE_RUNNER_KEYS are required")
	}
	keys := map[string]api.Credential{}
	roles := map[string]map[api.Role]bool{}
	for _, source := range []struct {
		value string
		role  api.Role
	}{{producer, api.RoleProducer}, {runner, api.RoleRunner}} {
		for _, pair := range strings.Split(source.value, ",") {
			tenant, key, ok := strings.Cut(strings.TrimSpace(pair), ":")
			tenant, key = strings.TrimSpace(tenant), strings.TrimSpace(key)
			if !ok || tenant == "" || key == "" {
				return nil, errors.New("each key entry must contain a nonempty tenant and bearer separated by ':'")
			}
			if _, exists := keys[key]; exists {
				return nil, errors.New("a bearer key may be assigned to only one tenant and role")
			}
			keys[key] = api.Credential{Tenant: tenant, Role: source.role}
			if roles[tenant] == nil {
				roles[tenant] = map[api.Role]bool{}
			}
			roles[tenant][source.role] = true
		}
	}
	for tenant, pair := range roles {
		if !pair[api.RoleProducer] || !pair[api.RoleRunner] {
			return nil, fmt.Errorf("tenant %q needs both producer and runner keys", tenant)
		}
	}
	return keys, nil
}

func distinctTenants(keys map[string]api.Credential) map[string]struct{} {
	out := map[string]struct{}{}
	for _, credential := range keys {
		out[credential.Tenant] = struct{}{}
	}
	return out
}

func resolveAllowPrivateTargets() (bool, error) {
	raw := os.Getenv("ALLOW_PRIVATE_TARGETS")
	if raw == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("ALLOW_PRIVATE_TARGETS must be true or false, got %q", raw)
	}
	return v, nil
}
