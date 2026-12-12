package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/VardrSec/vardrgate/internal/api"
)

func TestResolvePort(t *testing.T) {
	tests := []struct {
		name    string
		env     string
		want    int
		wantErr bool
	}{
		{name: "unset defaults to 8080", env: "", want: 8080},
		{name: "valid port", env: "3000", want: 3000},
		{name: "lower bound", env: "1", want: 1},
		{name: "upper bound", env: "65535", want: 65535},
		{name: "zero is rejected", env: "0", wantErr: true},
		{name: "above range is rejected", env: "65536", wantErr: true},
		{name: "negative is rejected", env: "-1", wantErr: true},
		{name: "non-numeric is rejected", env: "http", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PORT", tt.env)
			got, err := resolvePort()
			if (err != nil) != tt.wantErr {
				t.Fatalf("resolvePort() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("resolvePort() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestResolveHost(t *testing.T) {
	tests := []struct {
		env     string
		want    string
		wantErr bool
	}{
		{env: "", want: "127.0.0.1"},
		{env: "0.0.0.0", want: "0.0.0.0"},
		{env: "::1", want: "::1"},
		{env: "localhost", want: "127.0.0.1"},
		{env: "example.com", wantErr: true},
		{env: "127.0.0.1:8080", wantErr: true},
	}
	for _, tt := range tests {
		t.Run("env="+tt.env, func(t *testing.T) {
			t.Setenv("VARDRGATE_HOST", tt.env)
			got, err := resolveHost()
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsLoopback(t *testing.T) {
	for host, want := range map[string]bool{"127.0.0.1": true, "::1": true, "0.0.0.0": false, "10.0.0.5": false} {
		if got := isLoopback(host); got != want {
			t.Errorf("isLoopback(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestResolveAllowPrivateTargets(t *testing.T) {
	tests := []struct {
		env     string
		want    bool
		wantErr bool
	}{
		{env: "", want: false},
		{env: "true", want: true},
		{env: "false", want: false},
		{env: "1", want: true},
		{env: "yes", wantErr: true},
	}
	for _, tt := range tests {
		t.Run("env="+tt.env, func(t *testing.T) {
			t.Setenv("ALLOW_PRIVATE_TARGETS", tt.env)
			got, err := resolveAllowPrivateTargets()
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestResolveAPIKeys_SeparateRoles(t *testing.T) {
	t.Setenv("VARDRGATE_API_KEYS", "")
	t.Setenv("VARDRGATE_API_KEY", "")
	t.Setenv("VARDRGATE_PRODUCER_KEYS", "tenant-a:producer-a,tenant-b:producer-b")
	t.Setenv("VARDRGATE_RUNNER_KEYS", "tenant-a:runner-a,tenant-b:runner-b")

	keys, err := resolveAPIKeys()
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]api.Credential{
		"producer-a": {Tenant: "tenant-a", Role: api.RoleProducer},
		"producer-b": {Tenant: "tenant-b", Role: api.RoleProducer},
		"runner-a":   {Tenant: "tenant-a", Role: api.RoleRunner},
		"runner-b":   {Tenant: "tenant-b", Role: api.RoleRunner},
	} {
		if keys[key] != want {
			t.Errorf("key %q mapped to %+v, want %+v", key, keys[key], want)
		}
	}
}

func TestResolveAPIKeys_UnsetIsEmpty(t *testing.T) {
	t.Setenv("VARDRGATE_API_KEYS", "")
	t.Setenv("VARDRGATE_API_KEY", "")
	t.Setenv("VARDRGATE_PRODUCER_KEYS", "")
	t.Setenv("VARDRGATE_RUNNER_KEYS", "")

	// An empty map is dev mode. It must be empty rather than partially
	// populated, because a stray entry would silently enforce auth.
	if keys, err := resolveAPIKeys(); err != nil || len(keys) != 0 {
		t.Error("expected no keys and no error")
	}
}

func TestResolveAPIKeys_RejectsSharedAndMalformed(t *testing.T) {
	for name, tt := range map[string]struct{ legacy, producer, runner string }{
		"legacy single":              {legacy: "solo"},
		"missing runner":             {producer: "a:p"},
		"missing producer":           {runner: "a:r"},
		"missing separator":          {producer: "broken", runner: "a:r"},
		"missing tenant":             {producer: " :value", runner: "a:r"},
		"missing key":                {producer: "a: ", runner: "a:r"},
		"trailing comma":             {producer: "a:p,", runner: "a:r"},
		"cross role shared bearer":   {producer: "a:shared", runner: "a:shared"},
		"cross tenant shared bearer": {producer: "a:shared", runner: "b:shared"},
		"tenant lacks runner":        {producer: "a:p,b:p2", runner: "a:r"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("VARDRGATE_API_KEY", tt.legacy)
			t.Setenv("VARDRGATE_API_KEYS", "")
			t.Setenv("VARDRGATE_PRODUCER_KEYS", tt.producer)
			t.Setenv("VARDRGATE_RUNNER_KEYS", tt.runner)
			if keys, err := resolveAPIKeys(); err == nil || len(keys) != 0 {
				t.Error("shared or malformed configuration must return an error and no usable keys")
			}
		})
	}
}

func TestServeAPIKeyStartup(t *testing.T) {
	if os.Args[len(os.Args)-1] == "--serve-test-child" {
		serve()
		return
	}

	// A directory cannot be opened as a SQLite database. Reaching this error
	// proves startup accepted the configuration without needing a live port.
	db := t.TempDir()
	const storeError = "failed to open job store"
	const malformed = "invalid API key configuration"
	const required = "non-loopback bind requires"
	const tlsRequired = "TLS requires both"
	for _, tt := range []struct{ name, host, producer, runner, legacy, cert, key, want string }{
		{name: "malformed on loopback", host: "localhost", producer: "secret-broken", runner: "a:secret-runner", want: malformed},
		{name: "legacy shared key", host: "localhost", legacy: "secret-single", want: malformed},
		{name: "cross role shared key", host: "localhost", producer: "a:secret-shared", runner: "a:secret-shared", want: "a bearer key may be assigned"},
		{name: "default loopback", want: storeError},
		{name: "IPv4 loopback", host: "127.0.0.2", want: storeError},
		{name: "IPv6 loopback", host: "::1", want: storeError},
		{name: "localhost", host: "localhost", want: storeError},
		{name: "IPv4 wildcard", host: "0.0.0.0", want: required},
		{name: "IPv6 wildcard", host: "::", want: required},
		{name: "specific non-loopback", host: "192.0.2.1", want: required},
		{name: "separate role keys require TLS", host: "0.0.0.0", producer: "default:secret-producer", runner: "default:secret-runner", want: tlsRequired},
		{name: "partial TLS on loopback", host: "localhost", cert: "cert.pem", want: tlsRequired},
		{name: "TLS with multi-tenant keys", host: "::", producer: "a:secret-pa,b:secret-pb", runner: "a:secret-ra,b:secret-rb", cert: "cert.pem", key: "key.pem", want: storeError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("PORT", "")
			t.Setenv("ALLOW_PRIVATE_TARGETS", "")
			t.Setenv("VARDRGATE_HOST", tt.host)
			t.Setenv("VARDRGATE_API_KEYS", "")
			t.Setenv("VARDRGATE_API_KEY", tt.legacy)
			t.Setenv("VARDRGATE_PRODUCER_KEYS", tt.producer)
			t.Setenv("VARDRGATE_RUNNER_KEYS", tt.runner)
			t.Setenv("VARDRGATE_TLS_CERT", tt.cert)
			t.Setenv("VARDRGATE_TLS_KEY", tt.key)
			t.Setenv("VARDRGATE_DB", db)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeAPIKeyStartup$", "--", "--serve-test-child")
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != exitUsage {
				t.Fatalf("expected configuration exit %d, got %v", exitUsage, err)
			}
			logs := string(out)
			if strings.Contains(logs, "secret-") {
				t.Fatal("startup logs exposed key material")
			}
			if !strings.Contains(logs, tt.want) || (tt.want != storeError && strings.Contains(logs, storeError)) {
				t.Fatalf("expected startup to stop at %q, got %s", tt.want, logs)
			}
		})
	}
}

func TestDistinctTenants(t *testing.T) {
	keys := map[string]api.Credential{"k1": {Tenant: "tenant-a"}, "k2": {Tenant: "tenant-a"}, "k3": {Tenant: "tenant-b"}}
	if got := distinctTenants(keys); len(got) != 2 {
		t.Errorf("distinctTenants() = %v, want 2 entries", got)
	}
}
