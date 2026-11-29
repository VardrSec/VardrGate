package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPolicyValidateChecksBindingsWithoutRequests(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"actor":"reader"}`)
	}))
	defer srv.Close()

	const policy = `api:
  endpoint: GET /notes/{note}
setup:
  - name: readiness
    request: {method: GET, path: /ready}
expect:
  reader: allow
`
	dir := writeFiles(t, map[string]string{
		"read.yaml":    policy,
		"partial.yaml": policy + "  reviewer: skip\n",
		"write.yaml":   "api:\n  endpoint: PUT /notes/{note}\nexpect:\n  reader: allow\n",
		"ids.json": fmt.Sprintf(`[{"id":"reader","role":"reader","credential":{"type":"bearer","value":"fixture-token"},
			"preflight":{"url":%q,"expected_status":200,"json_fields":{"actor":"reader"}}}]`, srv.URL+"/session"),
		"suite.yaml": "base: " + srv.URL + `
identities: ids.json
require_identity_preflight: true
policies:
  - policy: read.yaml
    params: {note: "42"}
  - policy: write.yaml
    params: {note: "42"}
`,
	})
	single := func(file string, flags ...string) []string {
		return append([]string{"validate", "--policy", filepath.Join(dir, file), "--base", srv.URL,
			"--identities", filepath.Join(dir, "ids.json")}, flags...)
	}
	suite := []string{"validate", "--suite", filepath.Join(dir, "suite.yaml")}
	for _, tt := range []struct {
		name, summary, warning, inputError string
		args                               []string
	}{
		{name: "standalone including setup and preflight", args: single("read.yaml", "--param", "note=42", "--id", "read-notes", "--tenant", "docs", "--strict-identity-preflight"), summary: "Validated 1 case."},
		{name: "multi-entry suite", args: append(suite, "--allow-mutating"), summary: "Validated 2 cases."},
		{name: "standalone partial binding", args: single("partial.yaml", "--param", "note=42"), summary: "Validated 1 case.", warning: `Roles without identities: "reviewer"`},
		{name: "strict missing role", args: single("partial.yaml", "--param", "note=42", "--strict-identity-preflight"), inputError: "reviewer"},
		{name: "missing path binding", args: single("read.yaml"), inputError: "path parameter"},
		{name: "base override invalidates preflight origin", args: append(suite, "--allow-mutating", "--base", "https://"+srv.Listener.Addr().String()), inputError: "preflight must use the request's HTTP origin"},
		{name: "later suite entry fails engine validation", args: suite, inputError: "changes server state"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			output, err := captureStdout(t, func() error { return runPolicy(tt.args) })
			if tt.inputError != "" {
				var gated exitError
				if err == nil || errors.As(err, &gated) || !strings.Contains(err.Error(), tt.inputError) || output != "" {
					t.Fatalf("wanted input error containing %q; got %v, stdout %q", tt.inputError, err, output)
				}
			} else {
				if err != nil || !strings.Contains(output, tt.summary) {
					t.Fatalf("wanted %q; got stdout %q, error %v", tt.summary, output, err)
				}
				if tt.warning == "" && strings.TrimSpace(output) != tt.summary {
					t.Errorf("unexpected content in validation summary %q", output)
				}
				if tt.warning != "" && !strings.Contains(output, tt.warning) {
					t.Errorf("missing warning %q in %q", tt.warning, output)
				}
				if strings.Contains(output, "fixture-token") {
					t.Error("validation printed the bound credential")
				}
			}
			if n := requests.Load(); n != 0 {
				t.Fatalf("validation sent %d HTTP requests", n)
			}
		})
	}
}

// A loopback request can be refused by the client's private-address policy.
// Count resolution attempts for a hostname that passes initial URL validation too.
func TestPolicyValidateDoesNotResolveTargetNames(t *testing.T) {
	var lookups atomic.Int32
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		lookups.Add(1)
		return nil, errors.New("unexpected DNS lookup during validation")
	}}
	t.Cleanup(func() { net.DefaultResolver = original })

	dir := writeFiles(t, map[string]string{
		"read.yaml": "api:\n  endpoint: GET /notes\nexpect:\n  reader: allow\n",
		"ids.json":  `[{"id":"reader","role":"reader","credential":{"type":"static_header"}}]`,
	})
	output, err := captureStdout(t, func() error {
		return runPolicy([]string{"validate", "--policy", filepath.Join(dir, "read.yaml"), "--identities", filepath.Join(dir, "ids.json"),
			"--base", "https://vardrgate-validation.test"})
	})
	if err != nil || strings.TrimSpace(output) != "Validated 1 case." || lookups.Load() != 0 {
		t.Fatalf("validation: stdout=%q err=%v DNS attempts=%d", output, err, lookups.Load())
	}
}

func TestPolicyValidateRejectsExecutionFlags(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "report")
	for _, args := range [][]string{
		{"--out", outputPath}, {"--sarif", outputPath}, {"--format", "text"},
		{"--fail-on", "high"}, {"--fail-on-inconclusive"}, {"--allow-private-targets"}, {"--timeout", "1s"},
	} {
		t.Run(args[0], func(t *testing.T) {
			err := runPolicy(append([]string{"validate"}, args...))
			var gated exitError
			if err == nil || errors.As(err, &gated) || !strings.Contains(err.Error(), strings.TrimLeft(args[0], "-")) {
				t.Fatalf("expected an input error naming %s; got %v", args[0], err)
			}
		})
	}
}
