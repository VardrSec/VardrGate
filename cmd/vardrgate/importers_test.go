package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VardrSec/vardrgate/internal/coverage"
	"github.com/VardrSec/vardrgate/internal/discover"
	"github.com/VardrSec/vardrgate/internal/model"
)

const miniSpec = `{
  "openapi": "3.0.0",
  "info": {"title": "Mini", "version": "1.0"},
  "paths": {
    "/users/{id}": {
      "get": {"operationId": "getUser", "summary": "Read a user"}
    }
  }
}`

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGenRejectsInvalidHARBeforeWritingOutputs(t *testing.T) {
	for _, data := range []string{`{`, `{}`, `{"log":{}}`, `{"log":{"entries":null}}`, `{"log":{"entries":[]},"padding":"` + strings.Repeat("x", discover.MaxHARBytes) + `"}`} {
		spec := writeTemp(t, "spec.json", miniSpec)
		har := writeTemp(t, "capture.har", data)
		dir := t.TempDir()
		out, hypotheses := filepath.Join(dir, "cases.json"), filepath.Join(dir, "hypotheses.json")
		if err := genTestCases([]string{"--spec", spec, "--base", "https://api.example.com", "--har", har, "--hypotheses", hypotheses, "--out", out}); err == nil {
			t.Fatal("accepted invalid/oversized HAR")
		}
		for _, path := range []string{out, hypotheses} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("rejected HAR wrote an output")
			}
		}
	}
}

// The whole point of the gen → run loop: what gen writes must be something run
// can read back.
func TestGenTestCases_OutputRequiresReviewedPermissions(t *testing.T) {
	specPath := writeTemp(t, "spec.json", miniSpec)
	outPath := filepath.Join(t.TempDir(), "cases.json")

	if err := genTestCases([]string{"--spec", specPath, "--base", "https://api.example.com", "--out", outPath}); err != nil {
		t.Fatalf("gen: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read generated cases: %v", err)
	}
	if !strings.Contains(string(raw), "${VARDRGATE_AUTHENTICATED_TOKEN}") {
		t.Errorf("generated file has no credential placeholder:\n%s", raw)
	}

	t.Setenv("VARDRGATE_AUTHENTICATED_TOKEN", "a-token")
	t.Setenv("VARDRGATE_OTHER_USER_TOKEN", "peer-token")
	t.Setenv("VARDRGATE_OTHER_TENANT_TOKEN", "tenant-token")
	cases, err := loadCases(outPath)
	if err != nil {
		t.Fatalf("generated file is not loadable by run --cases: %v", err)
	}
	if len(cases) != 1 || cases[0].ID != "getUser" {
		t.Fatalf("unexpected cases: %+v", cases)
	}
	if got := cases[0].Identities[0].Credential.Value; got != "a-token" {
		t.Errorf("placeholder was not resolved: %q", got)
	}
	if err := validateSuite(cases, genScaffoldHint); err == nil {
		t.Fatal("unreviewed permissions must fail validation even with credentials")
	}
	for i := range cases[0].ExpectedAccess {
		if cases[0].ExpectedAccess[i].Decision != "TODO" {
			t.Fatal("inferred executable permission")
		}
		cases[0].ExpectedAccess[i].Decision = model.AccessDecisionDeny
	}
	if err := validateSuite(cases, genScaffoldHint); err != nil {
		t.Fatalf("reviewed cases should validate: %v", err)
	}
}

func TestGenTestCases_RequiresExactlyOneSource(t *testing.T) {
	if err := genTestCases(nil); err == nil {
		t.Error("expected an error when neither --spec nor --postman is given")
	}
	if err := genTestCases([]string{"--spec", "a.json", "--postman", "b.json"}); err == nil {
		t.Error("expected an error when both --spec and --postman are given")
	}
}

func TestGenTestCases_ReportsAMissingSpec(t *testing.T) {
	if err := genTestCases([]string{"--spec", filepath.Join(t.TempDir(), "nope.json")}); err == nil {
		t.Error("expected a read error for a missing spec")
	}
}

func TestReportCoverage_WritesAReport(t *testing.T) {
	specPath := writeTemp(t, "spec.json", miniSpec)

	cases := []model.AuthorizationTestCase{{
		ID:      "getUser",
		Request: model.RequestTemplate{Method: "GET", URL: "https://api.example.com/users/1"},
	}}
	encoded, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	casesPath := writeTemp(t, "cases.json", string(encoded))
	outPath := filepath.Join(t.TempDir(), "coverage.json")

	if err := reportCoverage([]string{"--spec", specPath, "--cases", casesPath, "--out", outPath}); err != nil {
		t.Fatalf("coverage: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("report is not valid JSON: %v", err)
	}
	if report["defined_count"] != float64(1) || report["executed_count"] != float64(0) ||
		report["conclusive_count"] != float64(0) || report["results_supplied"] != false || report["percent_tested"] != nil {
		t.Fatalf("definition-only report: %s", raw)
	}
}

func TestReportCoverage_SavedEvidenceAndLegacyOutput(t *testing.T) {
	specPath := writeTemp(t, "spec.json", miniSpec)
	// An unresolved credential placeholder must not require a secret to calculate a source digest.
	const tc = `{"id":"user","request":{"method":"GET","url":"https://offline.invalid/users/1"},"identities":[{"id":"reader","credential":{"type":"bearer","value":"${COVERAGE_OFFLINE_TOKEN}"}}],"expected_access":[{"identity_id":"reader","decision":"allow"}]}`
	casesPath := writeTemp(t, "case.json", tc)
	args := []string{"--spec", specPath, "--cases", casesPath}
	const observation = `"executions":[{"identity_id":"reader","status_code":200}],"assessments":[{"identity_id":"reader","expected_access":"allow","decision":"allowed","execution_index":0}],"findings":[]`
	bound := fmt.Sprintf(`{"test_case_id":"user","input_digest":%q,%s}`, inputDigest([]byte(tc)), observation)
	unbound := `{"test_case_id":"user",` + observation + "}"
	onePath := writeTemp(t, "one.json", bound)
	suitePath := writeTemp(t, "suite.json", "["+bound+","+unbound+"]")
	missingPath := writeTemp(t, "old.json", unbound)
	emptyPath := writeTemp(t, "empty.json", "[]")
	call := func(flags ...string) string {
		t.Helper()
		out, err := captureStdout(t, func() error { return reportCoverage(append(args, flags...)) })
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tt := range []struct {
		name                                       string
		flags                                      []string
		executed, conclusive, idOnly, unattributed int
	}{
		{"bound object and array", []string{"--results", onePath, "--results", suitePath}, 1, 1, 0, 1},
		{"missing digest", []string{"--results", missingPath}, 0, 0, 0, 1},
		{"explicit ID only", []string{"--allow-unbound-result", "--results", missingPath}, 1, 1, 1, 0},
		{"empty result array", []string{"--results", emptyPath}, 0, 0, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var report coverage.Report
			if err := json.Unmarshal([]byte(call(tt.flags...)), &report); err != nil {
				t.Fatal(err)
			}
			if !report.ResultsSupplied || report.Total != 1 || report.DefinedCount != 1 || report.ExecutedCount != tt.executed ||
				report.ConclusiveCount != tt.conclusive || report.IDOnlyResults != tt.idOnly || len(report.UnattributedResults) != tt.unattributed {
				t.Fatalf("wrong report: %+v", report)
			}
			if len(report.Operations) != 1 {
				t.Fatalf("wrong operations: %+v", report.Operations)
			}
			op := report.Operations[0]
			if op.Method != "GET" || op.Path != "/users/{id}" || op.DefinedCases != 1 || op.ExecutedCases != tt.executed || op.ConclusiveCases != tt.conclusive {
				t.Fatalf("wrong operation: %+v", op)
			}
			if tt.unattributed > 0 && report.UnattributedResults[0].Reason != "missing_input_digest" {
				t.Fatalf("unexplained result: %+v", report.UnattributedResults)
			}
		})
	}
	var legacy map[string]any
	if err := json.Unmarshal([]byte(call("--legacy")), &legacy); err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 6 || legacy["tested_count"] != float64(1) || legacy["percent_tested"] != float64(100) ||
		legacy["untested_count"] != float64(0) || legacy["tested"] == nil {
		t.Fatalf("unexpected legacy shape: %+v", legacy)
	}
}

func TestReportCoverage_RejectsBadEvidenceBeforeWriting(t *testing.T) {
	specPath := writeTemp(t, "spec.json", miniSpec)
	casesPath := writeTemp(t, "cases.json", "[]")
	outPath := filepath.Join(t.TempDir(), "report.json")
	for _, bad := range []string{`null`, `[null]`, `[]]`, `{"runs":[]}`, `{"id":"a","request":{}}`, `{"test_case_id":"x"}`, `{"test_case_id":"x","executions":"yes"}`} {
		resultPath := writeTemp(t, "invalid.json", bad)
		err := reportCoverage([]string{"--spec", specPath, "--cases", casesPath, "--results", resultPath, "--out", outPath})
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", resultPath)) {
			t.Errorf("expected file-scoped error for %s; got %v", bad, err)
		}
	}
	for _, flags := range [][]string{{"--legacy", "--results", "unused"}, {"--allow-unbound-result"}, {"extra.json"}} {
		args := []string{"--spec", specPath, "--cases", casesPath, "--out", outPath}
		if err := reportCoverage(append(args, flags...)); err == nil {
			t.Errorf("accepted incompatible flags %v", flags)
		}
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatal("rejected input created an output file")
	}
}

func TestReportCoverage_RequiresBothFlags(t *testing.T) {
	if err := reportCoverage([]string{"--spec", "a.json"}); err == nil {
		t.Error("expected an error when --cases is missing")
	}
	if err := reportCoverage([]string{"--cases", "b.json"}); err == nil {
		t.Error("expected an error when --spec is missing")
	}
}
