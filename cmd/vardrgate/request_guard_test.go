package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRequestGuardRefusesMissingLiteralJobAndOverrides(t *testing.T) {
	for _, args := range [][]string{
		{"--cases", "unused", "--request-guard", "unused"},
		{"--job", "unused", "--request-guard", "unused"},
		{"--job", "unused", "--literal-job", "--request-guard", "unused", "--allow-mutating"},
		{"--job", "unused", "--literal-job", "--request-guard", "unused", "--strict-identity-preflight=false"},
	} {
		if err := runCases(args); err == nil || !strings.Contains(err.Error(), "unchanged literal job") {
			t.Fatalf("unsafe invocation was not rejected before file access: %v", err)
		}
	}
}

func TestRequestGuardRejectsTamperedOrMissingCaseSnapshotBeforeExecution(t *testing.T) {
	for _, mode := range []string{"tampered target", "missing snapshot"} {
		t.Run(mode, func(t *testing.T) {
			args, out := managedCancelJob(t, "https://example.com", "partial")
			jobPath := args[1]
			data, err := os.ReadFile(jobPath)
			if err != nil {
				t.Fatal(err)
			}
			var job map[string]any
			if err := json.Unmarshal(data, &job); err != nil {
				t.Fatal(err)
			}
			config := job["config"].(map[string]any)
			if mode == "missing snapshot" {
				delete(config, "case_snapshot_json")
			} else {
				config["test_case"].(map[string]any)["request"].(map[string]any)["url"] = "https://other.example/object"
			}
			data, err = json.Marshal(job)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(jobPath, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := runCases(args); err == nil || !strings.Contains(err.Error(), "request projection case mismatch") {
				t.Fatalf("unbound job accepted: %v", err)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("case mismatch wrote result: %v", err)
			}
		})
	}
}
