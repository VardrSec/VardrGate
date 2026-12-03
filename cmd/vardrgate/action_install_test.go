package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func actionInstallScript(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	source := strings.ReplaceAll(string(data), "\r\n", "\n")
	start := strings.Index(source, "      run: |\n")
	if start < 0 {
		t.Fatal("install script missing from action.yml")
	}
	rest := source[start+len("      run: |\n"):]
	end := strings.Index(rest, "\n    - name: Run vardrgate")
	if end < 0 {
		t.Fatal("install script end missing from action.yml")
	}
	lines := strings.Split(rest[:end], "\n")
	for i, line := range lines {
		if line != "" {
			if !strings.HasPrefix(line, "        ") {
				t.Fatalf("install script line lacks YAML indentation: %q", line)
			}
			lines[i] = strings.TrimPrefix(line, "        ")
		}
	}
	return strings.Join(lines, "\n")
}

func actionBash(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	if runtime.GOOS == "windows" {
		bash := `C:\Program Files\Git\bin\bash.exe`
		if _, err := os.Stat(bash); err != nil {
			t.Skip("Git Bash is unavailable")
		}
		out, err := exec.Command(bash, "-c", `cygpath -u "$1"`, "bash", root).Output()
		if err != nil {
			t.Fatal(err)
		}
		return bash, strings.TrimSpace(string(out))
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is unavailable")
	}
	return bash, filepath.ToSlash(root)
}

func runActionInstall(t *testing.T, verify, stubs string) (string, error) {
	t.Helper()
	bash, root := actionBash(t)
	cmd := exec.Command(bash, "-c", stubs+"\n"+actionInstallScript(t))
	cmd.Env = append(os.Environ(),
		"INPUT_VERSION=0.2.0", "ACTION_REF=", "VERIFY_ATTESTATION="+verify,
		"RUNNER_OS_NAME=Linux", "RUNNER_ARCH_NAME=X64", "RUNNER_TEMP="+root,
		"FAKE_ARCHIVE=vardrgate_0.2.0_linux_amd64.tar.gz",
		"FAKE_HASH="+strings.Repeat("a", 64),
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const actionDownloadStubs = `
curl() {
  local out=""
  while (($#)); do
    if [[ "$1" == "-o" ]]; then out="$2"; shift 2; else shift; fi
  done
  if [[ "$out" == *SHA256SUMS ]]; then
    printf '%s  %s\n' "$FAKE_HASH" "$FAKE_ARCHIVE" > "$out"
  else
    printf x > "$out"
  fi
}
sha256sum() { printf '%s  -\n' "$FAKE_HASH"; }
gh() { printf 'GH_ARGS'; printf '<%s>' "$@"; printf '\n'; return 71; }
tar() { printf 'TAR_REACHED\n'; return 72; }
`

func TestActionInstallAttestationInputAndSigner(t *testing.T) {
	for _, value := range []string{"", "tru", "TRUE", "0"} {
		t.Run("invalid_"+value, func(t *testing.T) {
			out, err := runActionInstall(t, value, `curl() { echo CURL_CALLED; return 99; }`)
			if err == nil || !strings.Contains(out, "verify-attestation must be 'true' or 'false'") || strings.Contains(out, "CURL_CALLED") {
				t.Fatalf("invalid input did not fail before download: %v, %s", err, out)
			}
		})
	}
	t.Run("verified_release", func(t *testing.T) {
		out, err := runActionInstall(t, "true", actionDownloadStubs)
		if err == nil || !strings.Contains(out, "GH_ARGS<attestation><verify><") || strings.Contains(out, "TAR_REACHED") {
			t.Fatalf("install did not invoke provenance check before extraction: %v, %s", err, out)
		}
		for _, arg := range []string{
			"<--repo><VardrSec/VardrGate>",
			"<--signer-workflow><VardrSec/VardrGate/.github/workflows/release.yml>",
			"<--source-ref><refs/tags/v0.2.0>",
		} {
			if !strings.Contains(out, arg) {
				t.Fatalf("provenance check omitted %s: %v, %s", arg, err, out)
			}
		}
	})
	t.Run("explicit_legacy_opt_out", func(t *testing.T) {
		out, err := runActionInstall(t, "false", actionDownloadStubs)
		if err == nil || !strings.Contains(out, "TAR_REACHED") || strings.Contains(out, "GH_ARGS") {
			t.Fatalf("explicit opt-out did not skip provenance check: %v, %s", err, out)
		}
	})
}
