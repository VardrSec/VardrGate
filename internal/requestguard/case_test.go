package requestguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func caseDigest(snapshot string) string {
	sum := sha256.Sum256([]byte(snapshot))
	return hex.EncodeToString(sum[:])
}

func TestVerifyCase_BindsResolvedCredentialsAndReviewedFields(t *testing.T) {
	snapshot := `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value_env":"TOKEN"},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value_keychain":"reader"},"id":"reader"}}}`
	resolved := `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value":"owner-secret"},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`
	if err := VerifyCase(snapshot, json.RawMessage(resolved), caseDigest(snapshot)); err != nil {
		t.Fatalf("valid resolved case: %v", err)
	}
	for name, raw := range map[string]string{
		"target changed":      `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value":"owner-secret"},"id":"owner"}],"request":{"method":"GET","url":"https://evil.example/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`,
		"identity changed":    `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value":"owner-secret"},"id":"peer"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`,
		"reference retained":  `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value_env":"TOKEN","value":"owner-secret"},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`,
		"duplicate field":     `{"id":"reviewed","id":"reviewed","identities":[{"credential":{"type":"bearer","value":"owner-secret"},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`,
		"empty credential":    `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value":""},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value":"reader-secret"},"id":"reader"}}}`,
		"reader not resolved": `{"id":"reviewed","identities":[{"credential":{"type":"bearer","value":"owner-secret"},"id":"owner"}],"request":{"method":"GET","url":"https://example.com/object"},"write_verification":{"identity":{"credential":{"type":"bearer","value_keychain":"reader"},"id":"reader"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyCase(snapshot, json.RawMessage(raw), caseDigest(snapshot)); err == nil {
				t.Fatal("tampered literal case accepted")
			}
		})
	}
	if err := VerifyCase(snapshot, json.RawMessage(resolved), caseDigest(snapshot+" ")); err == nil {
		t.Fatal("different plan hash accepted")
	}
	if err := VerifyCase("", json.RawMessage(resolved), caseDigest(snapshot)); err == nil {
		t.Fatal("missing reviewed snapshot accepted")
	}
}

func TestVerifyCase_RejectsLiteralSecretInSnapshot(t *testing.T) {
	snapshot := `{"identities":[{"credential":{"type":"bearer","value":"secret"},"id":"owner"}]}`
	if err := VerifyCase(snapshot, json.RawMessage(snapshot), caseDigest(snapshot)); err == nil {
		t.Fatal("managed snapshot contained a literal credential value")
	}
}

func TestVerifyCase_AllowsUnchangedEmptyAnonymousValue(t *testing.T) {
	snapshot := `{"id":"fixed","identities":[{"credential":{"type":"static_header","header":"","value":""},"id":"anonymous"}],"request":{"url":"http://fixture/fixed"}}`
	if err := VerifyCase(snapshot, json.RawMessage(snapshot), caseDigest(snapshot)); err != nil {
		t.Fatalf("unchanged empty anonymous credential rejected: %v", err)
	}
	for name, resolved := range map[string]string{
		"credential injected": `{"id":"fixed","identities":[{"credential":{"type":"static_header","header":"","value":"token"},"id":"anonymous"}],"request":{"url":"http://fixture/fixed"}}`,
		"target changed":      `{"id":"fixed","identities":[{"credential":{"type":"static_header","header":"","value":""},"id":"anonymous"}],"request":{"url":"http://other/fixed"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyCase(snapshot, json.RawMessage(resolved), caseDigest(snapshot)); err == nil {
				t.Fatal("tampered anonymous case accepted")
			}
		})
	}
	refSnapshot := `{"identities":[{"credential":{"type":"bearer","value":"","value_env":"TOKEN"},"id":"owner"}]}`
	resolved := `{"identities":[{"credential":{"type":"bearer","value":"secret"},"id":"owner"}]}`
	if err := VerifyCase(refSnapshot, json.RawMessage(resolved), caseDigest(refSnapshot)); err != nil {
		t.Fatalf("empty placeholder plus reviewed reference rejected: %v", err)
	}
	twoRefs := `{"identities":[{"credential":{"type":"bearer","value_env":"TOKEN","value_keychain":"other"},"id":"owner"}]}`
	if err := VerifyCase(twoRefs, json.RawMessage(resolved), caseDigest(twoRefs)); err == nil {
		t.Fatal("two credential references accepted")
	}
}

func TestVerifyCase_MaplessFixedFixtureCredentials(t *testing.T) {
	snapshot := `{"id":"installed-fixed","identities":[{"id":"owner","credential":{"type":"bearer","value_env":"FIXTURE_OWNER_TOKEN"}},{"id":"peer","credential":{"type":"bearer","value_env":"FIXTURE_PEER_TOKEN"}},{"id":"anonymous","credential":{"type":"static_header","header":"","value":""}}],"request":{"method":"GET","url":"http://gate-fixture:8080/fixed/records/42?view=full&include=owner"}}`
	resolved := `{"id":"installed-fixed","identities":[{"id":"owner","credential":{"type":"bearer","value":"owner-token"}},{"id":"peer","credential":{"type":"bearer","value":"peer-token"}},{"id":"anonymous","credential":{"type":"static_header","header":"","value":""}}],"request":{"method":"GET","url":"http://gate-fixture:8080/fixed/records/42?view=full&include=owner"}}`
	if err := VerifyCase(snapshot, json.RawMessage(resolved), caseDigest(snapshot)); err != nil {
		t.Fatalf("Mapless fixed identity mix rejected: %v", err)
	}
}
