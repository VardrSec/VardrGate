package requestguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
)

// VerifyCase binds the literal, credential-resolved job to Runner's unresolved
// reviewed case snapshot. The snapshot is an exact canonical JSON string made
// before credential resolution; only credential references may become values.
// This is a local consistency check, not an authoritative Map attestation.
func VerifyCase(snapshotJSON string, resolvedRaw json.RawMessage, caseHash string) error {
	const maxCaseBytes = 4 << 20
	if len(snapshotJSON) == 0 || len(snapshotJSON) > maxCaseBytes || len(resolvedRaw) == 0 || len(resolvedRaw) > maxCaseBytes {
		return errDenied
	}
	digest := sha256.Sum256([]byte(snapshotJSON))
	if hex.EncodeToString(digest[:]) != caseHash {
		return errDenied
	}
	expectedValue, err := body(json.RawMessage(snapshotJSON))
	if err != nil {
		return errDenied
	}
	actualValue, err := body(resolvedRaw)
	if err != nil {
		return errDenied
	}
	expected, ok := expectedValue.(map[string]any)
	if !ok {
		return errDenied
	}
	actual, ok := actualValue.(map[string]any)
	if !ok {
		return errDenied
	}
	if err := bindIdentityCredentials(expected, actual); err != nil {
		return errDenied
	}
	if !reflect.DeepEqual(expected, actual) {
		return errDenied
	}
	return nil
}

func bindIdentityCredentials(expected, actual map[string]any) error {
	if identities, exists := expected["identities"]; exists {
		e, ok := identities.([]any)
		if !ok {
			return errDenied
		}
		a, ok := actual["identities"].([]any)
		if !ok || len(e) != len(a) {
			return errDenied
		}
		for i := range e {
			if err := bindIdentity(e[i], a[i]); err != nil {
				return err
			}
		}
	}
	if verification, exists := expected["write_verification"]; exists {
		e, ok := verification.(map[string]any)
		if !ok {
			return errDenied
		}
		a, ok := actual["write_verification"].(map[string]any)
		if !ok {
			return errDenied
		}
		if err := bindIdentity(e["identity"], a["identity"]); err != nil {
			return err
		}
	}
	return nil
}

func bindIdentity(expected, actual any) error {
	e, ok := expected.(map[string]any)
	if !ok {
		return errDenied
	}
	a, ok := actual.(map[string]any)
	if !ok {
		return errDenied
	}
	return bindCredential(e["credential"], a["credential"])
}

func bindCredential(expected, actual any) error {
	e, ok := expected.(map[string]any)
	if !ok {
		return errDenied
	}
	a, ok := actual.(map[string]any)
	if !ok {
		return errDenied
	}
	if raw, literal := e["value"]; literal {
		value, ok := raw.(string)
		if !ok || value != "" {
			return errDenied
		}
	}
	var reference string
	for _, field := range []string{"value_env", "value_keychain"} {
		if raw, exists := e[field]; exists {
			if reference != "" {
				return errDenied
			}
			name, ok := raw.(string)
			if !ok || name == "" {
				return errDenied
			}
			reference = field
		}
	}
	if reference == "" {
		return nil // Anonymous credential: exact equality is checked by caller.
	}
	value, ok := a["value"].(string)
	if !ok || value == "" {
		return errDenied
	}
	if _, hasEnv := a["value_env"]; hasEnv {
		return errDenied
	}
	if _, hasKeychain := a["value_keychain"]; hasKeychain {
		return errDenied
	}
	delete(e, reference)
	e["value"] = value
	return nil
}
