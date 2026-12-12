package store

import (
	"encoding/json"

	"github.com/VardrSec/vardrgate/internal/model"
)

// withoutResponseHeaderValues also protects uploads from older Gate builds and
// when reading historical results. It preserves other result fields.
func withoutResponseHeaderValues(raw json.RawMessage) json.RawMessage {
	var result map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &result) != nil {
		return raw
	}
	var executions []map[string]json.RawMessage
	if json.Unmarshal(result["executions"], &executions) != nil {
		return raw
	}
	changed := false
	for _, execution := range executions {
		var values map[string]string
		if json.Unmarshal(execution["headers"], &values) != nil || len(values) == 0 {
			continue
		}
		execution["headers"], _ = json.Marshal(model.HeaderPresence(values))
		changed = true
	}
	if !changed {
		return raw
	}
	result["executions"], _ = json.Marshal(executions)
	sanitized, _ := json.Marshal(result)
	return sanitized
}
