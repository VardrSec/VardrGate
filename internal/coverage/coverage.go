// Package coverage matches case definitions and saved execution evidence to OpenAPI operations.
package coverage

import (
	"strings"

	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/openapi"
)

// Endpoint identifies one operation by method and path template.
type Endpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type Report struct {
	SchemaVersion       int                  `json:"schema_version"`
	Total               int                  `json:"total"`
	ResultsSupplied     bool                 `json:"results_supplied"`
	DefinedCount        int                  `json:"defined_count"`
	ExecutedCount       int                  `json:"executed_count"`
	ConclusiveCount     int                  `json:"conclusive_count"`
	PercentDefined      float64              `json:"percent_defined"`
	PercentExecuted     float64              `json:"percent_executed"`
	PercentConclusive   float64              `json:"percent_conclusive"`
	Operations          []Operation          `json:"operations"`
	AmbiguousCases      []AmbiguousCase      `json:"ambiguous_cases,omitempty"`
	UnattributedResults []UnattributedResult `json:"unattributed_results,omitempty"`
	IDOnlyResults       int                  `json:"id_only_results,omitempty"`
}

type Operation struct {
	Endpoint
	DefinedCases    int `json:"defined_cases"`
	ExecutedCases   int `json:"executed_cases"`
	ConclusiveCases int `json:"conclusive_cases"`
}

type UnattributedResult struct {
	ResultIndex int    `json:"result_index"`
	CaseID      string `json:"test_case_id"`
	Reason      string `json:"reason"`
}

// Evidence.Digests follows the input case order. Empty entries have no portable digest.
type Evidence struct {
	Supplied     bool
	Results      []engine.Result
	Digests      []string
	AllowUnbound bool
}

// LegacyReport retains the original definition-only JSON for existing consumers.
type LegacyReport struct {
	Total          int             `json:"total"`
	TestedCount    int             `json:"tested_count"`
	UntestedCount  int             `json:"untested_count"`
	PercentTested  float64         `json:"percent_tested"`
	Tested         []Endpoint      `json:"tested"`
	Untested       []Endpoint      `json:"untested"`
	AmbiguousCases []AmbiguousCase `json:"ambiguous_cases,omitempty"`
}

func (r Report) Legacy() LegacyReport {
	old := LegacyReport{Total: r.Total, TestedCount: r.DefinedCount, UntestedCount: r.Total - r.DefinedCount,
		PercentTested: r.PercentDefined, AmbiguousCases: r.AmbiguousCases}
	for _, op := range r.Operations {
		if op.DefinedCases > 0 {
			old.Tested = append(old.Tested, op.Endpoint)
		} else {
			old.Untested = append(old.Untested, op.Endpoint)
		}
	}
	return old
}

// AmbiguousCase identifies an input case and the equally specific operations it matched.
type AmbiguousCase struct {
	CaseIndex  int        `json:"case_index"`
	CaseID     string     `json:"case_id,omitempty"`
	Candidates []Endpoint `json:"candidates"`
}

type route struct {
	Endpoint
	segments []string
	literals int
}

// Analyze counts each case once per dimension, even when several runs are supplied.
func Analyze(spec openapi.Spec, cases []model.AuthorizationTestCase, evidence Evidence) Report {
	operations := spec.Operations()
	result := Report{SchemaVersion: 2, Total: len(operations), ResultsSupplied: evidence.Supplied,
		Operations: make([]Operation, len(operations))}
	byEndpoint := make(map[Endpoint]*Operation, len(operations))
	var routes []route
	for i, op := range operations {
		r := route{Endpoint: Endpoint{Method: op.Method, Path: op.Path}, segments: pathSegments(op.Path)}
		result.Operations[i].Endpoint = r.Endpoint
		byEndpoint[r.Endpoint] = &result.Operations[i]
		for _, segment := range r.segments {
			if !isParam(segment) {
				r.literals++
			}
		}
		routes = append(routes, r)
	}

	type caseCoverage struct {
		operation            *Operation
		executed, conclusive bool
	}
	matched := make([]caseCoverage, len(cases))
	byID := make(map[string][]int, len(cases))
	for i, c := range cases {
		byID[c.ID] = append(byID[c.ID], i)
		path := requestPath(c.Request.URL)
		if path == "" {
			continue
		}
		matches := bestMatches(routes, strings.ToUpper(c.Request.Method), pathSegments(path))
		if len(matches) == 1 {
			op := byEndpoint[matches[0]]
			op.DefinedCases++
			matched[i].operation = op
		} else if len(matches) > 1 {
			result.AmbiguousCases = append(result.AmbiguousCases, AmbiguousCase{CaseIndex: i, CaseID: c.ID, Candidates: matches})
		}
	}

	for i, saved := range evidence.Results {
		index, reason := evidence.bind(saved, byID[saved.TestCaseID])
		if reason == "" && matched[index].operation == nil {
			reason = "no_unique_operation"
		}
		if reason != "" {
			result.UnattributedResults = append(result.UnattributedResults, UnattributedResult{i, saved.TestCaseID, reason})
			continue
		}
		if saved.InputDigest == "" {
			result.IDOnlyResults++
		}
		executed, conclusive := observe(cases[index], saved)
		c := &matched[index]
		if executed && !c.executed {
			c.operation.ExecutedCases++
			c.executed = true
		}
		if conclusive && !c.conclusive {
			c.operation.ConclusiveCases++
			c.conclusive = true
		}
	}

	for _, op := range result.Operations {
		if op.DefinedCases > 0 {
			result.DefinedCount++
		}
		if op.ExecutedCases > 0 {
			result.ExecutedCount++
		}
		if op.ConclusiveCases > 0 {
			result.ConclusiveCount++
		}
	}
	if result.Total > 0 {
		percent := func(count int) float64 { return float64(count) / float64(result.Total) * 100 }
		result.PercentDefined = percent(result.DefinedCount)
		result.PercentExecuted = percent(result.ExecutedCount)
		result.PercentConclusive = percent(result.ConclusiveCount)
	}
	return result
}

func (e Evidence) bind(saved engine.Result, indices []int) (int, string) {
	switch {
	case saved.TestCaseID == "" || len(indices) == 0:
		return 0, "unknown_case_id"
	case len(indices) != 1:
		return 0, "duplicate_case_id"
	case saved.InputDigest == "" && !e.AllowUnbound:
		return 0, "missing_input_digest"
	case saved.InputDigest != "" && (indices[0] >= len(e.Digests) || saved.InputDigest != e.Digests[indices[0]]):
		return 0, "input_digest_mismatch"
	}
	return indices[0], ""
}

// Prefer the longest matching suffix, then the one with the most literal segments.
// Keep ties in spec operation order so the report can explain the ambiguity.
func bestMatches(routes []route, method string, path []string) []Endpoint {
	var matches []Endpoint
	var bestLength, bestLiterals int
	for _, r := range routes {
		if r.Method != method || !matchSuffix(r.segments, path) {
			continue
		}
		length := len(r.segments)
		if length < bestLength || (length == bestLength && r.literals < bestLiterals) {
			continue
		}
		if length != bestLength || r.literals != bestLiterals {
			matches = matches[:0]
			bestLength, bestLiterals = length, r.literals
		}
		matches = append(matches, r.Endpoint)
	}
	return matches
}

// requestPath extracts the path portion of a URL, tolerating a bare path.
func requestPath(rawURL string) string {
	s := rawURL
	if end := strings.IndexAny(s, "?#"); end >= 0 {
		s = s[:end]
	}
	if i := strings.Index(s, "://"); i != -1 {
		s = s[i+3:]
		if j := strings.IndexByte(s, '/'); j != -1 {
			s = s[j:]
		} else {
			s = "/"
		}
	}
	return s
}

func pathSegments(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// matchSuffix reports whether tmpl matches the trailing len(tmpl) segments of
// path. A `{param}` template segment matches any single segment.
func matchSuffix(tmpl, path []string) bool {
	if len(tmpl) == 0 {
		return len(path) == 0
	}
	if len(path) < len(tmpl) {
		return false
	}
	offset := len(path) - len(tmpl)
	for i, t := range tmpl {
		if isParam(t) {
			continue
		}
		if t != path[offset+i] {
			return false
		}
	}
	return true
}

func isParam(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")
}
