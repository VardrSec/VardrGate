// Package coverage reports which endpoints in an OpenAPI spec are exercised by a
// set of authorization test cases, and which are not — the "tested / untested"
// view called for in the API-inventory work.
package coverage

import (
	"strings"

	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/openapi"
)

// Endpoint identifies one operation by method and path template.
type Endpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Report summarizes coverage of a spec by a set of test cases.
type Report struct {
	Total          int             `json:"total"`
	TestedCount    int             `json:"tested_count"`
	UntestedCount  int             `json:"untested_count"`
	PercentTested  float64         `json:"percent_tested"`
	Tested         []Endpoint      `json:"tested"`
	Untested       []Endpoint      `json:"untested"`
	AmbiguousCases []AmbiguousCase `json:"ambiguous_cases,omitempty"`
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

// Analyze credits each case to its most specific matching operation.
func Analyze(spec openapi.Spec, cases []model.AuthorizationTestCase) Report {
	var routes []route
	for _, op := range spec.Operations() {
		r := route{Endpoint: Endpoint{Method: op.Method, Path: op.Path}, segments: pathSegments(op.Path)}
		for _, segment := range r.segments {
			if !isParam(segment) {
				r.literals++
			}
		}
		routes = append(routes, r)
	}

	covered := make(map[Endpoint]bool)
	var ambiguous []AmbiguousCase
	for i, c := range cases {
		matches := bestMatches(routes, strings.ToUpper(c.Request.Method), pathSegments(requestPath(c.Request.URL)))
		if len(matches) == 1 {
			covered[matches[0]] = true
		} else if len(matches) > 1 {
			ambiguous = append(ambiguous, AmbiguousCase{CaseIndex: i, CaseID: c.ID, Candidates: matches})
		}
	}

	var tested, untested []Endpoint
	for _, r := range routes {
		if covered[r.Endpoint] {
			tested = append(tested, r.Endpoint)
		} else {
			untested = append(untested, r.Endpoint)
		}
	}

	total := len(tested) + len(untested)
	pct := 0.0
	if total > 0 {
		pct = float64(len(tested)) / float64(total) * 100
	}
	return Report{
		Total:          total,
		TestedCount:    len(tested),
		UntestedCount:  len(untested),
		PercentTested:  pct,
		Tested:         tested,
		Untested:       untested,
		AmbiguousCases: ambiguous,
	}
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
	if i := strings.Index(s, "://"); i != -1 {
		s = s[i+3:]
		if j := strings.IndexByte(s, '/'); j != -1 {
			s = s[j:]
		} else {
			s = "/"
		}
	}
	if q := strings.IndexByte(s, '?'); q != -1 {
		s = s[:q]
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
	if len(tmpl) == 0 || len(path) < len(tmpl) {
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
