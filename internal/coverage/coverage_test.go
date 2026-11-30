package coverage

import (
	"slices"
	"testing"

	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
	"github.com/VardrSec/vardrgate/internal/openapi"
)

const spec = `{
  "openapi": "3.0.0",
  "servers": [{"url": "https://api.example.com/v1"}],
  "paths": {
    "/users/{id}": {"get": {"operationId": "getUser"}, "delete": {}},
    "/admin": {"get": {}}
  }
}`

func mustSpec(t *testing.T) openapi.Spec {
	t.Helper()
	s, err := openapi.Parse([]byte(spec))
	if err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	return s
}

func caseFor(method, url string) model.AuthorizationTestCase {
	return model.AuthorizationTestCase{Request: model.RequestTemplate{Method: method, URL: url}}
}

func TestAnalyze_MatchesTemplateAndMethod(t *testing.T) {
	s := mustSpec(t)
	cases := []model.AuthorizationTestCase{
		caseFor("GET", "https://api.example.com/v1/users/42"), // covers GET /users/{id}
	}
	r := Analyze(s, cases, Evidence{}).Legacy()
	if r.Total != 3 {
		t.Fatalf("expected 3 endpoints, got %d", r.Total)
	}
	if r.TestedCount != 1 || r.UntestedCount != 2 {
		t.Fatalf("expected 1 tested / 2 untested, got %d / %d", r.TestedCount, r.UntestedCount)
	}
	if r.Tested[0].Method != "GET" || r.Tested[0].Path != "/users/{id}" {
		t.Errorf("wrong tested endpoint: %+v", r.Tested[0])
	}
}

func TestAnalyze_MethodMustMatch(t *testing.T) {
	s := mustSpec(t)
	// POST to a path that only defines GET/DELETE — no coverage.
	r := Analyze(s, []model.AuthorizationTestCase{caseFor("POST", "https://api.example.com/v1/users/42")}, Evidence{}).Legacy()
	if r.TestedCount != 0 {
		t.Errorf("expected 0 tested, got %d", r.TestedCount)
	}
}

func TestAnalyze_FullCoveragePercent(t *testing.T) {
	s := mustSpec(t)
	cases := []model.AuthorizationTestCase{
		caseFor("GET", "https://api.example.com/v1/users/42"),
		caseFor("DELETE", "https://api.example.com/v1/users/7"),
		caseFor("GET", "https://api.example.com/v1/admin"),
	}
	r := Analyze(s, cases, Evidence{}).Legacy()
	if r.TestedCount != 3 || r.PercentTested != 100 {
		t.Fatalf("expected full coverage, got %d tested, %.1f%%", r.TestedCount, r.PercentTested)
	}
}

func TestAnalyze_ToleratesBarePathAndQuery(t *testing.T) {
	s := mustSpec(t)
	// Bare path (no scheme/host) and a query string still match.
	r := Analyze(s, []model.AuthorizationTestCase{caseFor("GET", "/v1/users/99?expand=1")}, Evidence{}).Legacy()
	if r.TestedCount != 1 {
		t.Errorf("expected 1 tested for bare path, got %d", r.TestedCount)
	}
}

func TestAnalyze_NoCasesZeroPercent(t *testing.T) {
	s := mustSpec(t)
	r := Analyze(s, nil, Evidence{}).Legacy()
	if r.TestedCount != 0 || r.PercentTested != 0 || r.UntestedCount != 3 {
		t.Errorf("expected 0%% coverage over 3 endpoints, got %+v", r)
	}
}

func TestAnalyze_AssignsAtMostOneOperationPerCase(t *testing.T) {
	s, err := openapi.Parse([]byte(`{"paths":{
		"/books/current":{"get":{}}, "/books/{id}":{"get":{}},
		"/{section}/latest":{"get":{}}, "/current":{"get":{}}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, want string
		tied       []Endpoint
	}{
		{path: "/v1/books/current", want: "/books/current"},
		{path: "/v1/books/42", want: "/books/{id}"},
		{path: "/v1/books/latest", tied: []Endpoint{{"GET", "/books/{id}"}, {"GET", "/{section}/latest"}}},
	} {
		t.Run(test.path, func(t *testing.T) {
			c := caseFor("GET", test.path)
			c.ID = "book-case"
			r := Analyze(s, []model.AuthorizationTestCase{caseFor("POST", test.path), c}, Evidence{}).Legacy()
			if test.want != "" {
				want := []Endpoint{{"GET", test.want}}
				if !slices.Equal(r.Tested, want) || r.TestedCount != 1 || r.UntestedCount != 3 || r.PercentTested != 25 || len(r.AmbiguousCases) != 0 {
					t.Fatalf("expected only %s covered, got %+v", test.want, r)
				}
				return
			}
			if r.TestedCount != 0 || r.UntestedCount != 4 || r.PercentTested != 0 {
				t.Errorf("tied matches earned coverage: %+v", r)
			}
			if len(r.AmbiguousCases) != 1 {
				t.Fatalf("expected one ambiguous case, got %+v", r.AmbiguousCases)
			}
			tie := r.AmbiguousCases[0]
			if tie.CaseIndex != 1 || tie.CaseID != c.ID || !slices.Equal(tie.Candidates, test.tied) {
				t.Fatalf("wrong case or candidates: %+v", tie)
			}
		})
	}
}

func TestAnalyzeCountsCasesWithoutPoolingRuns(t *testing.T) {
	s := mustSpec(t)
	c := caseFor("GET", "/users/42")
	c.ID = "first"
	c.Identities = []model.Identity{{ID: "owner"}, {ID: "peer"}}
	c.ExpectedAccess = []model.ExpectedAccess{
		{IdentityID: "owner", Decision: model.AccessDecisionAllow},
		{IdentityID: "peer", Decision: model.AccessDecisionDeny},
	}
	other := c
	other.ID = "second"
	cases := []model.AuthorizationTestCase{c, other, caseFor("DELETE", "/users/42")}
	r := engine.Result{
		TestCaseID: c.ID, InputDigest: "first-digest",
		Executions: []model.ExecutionResult{{IdentityID: "owner", StatusCode: 200}, {IdentityID: "peer", StatusCode: 403}},
		Assessments: []model.Assessment{
			{IdentityID: "owner", ExpectedAccess: model.AccessDecisionAllow, Decision: model.AssessmentAllowed},
			{IdentityID: "peer", ExpectedAccess: model.AccessDecisionDeny, Decision: model.AssessmentDenied},
		},
	}
	ownerOnly, peerOnly := r, r
	ownerOnly.Assessments = r.Assessments[:1]
	peerOnly.Assessments = r.Assessments[1:]
	e := Evidence{Supplied: true, Digests: []string{"first-digest", "second-digest", ""},
		Results: []engine.Result{ownerOnly, peerOnly}}
	partial := Analyze(s, cases, e)
	if partial.ExecutedCount != 1 || partial.ConclusiveCount != 0 {
		t.Fatalf("wrong coverage from two incomplete runs: %+v", partial)
	}
	ownerOnly.TestCaseID, ownerOnly.InputDigest = other.ID, "second-digest"
	e.Results = append(e.Results, r, r, ownerOnly)
	report := Analyze(s, cases, e)
	want := []Operation{
		{Endpoint: Endpoint{"GET", "/admin"}},
		{Endpoint: Endpoint{"GET", "/users/{id}"}, DefinedCases: 2, ExecutedCases: 2, ConclusiveCases: 1},
		{Endpoint: Endpoint{"DELETE", "/users/{id}"}, DefinedCases: 1},
	}
	if !slices.Equal(report.Operations, want) || report.Total != 3 || report.DefinedCount != 2 ||
		report.ExecutedCount != 1 || report.ConclusiveCount != 1 || len(report.UnattributedResults) != 0 ||
		report.PercentDefined != float64(2)/float64(report.Total)*100 ||
		report.PercentExecuted != float64(1)/float64(report.Total)*100 || report.PercentConclusive != report.PercentExecuted {
		t.Fatalf("wrong operation coverage: %+v", report)
	}
}

func TestAnalyzeExplainsUnattributedResults(t *testing.T) {
	s := mustSpec(t)
	cases := []model.AuthorizationTestCase{
		caseFor("GET", "/admin"), caseFor("DELETE", "/users/7"),
		caseFor("GET", "/users/7"), caseFor("POST", "/missing"),
	}
	cases[0].ID, cases[1].ID, cases[2].ID, cases[3].ID = "duplicate", "duplicate", "changed", "unmatched"
	e := Evidence{
		Supplied: true, AllowUnbound: true, Digests: []string{"first", "second", "current", "other"},
		Results: []engine.Result{
			{TestCaseID: "duplicate", InputDigest: "first"}, {TestCaseID: "changed", InputDigest: "old"},
			{TestCaseID: "unmatched"}, {TestCaseID: "unknown"},
		},
	}
	want := []UnattributedResult{
		{0, "duplicate", "duplicate_case_id"}, {1, "changed", "input_digest_mismatch"},
		{2, "unmatched", "no_unique_operation"}, {3, "unknown", "unknown_case_id"},
	}
	r := Analyze(s, cases, e)
	if !slices.Equal(r.UnattributedResults, want) || r.IDOnlyResults != 0 || r.ExecutedCount != 0 || r.ConclusiveCount != 0 {
		t.Fatalf("unexpected evidence attribution: %+v", r)
	}
}

func TestAnalyzeDoesNotMatchRoutesInAQueryOrFragment(t *testing.T) {
	s, err := openapi.Parse([]byte(`{"paths":{"/":{"get":{}},"/users/{id}":{"get":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(s, []model.AuthorizationTestCase{
		caseFor("GET", "https://offline.invalid?next=/users/42"),
		caseFor("GET", "/users/42#section"),
		caseFor("GET", "#section"),
	}, Evidence{})
	want := []Operation{
		{Endpoint: Endpoint{"GET", "/"}, DefinedCases: 1},
		{Endpoint: Endpoint{"GET", "/users/{id}"}, DefinedCases: 1},
	}
	if !slices.Equal(r.Operations, want) {
		t.Fatalf("wrong path matches: %+v", r.Operations)
	}
}

func TestMatchSuffix(t *testing.T) {
	cases := []struct {
		tmpl, path []string
		want       bool
	}{
		{[]string{"users", "{id}"}, []string{"v1", "users", "42"}, true},
		{[]string{"users", "{id}"}, []string{"users", "42", "orders"}, false}, // trailing extra
		{[]string{"admin"}, []string{"v1", "admin"}, true},
		{nil, nil, true}, // root operation on the root path only
		{nil, []string{"other"}, false},
		{[]string{"users", "{id}"}, []string{"users"}, false}, // too short
	}
	for _, c := range cases {
		if got := matchSuffix(c.tmpl, c.path); got != c.want {
			t.Errorf("matchSuffix(%v, %v)=%v, want %v", c.tmpl, c.path, got, c.want)
		}
	}
}
