package coverage

import (
	"testing"

	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
)

func TestObserveRequiredIdentities(t *testing.T) {
	tests := []struct {
		name       string
		edit       func(*model.AuthorizationTestCase, *engine.Result)
		executed   bool
		conclusive bool
	}{
		{"conclusive violation", nil, true, true},
		{"unjudged peer", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Assessments[1].Decision = model.AssessmentInconclusive
		}, true, false},
		{"missing peer assessment", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Assessments = r.Assessments[:1]
		}, true, false},
		{"missing peer execution", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Executions = r.Executions[:1]
		}, true, false},
		{"wrong execution index", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			i := 0
			r.Assessments[1].ExecutionIndex = &i
		}, true, false},
		{"stale expectation", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Assessments[1].ExpectedAccess = model.AccessDecisionAllow
		}, true, false},
		{"ambiguous assessment", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Assessments = append(r.Assessments, r.Assessments[0])
		}, true, false},
		{"ambiguous execution", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Executions = append(r.Executions, r.Executions[0])
		}, true, false},
		{"interrupted case", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Error = "execution_cancelled"
		}, true, false},
		{"missing policy roles", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.MissingPolicyRoles = []string{"reviewer"}
		}, true, false},
		{"failed preflight", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Preflight = []model.PreflightResult{{IdentityID: "peer", Status: "failed"}}
		}, false, false},
		{"preflight alone", func(_ *model.AuthorizationTestCase, r *engine.Result) {
			r.Preflight = []model.PreflightResult{{IdentityID: "owner", Status: "passed"}}
			r.Executions = nil
		}, false, false},
		{"no expectations", func(c *model.AuthorizationTestCase, _ *engine.Result) {
			c.ExpectedAccess = nil
		}, true, false},
		{"skipped only", func(c *model.AuthorizationTestCase, r *engine.Result) {
			for i := range c.ExpectedAccess {
				c.ExpectedAccess[i].Decision = model.AccessDecisionSkip
				r.Assessments[i].ExpectedAccess = model.AccessDecisionSkip
				r.Assessments[i].Decision = model.AssessmentSkipped
			}
		}, true, false},
		{"undefined actors", func(c *model.AuthorizationTestCase, _ *engine.Result) {
			c.Identities = nil
		}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := model.AuthorizationTestCase{
				Identities: []model.Identity{{ID: "owner"}, {ID: "peer"}},
				ExpectedAccess: []model.ExpectedAccess{
					{IdentityID: "owner", Decision: model.AccessDecisionAllow},
					{IdentityID: "peer", Decision: model.AccessDecisionDeny},
				},
			}
			peerIndex := 1
			r := engine.Result{
				Executions: []model.ExecutionResult{{IdentityID: "owner", StatusCode: 200}, {IdentityID: "peer", StatusCode: 200}},
				Assessments: []model.Assessment{
					{IdentityID: "owner", ExpectedAccess: model.AccessDecisionAllow, Decision: model.AssessmentAllowed},
					{IdentityID: "peer", ExpectedAccess: model.AccessDecisionDeny, Decision: model.AssessmentAllowed, ExecutionIndex: &peerIndex},
				},
				Findings: []model.Finding{{IdentityID: "peer", Category: model.CategoryUnexpectedAccess}},
			}
			if tt.edit != nil {
				tt.edit(&tc, &r)
			}
			if ran, conclusive := observe(tc, r); ran != tt.executed || conclusive != tt.conclusive {
				t.Fatalf("observe = (%t, %t), want (%t, %t)", ran, conclusive, tt.executed, tt.conclusive)
			}
		})
	}
}

func TestObserveResourceEvidence(t *testing.T) {
	tc := model.AuthorizationTestCase{
		Identities:        []model.Identity{{ID: "owner"}},
		ExpectedAccess:    []model.ExpectedAccess{{IdentityID: "owner", Decision: model.AccessDecisionAllow}},
		WriteVerification: &model.WriteVerification{Identity: model.Identity{ID: "reader"}},
	}
	for _, tt := range []struct {
		name                 string
		status               int
		kind                 model.ExecutionErrorKind
		verified             bool
		executed, conclusive bool
	}{
		{"no status", 0, "", false, false, false},
		{"bogus status", 800, "", false, false, false},
		{"transport failure", 0, model.ErrorKindNetwork, false, false, false},
		{"unreadable response", 0, model.ErrorKindBodyRead, false, true, false},
		{"oversize response", 0, model.ErrorKindBodySizeExceeded, false, true, false},
		{"verified effect after transport failure", 0, model.ErrorKindNetwork, true, true, true},
		{"withheld write", 0, model.ErrorKindVerification, true, false, false},
		{"invalid URL", 0, model.ErrorKindURLValidation, true, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ex := model.ExecutionResult{IdentityID: "owner", StatusCode: tt.status, ErrorKind: tt.kind}
			if tt.kind != "" {
				ex.Error = "fixture error"
			}
			a := model.Assessment{IdentityID: "owner", ExpectedAccess: model.AccessDecisionAllow, Decision: model.AssessmentAllowed}
			if tt.verified {
				a.Source = "write_verification"
				a.WriteVerification = "verified_effect"
				a.Verification = &model.VerificationEvidence{ReaderIdentityID: "reader"}
			}
			r := engine.Result{Executions: []model.ExecutionResult{ex}, Assessments: []model.Assessment{a}}
			if ran, conclusive := observe(tc, r); ran != tt.executed || conclusive != tt.conclusive {
				t.Fatalf("observe = (%t, %t), want (%t, %t)", ran, conclusive, tt.executed, tt.conclusive)
			}
		})
	}
}
