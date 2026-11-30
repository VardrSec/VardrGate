package coverage

import (
	"github.com/VardrSec/vardrgate/internal/engine"
	"github.com/VardrSec/vardrgate/internal/model"
)

type identityObservation struct {
	expected    model.AccessDecision
	assessment  *model.Assessment
	assessments int
	executions  int
	conclusive  bool
}

// observe classifies one result already bound to its case. Conclusions from
// different runs must never be combined to complete an identity matrix.
func observe(tc model.AuthorizationTestCase, r engine.Result) (executed, conclusive bool) {
	if r.PreflightFailed() {
		return false, false // The engine withholds all resource requests.
	}

	identities := make(map[string]*identityObservation, len(tc.Identities))
	for _, id := range tc.Identities {
		if id.ID != "" {
			identities[id.ID] = &identityObservation{}
		}
	}
	complete := r.Error == "" && len(r.MissingPolicyRoles) == 0
	required := 0
	for _, expectation := range tc.ExpectedAccess {
		state := identities[expectation.IdentityID]
		if state == nil || state.expected != "" {
			complete = false
			continue
		}
		state.expected = expectation.Decision
		switch expectation.Decision {
		case model.AccessDecisionAllow, model.AccessDecisionDeny:
			required++
		case model.AccessDecisionSkip:
		default:
			complete = false
		}
	}
	for i := range r.Assessments {
		a := &r.Assessments[i]
		if state := identities[a.IdentityID]; state != nil {
			state.assessments++
			state.assessment = a
		}
	}
	for i, ex := range r.Executions {
		state := identities[ex.IdentityID]
		if state == nil {
			continue
		}
		state.executions++
		response := ex.StatusCode >= 100 && ex.StatusCode <= 599 && ex.Error == "" && ex.ErrorKind == ""
		bodyError := ex.ErrorKind == model.ErrorKindBodyRead || ex.ErrorKind == model.ErrorKindBodySizeExceeded
		// The client records body errors after receiving the response headers.
		executed = executed || response || bodyError
		a := state.assessment
		if state.assessments != 1 || a.ExpectedAccess != state.expected ||
			(a.ExecutionIndex != nil && *a.ExecutionIndex != i) {
			continue
		}
		verified := verifiedEffect(tc.WriteVerification, ex, a)
		executed = executed || verified
		state.conclusive = (response || verified) &&
			(a.Decision == model.AssessmentAllowed || a.Decision == model.AssessmentDenied)
	}
	for _, state := range identities {
		if state.expected == model.AccessDecisionAllow || state.expected == model.AccessDecisionDeny {
			if state.executions != 1 || !state.conclusive {
				complete = false
			}
		}
	}
	return executed, required > 0 && complete
}

// A lost or unreadable response can still accompany a verified state change.
// A validation, setup or withheld request alone supplies no such evidence.
func verifiedEffect(w *model.WriteVerification, ex model.ExecutionResult, a *model.Assessment) bool {
	switch ex.ErrorKind {
	case model.ErrorKindNetwork, model.ErrorKindBodyRead, model.ErrorKindBodySizeExceeded:
		return w != nil && a.Source == "write_verification" && a.WriteVerification == "verified_effect" &&
			a.Decision == model.AssessmentAllowed && a.Verification != nil &&
			w.Identity.ID != "" && a.Verification.ReaderIdentityID == w.Identity.ID
	}
	return false
}
