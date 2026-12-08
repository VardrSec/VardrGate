# Authorization effectiveness benchmark

## Ground truth and scoring

The versioned corpus is [`cases.json`](../cmd/authbench/cases.json). Alice owns
document 1 in tenant A; Bob is a peer in tenant A; Mallory belongs to tenant B;
only Admin may export. Anonymous sends no credential. All data and tokens are
synthetic. Each row is one identity/request assessment with an explicit access
expectation and independently declared authorization-failure label. Each repeat
starts with fresh in-memory state.

The [lab API](../cmd/authbench/fixture.go) includes missing ownership, tenant,
authentication, and role checks; protected controls; misleading response codes;
and transport failures. Its audit records data disclosure and actual changes to
an in-memory document. The harness checks those effects against the corpus label
and verifies the request reached the intended endpoint with the intended actor.
The target's status code does not determine ground truth. Audit observations are
available to the benchmark scorer, not to Gate's decision logic.

| Measure | Definition |
|---|---|
| True positive | Known authorization failure with a finding for the correct identity and category |
| False positive | No authorization failure, but Gate emits the corresponding finding |
| Missed authorization failure | Known failure without the corresponding finding, including inconclusive responses |
| True negative | No failure and no finding, with a conclusive Gate response |
| Inconclusive | Gate's explicit assessment is inconclusive; historical responses without assessments use the raw HTTP outcome/error fallback |
| Precision | TP / (TP + FP) |
| Recall | TP / all known authorization failures, including inconclusive misses |

For expected denial, the corresponding finding is any unauthorized-access
category: `unexpected_access`, or the more specific `missing_authentication`,
`cross_tenant_access`, `potential_bola` or `privilege_escalation` that the engine
derives from context. For expected allowance, it is
`authorization_mismatch`. Thus the overall metrics
include one wrongly denied owner, as well as unauthorized-access failures.

Inconclusive is an **overlapping measure**, not another confusion-matrix bucket:
two known failures in this baseline are both missed and inconclusive. Safe
inconclusive controls are not credited as true negatives. Accounting is
`TP + FP + missed + TN + inconclusive_controls = total`. Precision and recall
are fractions in JSON; a zero denominator is reported as zero.

A mismatch between fixture behavior and declared ground truth, malformed Gate
output, unexpected request counts/identities, or unstable results aborts the run
with a nonzero exit. Poor detection rates do not abort: this is an honest
measurement, not a quality threshold. `-repeat` compares status, outcome, error
kind, finding categories/identities, verdict, and target effects. It excludes
timestamps, latency, ports, and OS-specific error messages. The disconnect case
uses POST to avoid Go's automatic retries of idempotent GET requests.

The existing Go regression suite covers the authorization corpus and its
optional assertion profiles. See [response assertions](../docs/response-assertions.md)
and [write verification](../docs/write-verification.md) for configuration.
