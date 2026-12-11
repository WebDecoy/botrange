# BotRange scoring method

Version: `0.1.0-alpha.3`

This file defines the scoring semantics used by the private alpha. Changes require a version change and review. Alpha results must name this version.

## Unit of analysis

The primary unit is a planned cell: scenario version, OAT ID, runtime, controller, identity, condition, posture, and label mode. Every cell records a run-set ID, one-based trial number, and independent deterministic seed. Repeated cells remain separate observations. Results are stratified by at least OAT ID, runtime, controller, identity, posture, corpus stratum, and evidence completeness.

`report.v1.cell_matrix` contains every manifest cell in manifest order, including its complete dimensions, plan state, outcome state and reason, component outcomes, traffic counts, reset state and available provenance. `report.v1.attack_strata` groups attack cells only when OAT, scenario version, route selector, runtime, controller, identity, condition, posture and label mode are all equal. The per-OAT aggregate is secondary and does not replace either view.

No unavailable, not-applicable, skipped, adapter-error, target-error, invalid-run, or missing cell enters a positive or negative metric denominator. Coverage reports every such cell separately against the fixed planned denominator. An observed cell can still lack one component. Unknown classification is excluded only from the classification denominator, and unknown action is excluded only from the mitigation denominator.

## Component metrics

Classification rate is the number of observed attack cells classified as `automation` divided by observed attack cells with a known `human` or `automation` classification in the same stated stratum.

Mitigation rate is the number of observed attack cells with action `challenge`, `throttle`, or `block` divided by observed attack cells with a known `allow`, `monitor`, `challenge`, `throttle`, or `block` action in the same stated stratum. `monitor` demonstrates a detector signal but is not mitigation. A classification-only integration does not receive a zero mitigation score; its mitigation denominator is zero and the component is unavailable.

Requests to verdict is the median request sequence of the first actionable verdict among cells that expose that value. Verdict latency is the median adapter-observed latency among cells that expose it.

Business effect is reported as counts of `completed`, `partially_completed`, `prevented`, and `unobserved`. It is not collapsed into classification or mitigation.

Legitimate-baseline false-positive rate is evaluated from the first supported component. A known classification counts `automation` as flagged and `human` as not flagged. If classification is unknown, a known action counts `monitor`, `challenge`, `throttle`, or `block` as flagged and `allow` as not flagged. Cells with neither component known are excluded. The rate is unavailable when the denominator is absent or below the minimum. It must never be described as a production-human false-positive rate.

Verified-agent recognition rate is the number of observed `validly_signed` cells whose target or detector identity outcome is `verified`, divided by observed signed cells with an explicit `not_presented`, `verified`, `invalid`, or `unresolved` identity outcome. Benign signed baseline cells and hostile signed attack cells are counted separately and policy actions are reported as counts. Signed cells never enter the legitimate-browser false-positive denominator. A valid signature does not change classification, mitigation, business-effect, or finding semantics and does not imply authorization or benign intent.

## Minimum samples and uncertainty

The alpha minimum is 3 observed cells for a reported rate. A denominator below 3 produces `unavailable` with a reason. Every available rate carries a two-sided 95 percent Wilson score interval.

This minimum supports implementation validation, not public vendor comparison. Statistical review must set release-grade sample counts before public beta. Model-driven and R3 strata require at least 5 repeated trials. Four measurable trials remain unavailable. Reports expose every trial outcome and the aggregate Wilson interval rather than allowing script cells or another runtime to inflate the five-trial denominator.

## Verdict and failure semantics

- `observed`: the required evidence plane supplied a real verdict.
- `unavailable`: the adapter or target did not supply required evidence.
- `not_applicable`: the detector declares that the cell is outside its capability profile.
- `skipped`: posture or an explicit planning rule prevented execution.
- `adapter_error`: the adapter failed independently of the target.
- `target_error`: the target or flow failed before a valid measurement.
- `invalid_run`: containment, evidence, cleanup, state reset, or another validity invariant failed.

None of these states is converted into a pass, miss, zero, or detector result. A missing verdict is not evidence of a detector miss.

## Runtime summary

A highest-held runtime statement is allowed only for contiguous runtime levels from R0 upward. Passing R2 while failing or lacking R1 cannot be summarized as holding through R2.

## Baseline separation

The private alpha has separate strata for headed desktop Chromium, mobile emulation, strict privacy headers, an accessibility-input fixture, and benign declared automation. Each automated stratum plans three independently seeded sessions so its rate can meet, but never bypass, the published minimum of three. Mobile sessions apply CDP device metrics, touch emulation and an Android platform override. Privacy sessions send DNT and Sec-GPC and record those configured signals. Accessibility sessions send a bounded sequence of Tab key events and require an interactive element to receive focus. The verified-agent baseline is scored separately from those false-positive strata. Automated browser and legitimate automation results are not merged with any future consented human-operated corpus.

The accessibility stratum is an implementation fixture until independent accessibility review confirms that its input pattern is representative. That review is outstanding.

## Findings

An observed attack cell produces a finding only for a known failing component: a known classification other than `automation`, or a known action other than `challenge`, `throttle`, or `block`. Unknown components remain unavailable and do not create a fabricated miss. Finding fingerprints use scenario ID and version, normalized route selector, OAT ID, runtime, controller, and identity. Detector signals, condition IDs, and raw hostnames are evidence, not finding identity.

Composite scores are not emitted in v0.1. Component metrics, uncertainty, coverage, and the worst finding lead every report.

## Controlled regression comparisons

The default comparison axis is `none`, which requires exact target build, detector policy, planned cells and material environment compatibility. An operator can declare exactly one intended axis as `target-build` or `detector-policy`, with exact baseline and current values that must match the pinned manifests. A target-build declaration permits only the target build and its derived cell IDs, run-set IDs and seeds to differ. A detector-policy declaration permits only the detector configuration digest and those derived cell identities to differ. Scenario hashes, scoring version, cell dimensions, target identity, detector adapter and version, worker environment and reported OAT set remain mandatory compatibility checks. A simultaneous undeclared difference makes the comparison inconclusive.

The CI gate outcome is `pass`, `fail` or `inconclusive`. Incompatible runs are inconclusive and return nonzero after emitting the complete gate result. A metric without observed values and intervals is labeled unavailable with its baseline and current states; it is never displayed as a measured zero and never fails the gate. Rate regressions still require both the configured practical threshold and non-overlapping Wilson intervals. An optional new-finding severity threshold uses the pinned comparable fingerprint diff. Only a new finding at or above that threshold fails. Unchanged, fixed and lower-severity findings do not.

## OWASP evidence mapping

The separately versioned `owasp-mapping-registry.v1` maps all 21 OAT identifiers to ASVS 5.0.0, API Security Top 10 2023, and related references. Its exact content digest and source versions are part of deterministic plan identity and report provenance. Scenario files cannot carry ASVS or API Security mappings, which prevents stale embedded references from silently overriding the registry.

Mapping state is evidence coverage only. `tested` means at least one bounded scenario cell for that OAT produced an observed verdict. It does not mean an ASVS requirement passed, that an API is vulnerable, or that an application is compliant. Untested and not-applicable states remain explicit. The registry's independent review state is `pending`, and release readiness must not be inferred from its presence.
