# BotRange roadmap for site defense

BotRange helps site owners measure how their defenses treat automated visitors. Each release should help an owner answer at least one question.

- Which visitors reached the site, and how did the defense respond?
- Did the observed treatment match the owner's policy?
- Did a change let restricted traffic through or interrupt a permitted visitor?

This is the release plan for the [open-source harness](PRD.md). **0.9.0 is released.** It packages coverage history, permitted visitor reporting, coverage reviews and compatibility checks for offline reports, which were planned as 0.6.0 to 0.9.0 and shipped together. Each proposal includes a test that would demonstrate the improvement.

| Version | Status | What the owner gets |
| --- | --- | --- |
| 0.3.0 | Released | Offline policy checks alongside page checks and the full harness |
| 0.4.0 | Released | More automated visitor types on controlled fixtures |
| 0.5.0 | Released | Compare saved visits offline and replay the three local visitors on a fresh fixture |
| 0.6.0 | Released in 0.9.0 | Review regressions, recoveries and missing measurements across deployments |
| 0.7.0 | Released in 0.9.0 | Compare detector flags and actual service interruptions for permitted automation |
| 0.8.0 | Released in 0.9.0 | Review the same local evidence in the terminal, HTML and JSON |
| 0.9.0 | Released | Check report versions before upgrading CI |
| 1.0.0-rc.1 | Proposed | A feature freeze for usability testing and independent review |
| 1.0.0 | Proposed | Stable documented interfaces, reproducible reports and clear support commitments |

## Scope

A verdict requires evidence of how the site responded. A script or model can choose an authorized visit. BotRange controls the scope, request budget and cleanup. If the harness stops a visit before it reaches the site, record the reason and leave the site's response unmeasured.

A page load establishes what happened on that request. An owner-supplied action result can establish whether an operation completed. Attributing prevention to a detector also requires a correlated decision. Keep self-declared identities, verified identities and unknown identities distinct.

General application correctness, transaction accounting, analytics integrity and evaluations of an AI assistant's behavior are outside this roadmap. Include an application action only when it helps measure the site's response to automation.

## 0.3.0 · Released baseline

| Entry point | Evidence available today | Limit |
| --- | --- | --- |
| [`botrange check`](../../README.md) | Page responses for a simple script, claimed Chrome, claimed Googlebot, a claimed AI agent and an automated browser | A claimed identity is unverified. Loading a page says nothing about later submissions. |
| [`check --actions`](../../examples/action-check/README.md) | Results from a trusted local test executable, including a sign-in example and a rate-limited control | The owner supplies the test, verification and cleanup. |
| [`botrange coverage`](../../examples/coverage/README.md) | Offline comparison of a policy with supplied observations, including client purpose, link previews and content consistency | It sends no traffic. The owner supplies identity verification and extracted facts. |
| [Full harness](../usage.md) | Bounded script and model controllers, recorded decisions, finding replay, signed-agent checks and baseline comparisons | Results apply to the tested configuration and available evidence. |

Run `make coverage-demo` for the 12 local policy cases and `make check-actions` for the current sign-in example. The [coverage examples](../../examples/coverage/README.md) include intentional regressions and the strict-mode exit behavior.

## 0.4.0 · Automated visitor coverage

**Decision.** Can the owner distinguish a permitted uptime monitor, link preview or declared browser QA visit from other automated traffic?

The offline policy format already describes these clients. The [`botrange visitors` command](../usage.md#run-the-local-visitors) collects observations on an isolated loopback fixture. It preserves the five default visitors in `check`. Reports label the synthetic source and show the configured expectation, observed response, declared identity and any correlated detector decision for each case.

**Acceptance**

- Run the same fixture with a permitted monitor, a preview and a declared QA browser. Show each result separately in the human-readable and JSON reports.
- Keep the expected policy fixed and configure the fixture to block only the monitor. The report must flag the monitor and leave the other results unchanged.
- Omit the browser runtime in a second run. Show the missing case and reason. A declared name alone can never satisfy a verified-identity requirement.

## 0.5.0 · AI-directed visits and replay

**Decision.** Did the site treat a model-selected visit differently from a fixed script under the same policy?

Build on the [existing model controller](../../internal/modelprovider) and [scenario catalog](../../internal/scenario/catalog). Pair the visits under matching fixture revisions, initial state, permissions and budgets. Keep model evaluation outside the verdict.

**Implementation status.** The [paired report](../usage.md#investigative-workflow) compares recorded visits and distinguishes missing evidence from a response difference. The offline reader reuses saved responses. [Local visitor replay](../usage.md#repeat-visits-on-a-fresh-fixture) repeats a recorded schedule on a fresh synthetic site without a model. It supports only the three built-in visitors. Paired investigation files remain offline comparisons.

**Acceptance**

- Show the script and model results side by side, with each permitted action and the site's recorded response. Keep credentials and private evidence out of the model context.
- Replay the recorded choices after a clean reset without calling a model. Report any change in site response separately from a change in visit sequence.
- A provider failure, rejected choice or exhausted budget must leave an explicit gap in coverage.

## 0.6.0 · Regression history

**Decision.** How many policy checks regressed, recovered or lost coverage since the last comparable deployment?

The [coverage history preview](../usage.md#track-coverage-history) compares locally recorded coverage by deployment. It tracks the policy fingerprint, suite and evidence source. The operator supplies the suite revision and separates environments. Each row identifies the source snapshot. Keep the original reports separately to identify individual cases or investigate causes. The [assessment comparison](../assessment.md) remains separate.

**Acceptance**

- Use three saved runs to show an unchanged result, a new policy mismatch and a later recovery. Identify the source snapshot for each deployment.
- Remove a visitor result. Report lost coverage and keep the earlier finding unresolved.
- Change a policy or incompatible test condition. Explain the comparison gap and exclude it from the change count.
- At the 1,000-record limit, reject another snapshot and keep the existing history readable.

## 0.7.0 · Legitimate automation and false positives

**Decision.** Which permitted visitors were interrupted, and how often did the detector simply recognize them as automation?

The [offline report](../usage.md#review-permitted-automation) groups permitted automation by purpose and required identity. The observations contain detector actions and service outcomes. The report uses the [scoring definitions](../../SCORING.md) for action flags and uncertainty. A flag alone cannot establish a classifier decision or explain a service interruption.

**Acceptance**

- Show a correctly recognized monitor that was allowed and one that was blocked against policy. Only the latter counts as an interruption.
- Show the planned, measured and unavailable counts for each visitor group. Keep verified agents and automated browser baselines separate. Exclude human observations from automation results.
- Suppress unsupported rates and show the reason. Never extrapolate an automated sample to real users.

## 0.8.0 · Offline coverage reviews

**Decision.** Can a reader explain each verdict, account for every planned case and reproduce the report from the original files?

The [coverage review](../usage.md#export-a-coverage-review) adds a versioned export to the local policy evaluator. It uses the existing permitted visitor rates and confidence intervals. Independent review of scoring remains a 1.0 milestone.

**Acceptance**

- Compare the expected identity and outcome with the observations and explain the result for every planned case.
- Count each case once. Separate explicit skips, untested cases and inconclusive evidence from passes and failures.
- Check that the terminal, offline HTML and JSON agree on verdicts, counts, confidence intervals, missing evidence and input digests.
- Preserve the original JSON contract when export is disabled. Retain all three files when strict checks fail.

## 0.9.0 · Compatibility

**Decision.** Can a user tell whether an upgrade will change their CI results?

The [support policy](../../SUPPORT.md) distinguishes packaged commands from source previews. The matrix now includes the coverage inputs, reports and snapshots, saved visit comparisons and replay documents. Use [the upgrade examples](../../SUPPORT.md#check-a-build-before-upgrading) to match the writer and reader versions before changing CI.

**Acceptance.** The examples verify that the writer accepts `coverage-review.v1` and rejects `coverage-review.v2` with exit 1. The six-case fixture produces identical JSON with and without strict mode, with exits 2 and 0 respectively. Its review export retains all six results and distinguishes a skipped visit from an untested one.

## 1.0.0-rc.1 · Usability and review

**Decision.** Can new users produce and interpret a first report without a maintainer present?

Freeze the proposed stable interfaces. Ask five volunteers to try the documented first run without help. Record completion, time to first report and where users got stuck. Keep participation voluntary and collect no usage telemetry.

**Acceptance.** Five volunteers complete a valid first run. Verify that the documentation distinguishes failures from missing evidence. Record independent privacy, containment and statistical reviews and resolve outstanding P0 defects.

## 1.0.0 · Stable CLI and reports

**Decision.** Can users rely on the documented behavior and reproduce a result from saved evidence?

Use the [PRD milestones](PRD.md#milestones-and-success-metrics) and [review checklist](../release-readiness.md) to assess the stable CLI. Record the supported versions of the scoring method and report formats. Confirm support, maintenance and disclosure responsibilities.

**Acceptance.** A second reader can reproduce the [offline example](../usage.md#export-a-coverage-review) from the same inputs, account for every case and explain the rate denominators and uncertainty. The terminal, HTML and JSON views agree on the result. The report identifies its inputs and limitations.

## Release checklist

- Document the owner decision, observed evidence, known limitations and authorized scope.
- Include a local success case, an intentional policy mismatch and a missing-evidence case.
- Verify existing commands and versioned outputs. Explain any compatibility change and provide a migration path.
- Apply [SCORING.md](../../SCORING.md) to rates and keep missing evidence visible. Review scoring changes separately.
