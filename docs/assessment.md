# Offline assessment reports

`botrange assess` turns existing, local BotRange artifacts into an auditable business-outcome report. It sends no traffic and does not require a detector adapter or model. The output is `assessment.v1` JSON plus a self-contained `index.html` and privacy-bounded evidence summaries.

## Try the bundled example

From a clean checkout:

```sh
mkdir -p bin
GOCACHE=/tmp/botrange-go-cache go build -o bin/botrange ./cmd/botrange
bin/botrange assess \
  --investigation testdata/assessment/reference/investigation.json \
  --output-dir .botrange/assessment-example
```

The first screen reports partial coverage, zero confirmed weaknesses, one authentication restriction, two unresolved redirects, and a separate browser tunnel failure. Open `.botrange/assessment-example/index.html` locally. Its evidence links remain usable if the entire directory is copied. The `.botrange` directory is ignored by Git.

Discovery can be assessed after an incomplete run without an investigation:

```sh
bin/botrange assess --discovery path/to/discovery.json --output-dir .botrange/discovery-assessment
```

Inputs are never modified. By default their common directory is the containment boundary; set `--input-root` explicitly when artifacts live under a larger run directory. Referenced evidence must be a regular file within that boundary, no larger than 8 MiB, whose SHA-256 matches the source record.

## Reading the result

Execution, access observations, business outcomes, detector evidence, and confirmation are separate fields. In particular:

- an HTTP 200 response is not business completion;
- authentication is not proof that automation was distinguished;
- a redirect with no retained destination remains unresolved;
- challenge-token issuance proves only issuance unless that is the declared objective;
- a confirmed weakness needs an owner or fixture policy, contradictory typed outcome evidence, and a matching independent reproduction;
- a tooling failure and missing evidence create separate action queues, not application vulnerabilities.

Workflow coverage is shown as a fraction only when a workflow file supplies the denominator. Without one, the report says “0 protected workflows observed · total unknown.” Route and detector coverage remain separate.

## Supplying workflows

`assessment-workflows.v1` is strict YAML or JSON. Each workflow has a stable ID, objective, owner, policy ID and text, expectation source (`owner`, `fixture`, `prior_observation`, or `unknown`), expected outcome, evidence requirements, and explicit observation or action references. Mapping never guesses intent from route names.

Two vendor-free examples are bundled:

```sh
bin/botrange assess --investigation testdata/assessment/domains/commerce-observations.json \
  --workflows testdata/assessment/domains/commerce-workflows.yaml \
  --output-dir .botrange/commerce-assessment

bin/botrange assess --investigation testdata/assessment/domains/scheduling-observations.json \
  --workflows testdata/assessment/domains/scheduling-workflows.yaml \
  --output-dir .botrange/scheduling-assessment
```

These use synthetic owner-supplied result evidence and no detector SDK, provider, or login. Assessment evaluates completed observations with supporting evidence. Repeating an input or reusing an evidence file does not establish independent reproduction. An imported signature label remains unverified. Assessment reports model usage from the original run separately under `source_model_costs`.

A workflow requiring `detector_action` needs an explicit action. An issuance-only workflow can use observed token issuance. A workflow that also requires `business_outcome` needs downstream evidence. The current normalized input format cannot establish a matched control, so `controlled_comparison` stays inconclusive.

## Comparisons and CI

Use a prior immutable `assessment.json` as a baseline:

```sh
bin/botrange assess --investigation current/investigation.json \
  --workflows workflows.yaml --baseline previous/assessment.json \
  --baseline-sha256 "$(sha256sum previous/assessment.json | cut -d' ' -f1)" \
  --output-dir current/assessment
```

The comparison labels workflows passing, new, persistent, resolved, inconclusive, coverage lost, or incomparable. An old issue is resolved only by a comparable conclusive passing retest. A failed or missing workflow is coverage lost, and the baseline workflow denominator is retained. A changed policy or evidence requirement makes the workflow incomparable. Use `--allow-revision-change` with a pinned baseline to compare known revisions. The report records both revisions. Environment, session state and observation window still have to match. CI returns 3 for missing or incomparable coverage when there is no higher priority failure.

`--ci` writes the same report and uses these result codes:

| Code | Meaning |
| --- | --- |
| 0 | Complete evidence with no confirmed regression |
| 2 | Confirmed issue or regression |
| 3 | Insufficient evidence or coverage |
| 4 | Execution or tooling failure |
| 5 | Evidence integrity failure |

A synthetic local CI exercise for all three nonzero decision classes is:

```sh
# 2: independently reproduced policy contradiction
bin/botrange assess --ci \
  --investigation testdata/assessment/domains/commerce-regression-observations.json \
  --workflows testdata/assessment/domains/commerce-workflows.yaml \
  --output-dir .botrange/ci-regression

# 3: one of two declared workflows has conclusive evidence
bin/botrange assess --ci \
  --investigation testdata/assessment/domains/commerce-observations.json \
  --workflows testdata/assessment/domains/commerce-workflows.yaml \
  --output-dir .botrange/ci-insufficient

# 4: the reference browser attempt has a tooling failure
bin/botrange assess --ci \
  --investigation testdata/assessment/reference/investigation.json \
  --output-dir .botrange/ci-execution-failure
```

## Browser diagnostics

The separate lifecycle check uses real local Chromium with an owned temporary profile and no external target:

```sh
bin/botrange assess browser-check --output .botrange/browser-success.json
bin/botrange assess browser-check --controlled-failure --output .botrange/browser-failure.json
```

The controlled failure uses a loopback port blocked by Chromium (ERR_UNSAFE_PORT). Reports distinguish browser startup, proxy connection, tunnel, TLS, navigation, scope, timeout, budget, and unknown stages. Categories are observed symptoms; `cause` remains `unproven` unless separate evidence establishes it. Profile cleanup is recorded.

## Optional interpretation

Deterministic evaluation is always authoritative and makes zero model calls by default. This release accepts a constrained local replay with `--interpretation-response`; it does not configure or contact a paid provider. Suggestions require existing evidence IDs, remain marked for human review, and cannot change verdicts, severity, coverage, execution state, or scores. Malformed responses, invented IDs, failures, and timeouts preserve deterministic output with an explicit fallback reason.

The frozen six-case scorecard is in `testdata/assessment/interpretation-scorecard.json`. It records zero unsupported mock claims, but mock responses do not establish uplift. Default model use remains pending a separately approved real-provider evaluation.

## Compatibility and migration

Existing commands and persisted `report.v1`, `verdict.v1`, `investigation.v1`, and `discovery.v1` artifacts are unchanged. Assessment is additive. Legacy verdict and CI report imports preserve their typed facts but do not turn scenario selectors into customer workflow denominators. New browser captures add typed normalized outcomes and structured failure details; the FCaptcha compatibility adapter continues to read the old safe decision shape and retains only token presence, never the token.

Treat prior reports as immutable. To adopt assessment, keep producing existing run artifacts, add `botrange assess` as an offline follow-up, and optionally add a workflow file when an owner-approved denominator and policy are available.
