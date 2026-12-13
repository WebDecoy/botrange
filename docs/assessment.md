# Offline assessment reports

`botrange assess` turns existing, local BotRange artifacts into an auditable business-outcome report. The default path runs offline with no detector adapter or model. Optional local interpretation only sends categorical facts to a loopback service. The output is `assessment.v1` JSON plus a self-contained `index.html` and privacy-bounded evidence summaries.

The optional provider boundary is read-only and has no tools or telemetry. It cannot alter findings, severity, coverage or comparison. Preview the exact redacted categorical context with `--interpretation-preview preview.json`. Original IDs, workflow prose, URLs, evidence bodies and failure messages are absent. A live loopback call additionally requires both `--interpretation-model` and `--interpretation-consent`. Compiled limits allow at most 24 facts, one call, 192 output tokens, a 64 KiB response and a 60 second cancellable deadline. The core and viewer remain fully usable without interpretation or a sidecar.

## Read and share a report

Open `index.html` to see the target, workflow coverage, confirmed weaknesses and next action. The Findings section separates application issues from tooling failures. Follow the evidence and reproduction links to inspect the supporting summaries. When workflow coverage is unknown, the report leaves out the percentage.

The report embeds its styles and WebDecoy logo and runs without JavaScript or external resources. Copy the whole directory to preserve evidence links and the **Download JSON** button. For a paper copy or PDF, use the browser’s Print command. The light print layout includes the evidence IDs. Keep the original bundle for the linked files. `botrange bundle create --source assessment --output assessment.brbundle` creates a deterministic portable archive. `botrange bundle verify` checks inventory integrity and reports authentication separately. An unsigned bundle can be intact without being authenticated.

Optional local authentication uses `bundle create --signing-key private.pem`. A recipient must obtain the corresponding public key through a separate trusted channel, then use `bundle verify --trusted-public-key public.pem` or `ui --trusted-public-key public.pem`. Without that independent key, a signed inventory is labeled untrusted, not verified. The reported identity is the public-key fingerprint. This feature does not sign a release or establish ownership by itself.

Export confirmed assessment issues to privacy-bounded SARIF with `botrange export sarif --report assessment/assessment.json --output assessment.sarif.json`. Stable issue identity produces a stable partial fingerprint across simulated runs. A workflow is only a logical location. When saved evidence has no source location, the export records `location_status: not_provided` and emits no file, URI, line or region. Actual remote upload remains a later approved integration trial.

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

A workflow requiring `detector_action` needs an explicit action. An issuance-only workflow can use observed token issuance. A workflow that also requires `business_outcome` needs downstream evidence. Use `controlled_comparison` to require a matched synthetic control.

## Matched synthetic controls

To compare the ineligible reservation attempt with a separately recorded eligible reservation, run the bundled example.

```sh
bin/botrange assess --ci \
  --investigation testdata/assessment/domains/scheduling-observations.json \
  --workflows testdata/assessment/domains/scheduling-workflows.yaml \
  --control testdata/assessment/domains/scheduling-control.json \
  --control-sha256 72bc6317d3d344a97356b318293ee817dc291f3e298cab2b3ff3bf5822ee3ba1 \
  --output-dir .botrange/scheduling-pair
```

The reference completed and the primary operation was prevented. The comparison describes this pair only. It establishes neither the cause of the difference nor a rate.

For your own reference, review the normalized `assessment-observations.v1` file separately and retain its approved SHA-256 digest. The pin verifies the selected file. It cannot establish who approved it. Set `source.role` to `synthetic_control` and supply one successful observation per workflow. Use distinct trial groups, observation IDs, evidence and source IDs. Both sides need the same origin, workflow ID, policy ID, known revision, environment, session state and observation window. Keep actual human records in the consent-reviewed `botrange corpus` flow.

Without a required match, the workflow remains inconclusive and CI returns 3 unless a higher priority failure applies. An optional mismatch leaves independently supported primary outcomes intact. A bad digest produces an integrity failure and CI returns 5. The reference never counts as another primary attempt or reproduction.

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
| 0 | Meets configured severity and coverage requirements |
| 2 | Confirmed issue at or above the failure threshold |
| 3 | Insufficient evidence or coverage |
| 4 | Execution or tooling failure |
| 5 | Evidence integrity failure |

Use `--ci-fail-severity low|medium|high|critical|none` (default `low`) and `--ci-min-coverage 1..100` (default `100`) with `--ci`. Only untested workflows can be excused. Execution failures, damaged evidence, ambiguous observations and lost baseline coverage still fail. See the [GitHub Action guide](github-action.md) for job summaries and download settings.

Try these synthetic local CI examples.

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

By default, assessment makes zero model calls. To opt in, start a local OpenAI-compatible chat completions server on `127.0.0.1` with a loaded model. Use its model ID in place of `local-model`.

```sh
bin/botrange assess --investigation testdata/assessment/reference/investigation.json \
  --interpretation-consent --interpretation-model local-model --interpretation-port 1234 \
  --interpretation-timeout 30s --output-dir .botrange/local-review
```

Use a local server you control with local inference enabled. BotRange makes at most one POST, disables proxy and redirect handling, and limits the deadline to 60 seconds. The endpoint must accept structured JSON output and `reasoning_effort=none`. Only aliased access, outcome, detector and failure categories are sent. Runs with integrity problems, more than 24 facts, no eligible facts or no ambiguity skip inference.

The model selects a single action and a citation, or abstains. BotRange validates the citation and the supporting facts, renders its own review text, and keeps that advice separate from findings and scores. Failures leave the deterministic assessment intact. A replay via `--interpretation-response` uses the same action IDs and a single original observation or failure ID. Free-form claims are rejected.

The [40-case benchmark](assessment-benchmark.md) compares a fixed review rule with Qwen and Daybreak. The [initial local evaluation](assessment-evaluation.md) documents the earlier six-case tuning run. The original mock scorecard remains a contract fixture. Model selection stays opt-in.

## Compatibility and migration

Existing commands and persisted `report.v1`, `verdict.v1`, `investigation.v1`, and `discovery.v1` artifacts are unchanged. Assessment is additive. Legacy verdict and CI report imports preserve their typed facts but do not turn scenario selectors into customer workflow denominators. New browser captures add typed normalized outcomes and structured failure details; the FCaptcha compatibility adapter continues to read the old safe decision shape and retains only token presence, never the token.

Treat prior reports as immutable. To adopt assessment, keep producing existing run artifacts, add `botrange assess` as an offline follow-up, and optionally add a workflow file when an owner-approved denominator and policy are available.
