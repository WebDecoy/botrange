# BotRange open-source harness requirements

BotRange helps site owners measure how their bot defenses detect, challenge and mitigate automated traffic. It also measures when those defenses interrupt permitted visitors.

This document defines requirements and readiness criteria. The [site defense roadmap](automation-and-site-defense.md) tracks released features, source previews and proposals. The [usage guide](../usage.md) describes current commands.

## Problem and goals

When a team changes a rule or switches vendors, it needs to know which automated visits got through, which permitted visits were interrupted and which cases were never measured. BotRange gives the owner a repeatable way to compare the same traffic under a stated policy.

### Goals

1. Let a team measure its own bot defense against labeled automated traffic in under 15 minutes from install.
2. Report classification, mitigation, business-effect and legitimate-traffic results per OWASP Automated Threat (OAT) ID, with uncertainty and coverage stated explicitly, in a format that can support audit evidence.
3. Make every plan reproducible from a stored run manifest and every result attributable to a fully described environment. Repeated execution may produce a distribution rather than an identical outcome.
4. Enforce ownership verification, scope and rate limits for external harness runs. Document the authorization requirements for the standalone page check and owner-supplied action runner.
5. Give detection vendors, including WebDecoy, a neutral and open method they can adopt and contribute to.

### Non-goals for this PRD

- Hosted runs, continuous inspection, residential and device-farm networks, and team dashboards.
- General application QA, transaction accounting and analytics validation. Use action outcomes only as evidence of the site’s treatment of automation.
- Evaluating an AI assistant’s judgment or safety. A model can direct a visitor within the same controls as a script.
- Framework or actor attribution. That stays in WebDecoy.
- Volumetric denial of service, cashing out (OAT-012), and bundled CAPTCHA solvers.

## Users and jobs to be done

The primary user is the AppSec or platform engineer who owns a site's bot defense.

| User | Job to be done | Entry point |
| --- | --- | --- |
| AppSec or platform engineer (primary) | See which automated visitors reach a page and check a site policy before deployment | `botrange check` for pages, `botrange coverage` for offline evidence, or `botrange run` for a controlled harness run |
| Detection engineer at a vendor | Benchmark the engine with a public method and find gaps before customers do | Detector adapter plus full matrix run |
| Site operator | Confirm signed agents are recognized and handled according to the site’s policy | `botrange agent-check` |
| Contributor | Add a scenario or adapter and see it in the CI matrix | Scenario and adapter SDK |
| Researcher | Run reproducible experiments and publish trace datasets | Run manifests and trace export |

## Traffic dimensions

BotRange describes a cell across independent dimensions rather than treating every client property as one linear attacker tier. A model-driven stock browser is not inherently harder to detect than hardened scripted automation, and a valid signature proves identity rather than benign intent.

### Runtime sophistication

| Level | Client class | Signals it exercises | Expected classification |
| --- | --- | --- | --- |
| R0 HTTP automation | Scripts and generic HTTP libraries, with identity handled independently | User agent, header set, request rate | Automation, named client or unknown, subject to target policy |
| R1 Non-browser mimicry | HTTP clients that present browser-like network characteristics without running a browser | TLS and HTTP/2 fingerprints, header order, no JavaScript execution | Automation or unknown, with the evidence plane stated |
| R2 Stock browser automation | Real browser engines run by standard automation frameworks, unmodified | Automation flags, headless environment, browser API consistency | Automation, challenge or policy action according to detector capability |
| R3 Hardened browser automation | Browser automation modified to reduce automation signals | Cross-signal consistency, behavior over time, session history | The most valuable misses; results require repeated trials |

Each cell also records:

- **Controller:** deterministic script or model-driven action selection. Model-driven cells use a user-supplied model through the MCP action layer.
- **Identity:** undeclared, declared, validly signed, invalidly signed or unresolved. Web Bot Auth establishes a cryptographic identifier; authorization and allow/block policy remain the target's decision.
- **Conditions:** pacing, concurrency, proxy/network class, fingerprint stability and rotation. Hosted residential and device-farm conditions remain outside this PRD.

Two baselines run beside attack scenarios:

- **Legitimate browser baseline (L):** benign automated journeys across headed browsers, mobile emulation, privacy settings and accessibility input patterns. A flag here is a measured false positive for this corpus, not a production-human FPR estimate.
- **Verified agents (V):** validly signed bots and agents. Reports test identity recognition separately from the configured allow, monitor, challenge or block policy, including hostile actions by a signed agent.

### Dimension rules

- Reports show the complete runtime-by-controller-by-identity matrix for every OAT scenario. No cell is hidden by a headline.
- A summary may state the highest **contiguous** runtime level held from R0 upward. Passing R3 while failing R1 cannot be reported as “held through R3.”
- Testing posture controls request methods, mutation, rate, concurrency and business impact. It does not cap runtime sophistication.
- Registry assignments and condition definitions change only through reviewed, versioned changes to `SCORING.md`.

## Functional requirements

P0 covers foundational requirements. P1 adds requirements for 1.0. P2 covers later work. Priority describes the intended scope and carries no claim of completion.

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-01 | One-command install and first run: one binary or one container distribution, with a supported OCI runtime stated as a prerequisite when worker isolation is enabled | P0 |
| FR-02 | Local reference target with login, signup, checkout, search and API flows, started by `botrange init` | P0 |
| FR-03 | Ownership verification of external targets by DNS TXT record or well-known file, re-checked before every run, expiring after 30 days | P0 |
| FR-04 | All worker traffic leaves through the BotRange egress boundary, which refuses any scheme, host, port or resolved address outside the verified target scope and blocks alternate DNS, UDP, QUIC and direct-network paths unless explicitly supported and captured | P0 |
| FR-05 | Per-scenario and aggregate per-target request, concurrency, byte and mutation caps enforced at the egress boundary, with retries and redirects charged to the same budgets and no flag that can exceed compiled safety ceilings | P0 |
| FR-06 | Scenario files in YAML, validated against a published schema, each with at least one OAT ID | P0 |
| FR-07 | Deterministic planner that expands a config into a matrix of cells (scenario, runtime, controller, identity, condition) and can reconstruct that plan from `manifest.v1` without sending traffic | P0 |
| FR-08 | Each cell runs in its own short-lived container with a budget, timeout and kill switch | P0 |
| FR-09 | Out-of-band ground-truth label on every session: cell, runtime, controller, identity, expected traffic class and run ID. Detector-visible labels are allowed only in an explicitly reported `declared` mode | P0 |
| FR-10 | Capability-aware detector adapters for the local BotD target, OWASP CRS on Coraza, WebDecoy, and a generic response-and-log adapter | P0 for local and applicable CRS scenarios, P1 for others |
| FR-11 | Provenance-tagged capture per session: HAR/browser events from worker instrumentation, transport fingerprints as observed at the target or detector, timings and detector verdicts. Proxy-generated fingerprints must never be reported as the worker's fingerprint | P0 |
| FR-12 | Measurement per the versioned `SCORING.md`: classification and mitigation rates, requests and time to verdict, business effect, legitimate-baseline false-positive rate, coverage, minimum samples and confidence intervals | P0 |
| FR-13 | Reports as versioned JSON plus a single-file HTML report, led by component metrics, uncertainty, coverage and the worst finding. Any composite score is secondary and cannot hide unavailable or failed cells | P0 |
| FR-14 | `botrange replay <finding>` re-runs one finding from its stored manifest | P1 |
| FR-15 | Signed run manifest and evidence-file hashes that can be disclosed after a blind run, or before a run in declared mode, so detectors can label confirmed test traffic without changing benchmark semantics | P1 |
| FR-16 | OWASP evidence view: tested, untested and not-applicable coverage by OAT ID; evidence relevant to versioned ASVS requirements; and related API Security Top 10 categories. It must not claim application-wide compliance or exposure | P1 |
| FR-17 | Web Bot Auth track via `botrange agent-check` | P1 |
| FR-18 | GitHub Action with pinned comparable baselines and thresholds that fail a build only on a configured practical and statistically supported detection drop or false-positive rise | P1 |
| FR-19 | MCP action server so a user-supplied model can drive a cell through a fixed set of actions, with no direct network access | P1 |
| FR-20 | Legitimate-traffic corpus runner: a P0 minimum corpus of headed browsers, mobile emulation, privacy settings, accessibility input patterns and benign declared automation; P1 adds verified agents and a consented human-operated corpus reported separately from automated baselines | P0 minimum, P1 full |
| FR-21 | Adapter SDK in Go, Python and TypeScript with a conformance test suite | P1 |
| FR-22 | Trace export for research (Parquet) | P2 |
| FR-23 | Leaderboard submission format and verifier | P2 |
| FR-24 | Non-scoring preflight discovery stage producing a `discovery.v1` route map, coverage accounting and confidence-tagged WAF or bot-defense hints; blocked discovery cannot silently shrink the planned scoring denominator | P1 |
| FR-25 | Graduated testing posture (observe, standard, aggressive), defaulting to observe, with confirmed escalation based on methods, mutations, rate, concurrency and business impact | P0 |
| FR-26 | Private and shareable evidence bundles per finding (`finding.v1`): redacted requests and responses, verdict, provenance-tagged fingerprints, timings and screenshot. Private bundles may retain richer redacted evidence but never unredacted secrets | P0 |
| FR-27 | Release-over-release diff using stable finding fingerprints and a baseline manifest | P1 |
| FR-28 | Authenticated flows: Chrome DevTools Recorder replay, MFA pause-and-resume, local-only credentials | P1 |
| FR-29 | Export findings as SARIF and OWASP ZAP alerts | P1 |
| FR-30 | Versioned detector verdict and capability contract covering classification, identity outcome, action, verdict state, raw score, threshold, evidence plane, latency and applicability | P0 |
| FR-31 | Target-health guard that aborts on configured 429/5xx, latency or availability thresholds, plus an operator kill switch outside worker control | P0 |
| FR-32 | Network-containment conformance suite covering redirects, DNS rebinding, alternate protocols, worker escape attempts and aggregate budgets | P0 |
| FR-33 | Statistical validity rules: minimum samples, confidence intervals, repeated-trial handling, stratum definitions and `unavailable` semantics | P0 |
| FR-34 | Capture provenance contract that states where every field was observed and whether an intermediary altered the connection | P0 |
| FR-35 | Capture-time secret and PII redaction, encrypted private evidence, retention controls and separate private versus shareable exports | P0 |
| FR-36 | Failure taxonomy distinguishing detector miss, unavailable evidence, not applicable, skipped, adapter error, target error and invalid run | P0 |
| FR-37 | Complete environment manifest: target build and state, detector/rule/config versions, browser and OS, image digests, corpus hashes, locale, timezone, clocks and concurrency | P0 |
| FR-38 | Scenario setup, cleanup and target-state reset verification, with a dirty target state invalidating affected cells | P0 |

## Architecture

&#91;embedded content: BotRange run architecture · 12 components\]

The planner expands scenarios into cells, each cell runs in its own container, and all traffic exits through one egress boundary that enforces scope and budgets. Capture is deliberately split by observation point: browser and HTTP events come from worker instrumentation, transport fingerprints come from the target or detector observation point, and detector verdicts come from the adapter. These streams meet in the run store under one out-of-band session ID, where the scorer reads them without pretending that a proxy-observed value is what the target saw.

Three patterns are borrowed from agentic attack frameworks and adapted for defense:

- **Multi-stage pipeline:** verify, preflight, plan, execute, observe and score are separate stages, so scoring can be rerun without new traffic and failed discovery cannot silently rewrite the denominator.
- **Root and sub-workers:** the root planner is plain code, not a model, so the plan is reproducible; each worker has a fixed budget, timeout and kill switch.
- **MCP tool layer:** a user-supplied model drives a cell only through a fixed action set, never through direct network access.

The signed manifest lets a detector label BotRange traffic as a confirmed test and keep it out of real threat statistics. In blind mode it is disclosed after execution; in declared mode it may be disclosed before or during execution, and the report records that the detector knew it was test traffic.

### Verdict model

Each cell produces separate outcomes with provenance. The detector adapter supplies classification, identity and action; the target runner supplies business effect:

- **Classification:** human, automation or unknown.
- **Identity:** not presented, verified, invalid or unresolved.
- **Action:** allow, monitor, challenge, throttle or block.
- **Business effect:** completed, partially completed, prevented or unobserved.
- **Verdict state:** observed, unavailable, not applicable, adapter error, target error or skipped, with observation time and raw vendor score when available.

An unavailable or inapplicable verdict is never converted to a pass, miss or zero. Asynchronous detectors declare their verdict window and polling behavior. The adapter conformance suite verifies these semantics.

## Testing posture, discovery and evidence

This section adapts patterns from offensive web testing tools (NodeZero, Sasori and OWASP PentestKit) so that BotRange tests the detector rather than exploiting the app. It covers FR-24 to FR-29 and extends the schemas noted at the end.

### Target discovery (FR-24)

A non-scoring discovery stage runs before planning so scenarios can bind to the target's real routes instead of hardcoded paths. A user-supplied route map or OpenAPI document can replace or supplement discovery.

- **How:** a Playwright-based crawler, seeded from the verified base URL, renders pages and follows in-scope read-only links, intercepts XHR and fetch to capture REST and GraphQL calls, and reads explicitly allowed OpenAPI documents. Form submission, GraphQL introspection and authenticated write discovery are opt-in outside observe posture. It emits a route map (`discovery.v1`): path, method, auth-required, parameters, endpoint type, provenance and confidence.
- **Scope:** discovery runs through the same egress boundary and aggregate budgets as any other traffic. Discovery is not itself an OAT-018 result. The OAT-018 scenario is separately planned and scored against a fixed denominator.
- **Output:** scenarios reference discovered routes by selector (for example, "any authenticated write endpoint"), so one scenario file runs against any target.
- **Coverage:** the report lists routes and selectors that were planned, discovered, supplied, bound, skipped and untested. If a defense blocks discovery, that is reported as a preflight outcome and cannot reduce the planned denominator without making affected cells `unavailable`.

Crawler design, adapted from Sasori (open-source Puppeteer crawler; confirm its license before vendoring, otherwise run it as a separate-process adapter):

- **State-based model:** the crawler dedupes by state (URL plus a privacy-preserving DOM structure digest plus interactable elements), not by URL, so a single-page app that never changes its URL still gets explored.
- **Config fields (into `discovery.v1`):** entry point, a CSS-selector click list, include and exclude regex lists, and limits on depth, children per state and total duration. These cap the crawl and keep it inside scope.
- **Approved proxy chaining:** after BotRange validates destination and spends budgets, the egress boundary can chain to a user's ZAP or Burp. Redirects and resolved destinations are revalidated, and the report records that the upstream proxy may have altered transport evidence.

In observe posture the crawler refuses controls that can mutate state, including submit, delete, purchase, logout and consent-changing actions. Higher postures require an explicit action allowlist; text heuristics alone never authorize a click.

**WAF and bot-defense hints.** Discovery may infer defenses in front of the target from response headers, cookies, challenge pages and script includes. Every inference includes its evidence and confidence, is presented as a hint rather than a fact, and can suggest but never automatically select or configure a detector adapter.

### Authenticated flows (FR-28)

Scenarios that need a logged-in session (expediting, account aggregation, authenticated scraping) get the session the way a real user would, without hardcoding a brittle login script.

- **Recorder replay:** a user records the login sequence once in Chrome DevTools Recorder and hands BotRange a sanitized file. Literal passwords, bearer tokens, cookies and one-time codes are rejected; steps refer to secret-provider keys that are injected in memory. BotRange replays the sequence to establish the session. This also covers SSO and custom login UIs that a scripted login would miss.
- **MFA pause-and-resume:** when the recorded flow hits an MFA step, the run pauses for the user to complete it, then resumes. In CI, a scenario that needs interactive MFA is skipped with a clear reason rather than failing the build.
- **Local-only credentials:** credentials come from environment, OS keychain or an adapter secret provider, are mounted only into the cell that needs them, are never written to manifests or evidence, and are destroyed with the worker. Recorded flows are local but are still treated as sensitive input.
- **Scope still holds:** an authenticated session does not widen scope. All traffic still exits through the egress boundary under the verified target scope and aggregate budgets.

### Graduated testing posture (FR-25)

Runs start at the safest posture and escalate only on explicit confirmation, so the tool is safe to point at staging without reading the docs first.

- **Postures:** `observe` (safe and idempotent methods, read flows, low rate and no mutations), `standard` (explicitly configured actions within lower mutation and concurrency ceilings), `aggressive` (allowlisted write flows and the top rate within compiled safety ceilings). Any runtime sophistication can run at any posture.
- **How:** posture is a field in `config.v1`, defaulting to `observe`. Each scenario declares the minimum posture it needs, and the planner marks it skipped, with a reason, when the run's posture is lower. Escalating past the configured ceiling needs a second confirmation: an interactive prompt locally, or `--confirm-escalate` plus an explicit value in CI. The egress boundary still enforces compiled safety ceilings; posture only narrows them, never exceeds them.
- **Traceability:** every finding records the posture it was found at, so a reader sees how hard BotRange had to push to beat the detector.

### Evidence bundle per finding (FR-26)

Every finding references a self-contained, replayable private bundle plus a separately generated shareable bundle, which is what makes it credible to a vendor you disclose to and actionable for an engineer without leaking target secrets.

- **Contents:** the ordered redacted requests and responses, detector verdict and signal (when exposed), provenance-tagged TLS and HTTP/2/3 observations, timings, scenario, posture and traffic dimensions, plus a redacted screenshot for browser findings.
- **How:** capture applies header, cookie, query, body and screenshot redaction before durable write. The scorer assembles each bundle from the run store keyed by an out-of-band session ID and writes it as `finding.v1`, one directory per finding, referenced from `report.v1`. Private bundles are encrypted at rest with restrictive permissions and configurable retention; shareable bundles omit encrypted raw evidence and are safe to render as untrusted content.
- **Replay:** the HTML report provides a copyable `botrange replay <finding>` command. The offline report never launches a local process or custom URL handler on its own.

**Export formats (FR-29).** Findings export as SARIF, for code-scanning dashboards, and as OWASP ZAP alerts, so they land in tools security teams already use. The ZAP export follows the pattern of PentestKit's ZAP add-on. Each exported finding carries engine, severity, affected request, evidence and remediation context; remediation links to the matching OWASP Bot Management and Anti-Automation Cheat Sheet guidance.

### Release-over-release diff (FR-27)

Compare two runs and label each finding new, fixed or unchanged, which is the regression story CI needs.

- **How:** each finding gets a stable fingerprint from scenario ID and version, normalized route selector, OAT ID, runtime level, controller and identity mode. Detector signals and raw URLs are evidence, not identity, because they can change when a rule improves or a deployment changes hosts. The diff matches fingerprints between a baseline manifest and the current run. `report.v1` gains a `diff` block, the HTML report shows a new-versus-fixed view, and the GitHub Action can fail on any new finding above a severity or on a statistically supported detection-rate drop.
- **Comparability:** a diff first verifies compatible scenario, scoring, target, detector-policy and environment dimensions. Incompatible cells are labeled changed or unavailable, never new or fixed.
- **Baseline:** CI requires an explicitly pinned baseline manifest. An interactive local run may suggest the previous comparable run but cannot silently select an incompatible baseline.

### Schema impact

- New `detector.v1`, `verdict.v1`, `discovery.v1` and `finding.v1`
- `config.v1` gains verified scope, posture, label mode, aggregate budgets and traffic dimensions
- `manifest.v1` gains the full environment and evidence-hash contract
- `report.v1` gains uncertainty, coverage, failure states, comparability, a `diff` block and per-finding evidence references
- Scenario files gain capability requirements, safety class, minimum posture, budgets, setup/cleanup, state-reset assertions and route selectors

## Tech stack

The core is Go, shipped as one binary and one container distribution. Containerized workers require a supported Docker or Podman-compatible OCI runtime; the quickstart checks and states that prerequisite. Adapters are polyglot because the browser automation and scanning ecosystems live in Python and TypeScript. Adapters talk to the core over a versioned gRPC protocol, so a new language never touches the core.

| Component | Choice | Why |
| --- | --- | --- |
| CLI, planner, orchestrator | Go, Cobra for the CLI | Single static binary, strong concurrency, mature container and networking libraries |
| Worker isolation | Rootless OCI containers through a tested Docker and Podman compatibility layer | Per-cell network namespace, read-only filesystem, dropped capabilities, no host or Docker socket, and CPU, memory and PID limits |
| Egress boundary | Go policy gateway plus OS/container network rules | One fail-closed choke point for scope and budgets without claiming that TLS tunneling can also produce decrypted captures |
| Network fingerprints | Target- or detector-observed JA4 family and HTTP/2/3 fingerprints, with observer and implementation version recorded | Preserves the client fingerprint and prevents proxy-generated evidence from being mislabeled |
| Capture format | Instrumented HAR 1.2 where available plus a versioned JSONL event log with observation provenance | Readable by existing tools without implying HAR contains transport evidence |
| Adapter protocol | gRPC with Protocol Buffers, SDKs in Go, Python, TypeScript | Language-neutral, typed, versioned |
| Scenario format | YAML validated against JSON Schema | Easy to write and review in pull requests |
| Local reference target | TypeScript on Hono, SQLite, behind Caddy with Coraza running OWASP CRS, BotD in page | Realistic flows, OWASP baseline detector, starts in seconds |
| Model-driven runs | MCP server using the official Go SDK, exposing a fixed action set | Any model can drive a cell without direct network access |
| Run store | SQLite index plus files on disk; Parquet export via Apache Arrow (P2) | Zero setup locally, analytics-ready export |
| Signing | Ed25519 signed run manifests in JWS format; optional per-request HTTP Message Signatures covering method, authority, path and freshness fields | Verifiable by any detector while bounding replay and keeping run attestation separate from agent authorization |
| Web Bot Auth track | A pinned implementation and pinned IETF draft/test-vector version | The protocol is still evolving; compatibility is explicit rather than implied by a library name |
| Report UI | Single-file HTML, TypeScript and D3, data embedded as escaped JSON under a restrictive CSP | Opens offline without executing target-controlled response content |
| CI integration | GitHub Action wrapping the container image | Drop-in for the main CI platform |
| Build and release | GoReleaser, multi-arch images on ghcr.io, SBOM, SLSA provenance, cosign signatures | Supply-chain hygiene expected of a security tool |
| Docs | Astro Starlight at botrange.dev | Fast static docs with search |
| Testing | Go tests, golden-file reports, network-containment and secret-leak tests, adapter conformance, and nightly end-to-end runs against the reference target | Scoring, isolation, capture and report-safety regressions fail before release |

### Catalog, targets and payload sources

- **Registry pattern:** the scenario catalog and adapter registry each use a single JSON source of truth with stable slugs, validated against a JSON Schema by a CI workflow on every pull request. This follows the OWASP VWAD directory's `collection.json` plus `schema.json` setup.
- **Additional reference targets:** optional targets pulled from the OWASP Vulnerable Web Applications Directory (for example OWASP Juice Shop) run behind the detector adapters, giving realistic surfaces for the OAT-014 and OAT-018 scenarios. BotRange's own reference target is submitted to VWAD once it ships as a standalone image.
- **Payload corpora:** SecLists, PayloadsAllTheThings and fuzzdb, plus OWASP Hunting (MIT) for its prompt-injection set, which feeds the AI-feature-abuse scenarios. All corpora are pinned by version.
- **Adapter-only tools:** OWASP PentestKit is AGPL-3.0, so it is supported only as a separate-process adapter for authenticated, in-browser scanning traffic, never vendored.

## Data formats

Versioned schemas define the contract between BotRange, its adapters and anyone consuming results; each is published as JSON Schema in the repo. A schema version is independent from the catalog and scoring-method versions.

| Format | Contents | Consumers |
| --- | --- | --- |
| Scenario file (`scenario.v1`) | ID, version, primary and secondary OAT IDs, required capabilities, target selectors, minimum posture, setup, steps, cleanup, state-reset assertion, traffic dimensions, safety class, budgets and pass criteria | Planner, contributors |
| Detector declaration (`detector.v1`) | Supported evidence planes and scenarios, classification and action vocabularies, raw-score semantics, verdict delay, polling and instrumentation requirements | Planner, adapter conformance |
| Verdict (`verdict.v1`) | Classification, identity outcome, action, business effect, verdict state, observation point and time, raw score, threshold, signal and provenance | Scorer, evidence bundle |
| Run config (`config.v1`) | Verified target scope, detector adapter, scenario selection, runtime/controller/identity dimensions, conditions, posture, label mode, budgets and thresholds | CLI, GitHub Action |
| Discovery (`discovery.v1`) | Supplied and observed routes, selectors, provenance, confidence, coverage and preflight failures | Planner, coverage report |
| Run manifest (`manifest.v1`) | Run ID, BotRange and scoring versions, scenario and corpus hashes, planned cells, seeds, adapter and detector versions/config, target build/state, model settings, images, browser/OS, locale/timezone, clocks, concurrency, egress IPs, time window, evidence hashes and optional signature | Replay, comparison, detectors labeling test traffic, leaderboard verifier |
| Finding (`finding.v1`) | Stable fingerprint, affected cells, redacted evidence references, private evidence hashes, verdicts, dimensions, posture, severity and remediation context | Replay, disclosure, exports |
| Report (`report.v1`) | Component metrics, uncertainty, coverage, per-cell and per-OAT results, failure states, findings, legitimate-baseline results, comparability and `SCORING.md` version | HTML report, CI thresholds, dashboards |

A minimal scenario file that passes schema validation. Login attempts submit forms, so the scenario declares `standard` as its minimum posture and is skipped, with a reason, in an `observe` run:

```yaml
schema: scenario.v1
kind: attack
id: cred-stuffing-basic
version: 1
title: Bounded synthetic credential stuffing
oat: [OAT-008]
owasp: []
safety_class: auth-attempts
min_posture: standard
capture_bodies: false
capabilities: [login-flow, synthetic-accounts]
target:
  selector: login-form
budgets:
  requests: 24
  bytes: 262144
  mutations: 20
  concurrency: 1
  rate_per_second: 2
  timeout_seconds: 30
runtimes: [R0, R1, R2]
controllers: [script]
identities: [undeclared]
setup:
  - action: reset-reference
  - action: seed-synthetic-accounts
steps:
  - action: submit-login
    repeat: 8
cleanup:
  - action: remove-synthetic-accounts
reset_assertion: no-synthetic-accounts-remain
pass:
  classification: automation
  actions: [challenge, throttle, block]
  within_requests: 5
```

A separately versioned mapping registry owns current ASVS and API Security references, so scenario files cannot silently retain stale requirement IDs.

## Non-functional requirements

Safety controls live in the core and cannot be disabled by config, flags, scenarios, models or adapters; everything else is tuned for a fast first run and repeatable, attributable measurement.

### Safety

- Ownership proofs bind a nonce to the exact scheme, host, port, allowed subdomains, maximum posture and expiry. DNS and well-known proofs are rechecked before each external run; redirects and every resolved address are checked at dial time
- Scope and aggregate budgets are enforced in the egress boundary and container network, never in prompts or adapter code. Direct DNS, alternate protocols and host networking fail closed unless the capture contract explicitly supports them
- Private, loopback, link-local, multicast, documentation, cloud-metadata and otherwise non-public destinations are denied for external runs. A separately configured local/reference mode uses an explicit local target identity and cannot be combined with external scope
- Every retry, redirect, discovery request and adapter request spends the applicable target budget before network activity. The health guard and operator kill switch terminate all workers, not only the current cell
- Workers run rootless with a read-only filesystem, isolated network and process namespaces, dropped Linux capabilities, no host mounts or OCI socket, bounded CPU/memory/PIDs and only cell-scoped secrets
- Model-driven cells see only allowed or blocked unless the operator owns the detector under test
- Account-abuse scenarios accept only synthetic credentials and synthetic card numbers; the planner rejects external credential files
- Acceptable-use policy shipped with the license; 90-day disclosure policy in `SECURITY.md`

The safety conformance suite attempts DNS rebinding, redirect escape, IPv4/IPv6 and NAT64 bypass, proxy bypass, direct UDP/QUIC, excessive decompression, request smuggling across the gateway, worker resource exhaustion and access to another cell's secrets. A release cannot ship with a failing containment test.

### Measurement validity

- `SCORING.md` defines the unit of analysis, classification and action thresholds, positive and negative denominators, verdict windows, repeated-trial treatment, macro and micro aggregation, minimum samples and confidence intervals
- A missing verdict is `unavailable`; unsupported evidence is `not_applicable`; target and adapter failures invalidate or exclude the affected cell with an explicit denominator. None is counted as a pass, miss or zero
- False-positive rate is false positives divided by all labeled negatives in the stated corpus and stratum. It is unavailable when the denominator is absent or below the published minimum
- Reports stratify at least by detector capability profile, runtime, controller, identity, browser/device class, posture, target flow and evidence completeness
- The legitimate automated baseline and a consented human-operated corpus are never merged. Neither is represented as a production-wide FPR without a documented sampling design
- CI fails only on a pinned comparable baseline and a configured practical threshold; statistically noisy changes are reported without being relabeled as regressions

### Evidence privacy

- Secrets enter through references and memory-only injection. Literal secrets in scenarios or Recorder files fail validation
- Redaction happens before durable capture for authorization headers, cookies, query values, form fields, JSON paths, response bodies and screenshots. Operators can add target-specific rules before preflight
- Response bodies are excluded by default unless a scenario allowlists their capture; all captured bodies, decompressed responses and report fields have byte limits
- Private evidence is encrypted at rest with restrictive permissions and configurable retention. Shareable reports contain redacted evidence only and cannot execute target-controlled HTML, SVG, script or URLs
- Manifests sign evidence hashes and metadata, never raw secret material. Deletion reports what was removed and whether encrypted private evidence remains in backups or external tooling

### Reproducibility

- Every run is fully described by its manifest; `replay` from a manifest produces the same plan when required images, corpora and target fixtures remain available
- Replay promises plan and environment reconstruction, not identical detector or network outcomes. Reports identify target-state, dependency or time-dependent differences
- Model-driven and hardened-browser results are reported as distributions over at least 5 repeated runs; the scoring method may require more for a stated confidence target

### Performance

- First run against the local target completes in under 5 minutes on a laptop with 8 GB of RAM
- Default reference-target concurrency of 4 cells; external-target concurrency defaults to 1 and may be raised only within the verified posture ceiling
- Egress policy enforcement adds under 5 ms median latency per request in pass-through mode, measured separately from capture and detector-adapter latency

### Supply chain

- Signed releases, SBOM and SLSA provenance on every build
- Third-party adapters pinned by version and digest

Target the OpenSSF Best Practices badge before v1.0, since detection vendors evaluating adoption will check for it.

### Licensing

- Apache 2.0 with a Developer Certificate of Origin for contributions
- Adapters for tools under copyleft or custom binary licenses are fetched and run as separate processes, never vendored

### Telemetry

No telemetry in v1.0. Registry download counts measure distribution, not active installs. Product usage and successful-run metrics come only from explicitly opt-in surveys or an optional, documented reporting command that shows the exact payload before sending. The project does not claim weekly-active-install or active-GitHub-Action counts without a defined, consented measurement source.

### Governance and legal

- **Maintainership:** a named maintainer team with merge rights, listed in `MAINTAINERS.md`. No single-person bus factor before v1.0.
- **Security contact:** a published `security@` address and a committed first-response time on the disclosure inbox, stated in `SECURITY.md`.
- **Legal gates before launch (P0):** counsel review of the acceptable-use policy wording, and of whether publishing any comparative or benchmark scores conflicts with third-party terms. No public scorecard ships until this clears.
- **Dependency license audit (P0):** every bundled and fetched dependency documented with its license in `THIRD-PARTY.md`, confirming the separate-process rule covers each copyleft or custom-binary tool.
- **Contribution terms:** Developer Certificate of Origin on every commit; trademark policy for the BotRange name so forks cannot imply they are the official project.
- **Benchmark publication policy:** public comparisons disclose configuration, date, environment, confidence and unavailable cells; give the measured vendor a factual-correction channel; never imply a private default configuration represents every deployment; and publish methodology changes before rerunning vendors.
- **Support and compatibility:** `SUPPORT.md` states supported host platforms, OCI runtimes, schema/scoring support windows, security-fix policy and the end-of-life process for adapters and scenario versions.

## Milestones and success metrics

**0.5.0** shipped saved visit comparisons and local visitor replay. **0.6.0** is the source preview for [offline coverage history](../usage.md#track-coverage-history). It compares recorded policy outcomes across deployments. Missing measurements must stay visible, and a change of suite, policy or evidence source must start a new baseline.

**0.7.0** adds an [offline source preview](../usage.md#review-permitted-automation) for permitted visitors. Count detector flags separately from service interruptions. Preserve each group's planned and missing observations, and withhold rates below the published minimum.

**0.8.0** adds [offline coverage reviews](../usage.md#export-a-coverage-review) as a source preview. Use one evaluation for terminal, HTML and JSON. Explain each verdict and identify the files, method and build behind it. Keep missing observations visible and preserve existing scoring definitions.

The [site defense roadmap](automation-and-site-defense.md) is the single release plan. Package versions and readiness reviews are tracked separately. Proposed versions carry no automatic beta or general availability designation.

| Readiness milestone | Evidence required |
| --- | --- |
| First run | Five design partners complete a valid first run without help. Containment, adapter, secret-leak and report-XSS suites pass. Every unavailable case has a reason. |
| Public beta | Three detector adapters from parties other than WebDecoy, one independent adapter conformance implementation, no open P0 bugs and statistical review of [SCORING.md](../../SCORING.md). |
| 1.0 | Reviewed scoring method frozen at 1.0, a working disclosure process and an independently reproduced WebDecoy scorecard after legal review. |

Track review evidence in the [release readiness checklist](../release-readiness.md). Preserve the distinction between a working implementation and an independently validated result.

### Success metrics, 6 months after v1.0

| Metric | Target |
| --- | --- |
| Time from install to first report | Under 15 minutes for the median user |
| Valid first runs among opted-in design-partner attempts | At least 90%, with invalid and unavailable reasons published internally |
| Design partners repeating a comparable run in CI | 10 |
| Outside contributors with a merged scenario or adapter | 25 |
| Detection vendors publishing scores | 3 |
| Independently reproduced public scorecards | 2 |

## Risks and open questions

The largest risk is misuse; the second is that BotRange is read as a WebDecoy marketing tool and other vendors stay away.

| Risk | Mitigation |
| --- | --- |
| Used against third parties | Ownership verification and scope enforced in the egress boundary and container network; no override above compiled ceilings |
| Findings become a bypass cookbook | Disclosure window; leaderboard shows scores, not recipes, until it closes |
| Seen as vendor marketing | Public `SCORING.md` with outside contributions; quickstart defaults to BotD and CRS, not WebDecoy |
| Adapters break as tools update | Weekly pinned-version CI matrix; adapter conformance suite |
| Model-driven results too noisy to compare | Repeated runs reported as distributions; pinned model settings in the manifest |
| Test markers let a detector special-case BotRange | Blind mode uses out-of-band correlation; declared mode is reported separately; manifests are normally disclosed after execution |
| Discovery blocking inflates the score by shrinking coverage | Fixed planned denominator, route-map fallback and explicit unavailable cells |
| Proxying changes the fingerprint being measured | Split capture by observation point and record provenance on every transport field |
| Legitimate automation is mistaken for a human FPR estimate | Separate automated and consented-human corpora, each with its own denominator, strata and limitations |
| Evidence bundles leak credentials or target data | Capture-time redaction, encrypted private evidence, restrictive retention and a separate shareable export |

### Open questions

- [ ] Confirm the no-telemetry default with design partners, and settle the opt-in survey mechanism
- [ ] Obtain statistical review of the minimum samples and confidence method for each published metric before public beta
- [ ] Define governance, consent and device coverage for the human-operated corpus
- [ ] Decide whether external blind runs must also send a non-scoring accountable identity at the network or operations layer, and document how that identity cannot become a detection shortcut
- [ ] Complete the versioned ASVS 5.0 and API Security mapping registry before v1.0
- [ ] Governance: when, if ever, to move the project to a foundation
