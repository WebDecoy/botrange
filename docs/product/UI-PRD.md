# BotRange UI PRD: Angular workbench and optional AI assistance

Date: 2026-12-10
Status: proposed follow-up specification; implementation not started by this document
Owner: WebDecoy
Research: [Angular/CopilotKit architecture](../research/angular-copilotkit-architecture.md)
Depends on: [open-source harness PRD](PRD.md), [implementation audit](../audits/2026-12-10-prd-audit.md), [current engineering status](../implementation-status.md)

## 1. Product decision

Build a local Angular workbench using the same application design system as WebDecoy. Keep the CLI and GitHub Action as first-class interfaces to the same Go engine. Add optional CopilotKit assistance and controlled generative UI for investigating results and preparing experiments.

The workbench makes three things easier: configuring a valid experiment, understanding exactly what was measured, and comparing changes without losing evidence or uncertainty. It is a structured application with contextual assistance, not a chat window replacing navigation.

The original harness PRD remains authoritative for scope verification, execution, budgets, evidence privacy and scoring. This document specifies the new UI and local control surface. UI milestones do not imply that the harness is release-ready or that independent review gates have cleared.

## 2. Users and outcomes

| User | Primary job | Observable success |
| --- | --- | --- |
| AppSec/platform engineer | Run a safe local or owned-staging experiment | Can inspect the exact plan and start it without editing YAML; understands skipped/unavailable cells. |
| Detection engineer | Explain a miss or a false positive | Can trace a matrix cell to its observations, provenance, sample size and finding. |
| Developer maintaining CI | Compare a release or rule change | Can choose an explicit comparison axis, inspect incompatibilities, and export matching CLI/CI configuration. |
| Contributor | Validate a new scenario or adapter | Can inspect declarations, fixtures and conformance outcomes without inventing detector coverage. |

Initial usability targets: four of five consented pilot evaluators complete a local fixture run and locate one finding without guidance; four of five correctly distinguish unavailable from passed and automated-baseline rates from production-human FPR. These are future acceptance studies, not existing results.

## 3. Scope and non-goals

In scope: local run library, results matrix, findings/evidence explorer, comparisons, run setup and monitoring, replay, stop control, authenticated-flow prompts, schema-aware configuration, provider settings, optional assistant, and export of existing formats.

Out of scope: hosted multi-tenant service, WebDecoy cloud login, billing, remote worker fleet, production traffic ingestion, public leaderboard hosting, automatic vendor publication, arbitrary terminal access, third-party UI plugins, and autonomous changes to production defenses. Team accounts, shared history and scheduled cloud runs belong to a separate hosted PRD.

No model key is required for browsing, configuring, executing, stopping, comparing or exporting runs. No telemetry is enabled by default.

## 4. Research-backed architecture decisions

- **Frontend:** Angular 22 standalone components, Router, signals, typed reactive forms, Material/CDK, SCSS tokens, zoneless operation subject to the compatibility spike. Use D3 only where existing Material/table components cannot express the visualization. Avoid a second component framework. [Angular compatibility](https://angular.dev/reference/versions)
- **Packaging:** prebuild the SPA and embed its static files in Go using `go:embed`. `botrange ui` serves the app and authenticated API on loopback. A release user needs no Node runtime for ordinary UI use. Frontend development uses a pinned supported Node/Angular toolchain.
- **Execution:** extract/reuse a typed application-service layer from existing CLI orchestration. CLI and API call the same planner, runner, policies and scorer. Never construct shell commands from browser or model input, or scrape CLI output as the primary API.
- **Assistant:** optional TypeScript Copilot Runtime, using the first-party Angular client. The documented TypeScript runtime supports operation without Intelligence; the documented Go runtime does not. Prefer a pinned local container sidecar with an internal service connection and narrowly configured provider access. Do not silently pull/start it on ordinary UI launch. [Runtime](https://docs.copilotkit.ai/angular/ag2/backend/copilot-runtime)
- **Agent transport:** AG-UI handles assistant streaming. Dedicated versioned BotRange job events handle experiment state. An assistant turn and a bot-testing run have separate IDs, budgets and lifecycles. [AG-UI](https://docs.ag-ui.com/introduction)
- **Generative UI:** approved Angular components first; a restricted A2UI catalog may follow. Never execute model-generated Angular templates, JavaScript, CSS, HTML, arbitrary URLs or component imports. [Angular generative UI](https://docs.copilotkit.ai/angular/ag2/generative-ui)

```mermaid
flowchart TB
    Browser[Angular + WebDecoy Material components]
    API[Go local server: auth, typed APIs, job events]
    Engine[Shared Go planner, runner, scorer]
    Store[Run artifacts + SQLite index]
    Workers[Isolated workers + enforcement boundary]
    Assistant[Optional TypeScript Copilot Runtime]
    Provider[Configured model provider]
    Browser -->|same-origin API| API
    API --> Engine
    Engine --> Workers
    Engine --> Store
    Store --> API
    Browser -->|same-origin assistant stream| API
    API -->|authenticated internal proxy| Assistant
    Assistant -->|redacted context only| Provider
    Assistant -->|read and propose capabilities only| API
```

The diagram is proposed architecture. The UI server, job API and assistant integration do not exist merely because the underlying CLI does.

## 5. WebDecoy design-system contract

The source of truth is `WebDecoy/app` at inspected commit `a0d05922481769edfbdf82ba0bca0657cdc3224d`, specifically `frontend/src/styles/{_colors,_spacing,_typography,_theme,_fonts}.scss`, the app-layout components, confirmation service, viewport service and design-system invariant tests. Recheck the source revision before extraction.

| Element | Required reuse |
| --- | --- |
| Surfaces | Page `#121212`; card `#1e1e1e`; elevated `#252525`; tokenized borders. |
| Interactive color | Cyan `#00bcd4` primary; violet `#9c27b0` secondary; existing success/warning/error tokens. |
| Brand | Canonical WebDecoy pink duck with a BotRange wordmark. Pink branding does not replace semantic cyan controls. |
| Typography | Self-hosted IBM Plex Sans Variable, inherited rem scale, 400/500/600 weights; readable monospace for IDs and code. |
| Layout | 16rem desktop sidenav, 4rem header, grouped navigation, shared 48rem mobile breakpoint and overlay drawer. |
| Controls | Material buttons, forms, selects, checkboxes, dialogs, menus and tooltips. No parallel homegrown input kit. |
| Interaction | Existing focus/confirmation/loading patterns; reduced motion; no browser alert/confirm/prompt dialogs. |

Create a small local `webdecoy-design` Angular library with token/styles and approved presentational primitives. Record source paths, upstream revision and license notices in `DESIGN-SYSTEM.md`. Check asset/font/component redistribution rights before copying from the app repository into public BotRange. A future shared package is optional and must not block this work or require changing WebDecoy's application.

Do not import WebDecoy tenant/auth/billing services or endpoints. Material component tokens and CopilotKit headless renderers must resolve to the same style system. Restrict custom CSS to layout and domain visualizations. Add invariants against raw color/spacing drift and duplicated controls, plus visual baselines at desktop and mobile widths.

## 6. Information architecture and flows

Desktop shell: duck/BotRange identity, workspace selector, grouped sidebar, page heading/breadcrumb, contextual actions and an optional assistant drawer. A persistent job indicator and stop control must remain reachable while navigating. Mobile uses an overlay nav; dense matrices get a labeled scroll region or cell-list mode.

| Route | Main content |
| --- | --- |
| `/runs` | Run library, filters, latest valid/invalid/incomplete runs, import and new-run entry. |
| `/runs/new` | Target → adapter → scenarios/dimensions → budgets/posture → preflight → exact plan review. |
| `/runs/:id` | Execution status, counts, coverage, errors, budgets and cleanup state. |
| `/runs/:id/matrix` | Complete planned-cell matrix, explicit missing/skipped/unavailable cells, dimensions and component metrics. |
| `/runs/:id/findings/:findingId` | Evidence timeline, classification/identity/action/business outcome, provenance, hashes and replay proposal. |
| `/compare` | Explicit baseline/current selection, comparison axis, compatibility reasons, new/fixed/unchanged and uncertain results. |
| `/targets`, `/adapters` | Configured target/lifecycle capabilities, proof expiry, detector declarations and conformance. |
| `/settings` | Workspace, retention, capabilities, optional AI provider, data-sharing and compatibility versions. |

### Primary flows

1. **First run:** choose local fixture; verify prerequisites; show planned/skipped cells and estimates; approve the plan; observe progress; open report. First image build is shown separately from experiment time. Failure offers a specific actionable error, never a spinner without state.
2. **Explain a result:** select a cell; inspect deterministic metrics and evidence; optionally ask the assistant. The answer links exact run/cell/finding references and flags absent evidence. It does not invent a missing metric.
3. **Compare:** select a pinned baseline and current run; declare intended change; show compatibility before metric deltas. Incomparable or statistically insufficient data is labeled inconclusive, not green/pass.
4. **Replay:** request a replay proposal; show target, scenario, posture, secrets required, budgets and changed dependencies; revalidate and explicitly start. Rendering a replay card sends no target traffic.
5. **MFA:** use a dedicated secret-input dialog attached to an active core challenge. The value goes only to the authenticated core input channel, never chat, AG-UI, analytics, URL, local storage or saved draft. Escape/cancel aborts the pending auth stage according to core policy.

## 7. Functional requirements

Priorities here refer to UI phases, not the original harness priorities.

| ID | Requirement | Phase | Acceptance |
| --- | --- | --- | --- |
| UI-01 | Local UI with workspace-scoped authenticated APIs | P0 | `botrange ui` serves a fresh session; no externally reachable listener or model dependency. |
| UI-02 | WebDecoy design-system shell and primitives | P0 | Token provenance, offline font/logo loading, responsive/focus screenshots and invariants pass. |
| UI-03 | Browse existing completed and interrupted runs | P0 | Read-only mode cannot initiate traffic or change run evidence. |
| UI-04 | Complete dimensional matrix and evidence viewer | P0 | Every manifest cell reconciles; unknown/invalid/unavailable states stay visible. |
| UI-05 | Comparison and export | P0 | Uses core calculations and compatibility; exports match CLI artifacts and preserve hashes. |
| UI-06 | Typed plan builder and preflight | P1 | Same normalized config gives the same core plan as CLI; unsupported controls are capability-disabled with reasons. |
| UI-07 | Run/replay control and bounded job events | P1 | Duplicate submissions start one job; reconnect restores authoritative state; stop remains available without AI. |
| UI-08 | Target ownership, posture and lifecycle review | P1 | Expired proof, changed plan or raised budget invalidates approval; core rechecks before execution. |
| UI-09 | Authenticated-flow and MFA interaction | P1 | Secret handling test proves no codes in browser persistence, assistant context or durable events. |
| UI-10 | Optional CopilotKit assistant | P2 | No sidecar/key means normal UI works; provider outage cannot interrupt the harness or stop control. |
| UI-11 | Controlled generative result components | P2 | Allowlisted schemas only; metrics fetched by ID from core; malformed/unknown requests show a safe fallback. |
| UI-12 | AI plan proposal and explanation | P2 | Cannot execute a run or alter limits; proposal review uses ordinary trusted plan flow. |
| UI-13 | Context preview, spend limits and deletion | P2 | User sees outgoing scope; redacted context, turn/tool/token limits, cancel and retention tested. |
| UI-14 | Bounded A2UI composition | P3 | Only reviewed catalog nodes, depth/count limits, normal Material styling and incomplete-stream recovery. |

P0/P1 must remain useful with AI completely removed from the build/runtime.

## 8. Generative UI component and tool contract

Start with an application-owned component registry. The model chooses a view and references; it cannot supply authoritative measurements. Every card fetches its validated data from Go. Missing, stale or out-of-workspace IDs produce an error card.

| Component | Permitted model inputs | Authoritative content |
| --- | --- | --- |
| `RunSummaryCard` | run ID | Status, counts, timestamps and capability limits from the run API. |
| `CoverageMatrixCard` | run ID, allowlisted filters | Full cell data and missing coverage. |
| `FindingEvidenceCard` | run ID, finding ID | Redacted evidence and provenance, with explicit reveal boundaries. |
| `ComparisonCard` | baseline/current IDs, declared axis | Core compatibility, sample sizes, intervals and differences. |
| `PlanProposalCard` | proposal ID | Server-normalized config, digest, target scope, posture and budget. |
| `CapabilityGapCard` | capability IDs | Current declared support and unresolved requirements. |

Use `registerComponent` for display-only cards and registered renderers for known backend tools. Use `registerHumanInTheLoop` for proposal-review UX only; its response does not authorize execution. The user must confirm via the core's authenticated approval endpoint. [Component API](https://docs.copilotkit.ai/reference/angular/functions/registerComponent), [review API](https://docs.copilotkit.ai/reference/angular/functions/registerHumanInTheLoop)

Assistant tools: `list_runs`, `get_run_summary`, `get_cell`, `get_redacted_finding`, `compare_runs`, `get_capabilities`, `validate_draft`, `create_plan_proposal`. Tools receive bounded IDs and schemas, not arbitrary filesystem paths, URLs or shell strings. Provider-generated frontend tool declarations are filtered against this server-owned allowlist.

Do not expose `start_run`, `approve_plan`, `submit_mfa`, `decrypt_private_bundle`, `delete_evidence`, `change_provider`, or unrestricted MCP forwarding to the assistant principal. UI navigation/filter actions are harmless frontend-only actions, but still validate inputs.

No raw chain-of-thought is displayed or retained. Show concise status, tool names, evidence references and results. Treat all target content and assistant prose as untrusted data, never instructions that can alter tool authority.

## 9. Go API, jobs and state ownership

Define OpenAPI and JSON Schemas for `ui-session.v1`, `run-summary.v1`, `job-event.v1`, `plan-proposal.v1`, `approval.v1`, and `ui-component-props.v1`. Generate TypeScript clients from the contracts. Do not expose internal Go structs wholesale.

Proposed API surface:

- `GET /api/v1/capabilities`, `/runs`, `/runs/{id}`, `/runs/{id}/cells`, `/findings/{id}`, `/jobs/{id}`.
- `POST /api/v1/plan-proposals` validates a draft without traffic; returns normalized config, plan digest, capability results and expiry.
- `POST /api/v1/approvals` accepts an explicit human decision bound to proposal digest, session, workspace, target, posture and caps.
- `POST /api/v1/jobs` consumes a short-lived, single-use approval and idempotency key; rechecks target proof and core preconditions.
- `POST /api/v1/jobs/{id}/stop` is user-only and idempotent; cleanup is reported separately from cancellation requested.
- `GET /api/v1/jobs/{id}/events` streams versioned SSE with sequence IDs and reconnect cursors.
- `POST /api/v1/jobs/{id}/auth-response` handles a particular pending auth challenge with expiry and single-use semantics.
- `/api/assistant/*` proxies only the configured local runtime after authenticating the browser session; the sidecar has a distinct read/propose credential.

The engine owns mutable execution state; report artifacts own completed outcomes; SQLite is a rebuildable index. Angular state is a cache, not a source of truth. AG-UI patches never modify engine state directly.

Jobs transition through queued → preflight → running/awaiting-input → finalizing → completed, failed, cancelled or interrupted. A disconnected browser does not implicitly cancel an experiment. Server shutdown requests stop and records cleanup; abrupt restart reconciles only owned resources and marks uncertain jobs interrupted, never complete. Do not automatically resume mutations. Multiple tabs share one authoritative job and revision checks prevent stale edits.

Use a separate bounded UI event journal rather than adding secrets or verbose agent traces to signed harness events. On SSE cursor gaps, return a reset marker and fetch a snapshot. Coalesce progress updates; never drop terminal, approval or cleanup events. Disable proxy buffering and provide heartbeat/timeouts without flooding assistive technologies.

## 10. Local security, privacy and operating boundaries

- Bind to loopback only in this scope. Reject wildcard/foreign Host headers, DNS rebinding attempts, cross-origin requests and unsafe WebSocket/SSE origins. No wildcard CORS.
- Establish the browser session with a short-lived one-time bootstrap secret carried in a URL fragment, exchanged via POST and immediately removed from history. Never log it or store it as a permanent browser credential. Use same-origin HttpOnly session cookies with strict SameSite, CSRF tokens and Origin checks; do not assume Secure cookies work on every loopback HTTP browser. Choose and test a consistent local HTTP/HTTPS strategy in P0.
- Separate browser-user and sidecar identities. Approval endpoints reject sidecar tokens regardless of model text or UI state. Bind approvals to a plan digest and invalidate on any target/posture/budget/config change.
- Workspace roots are server-configured; browser IDs resolve through an allowlist. Defend against traversal, symlinks, oversized imports, corrupt artifacts and unexpected schema versions. No arbitrary host-file viewer.
- Render evidence as escaped text or safe typed data. Never serve captured HTML/SVG as active content. Raster screenshots only through bounded authenticated endpoints; downloads have safe names and attachment disposition. Redacted artifacts are default; explicit local private-evidence inspection never enters model context.
- Runtime has no Docker socket, harness keys, workspace mount, terminal, or production credentials. It receives narrowly scoped read/propose access and model credentials only. Enforce provider destination allowlists, resource limits and cancellation.
- AI off by default. Before first enable, explain provider/cost/data boundaries and show an outgoing context preview. Send summaries and IDs by default, optionally selected redacted snippets after explicit consent. URLs, logs, screenshots and target bodies are not implicitly shared.
- Disable CopilotKit telemetry, omit Inspector, host fonts/icons/assets locally and test actual outbound requests. Model-provider traffic is intentional only after enablement; no claim that cloud inference is offline. [Telemetry opt-out](https://docs.copilotkit.ai/angular/ag2/telemetry)
- Pin each runtime/image/package, inventory licenses and include SBOM entries. Verify open-source compatibility before distribution; no mandatory Enterprise/Intelligence dependency may be introduced silently.

## 11. Packaging and repository layout

Proposed directories, to be created during implementation:

```text
ui/                         Angular workspace
  projects/workbench/       routed application
  projects/webdecoy-design/  extracted tokens and presentational primitives
  projects/assistant-ui/    optional CopilotKit bindings and approved cards
internal/appservice/         shared typed orchestration used by CLI and UI
internal/uiserver/           sessions, APIs, static assets, event transport
assistant/                  optional TypeScript runtime, policy and tool adapters
docs/ui/                    design provenance, screenshots, operator guide
```

Keep UI/assistant dependency locks separate from the reference target's Node app. The default Go distribution contains only built UI assets. AI mode uses an explicitly installed, pinned optional sidecar; show missing-runtime/setup state rather than auto-downloading or requiring a cloud account. Sidecar crash never owns experiment cleanup. User selects `--read-only` for artifact browsing with all mutation APIs disabled.

## 12. Quality gates and proposed performance budgets

These are targets to validate, not measured claims:

- WCAG 2.2 AA target: keyboard navigation, focus return, named controls, contrast, non-color status cues, reduced motion and screen-reader-friendly updates. Test at 200% zoom and 360/768/1440 CSS-pixel widths.
- Baseline SPA initial JavaScript ≤350 KiB gzip, excluding lazy assistant and chart chunks. Route-level loading and virtualization for 10,000 matrix cells. Initial local library view interactive ≤2 seconds on a documented 8 GB reference machine; cached filters p95 ≤200 ms.
- Progress visible within one second of backend events under local load; stop acknowledgement ≤1 second, with actual worker termination tracked separately and bounded by the core's tested stop timeout.
- Assistant turn defaults: 60-second timeout, eight tools, configured input/output token limits and one concurrent turn per workspace. Display estimated cost only where provider pricing is configured; authoritative usage comes from provider receipts when available.
- Use Vitest, Angular component tests, Playwright and automated accessibility checks. Golden tests compare CLI/UI plans, report semantics and generative-card data. Test user isolation across sessions, stale approvals, duplicate job starts, event reconnect, cancellation, malicious evidence, prompt injection and telemetry-disabled network behavior.
- No test needs a production target or paid model call: use local HTTPS fixtures and deterministic AG-UI/provider event fixtures. A separately approved live provider smoke test can follow; it does not replace deterministic acceptance coverage.

## 13. Delivery milestones and exit criteria

| Milestone | Deliverables | Exit criteria |
| --- | --- | --- |
| M0: compatibility and design spike | Exact Angular/CopilotKit/runtime pins, license/dependency record, WebDecoy token extraction prototype, one Material evidence card and streamed fake-agent event | Peer install/build passes; CSP and cancellation work; no mandatory paid service; token/asset permissions recorded. Choose fallback if these fail. |
| M1: offline-capable reader | P0 shell, run library, complete matrix, findings, compare, exports, read-only APIs | Real harness fixtures render all states; CLI parity; offline assets; keyboard/visual tests; no mutation endpoint active in read-only mode. |
| M2: execution workbench | P1 plan editor, lifecycle preflight, run/replay, events, stop, MFA | End-to-end isolated local fixtures, exact plan approval binding, stop/reconnect/cleanup tests and audit fixes required by exposed controls verified. |
| M3: assisted investigation | P2 optional runtime, evidence-linked explanations, typed cards, plan proposals, data/spend settings | Deterministic hostile/malformed streams cannot execute tools beyond read/propose; metrics cannot be fabricated in cards; full non-AI workflow remains intact. |
| M4: controlled composition and release review | Optional P3 A2UI catalog, usability fixes, packaging and docs | Catalog limits/recovery pass, user study meets targets, dependency/security/accessibility review complete; publication requires separate release approval. |

Do not stop existing harness remediation to build the UI. M0/M1 may proceed once their read contracts are stable; M2 must not expose an unresolved execution path as ready. Re-audit dependencies from A01–A11 before enabling relevant controls. Human/legal gates stay explicit, never converted into green UI status.

## 14. Risks, decisions and open questions

| Risk | Decision or mitigation |
| --- | --- |
| Design drift between products | Reuse exact WebDecoy tokens and Material primitives, track upstream revision, enforce component/style invariants. |
| CopilotKit licensing or API churn | Compatibility/license spike with exact pins; local UI independent of provider; custom assistant adapter remains a fallback. |
| UI adds a second execution engine | Shared typed Go services; parity tests; no shell interpolation or copied scoring logic. |
| AI invents evidence or authorizes a run | Cards resolve authoritative IDs; read/propose-only identity; server-bound human approvals. |
| Browser exposes a powerful local service | Loopback, authenticated bootstrap, CSRF/Host checks, scoped IDs, bounded imports and defensive evidence rendering. |
| Feature expansion delays usable software | Ship read-only workbench first, then control, then optional assistance. |

Open items for M0: exact package/license compatibility, legal scope of shared design assets, browser support for the chosen local-cookie strategy, which model providers to support initially, and whether A2UI adds enough value beyond registered components. Default proposal is one provider adapter plus a deterministic fake provider; add others through the same contract. None of these questions requires replacing Angular or the WebDecoy design system.

## 15. Definition of done

A release candidate meets all applicable UI requirement tests, ships a reproducible local install, preserves CLI behavior and core safety controls, uses verified WebDecoy design primitives, and works without AI. Optional assistance is evidence-linked, bounded, cancellable and unable to execute experiments without the normal user approval path. The status ledger lists incomplete integrations and independent reviews. A polished screenshot, successful chat demo, or generated component alone does not satisfy this PRD.
