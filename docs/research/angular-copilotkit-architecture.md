# Angular UI and CopilotKit architecture research

Researched 2026-12-10. This is architecture research, not a tested integration. Dependency versions, peer compatibility and licenses must be rechecked and pinned in the UI spike. No paid service, deployment, or UI implementation was started.

## Recommendation

Build BotRange's local UI in Angular 22 with Angular Material/CDK and WebDecoy's existing application design tokens. Serve its compiled assets from the Go binary. Keep the engine as the single execution authority. Add an optional local TypeScript Copilot Runtime sidecar, proxied through the Go server, for AI assistance. Use registered Angular components first; allow a small A2UI catalog later if validated. The UI must work without a model key or sidecar.

## What current official sources establish

| Finding | Architectural consequence | Source |
| --- | --- | --- |
| CopilotKit has first-party standalone Angular providers/components and signal-based integration targeting Angular 22. It requires CDK and RxJS peers. | No React island or second frontend framework is necessary. Use a compatibility spike before pinning. | [Angular reference](https://docs.copilotkit.ai/reference/angular) |
| The npm page lists `@copilotkit/angular` 0.7.0 and Angular 22 peers at research time. | Treat 0.7.0 as the spike candidate, not a permanent or untested compatibility guarantee. Verify runtime/client interoperability and exact package licenses. | [Published Angular package](https://www.npmjs.com/package/@copilotkit/angular) |
| Angular 22's compatibility table lists Node ^22.22.3, ^24.15.0 or ^26, TypeScript >=6.0 <6.1, and supported RxJS ranges. | Use a pinned supported Node 24 LTS patch and TS 6.0.x, with Angular/CDK/Material on compatible 22.x versions. Do not assume any Node 24 patch is sufficient. | [Angular compatibility](https://angular.dev/reference/versions) |
| The TypeScript Copilot Runtime can operate without CopilotKit Intelligence; the documented Go/Python/Ruby/.NET runtimes require Intelligence. | A TypeScript sidecar best preserves an optional open-source local installation. Avoid introducing mandatory Intelligence just to match the Go backend language. | [Copilot Runtime](https://docs.copilotkit.ai/angular/ag2/backend/copilot-runtime) |
| The production `selfManagedAgents` page describes that option as part of Intelligence Enterprise, despite a simple direct-agent example in the general reference. | Do not infer that direct AG-UI configuration is a free production shortcut. Verify licensing with exact packages; keep it an alternative, not the selected plan. | [Self-managed agents](https://docs.copilotkit.ai/angular/ag2/backend/self-managed-agents) |
| AG-UI carries agent/frontend interaction; MCP connects agents to tools; A2UI describes UI composition. | Keep run-status events separate from AI events. The current harness MCP action path is not automatically a UI backend or authorization layer. | [AG-UI introduction](https://docs.ag-ui.com/introduction) |
| `registerComponent` renders a standalone component from tool arguments without executing an application handler. | Useful for approved result cards. BotRange must resolve IDs and authoritative metrics itself because model arguments are not evidence. | [registerComponent](https://docs.copilotkit.ai/reference/angular/functions/registerComponent) |
| `registerHumanInTheLoop` pauses an agent until a rendered component returns a response. | Useful for proposal review, but frontend confirmation is not server authorization. Bind actual execution to a separate backend-approved plan digest. | [Human-in-the-loop](https://docs.copilotkit.ai/reference/angular/functions/registerHumanInTheLoop) |
| Angular generative UI includes component tools, A2UI, open-ended UI and MCP Apps. A2UI uses an application-defined catalog. | Start with component tools. A bounded A2UI catalog is a later enhancement. Exclude open-ended scripts/HTML and arbitrary MCP Apps from the first release. | [Generative UI](https://docs.copilotkit.ai/angular/ag2/generative-ui), [A2UI catalogs](https://docs.copilotkit.ai/angular/ag2/guides/a2ui) |
| Angular integration documents lifecycle cleanup, zoneless support and same-origin runtime URLs. | Use standalone routes, signals, explicit cancellation and a same-origin Go proxy. An SPA does not need SSR. | [Production/lifecycle](https://docs.copilotkit.ai/reference/angular/production-lifecycle) |
| CopilotKit documents telemetry opt-out with `COPILOTKIT_TELEMETRY_DISABLED=true`. | Disable telemetry explicitly, omit Inspector from shipped builds, and verify outbound traffic. Configuration alone is not proof of zero telemetry. | [Telemetry](https://docs.copilotkit.ai/angular/ag2/telemetry) |

## WebDecoy design system: inspected source

Inspected the WebDecoy application repository on the Mac mini at commit `a0d05922481769edfbdf82ba0bca0657cdc3224d`. The relevant paths were clean when inspected. This is the application system, not the Astro marketing website or the README banner.

- `frontend/package.json`: Angular/Material/CDK 22.1.x, RxJS 7.8.x, D3, Playwright and Vitest.
- `frontend/src/styles/_colors.scss`: cyan primary `#00bcd4`, violet secondary `#9c27b0`, page `#121212`, card `#1e1e1e`, elevated `#252525`, primary text `#e0e0e0`, secondary text `#b0b0b0`, border `#424242`.
- `_theme.scss`: dark Material 3, cyan primary, violet tertiary, density zero.
- `_fonts.scss` and `_typography.scss`: locally served IBM Plex Sans Variable; 400/500/600 text weights.
- `_spacing.scss`: rem-based spacing, 16rem sidebar, 4rem header, shared 48rem mobile breakpoint, 0.15/0.25/0.4 second transitions.
- `frontend/src/app/layouts/app-layout.component.*`: Material sidenav, grouped navigation, mobile overlay, skip link and pink duck logo.
- `frontend/src/app/services/confirm.service.ts`, shared confirmation dialog, viewport service, and `design-system.invariants.spec.ts`: reusable interaction patterns and guards against parallel hand-built control systems.

Reuse the tokens and patterns through a scoped, provenance-tracked extraction after checking redistribution rights. Do not copy Auth0 integration, billing, tenant services, WebDecoy production endpoints or proprietary product logic. Do not assume a published `@webdecoy/ui` package exists; none was established by this review.

## Options considered

| Option | Decision |
| --- | --- |
| Angular + Material + optional TypeScript Copilot Runtime | Recommended. Native Angular, controllable branding, existing ecosystem, AI remains optional. Adds a sidecar only when enabled. |
| Angular + CopilotKit Go Runtime | Not selected: current docs introduce an Intelligence dependency. Revisit only with explicit product/licensing justification. |
| Angular + direct self-managed AG-UI | Technically relevant, but current documentation's Enterprise restriction needs resolution before adopting for public open source. |
| Angular + custom chat/AG-UI implementation | Fallback if CopilotKit licensing, CSP, offline packaging or peer tests fail. Preserve the same typed component catalog and Go APIs. |
| Angular shell with React CopilotKit island | Rejected: redundant framework, theming and lifecycle complexity; first-party Angular exists. |
| Arbitrary generated pages/scripts | Excluded: unnecessary execution surface, weak design consistency and no reliable evidence authority. |

## Spike questions that documentation cannot settle

1. Can the exact Angular package/runtime pair ship and run locally under compatible open-source terms, without Intelligence, public API key, license service or account?
2. Do headless rendering, registered Material components, interrupt recovery and cancellation work together under BotRange's restrictive CSP?
3. Can the runtime adapter reject unapproved frontend tools and restrict model egress to the configured provider? What outbound requests occur with telemetry disabled?
4. Can optional chat persistence store only redacted context and obey deletion/retention without duplicating encrypted evidence?
5. Can all assets, fonts and icons load offline in the packaged binary, with the AI layer absent?

A failing spike must not block the ordinary Angular UI or silently change the open-source product into a paid service dependency.
