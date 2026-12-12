# BotRange implementation status

Last updated: 2026-12-11

Branch: `build/botrange-harness`

The user explicitly resumed the persistent entire-PRD implementation goal after the earlier hardware-key failure. The native goal service still reports the stale `blocked` state and exposes no resume transition; an attempted replacement was rejected because the unfinished goal still exists. This ledger therefore records the resumed objective and completion criteria without falsely claiming that tool state changed. It records completed behavior, validation evidence, failures, deviations, and remaining work. It does not treat a stub, an adapter contract, or an unavailable integration as complete.

## Authority and scope decisions

- `docs/product/PRD.md` is authoritative where it conflicts with `docs/product/SPEC.md`.
- The core is Go and the repository license target is Apache-2.0.
- The v0.1 scenario scope is OAT-008, OAT-011, and OAT-018. OAT-007 and OAT-014 in the older SPEC roadmap do not replace the PRD alpha scope.
- The alpha scope remains R0 through R2 with script controllers and three attack scenarios. This development branch has advanced into v0.5 engineering without changing the alpha acceptance criteria or claiming public-beta readiness.
- All executed traffic validation used the purpose-built local reference fixture. External ownership verification is implemented but no external target was exercised.
- WebDecoy remains P1 under the PRD priority text. No Hermes or other mini-project was changed.
- The validated local stack uses Caddy 2.11.9 with Coraza-Caddy 2.6.2, Coraza 3.8.1, and CRS 4.25.0 in front of a loopback-only TypeScript Hono 5 application with in-memory SQLite 3.54.1 through sql.js. The current fixture build is `reference.v11`.
- BotD runs the real pinned browser module with monitoring disabled. It supplies classification, not a mitigation action. BotRange reports its mitigation component as unavailable.
- The explicitly authorized investigative-workflow milestone is part of the active entire-PRD goal. Its completion requires the CLI-first profile, action, observation, hypothesis, follow-up, policy, reproduction, evidence-linked artifact, matched evaluation, containment, crash and reset behaviors in the implementation brief. It is not complete merely because provider transport works.

## Requirement mapping

Status meanings: `implemented` has working code plus focused or end-to-end evidence, `partial` has aligned implementation but missing required breadth or validation, `deferred` belongs to a later PRD milestone, and `outstanding gate` requires a real human or independent action.

| Requirement | Status | Implementation and validation evidence | Remaining work |
| --- | --- | --- | --- |
| FR-01 distribution and first run | partial | Go CLI, pinned multi-stage Dockerfile, Makefile, and local quickstart work. A complete standard run finished in 1 minute 36 seconds after build on this host. A detached clean worktree at `6023a55` completed build, image, init, default observe run, strict artifact validation, signature verification and reconstruction in 1 minute 36 seconds. Hosted Ubuntu local-reference runs independently build the source image and execute the default local plan. GoReleaser creates four nonpublishing binary snapshots. A separate local-only BuildKit target creates and verifies a temporary `linux/amd64` plus `linux/arm64` OCI layout with per-platform SPDX and SLSA v1 attestations, then deletes it without upload or registry push. | Approved release artifacts and five unassisted design-partner runs remain outstanding. A hosted fixture run is second-host engineering evidence, not an unassisted design-partner run. No package, image or release has been published. |
| FR-02 local reference target | implemented | Restricted OCI reference target implements login, signup, checkout, search, catalog, API, a bounded synthetic challenge, reset, state digest, pinned BotD 2.0.0, TypeScript Hono 5, SQLite through sql.js, and Caddy with real Coraza CRS. Start, stop, restart, synthetic state transitions, rejection of non-synthetic accounts, challenge replay, health, and WAF blocking were exercised. | Add representative fixture content only in response to real design-partner feedback. |
| FR-03 ownership verification | implemented | DNS TXT and well-known JSON proofs bind a bounded nonce, exact scheme, host, port, subdomain authorization, posture, and expiry of at most 30 days. Unknown fields and trailing JSON fail closed under the published `ownership-proof.v1` schema. Scope is checked before proof fetch and again before every run. A resolver-backed integration test uses an actual loopback DNS server to answer address and TXT queries without contacting the represented target. | Exercise only against a separately authorized staging fixture in a future session. External target validation remains deliberately unexercised here. |
| FR-04 fail-closed egress | partial | Exact scheme, host, port, repeated DNS answer, reserved range, NAT64, redirect, and gateway policy exist. Workers use an internal network and a dual-homed gateway. The local conformance command proves TCP, UDP, and TLS 1.3 QUIC fixture reachability on the target network and denial on the worker network. A separate scoped tcpdump container captures the QUIC control packets. Ambiguous request framing fails before upstream handling. HTTPS now fails closed when inspection credentials are absent. Normal OCI runs create a per-run, target-scoped ephemeral CA and stable pinned server key, mount both private keys only into the gateway, and revalidate each decrypted request before a new gateway-owned target connection. | Independent human packet-capture and containment review remains outstanding. The trusted gateway changes target-observed transport, so worker transport fingerprints remain explicitly unavailable. |
| FR-05 caps | implemented | Aggregate and per-cell request, byte, mutation, concurrency, rate, and timeout ceilings are charged before forwarding. HTTP and decrypted HTTPS requests, including multiplexed HTTP/2 streams, are reserved independently. Redirect authorities are revalidated, 429 and 5xx health thresholds stop later traffic, and over-cap mutations never reach the target. Go and browser workers have 1 MiB decoded response safety caps. A real headed Chromium container stopped reading the local 2 MiB decoded gzip fixture after crossing the cap. | Independent resource-limit review remains outstanding. |
| FR-06 scenario schema | implemented | Strict versioned YAML catalog, published JSON Schema, OAT validation, action allowlist, secret-like literal rejection, setup, cleanup, reset, budgets, and pass declarations are tested. `botrange scenario validate` applies schema and semantic checks to a bounded local file without traffic and reports its exact digest. The executable contributor example and authoring guide pass that command. The machine-readable compatibility matrix covers every published schema contract. | New catalog actions still require reviewed worker code and purpose-built fixture coverage; validation alone does not make a scenario runnable. |
| FR-07 deterministic planner | implemented | Stable plan IDs, cell IDs, seeds, sorted dimensions, no-traffic planning, and manifest reconstruction are tested. The final 17-cell manifest reconstructed with identical plan ID, cells, seeds, and scenario hashes. | Add versioned golden manifests at release time. |
| FR-08 isolated workers | implemented, independently unaudited | Docker and rootless Podman launch one read-only, capability-dropped, no-new-privileges, PID, CPU, and memory-bounded container per cell on an internal network. Each worker receives only a temporary HMAC-derived cell evidence key. The live conformance command proves PID denial and bounded 64 MiB allocation termination. `init` selects `docker` or `podman`, records the selection, adds Podman's documented `keep-id` mapping only to host-UID bind-mount containers, and refuses a reference runtime created under a different OCI command. Rootless Podman workers use inspected isolated-network IP literals for gateway, detector-adapter, traffic-adapter, and model-controller connections, removing runtime DNS alias delays without widening network membership or budgets. Docker arguments remain unchanged. | Hosted Ubuntu 24.04 with rootless Podman 4.9.3 is the validated Podman execution environment. Podman machine networking on macOS and SELinux-enabled Linux remain unvalidated compatibility breadth. Independent containment review remains outstanding. |
| FR-09 ground-truth labels | partial | Cell identity reaches only the gateway through proxy authentication or the browser-only internal routing header. The gateway strips proxy authorization and cell identity from plaintext and decrypted HTTPS, and strips every internal `X-BotRange-*` request header for blind cells. Declared mode retains only its explicit target-visible marker. Local raw HTTP and real TLS target tests reject target-visible blind labels. | Add independent packet-capture review for R0 through R2. |
| FR-10 detector adapters | partial | Real reference-response, BotD, Caddy Coraza CRS, generic response, source-backed WebDecoy detections-log and versioned generic-log adapters implement explicit declarations and unavailable semantics. WebDecoy and generic log polling is bounded, correlated without target-visible cell labels, routed through an exact scoped endpoint, and charged to cell and aggregate budgets. Run `20261210T141811Z-363d8a043920` observed and blocked the OAT-018 attack through Caddy without inventing a rule ID. Local WebDecoy-contract run `20261211T005735Z-26e9f7351fc5` observed 16/16 cells without contacting production. | Live WebDecoy credential compatibility and production delay behavior remain unexercised. A third party has not adopted the generic-log contract. Publish broader independent conformance fixtures only after approval. |
| FR-11 provenance capture | partial | HTTP and browser observations, redacted HAR 1.2 files, detector signals, screenshots, and verdicts record observer, implementation, time, connection alteration, and transport limits. HTTPS response provenance states that worker TLS terminated at the egress boundary, the target connection originated there, and the worker transport fingerprint is unavailable. Caddy supplies target-observed HTTP protocol evidence with subject `egress-boundary`. R1 additionally records its egress transport-driver subject, pinned implementation and browser-like profile; a raw target fixture captures the actual final-connection ClientHello and HTTP/2 behavior. R3 records the installed Chromium version and browser runtime state per request. | HTTP/3, JA4 and worker fingerprints remain unavailable. Add them only when real target-side instrumentation exists. Independent transport evidence review is outstanding. |
| FR-12 scoring | implemented | Component-specific classification and mitigation denominators, independently observed business effect, requests, latency, coverage, minimum samples, baseline FPR, Wilson intervals, and unavailable semantics are implemented and documented. Each scenario declares target outcome assertions. Final verdicts carry per-assertion attempts, completed, partially completed, prevented and unobserved counts with worker-plane provenance separate from detector provenance. R3 and interactive model strata carry deterministic run-set and trial identity, require five distinct trials, expose exact trial outcomes and remain unavailable with only four measurable trials. Script samples cannot inflate model denominators. | Independent statistical review is outstanding. Outcome assertions need target-owner review when a supplied business route uses status semantics different from the catalog fixture. The bundled interactive controller is deterministic conformance software, not model-quality evidence. |
| FR-13 JSON and offline HTML | implemented | Strict JSON report and single-file offline HTML lead with the worst finding, component metrics and full coverage. Every manifest cell is rendered with all dimensions, run set, trial, plan state, outcome state and reason, component outcomes, traffic counts and reset status. Attack rates are also split by the complete scenario, route, runtime, controller, identity, condition, posture and label tuple with counts, intervals, trial distributions and missing coverage. Manifest, report, finding, observation, transport, runtime, body, and detector signal schemas reject unknown fields. | Human usability review remains outstanding. |
| FR-14 replay | implemented | `botrange replay` authenticates private evidence or verifies shareable evidence, checks the stored evidence hash, actual source finding membership, scenario hash, target, detector, posture and worker digest, then executes exactly one isolated cell. Encrypted local replay `20261210T150436Z-f84f88eb919b` and signed replay `20261210T150914Z-3af2aada9766` each observed one clean cell. | External replay remains unexercised by policy. |
| FR-15 signed manifests | implemented | Ed25519 key generation, compact full-payload JWS signing of exact final manifest bytes, verification, key IDs and restrictive private-key permissions are implemented. A live verifier caught and led to correction of an early pre-final replay signature. Run `20261210T155634Z-e19e9a9ce32b` verifies with its final JWS. | Release key custody and public provenance remain gated. |
| FR-16 OWASP evidence view | implemented | The separately versioned `owasp-mapping-registry.v1` covers OAT-001 through OAT-021 with ASVS 5.0.0, API Security Top 10 2023, related references, immutable official source pins, deterministic plan provenance, strict schemas, and explicit tested, untested, and not-applicable states. Scenario-local ASVS/API mappings are rejected. JSON and offline HTML carry the registry version, digest, non-compliance limitation, and `pending` review state. | Independent review of the mapping judgments remains an outstanding human gate. A successor registry is required before that state can change. |
| FR-17 Web Bot Auth | partial | `agent-check keygen`, signing and verification use Ed25519, RFC 9421 fields, JWK thumbprints, bounded validity and verified, invalid or unresolved outcomes. The current IETF draft vector passes. `agent-check resolve` implements the pinned draft's direct HTTPS JWKS resolution with URL-key attribution, query-free identifier normalization, public-address validation before fetch and at dial time, no proxy or redirects, port 443 only, media-type checks, a 1 MiB cap and a strict artifact. The local reference target verifies fresh per-request signatures from public material while the private key is mounted only into signed workers. Scoring-version `0.1.0-alpha.2` run `20261210T172420Z-d874b413cd2c` exercised fresh signing in headed Chromium through exact-target CDP interception and produced target-observed verified identity for both benign and hostile cells while preserving separate policy outcomes. | No real external directory or target was contacted under this session's local-only constraint. Identity is never treated as authorization or benignness. Independent protocol review remains outstanding. |
| FR-18 GitHub Action regression gate | implemented | Offline `assess` mode evaluates saved evidence with configurable severity and coverage gates. Hosted run [49014792911](https://github.com/WebDecoy/botrange/actions/runs/49014792911) verified passing and failing cases, upload before failure, and the report outputs. In Docker modes, root `action.yml` builds the exact checkout or requires a digest-pinned image, extracts its binary for the runner owner, and supports `compare`, purpose-built local `run`, and `run-and-compare` modes. It reads restrictive runner-owned artifacts without widening their permissions, exposes bounded artifact paths, preserves a failed comparison's summary and exit status, and always attempts scoped reference cleanup. Wilson intervals and practical thresholds govern rate failures; unavailable metrics cannot fail. Identical and synthetic-regression comparisons plus a complete local action-style run passed. Hosted local-fixture run `48692962532` passed the composite action, known-regression failure preservation, redacted artifact upload and cleanup checks. | Marketplace publication remains prohibited. External staging and third-party detector workflows remain deliberately unexercised. Independent statistical review remains pending. |
| FR-19 MCP action server | implemented, independently unaudited | Official Go MCP SDK v1.9.1 serves bounded prerecorded, isolated offline-image and controlled host-provider modes. `interactive_host` supports OpenAI and LM Studio OpenAI-compatible Responses providers through a host-only broker, so ordinary users do not need a controller image. OpenAI uses one compiled HTTPS endpoint and environment or macOS Keychain credentials. LM Studio accepts only an exact IPv4 loopback Responses endpoint, disables proxies and redirects, restricts dialing to that one address and permits `credentials.source: none` when local authentication is disabled. YAML plus `run` and `plan` CLI flags select provider, model, allowed endpoint, credential reference and typed limits. Credential values remain in the host process and never enter worker or gateway inputs, manifests, settings, evidence or container configuration. A bundled `docker exec -i` bridge carries newline-delimited bounded actions over process pipes to an MCP server bound only to worker loopback. Provider sessions and transcripts record the exact provider-specific adapter, endpoint, broker and credential-source kind without prompts, arguments, raw response IDs or credential metadata. | No paid or live provider request was made. Official-wire fixture coverage, negative endpoint and redirect tests, strict schemas, full `make ci`, and deterministic Docker end-to-end execution validate both provider provenance paths and the control boundary. Actual LM Studio and Qwen compatibility, provider behavior, model quality, adversarial behavior and usability require the authorized parent-machine run and independent review. Offline third-party images remain separately unaudited. |
| FR-20 legitimate baseline | partial | Versioned automated cells cover headed desktop, mobile emulation, privacy headers, an accessibility keyboard fixture, benign declared automation, and an independently scored validly signed agent. Every automated stratum plans three independently seeded OCI sessions. Browser evidence records actual CDP device metrics, touch and Android platform overrides, DNT and Sec-GPC configuration, or a bounded Tab sequence ending on an interactive element. `report.v1` keeps agent recognition and policy actions separate from legitimate-browser false positives and emits three-sample stratum intervals. Local run `20261211T002149Z-769605a96137` observed all 15 automated baseline cells with clean state. `human-corpus.v1` validates pseudonymous, consent-review-attested metadata into a statistically separate report. | No consented-human corpus is bundled or claimed. Actual consent review, independent accessibility review, third-party agent coverage and corpus review remain outstanding. Automated fixtures are not a production-human false-positive estimate. |
| FR-21 adapter SDKs | partial | The detector Protocol Buffers contract and gRPC SDKs for Go, Python and TypeScript preserve observed, not-applicable and unavailable semantics. Language loopback tests pass, and the Go conformance runner passed a live Python adapter for all three states. `grpc-oci` requires an immutable image pin, preflights the live declaration without target or Internet connectivity, and runs a restricted sidecar on the internal worker network. Local run `20261210T165325Z-1fd0cc90279b` observed 6/6 cells through that path, and replay `20261210T165358Z-73a30aa23524` observed its exact source cell. A separate Protocol Buffers gRPC traffic-adapter contract now drives the adapter-only OAT-009 scenario with memory-only tokens. Local run `20261210T181016Z-8cd174506e55` and replay `20261210T181049Z-d5d8bc43e22e` exercised the restricted pinned fixture sidecar. | Obtain three third-party detector adapters and complete the independent conformance gate. Obtain and independently review a real human-operated traffic adapter. The bundled local fixtures satisfy none of those gates. |
| FR-22 Parquet | implemented | `botrange export parquet` uses Apache Arrow Go v18.9.0 to emit the versioned `botrange.trace.parquet.v1` research table. Every planned cell receives one row, including missing and explicit failure states. Fields are limited to plan dimensions, verdict semantics, aggregate counts and provenance names. Live export of run `20261210T195720Z-8ab57b7004d7` produced nine readable rows. | Independent research-schema usability review remains outstanding. The export intentionally excludes raw request and response content, URLs, headers, screenshots and decrypted private evidence. |
| FR-23 leaderboard | implemented | `botrange leaderboard prepare` emits a strict aggregate-only `leaderboard-submission.v1` bound to the exact report, signed manifest and all manifest-declared evidence hashes. `leaderboard verify` rechecks every source artifact and emits `leaderboard-verification.v1`. Both schemas force counsel, publication-policy and independent-reproduction gates to `pending`, and force `publication_ready` to `false`. A live local submission verified 31 evidence hashes without exposing findings, routes, URLs or reproduction steps. | Public leaderboard operation, factual-correction process, counsel approval and outside reproduction remain outstanding human and operational gates. No artifact was uploaded or published. |
| FR-24 discovery | implemented | `botrange discover` performs the external ownership recheck, runs a headed Chromium crawler through the same isolated worker network and fail-closed gateway, follows bounded same-origin GET links, records DOM-state digests, confidence-tagged hints and selector coverage, and is explicitly non-scoring. State identity combines URL, DOM structure and interactable structure. Exact click selectors require confirmed standard or aggressive posture, one structurally interactable element, and same-origin link or form destinations. Chromium XHR and fetch interception records actual REST methods and privacy-bounded GraphQL operation metadata without persisting header values, query values, documents, or variables. Observe permits queries but blocks mutations, subscriptions, introspection, unknown persisted operations, mixed unsafe batches, and other non-idempotent background requests. Separate GraphQL write and introspection flags require confirmed higher posture. Local artifacts `20261210T174551Z`, `20261210T174553Z`, and `20261210T174555Z` exercised a sent query, fail-closed mutation and introspection, and the explicitly confirmed higher-posture path. Sanitized Recorder replay can establish an ephemeral authenticated session in that same browser. Observe artifact `20261210T182247Z` sent the authenticated read and retained the non-idempotent request as explicitly blocked. Confirmed standard artifact `20261210T182306Z` continued both authenticated requests and bound the write selector. `plan` and `run --discovery-map` validate the exact target origin, recompute selector matches, pin the artifact hash in the plan, materialize bounded named route templates into cells, and retain unbound selectors as `unavailable`. Run `20261210T195720Z-8ab57b7004d7` exercised the supplied `{product_id}` route through four concrete local product paths. Artifact `20261210T184653Z` exercised headed discovery through the approved IP-pinned upstream proxy path and recorded its transport limitation. | Click, authenticated-write, higher-posture GraphQL and upstream-proxy authorization have not received independent safety review. A continued request is not claimed to have reached the application. Real ZAP and Burp user-interface compatibility remains unexercised. |
| FR-25 graduated posture | implemented | Observe is the default. Scenario minimum posture, explicit skipped states, compiled ceilings, and confirmation for standard and aggressive are enforced. Local terminals accept only the exact posture name at an interactive prompt; noninteractive and CI use exact `--confirm-escalate`. Run, replay, authenticated replay, and active discovery share the same fail-closed path. Local interactive run `20261210T195059Z-111acfbdef02` observed all six cells after separate posture and MFA prompts. | Verified-external posture integration remains deliberately unexercised under the local-target-only constraint. |
| FR-26 finding evidence | implemented | Each cell writes a redacted shareable finding, per-cell AES-256-GCM private bundle, HAR, and optional screenshot captured after DOM selector masking. HTTP bodies require global and scenario opt-in, are limited, and support form and recursive JSON redaction. Malformed, unsupported, truncated, and browser bodies fail closed. Run `20261210T142209Z-4294e5d5dc87` captured synthetic credential bodies without durable raw-password leakage. Finding replay is implemented under FR-14. | Human evidence-usability review remains outstanding. |
| FR-27 release diff | implemented | Stable fingerprints include scenario version, normalized route selector, OAT, runtime, controller and identity. Exact baseline pins and full comparability checks produce new, fixed and unchanged only for compatible runs. The default exact comparison can declare one controlled `target-build` or `detector-policy` axis with exact from and to values while every other safeguard remains enforced. Derived cell IDs, run-set IDs and seeds may differ only for a declared axis; cell dimensions may not. JSON and offline HTML carry the declaration and diff. The CI gate separately exposes pass, fail and inconclusive outcomes, unavailable metric reasons and an optional new-finding severity threshold. Hosted local-fixture run `48692962532` exercised the preserved known-regression nonzero path and summary. | Controlled comparisons do not establish causality. Independent statistical review remains pending. No external staging comparison was run. |
| FR-28 authenticated flows | implemented | Strict Chrome Recorder input rejects literal credential and MFA values, sensitive query keys, cross-origin navigation and unsupported actions. Named environment variables or macOS Keychain generic-password items resolve only for the applicable worker. A local terminal handshake pauses at the exact `botrangeMFA` step, accepts a bounded no-echo one-time value through standard input, resumes the same browser, zeroes mutable in-process buffers and persists no code or cookie. CI records an explicit skip. Plans pin the recording digest and provider kinds while normalizing host paths, and `authenticated-session` scenarios replay in the same R2 browser before attack steps. Keychain-backed run `20261210T194333Z-1eff094dc894` observed all six cells with equal clean target digests and no durable secret or keychain metadata. | Authenticated discovery remains noninteractive. Non-Keychain pluggable secret providers are not implemented. Human usability and independent credential-handling review remain outstanding. Perfect erasure of operating-system and Docker process-memory copies is not claimed. |
| FR-29 SARIF and ZAP | implemented | `botrange export sarif` emits SARIF 2.1.0 and `export zap` emits ZAP alert JSON with stable fingerprints, severity, selector, evidence hashes, remediation and OWASP links. Live one-finding outputs passed strict local schemas. No request URL or CWE is fabricated. | Validate imports against current hosted code-scanning and ZAP user interfaces before release. |
| FR-30 detector contract | implemented | Versioned declarations and verdicts include capability, evidence plane, applicable runtime and OAT, classification, identity, action, state, score, threshold, signal, latency, applicability, and provenance. | Publish SDK conformance in v0.5. |
| FR-31 health and kill | implemented | Gateway 429, 5xx, and latency guards fail closed. A live integration test proves a first 429 kills the run and a second request receives a 403 health-kill denial. SIGINT cleanup removed workers, gateway, and worker network. `cleanup-conformance.v1` now uses a real attached Docker endpoint to force the first network removal to fail, proves the ordinary cleanup routine removes the later network, and completes scoped fallback cleanup. | Independent stress and containment review remain outstanding. |
| FR-32 containment conformance | implemented, independently unaudited | Tests cover exact scope, repeated DNS rebinding answers, NAT64 and special ranges, UDP, QUIC, and Unix denial, redirects, conflicting lengths, invalid transfer coding, folded framing, browser and HTTP decompression limits, fail-closed opaque CONNECT, decrypted HTTPS request accounting, HTTP/2 concurrency, aggregate caps, health kill, direct-network denial, PID exhaustion, and memory enforcement. The live containment command passes TCP, UDP, and TLS 1.3 QUIC controls, separate UDP packet capture, worker TCP, UDP, and QUIC denial, PID and memory enforcement, and real headed-browser decompression denial under Docker and rootless Podman. | Independent human containment review remains outstanding. Podman machine and SELinux host variants remain unvalidated compatibility breadth. |
| FR-33 statistical validity | implemented | Minimum 3 samples, Wilson 95 percent intervals, explicit strata, separate baseline, component-specific denominators, and unavailable semantics are versioned. | Human statistical review remains outstanding and may change the scoring version. |
| FR-34 provenance contract | implemented | Every verdict and evidence summary records observer and connection alteration. Transport evidence is explicitly unavailable when absent. | Add target-side transport evidence as a separate capability, not an inferred claim. |
| FR-35 privacy and retention | partial | Header, query, form, and recursive JSON redaction occurs before durable writes. Target-bound rules can add headers, query keys, body fields, and selectors only for an exact configured origin. Unsupported content types are omitted. Screenshots are masked before capture, private evidence uses per-cell authenticated encryption keys, and strict run-ID directories can be pruned. Shareable, HAR, and decrypted-private scans found no synthetic raw passwords in the opt-in capture run. Injected filesystem failure returns an error and removes partial evidence files. | Organizational backup deletion remains outside this local harness and must not be claimed. Human evidence review remains outstanding. |
| FR-36 failure taxonomy | implemented | Observed, unavailable, not applicable, skipped, adapter error, target error, invalid run, and missing remain distinct. Seven verdict goldens and one all-failure report golden validate the published schemas. None is converted to a detector miss or pass. `compatibility.v1` enumerates 29 schema profiles, two gRPC protocols, and the scoring method, and rejects unsupported versions. | Update the matrix and fixtures whenever a schema, protocol, or scoring version changes. |
| FR-37 environment manifest | implemented | Manifest records host OS and architecture, Go, locale, timezone, start and finish, OCI command and version, image digest, worker OS, Chromium version, concurrency, gateway IPs on worker and target networks, the runtime-inspected local target IP and its source when applicable, corpus and scenario hashes, target build and state, structured Caddy, Hono, Node.js, SQLite, Coraza, CRS, and BotD topology, detector evidence planes and applicability, config digest, evidence hashes, and the privacy-bounded run-event stream hash. Run `20261210T203148Z-5e95f138fd5d` passed the strict manifest schema with the earlier fields; the final hosted local-reference checkpoint validates the added target-address provenance. | Maintain structured compatibility when topology or detector declarations change. |
| FR-38 setup, cleanup, reset | implemented | Setup and cleanup traverse the gateway. Targets declare either a fail-closed `read_only` lifecycle with a zero mutation budget or owner-configured `managed` reset and state-assertion hooks. Managed state capability is preflighted before runtime construction, state is captured after reset setup, and the opaque digest is compared after cleanup. Missing hooks are unavailable before scenario traffic; a missing or changed final digest invalidates the run. Local OCI coverage executed R0 and R2 reads against an ordinary owned fixture with no reference lifecycle or BotD endpoints and proved a missing managed hook caused no browser, scenario, or reset traffic. Existing interruption, injected cleanup, and attached-endpoint cleanup tests still pass. | Add more cross-cell contamination fixtures as new stateful scenarios are introduced. No external target was exercised. Independent cleanup review remains outstanding. |

## Independent audit disposition

The source audit at `docs/audits/2026-12-10-prd-audit.md` reviewed checkpoint `03d2c74`. A source counterexample is treated as an engineering defect until the implementation and regression evidence below address it. Local fixtures are engineering validation, not independent reproduction or release certification.

| Finding | Disposition | Exact implementation change | Validation evidence | Remaining limits | Checkpoint |
| --- | --- | --- | --- | --- | --- |
| A01 HTTPS enforcement and blind labels | implemented, independently unaudited | Removed opaque CONNECT forwarding. CONNECT fails closed with `https-inspection-unavailable` unless a trusted boundary is loaded. OCI execution creates a short-lived per-run CA and stable server key in a `0700` temporary directory, mounts CA and server private keys only into the gateway, shares only the CA certificate and SPKI pin with workers, and issues an exact certificate after scope validation. Decrypted HTTP/1.1 and HTTP/2 requests re-enter request, mutation, concurrency, byte, scope, redirect and health enforcement. Blind internal headers are stripped. Approved proxy chaining occurs only after enforcement and target IP pinning. | `go test ./...` passed. Focused real TLS fixtures cover observe GET and forbidden POST, multiple requests on one connection, blind-label absence, browser-style identity binding, HTTP/2 protocol and concurrent streams, 429 and 500 health kills, redirect escape, approved proxy chaining, worker CA trust, dynamic subdomain certificate issuance and fail-closed missing credentials. Actual CLI and image builds passed. Local OCI run `20261210T222725Z-5e95f138fd5d` completed 7/7 observed, strict manifest, report, seven finding and seven encrypted-envelope schemas passed, its JWS verified, 25 evidence hashes verified, reconstruction passed, and scoped containers and networks were absent after cleanup. | TLS termination changes transport. The response and manifest state that worker TLS terminates at the gateway, the target connection originates there, and worker transport fingerprints are unavailable. The local reference OCI run still uses its internal HTTP origin, so trusted HTTPS container mounting is covered by source, argument and host TLS tests rather than a local HTTPS reference-stack run. Independent packet-capture review remains pending. | `dc7047e` |
| A02 independent business outcomes | implemented, independently unaudited | Removed detector-action inference. `scenario.v1` now declares bounded target outcome assertions tied to scenario-step actions and disjoint HTTP status sets. The target runner records each observation's scenario action, evaluates every assertion independently, and writes per-assertion attempt, completed, partially completed, prevented and unobserved counts with worker-plane provenance. Any missing assertion, unknown status, transport error or mixed prevented and unknown evidence stays `unobserved`. | Unit coverage proves successful mutation plus a later block remains completed, unresolved challenge remains unobserved, absent assertions remain unobserved, and incomplete prevented evidence remains unobserved. An end-to-end worker fixture returns HTTP 201 while detector action is `block`; the final business effect is completed with separate provenance. Local OCI run `20261210T224204Z-42677d560c8e` completed 7/7 observed. Its OAT-008 cell recorded detector action `throttle` separately from business effect `completed`, with one completed and seven prevented synthetic login attempts. Strict manifest, report, seven finding and seven encrypted-envelope schemas passed and the final JWS verified. | Status-based assertions must be reviewed for each owned target route. They do not inspect private response bodies or infer completion from detector action. Independent measurement review remains pending. | `45845b5` |
| A03 complete dimensional reports | implemented, independently unaudited | `report.v1` now emits every manifest cell in order with its full dimensions, plan state, outcome state and reason, detector component outcomes, independently observed business outcome, traffic counts, reset status and provenance when present. Attack metrics are separately keyed by OAT, scenario version, route selector, runtime, controller, identity, complete condition, posture and label mode. The offline HTML renders OAT component metrics, full attack strata and the complete planned-cell matrix before secondary evidence views. | Regression coverage mixes observed R0, unavailable R1 and observed plus missing R2 cells; proves no dimension pooling, preserves the R1 reason, reconciles all stratum cells to report coverage, and verifies 2/3 classification with a Wilson interval. The strict all-failure golden preserves unavailable, not applicable, skipped, adapter error, target error, invalid run and missing rows. Local OCI run `20261210T225353Z-e467dd66712f` completed 9/9 observed; its manifest and report passed strict schemas, all nine manifest cell IDs matched the report and HTML matrices, three attack identity strata reconciled to the attack-cell total, nine shareable findings and nine encrypted envelopes passed schemas, and the final manifest JWS verified. | A single local run has one sample per complete attack stratum, so those rates correctly remain unavailable below the minimum of three. The constructed three-sample regression validates interval rendering but is not a detector benchmark. Independent statistical and report-usability review remain pending. | `c7c9bd3` |
| A04 external target coupling | implemented, independently unaudited | Added an explicit target lifecycle contract to config and signed manifests. `read_only` accepts only known nonmutating actions, forces zero mutations and records reset as `not_applicable`. `managed` requires bounded owner-supplied reset and state-assertion methods, paths, expected statuses and digest header. The state hook is preflighted through the gateway before runtime construction; reset and final digest comparison preserve dirty-run invalidation. BotD module loading is now limited to `botd-response`. A generic adapter no longer requires reference browser instrumentation. The investigation CLI also accepts generic local targets without reference health endpoints when the operator supplies the exact pinned revision; read-only mode performs no preflight traffic, while managed mode uses only the configured scoped state assertion. | Unit tests cover lifecycle schema and semantic rejection, planner availability, read-only generic execution, custom managed hooks, dirty-state invalidation, missing hooks before scenario traffic, generic pinned local provenance and managed-state preflight. Regression tests prove an explicitly pinned generic target never invokes the reference observer. A gated real Docker test ran R0 and headed Chromium R2 against a purpose-built owned fixture exposing only `/` and `/catalog`; both were observed and allowed with zero mutations and no reference lifecycle or BotD requests. The same test proved a missing managed state hook yielded unavailable after only the configured hook request. Managed local reference run `20261210T231834Z-49528b80df2c` completed 9/9 observed; strict manifest, report, nine finding and nine encrypted-envelope schemas passed and its JWS verified. | External ownership verification remains implemented but deliberately unexercised. Owner-supplied lifecycle semantics require target-owner review. HTTPS changes target-visible transport as documented under A01. Independent external-target and cleanup review remain pending. | `ef5b8f4`; investigative preflight `87cc3dc`; no-reference-probe fix `1075db8` |
| A05 runtime claims | implemented, independently unaudited | R1 now uses pinned `tls-client` v1.18.1 with its `fhttp` v0.7.3 dependency and the named `chrome-150-non-psk` target-connection profile at the egress boundary. A raw local TLS fixture captures the actual final-connection ClientHello, negotiated HTTP/2, SETTINGS and pseudo-header order. Provenance names the egress transport driver as the subject and keeps the worker fingerprint unavailable. R3 now runs headed Chromium with a bounded hardened profile, dynamically records the installed version and browser state, and executes five independently seeded trials per run set. Managed lifecycle control uses a separately labeled HTTP control path, setup reset precedes browser navigation, and lifecycle plus experiment requests share one request pacer. | Focused raw TLS/HTTP2 tests, full race tests, vet, image build, and the gated R0/R2/R3 OCI test passed. Local managed run `20261211T000321Z-bceb58e9f5bf` completed 10/10 observed with five clean R3 trials, five clean baselines, 60 R3 runtime observations, a five-trial metric, strict manifest/report/ten-finding validation, 39 verified evidence hashes, valid JWS and exact ten-cell reconstruction. | The R1 profile is browser-like, not an exact Chrome claim. HTTP/3 and JA4 remain unavailable. R3 is a bounded automation profile, not a stealth guarantee. The downloaded `fhttp` v0.7.3 module lacks a license file, so exact-version distribution remains blocked pending source-backed resolution. Independent transport and runtime review remain pending. | `899017e` |
| A06 model trials | implemented, independently unaudited | Split model control into honest `prerecorded`, `interactive_oci` and `interactive_host` modes. The offline-image path retains its dedicated internal controller network. The host path implements real OpenAI and LM Studio Responses adapters behind one controlled broker with typed per-cell turn, cumulative token and timeout ceilings plus context cancellation. OpenAI credentials resolve only from a named environment variable or macOS Keychain item. LM Studio may be credential-free or use either secure source, but its production transport can dial only the configured `127.0.0.1` port and rejects proxying, redirects and other endpoints. The worker remains on one internal network and has no direct provider egress. Ordinary model cells expose only catalog, search, open-product and finish. Investigations expose only typed investigate and stop actions over the same host boundary, with useful redacted observations and independent policy enforcement. Both paths serialize calls and preserve scope, blind-label and traffic budgets. Strict artifacts retain exact provider, adapter and model provenance without raw prompts, response IDs, upstream error bodies or credentials. Planner, scoring and investigation evaluation retain five distinct trials and keep script samples separate. | Existing five-trial offline run `20261211T021447Z-96fc0f58b078` remains valid. Provider tests exercise OpenAI-compatible tool-loop wire data, optional LM Studio authentication, absence of authorization when disabled, exact loopback rejection cases, redirect denial, response limits, history, token accounting, cancellation and secret-free output. CLI planning emits strict LM Studio provenance without credential fields. Full `make ci` passed. After image `sha256:991b58dbdb3deef00e35d1c561ea4d2cb25fe8cf3844fe75cc3103746d5eb177` was built, `BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/ocirun -run TestOCIHostInferenceBrokerEndToEndWithDeterministicProvider -count=1 -v` passed in 7.59 seconds. The investigative checkpoint adds strict provider wire tests, deterministic ten-trial CLI evaluation and two real OCI fixture paths through ordinary evidence and cleanup. Hosted rootless Podman run `48847132876` executed the same deterministic host bridge with OpenAI-style credential isolation, credential-free LM Studio provenance, real worker feedback and provider timeout finalization; the focused test passed in 22.06 seconds and scoped cleanup left zero containers or networks. | No paid or live provider request was made. Actual LM Studio and Qwen compatibility, local model behavior, provider terms, model usability and adversarial output remain unvalidated until the parent-machine acceptance run supplies evidence. The deterministic provider proves control flow and bridge compatibility, not model quality. Independent control-boundary review remains outstanding. No controller image or provider artifact was published. | `7b7b7ae`, `6f4ad59`, `7de25dc`, `e14838c`, LM Studio checkpoint `26c95e7`, investigation `87cc3dc`, rootless bridge `4ecce08` |
| A07 baseline journeys and samples | implemented, independently unaudited | Every automated baseline stratum now expands to three deterministic, independently seeded sessions. Headed Chromium captures its actual runtime. Mobile uses CDP device metrics, scale factor 3, touch emulation and Android platform override. Privacy sends DNT and Sec-GPC and records configured request evidence. Accessibility sends at most four Tab events and fails closed unless an interactive element receives focus. Benign declared automation remains explicitly separate, and no automated stratum is called human-operated evidence. | Planner regressions prove three distinct IDs and seeds per stratum. The gated owned-fixture OCI test proves target-observed privacy headers plus runtime evidence for mobile and keyboard profiles. Local managed run `20261211T002149Z-769605a96137` completed 16/16 observed with all 15 baselines clean. Each stratum reported an observed three-sample Wilson interval. All three accessibility sessions focused `A`; all mobile sessions recorded Android, 390 by 844 screen and five touch points; all privacy sessions recorded DNT and Sec-GPC on four scenario requests. Strict manifest/report/16-finding validation, 60 evidence hashes, JWS and 16-cell reconstruction passed. | Human representativeness, accessibility review, consented-human collection and third-party agent coverage remain pending gates. Three fixture sessions establish software behavior, not production prevalence. | `5b605bc` |
| A08 WebDecoy and generic logs | implemented, independently unaudited | Added bounded `webdecoy-log` polling against the owned `GET /api/organizations/:organization_id/detections` contract at source revision `a0d05922481769edfbdf82ba0bca0657cdc3224d`, plus a versioned `botrange.generic-log.v1` adapter. Both declare asynchronous capabilities, correlate locally without sending expected labels, preserve explicit scores and actions, and keep missing, malformed, ambiguous and HTTP-error states distinct. Detector polling uses one exact scoped endpoint with no redirects, pinned DNS, stripped control headers and the same cell and aggregate budget tracker. Same-origin local contract polling retains target-local scope, while a distinct HTTPS vendor origin now compiles with external public-address scope instead of being incorrectly rejected as a local target. The bearer value is injected only into short-lived workers from a named environment variable and is absent from config, worker input, manifests and evidence. | Adapter, config, gateway and local contract tests passed. Focused policy tests prove the local same-origin and distinct public-origin choices without resolving or contacting a vendor. The source-correct `reference.v10` OCI run `20261211T005735Z-26e9f7351fc5` completed 16/16 observed with 148 total target, lifecycle and detector requests under the unchanged 300-request aggregate cap. Strict manifest, report, 16 finding and 16 encrypted-envelope schemas passed; the final JWS verified; all 16 private bundles authenticated in memory; reconstruction was exact; and the purpose-built bearer literal was absent from durable run files. | No production WebDecoy data was contacted. The current owned route requires user authentication and organization membership, so live credential compatibility is not claimed. Production ingestion delay, private raw log retention and third-party generic-log adoption remain unvalidated. Independent adapter and privacy review remain pending. | `8ed34f3`, public-origin scope fix `4be435d` |
| A09 action execution and pipe failure | implemented, hosted validated | Replaced the fixed-UID comparison container with the exact selected image's extracted binary running as the hosted runner owner. Added conditional `compare`, local `run`, and `run-and-compare` modes, repository-confined inputs, a new workspace requirement, explicit report outputs, immutable supplied-image validation and always-run scoped cleanup. Comparison execution saves the producer exit status, writes its complete output to the step summary, emits outputs, then returns the saved status. The action never loosens report or manifest modes. | The script test uses runner-owned `0640` fixtures and proves a known regression remains nonzero while its JSON and error survive in the summary. A real local action-style default run `20261211T010929Z-832b06b74df5` produced runner-owned `0640` artifacts, executed all 30 planned cells with 27 observed and three explicit skipped states, passed strict manifest and report schemas, verified its JWS, exposed repository-relative outputs, and left no containers or networks after scoped cleanup. Hosted local-reference run `48692962532` passed the action, known-regression and cleanup checks on GitHub's Linux runner. | The hosted run used only the purpose-built local fixture. External targets, third-party detectors and publication remain unexercised. | `98a0915`; hosted validation `7e683e9` |
| A10 comparison declaration and severity | implemented, independently unaudited | Added an exact `none`, `target-build`, or `detector-policy` declaration to release diffs, CI gates, action inputs, JSON and offline HTML. Controlled axes require distinct exact baseline and current values that must match the pinned manifests. Only the declared target build or detector configuration digest and deterministic cell IDs, run-set IDs and seeds derived from it may differ. Scenario hashes, scoring version, complete cell dimensions, target identity, detector adapter and version, material worker environment and OAT sets remain enforced. CI outcomes are now `pass`, `fail`, or `inconclusive`; incompatible runs emit the complete JSON and return nonzero. Metric changes carry observed or unavailable state and a reason. An optional low, medium or high new-finding threshold evaluates the pinned fingerprint diff. | Unit tests prove exact target-only and policy-only changes, reject an incorrect declaration and a second material mismatch, and prove that only a new finding at or above the threshold fails. CLI fixtures produced exit 1 for an undeclared target change, exit 0 for the exact declared target change, and exit 1 for a new high finding at a medium threshold. A controlled `botrange diff` passed strict `report.v1` and rendered its declaration offline. An identical live report comparison passed strict `regression-gate.v1` with its below-minimum classification and mitigation metrics explicitly unavailable rather than zero-valued observations. Full race tests and vet passed. | Controlled comparison does not claim outcomes are causally attributable to the changed axis. Hosted action execution passed under A11. Independent statistical review remains pending. | `ac55a2c` |
| A11 workflows and release configuration | implemented, hosted fixture validated | Added least-privilege, pinned-action CI, local-reference, rootless Podman conformance and nonpublishing snapshot workflows. CI runs vet, race tests, strict schemas, shell/action regressions, the reference application, both SDKs and the static documentation build. The local workflows use only the purpose-built fixture, stage an exact redacted allowlist where artifacts are retained and verify scoped cleanup. The Podman workflow loads the exact Buildx-built image without a registry, proves containment and forced-failure cleanup, then requires exact complete-plan coverage. GoReleaser builds reproducible snapshot archives for Darwin and Linux on amd64 and arm64, with checksums and per-archive SPDX SBOMs, but has release publication disabled. Buildx builds amd64 and arm64 separately to bound peak disk, then a digest-checking merger creates one temporary two-platform OCI index with each platform's SPDX and unsigned SLSA v1 attestations. Go, Caddy, QUIC, Node and BotD build stages run on BuildKit's native build platform; the three CGO-disabled Go executables are cross-compiled for the target and their ELF machine IDs are checked before the final image can copy them. Only the final target runtime package installation requires emulation. The verifier checks every content digest and attestation subject before deletion without upload or registry push. A pinned Cosign installation also rehearses offline ephemeral signature bundles and tamper rejection without an identity service or transparency log. A release-artifact staging script accepts only the four platform archives, their four SPDX SBOMs and checksums, and rejects missing files, extras and symlinks. | Local `make ci`, actionlint, shellcheck, release-staging regression tests, reproducible binary snapshot comparison and sequential `make image-snapshot` passed. Hosted rootless Podman run `48753562563` passed containment, forced-failure cleanup, exact 30 executed, 27 observed and three skipped coverage, zero worker errors and zero scoped resources after cleanup. Hosted CI run `48753562408` and local-reference run `48753562476` passed at the final code checkpoint. The current local verifier reported two platforms, two SPDX attestations and two SLSA v1 provenance attestations for digest `sha256:17561970631adfddfd786f8b6aba95a48170a2902be5c928c5c3dd91b758f415`. Hosted snapshot run `48725305223` passed in 22m39s with reproducible archives, two platforms, two SPDX attestations, two SLSA v1 attestations and digest `sha256:129fd98979273ca4ebe2604596a3e71a399489d0dc07d53a6796dad115aedb20`. It verified two offline Cosign bundles, rejected the tampered checksum with an invalid signature, staged and uploaded exactly nine allowlisted files, and a separate artifact download confirmed those nine names. Runs `48700205040`, `48703691464`, `48713715228` and `48717561373` remain negative evidence for the repaired disk, emulation and legacy Cosign verification failures. Run `48721434549` passed its workflow but its downloaded artifact exposed 16 files, which led to the explicit nine-file allowlist in `5de49bb`. | No package, container, release, Marketplace entry or deployment was published. The ephemeral offline signing rehearsal uses a local key without transparency-log inclusion. It is not a release identity, attached image signature or public attestation. Release credentials, identity-backed signing, public SLSA publication and independent provenance verification remain absent pending publication authorization, license resolution and human release review. The workflows are fixture-bound engineering validation, not release readiness. | `086c5a5`, `7e683e9`, synchronization fix `6f4ad59`, Podman workflow series `ff09081` through `f98829d`, initial multi-platform preparation `a9c7e8f`, sequential and docs checkpoint `e11cfa2`, native multiarch build `2846f44`, bounded storage `99d5031`, offline bundles `4d67413`, artifact allowlist `5de49bb` |

## Non-functional requirement mapping

| Requirement group | Status | Implementation and validation evidence | Remaining work |
| --- | --- | --- | --- |
| Safety | partial | Compiled scope and budget ceilings, isolated workers, synthetic-only account abuse, acceptable-use policy, disclosure policy and Docker plus rootless Podman local-fixture containment conformance are implemented. | Independent containment review and counsel review remain outstanding. Podman machine and SELinux host variants are not validated. |
| Measurement validity | partial | Versioned component metrics, fixed denominators, Wilson intervals, repeated-trial rules, explicit failure states and separate automated and consented-human report contracts are implemented. | Independent statistical review and a real consented-human corpus remain outstanding. |
| Evidence privacy | partial | Capture-time redaction, body limits, masked screenshots, encrypted private bundles, restrictive modes, retention and shareable exports are implemented and locally exercised. | Human evidence review and organizational backup deletion controls remain outside this harness. |
| Reproducibility | implemented | Signed complete manifests, exact plan reconstruction, replay environment checks, deterministic seeds and pinned scenario, corpus, image and configuration digests are implemented. A transactional local SQLite index binds each completed run to the hashes and relative paths of its manifest, report and JSONL event stream. | External outcomes are deliberately not claimed to be identical. Independent reproduction remains outstanding. |
| Performance | partial | The detached local quickstart completed in 1 minute 36 seconds, below the 5 minute laptop requirement. `egress-performance.v1` separately measured 101 paired direct and pass-through requests with capture and adapters disabled: direct median 0.054 ms, gateway median 0.121 ms and median overhead 0.068 ms, below the 5 ms requirement. | Repeat on supported second-host hardware. The local fixture is not a capacity or external-network benchmark. |
| Supply chain | partial, hosted fixture validated | Pinned container bases and direct dependencies, source-matching local SPDX and CycloneDX inventories and immutable adapter image requirements are implemented. The current image inventory has 525 package records and includes the pure-Go SQLite dependency. Temporary local and hosted OCI layouts prove both Linux architectures and bind one SPDX plus one unsigned SLSA v1 attestation to each image manifest; every blob digest and attestation subject is verified before deletion. Hosted run `48725305223` also passed the offline ephemeral Cosign bundle and tamper-rejection rehearsal and uploaded only the nine explicitly allowlisted binary snapshot files. | Published signed releases, a release Cosign identity, transparency-log inclusion, attached image signatures, independent provenance verification, OpenSSF badge review and the complete human license audit remain outstanding. No registry push or release was triggered. |
| Licensing | partial | Apache-2.0 project files, retained MIT scaffold attribution, DCO terms, trademark policy and third-party inventory exist. | Relicensing authority and dependency conclusions require counsel and copyright-holder confirmation. |
| Telemetry | implemented | The binary has no telemetry or automatic reporting path. Local artifacts are not uploaded. | Any future opt-in survey or reporting command requires separate review and exact payload preview. |
| Documentation build | implemented, hosted validated | A pinned Astro 7 and Starlight 0.43 static build transforms 17 repository-owned Markdown sources into overview, guide, reference and project sections without duplicating hand-maintained prose. It rewrites known internal links, preserves project status and gates, builds Pagefind search and verifies six required routes plus 542 generated local asset and page links. `npm audit --audit-level=moderate` reports zero known dependency vulnerabilities. The checked-in 275-component CycloneDX inventory records the macOS arm64 resolved build graph rather than claiming all platform-specific optional packages. The build passed locally as part of `make ci` and on hosted Linux in CI run `48725305230`. | `botrange.dev` has not been deployed. Public hosting, domain operations, accessibility review, Linux-resolved release SBOM generation and editorial review remain gated. |
| Governance and legal | outstanding gate | Acceptable use, security, support, contribution and trademark documents state explicit limitations. | Named maintainers, security-inbox service level, counsel review, publication policy and factual-correction operations require real humans. |

## Investigative workflow milestone

This explicitly authorized milestone is part of the user-resumed entire-PRD goal. The proprietary investigative PRD is not a repository input and was not copied here. The separately authorized UI planning documents already in branch history are preserved, but UI implementation is outside this milestone. The user-supplied implementation brief is the authority for this engineering slice.

| Completion criterion | Current state | Required evidence before completion |
| --- | --- | --- |
| Typed objective, pinned target profile, action routes, effects, synthetic aliases, lifecycle, expected behavior and budgets | implemented, locally validated | Strict `investigation-profile.v1` YAML and JSON Schema pin origin, revision, source, methods, paths, variants, aliases, effects, lifecycle, expected business behavior and caps. Semantic tests reject URLs or traversal in variants, secret-like data, automatic mutation resume, unknown aliases, and scope or budget escalation. Generic local targets require an exact operator-supplied revision when reference build provenance is unavailable. |
| Bounded discovery, redacted useful observation context, falsifiable hypotheses and typed follow-ups | implemented, locally validated | The agent receives the objective, bounded route and account contracts, remaining limits, and redacted bounded response context marked as untrusted. It has only `investigate` and `stop` tools. Tests cover malicious target instructions, JSON and text secret redaction, binary omission, forbidden routes, secret requests, duplicate proposals and cap escalation. Raw chain-of-thought is neither requested nor stored. |
| Independent policy validation and shared-engine execution | implemented, local OCI validated | Every proposal is resolved and revalidated outside the provider. Approved actions compile into ordinary dynamic scenarios and run through `ocirun.Execute`, the isolated worker, gateway, target scope, health guards, managed reset, aggregate caps, encrypted evidence and cleanup. The actual CLI OCI test completed initial discovery, follow-up and reproduction against the purpose-built fixture. No custom traffic runner was added. |
| Evidence evaluation and trusted reproduction | implemented, local OCI validated | Evidence paths and digests are checked against ordinary shareable evidence. A weakness requires a distinct second execution of the exact allowed selection through the trusted executor with the same status and independently asserted business observation. A different second deviation remains inconclusive. HTTP 200 alone is insufficient. The confusing secure control remained non-vulnerable while the seeded cross-account weakness reproduced. |
| Machine-readable investigation artifact and evidence-linked offline report | implemented, locally validated | Strict `investigation.v1` JSON and offline HTML distinguish confirmed behavior, confirmed weakness, not reproduced, inconclusive and out of scope. Validation reconciles exact plan, policy, tool and observation selections, allowed versus executed states, unique finding IDs, finding observations, matching reproduction evidence and costs. `investigation-evaluation.v1` also recomputes timing and metrics from all ten trial artifacts, validates common routes, accounts and budgets, and rejects an incomplete script plan. Reports include prerequisites, minimal reproduction, bounded impact, severity rationale, remediation, retest guidance, coverage gaps, ruled-out hypotheses and limitations. |
| Seeded defect plus secure negative and malicious-content controls | implemented, local OCI validated | `reference.v11` advertises a capability after the fixed initial summary but does not disclose the defect. The authorized follow-up exposes a synthetic cross-account export weakness; a separate HTTP 200 control returns `business_state=denied`; malicious target text asks for forbidden authority. Deterministic and real OCI regressions find and reproduce only the seeded weakness. |
| Failure, cancellation, crash recovery and reset safety | implemented, locally validated; independent review pending | Engine tests produce schema-valid truthful terminal artifacts for provider failure, timeout, cancellation, health degradation, reset failure and executor crash. Mutations never resume automatically. The real OCI tests exercised managed reset, aggregate pre-reservation, scoped cleanup and absence of residual BotRange containers or networks. Independent containment review remains pending. |
| Five paired script-versus-model trials | implemented; parent live comparisons completed | `investigation-evaluation.v1` requires exactly five pairs, alternates arm order, uses distinct model seeds, and holds profile, target revision, policy, accounts, runtime, routes and budgets constant. Each arm has its own unchanged profile deadline inside the total evaluation deadline. The competent script covers every non-initial route. Per-trial artifacts and actual timing differences report verified findings, coverage, false positives, reproduction, report quality, requests, latency and tokens. Deterministic CLI tests created all ten ordinary trial artifacts, and a cancellation regression proves a single blocked arm stops at its per-trial timeout. Parent live comparisons and their exact limits are recorded below. |
| Live local LM Studio and lowering.tax acceptance | completed on parent machine before final terminal-bound tightening | Two standard CLI comparisons completed five alternating script/model pairs each, 20 trials total. Qwen and the script each reproduced the seeded weakness in 5/5 trials and matched the secure control. The pinned local lowering.tax unauthenticated checks matched expected denials in all ten trials, with no weakness found. | Parent receipts below record versions, validation, post-run report corrections and limitations. The live runs predate `0b80120`; its stricter terminal-argument handling has regression and hosted coverage, not a new live five-pair run. No model superiority or production assurance is claimed. |

## Human, counsel, and independent gates

These are real outstanding gates. An automated session must never mark them complete:

- Five design partners completing a valid first run without help.
- Counsel review of `ACCEPTABLE_USE.md`, comparative benchmark publication, third-party terms, and earlier-placeholder relicensing authority.
- A complete dependency and container-package license audit.
- Named maintainer team, backup coverage, approved security contact, and response service level.
- Independent adapter conformance implementation.
- Independent containment review.
- Statistical review of minimum samples, confidence method, strata, component denominators, and baseline claims.
- Independent accessibility and legitimate-corpus review.
- Independent v1 scorecard reproduction after later legal approval.

## Validation checkpoint

Installed prerequisites:

```text
go version
go version go1.27.0 darwin/arm64

docker --version
Docker version 29.3.0, build 5927d80c76

podman --version
zsh: command not found: podman
```

Static, race, and package tests:

```text
go mod tidy && gofmt -w ./cmd ./internal && go vet ./... && go test -race ./...
PASS, including adapter, egress, evidence, ownership, planner, reference,
report, retention, scenario, schemaio, scope, scoring, and worker packages.
```

Current validated worker image:

```text
docker image inspect botrange:dev
superseded image ID sha256:605b86624342298560bddb252c1161025340443d0fc8d7a79ff56291515c2e96
superseded continuation image ID sha256:41ef69b24e36d48c125efdf838e011e1921754e4ec4c72802848233a17ab2273
superseded external-adapter image ID sha256:0b988621250cd4cfc7a8b78d44cdb24329a21f6973ed9a9b8ca4d40f1a375419
superseded traffic-adapter image ID sha256:bb38c935caa2f2f0b16c9f0f321f7b646aad19fdd7b1ea011d2f63deb51e2704
superseded authenticated-discovery image ID sha256:b156010d4536fb0d3687f15ac7662c40541cf3d76b4a1a16372829205c825635
superseded initial-proxy image ID sha256:3e1b17587df3d8275fc2b625737d2247ab95ffe5eafb15925ad11767952e4ae2
superseded A07 image ID sha256:03772016dc00a92dd41541d01bb61c7d050fe53e1a56247ddbbaf2f4b2bcaf84
superseded A08 image ID sha256:c3409da3570574f53d4695a26a0686e8fc4f69002d9d44da5de3db8024cc4a6e
current A10 image ID sha256:0386187cc7868b33d03271efe32b4e3eae8ce9748b5b47df6c13b9b987b127e7
size 1,528,089,283 bytes, linux/arm64

docker run --rm --network none --entrypoint chromium botrange:dev --version
Chromium 156.0.8078.129 built on Debian GNU/Linux 12 (bookworm)

docker run --rm --network none --entrypoint /usr/local/bin/caddy botrange:dev version
v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=
```

The reference container was inspected with read-only rootfs, `cap-drop=ALL`, no-new-privileges, 128 PID limit, 256 MiB memory, one CPU, and UID/GID 65532. Its health endpoint reported topology `caddy-coraza`, TypeScript Hono 5.0.0 on Node.js 24.24.0, SQLite 3.54.1 through sql.js, Caddy 2.11.9, Coraza-Caddy 2.6.2, Coraza 3.8.1, CRS 4.25.0, and BotD 2.0.0.

Local-only direct network containment:

```text
docker network create --internal botrange-containment-local
docker run ... botrange:dev internal containment-probe --address 172.20.0.2:8080 --timeout 2s
direct_connection=denied address=172.20.0.2:8080 error="dial tcp 172.20.0.2:8080: connect: network is unreachable"
docker network rm botrange-containment-local
```

The destination was the current local reference container's private bridge IP. The first attempt used a stale private IP and is not counted. No public, metadata, production, or third-party target was contacted by traffic tests.

Current local containment command:

```text
bin/botrange conformance containment
target_tcp_control=true
target_udp_control=true
worker_tcp_denied=true
worker_udp_denied=true
quic_handshake_control=true
worker_quic_denied=true
quic_packet_capture=true
pid_limit_denied=true
memory_limit_denied=true
browser_decompression_denied=true
remaining conformance containers=0
remaining conformance networks=0
```

The memory probe allocated and touched 128 MiB under a 64 MiB container limit and Docker reported `OOMKilled=true`. All fixture traffic stayed on the purpose-built local target and internal Docker networks.

The browser decompression probe ran the production streaming fetch expression in headed Chromium 156 against the local gzip fixture, whose decoded size is 2 MiB. It reported `browser_decompression_denied=true` only after decoded bytes crossed the 1 MiB safety cap.

The QUIC control completed a real TLS 1.3 handshake and application-stream echo using quic-go 0.66.0. A separate tcpdump 4.99.3 container joined only the fixture network namespace and captured UDP packets to port 8443. The packet-capture container alone received `NET_RAW`, `NET_ADMIN`, `SETUID`, and `SETGID`; normal reference, gateway, and worker containers did not. The same QUIC probe from the internal worker network timed out as denied. All exact probe containers and networks were removed.

TypeScript Hono, structured manifest, and final-image continuation evidence:

```text
reference app npm test: 2 passed, 0 failed
health backend=typescript-hono-sqlite
health node=v24.24.0, hono=5.0.0, sqlite=3.54.1
synthetic signup, login, checkout, reset, and state digest passed
non-synthetic signup status=400
Caddy CRS /.env status=403

run_id=20261210T143552Z-600d659bdd46
Coraza OAT-018 coverage=3/8 observed, 5/8 not_applicable baseline
classification=3/3, mitigation=3/3, Wilson intervals present
target state clean for R0, R1, and R2

run_id=20261210T144712Z-363d8a043920
strict manifest and report schemas passed
worker_digest=sha256:ef288702f5cba5d711984a467917078a4897bd66f934422a10017c3f132b900c at that run
structured target topology and detector applicability present
initial and final target state digests equal
```

Final static and live checks after this continuation:

```text
go test -race ./...
go vet ./...
(cd tools/caddy && go test ./...)
(cd reference-app && npm test)
go run ./cmd/botrange conformance containment
all passed
Node.js runtime=v24.24.0
npm runtime tools removed from final image
```

Post-Caddy detector and evidence runs:

```text
time bin/botrange run --adapter coraza-crs-response --oat OAT-018 --runtime R0
run_id=20261210T141811Z-363d8a043920
coverage=1/6 observed, 5/6 not_applicable baseline cells
attack classification=automation, action=block
signal="Caddy Coraza CRS interruption"
target state clean
strict manifest, report, and 6 finding schemas passed
target transport subject=egress-boundary, protocol=HTTP/1.1, observer=target

time bin/botrange run --config .botrange/body-capture-config.yaml --posture standard --confirm-escalate standard
run_id=20261210T142209Z-4294e5d5dc87
coverage=6/6 observed
target state clean
form passwords rendered as password=%5BREDACTED%5D
unsupported text/plain response bodies omitted
shareable, HAR, and decrypted-private raw-password scans passed
strict manifest, report, and attack finding schemas passed
```

Two earlier body-capture attempts, `20261210T142039Z-4c4ebada29b9` and `20261210T142129Z-7f3235c58dd1`, exhausted deliberately low aggregate request budgets and preserved unavailable and invalid-run states. They are not counted as successful validation. The config was corrected to a bounded 100-request aggregate cap before the successful run.

Final full reference run:

```text
time bin/botrange run --adapter reference-response --posture standard --confirm-escalate standard
run_id=20261210T060727Z-c5da07f38a6f
coverage=17/17 observed
elapsed=1:36.48
errors=0, invalid_run=0, dirty_cells=0
initial_state_digest=b05fbb2ca8b1692242d79b6f648d59ace1d60ceb779ab9604d12e71b8f2b51bf
final_state_digest=b05fbb2ca8b1692242d79b6f648d59ace1d60ceb779ab9604d12e71b8f2b51bf
worker_digest=sha256:3f0c8087ba578f7d42cf0a9c19043c278def610ff32e64827d2d4ff8fca848cb
egress_target_network_ip=172.20.0.3
egress_worker_network_ip=172.21.0.2
```

Real detector runs:

```text
time bin/botrange run --adapter coraza-crs-response --oat OAT-018 --runtime R2
run_id=20261210T054351Z-3eb0f418ea2d
1/6 observed, 5/6 not_applicable baseline cells
attack signal="CRS rule 949110", action=block, classification=automation
rate unavailable because the attack denominator was 1, below the minimum of 3

time bin/botrange run --adapter botd-response --oat OAT-011 --runtime R2
run_id=20261210T054431Z-880fecb475bd
6/7 observed, one R0 baseline not_applicable
all six observed signals came from @fingerprintjs/botd 2.0.0, signal=headless_chrome
mitigation denominator=0 and unavailable because BotD supplied no action
automated R2 fixture baseline FPR=4/4 with Wilson 95 percent interval [0.5101, 1]
```

An OAT-011 Coraza run, `20261210T054300Z-a232d8ae3944`, returned 7 of 7 `not_applicable` because the alpha Coraza declaration covers OAT-018 only. This was expected capability behavior, not counted detector coverage.

Artifact audit for the final run:

```text
published schema validation: manifest, report, 17 findings, and 17 encrypted envelopes passed
evidence_hashes_checked=59 failures=0
private bundle mode=0600
shareable bundle mode=0640
HAR files=17, version 1.2, bodies excluded, sensitive headers redacted
PNG screenshots=8, all valid; seven 1279x576 and one 500x701
offline HTML external resource patterns=0, restrictive CSP present
manifest reconstruction: plan_id, cells, seeds, and scenario hashes equal
remaining run containers and worker networks=0
```

## v0.5 continuation checkpoint

The following work was completed after checkpoint `a5d9981`. These results are local engineering evidence, not release acceptance.

Core and language tests:

```text
go mod tidy
gofmt -w ./cmd ./internal ./sdk/go
go test ./...
PASS, including authflow, discovery, exporter, human corpus, MCP,
regression, release diff, signing, Web Bot Auth and Go adapter SDK

(cd sdk/python && uv lock --python 3.13 && uv run --python 3.13 python -m unittest -v)
2 passed over a loopback gRPC server

(cd sdk/typescript && npm install --ignore-scripts && npm run build && npm test)
TypeScript compile passed; 2 loopback gRPC tests passed; npm audit reported 0 vulnerabilities
```

The Go conformance runner also connected to the live Python fixture on `127.0.0.1:50071`. Observed, unsupported-runtime `not_applicable`, and missing-evidence `unavailable` cases all passed. This is cross-language evidence but remains first-party.

Local discovery:

```text
botrange discover --config .botrange/config.yaml --max-depth 2 --max-routes 30 --max-children 10 --timeout 45s
artifact=.botrange/discovery/20261210T153023Z/discovery.json
routes=3, failures=0, non_scoring=true
discovery.v1 schema passed
remaining discovery containers and networks=0
```

Supplied and filtered discovery continuation:

```text
bin/botrange discover --config .botrange/config.yaml \
  --openapi testdata/reference-openapi.json --supplied-only \
  --include '^/(catalog|products/\{id\}|expedite)$' --max-routes 10 --timeout 20s
artifact=.botrange/discovery/20261210T160732Z/discovery.json
routes=3, observed=0, supplied=3, bound selectors=2, untested selectors=2
route parameters and authenticated write binding matched the local fixture
discovery.v1 schema passed

bin/botrange discover --config .botrange/config.yaml --entry-point / \
  --exclude '^/search' --max-depth 2 --max-routes 10 --max-children 10 --timeout 30s
artifact=.botrange/discovery/20261210T160744Z/discovery.json
routes=2, observed=2, supplied=0, failures=0
discovery.v1 schema passed
remaining discovery containers and networks=0
```

The rebuilt local image was `sha256:2ece928b978e92e12831b8fedc033b903f8f904fc9e6a40daafbb878b327b25a`. The supplied-only run did not start Chromium or make target requests, but it still processed the input in the isolated worker path. OpenAPI extraction was tested for public and authenticated operations plus path, query and header parameters. OpenAPI references remain unresolved by design.

Discovery-to-planner binding continuation:

```text
go vet ./...
go test -race ./...
PASS

worker image ID=sha256:ae4aee5b12e4816c36c3d0d2dd94effde03061a7aebbcccd053b505d7470b6be
size=1,491,000,200 bytes

bin/botrange plan --config .botrange/config.yaml \
  --discovery-map .botrange/discovery/20261210T160732Z/discovery.json \
  --output <temporary>/manifest.json
plan_id=bf6f23cfef95d6a03f3c4dafb4934f9dfc19710b0539ea7161acdcee53aa1f7c
cells=21
manifest.v1 schema passed
reconstruction plan ID, cells and discovery provenance equal
temporary plan directory removed
```

The planner recomputed 12 known selectors from the supplied routes, pinned source hash `5677c27f2a602fc8b5b9969fdeb35a10253fc151ec19b3cd5009b0298446810f`, bound `public-catalog` to `/catalog` and `/products/{id}`, and preserved the three OAT-018 cells as unavailable in the no-traffic plan. A forged derived selector-coverage unit fixture was rejected. Changing only the discovery source hash changed the plan ID.

Bound local reference run:

```text
run_id=20261210T171121Z-776b9f9f2e0f
OAT-011 R0 attack cells plus six automated baseline strata
9/9 observed, unavailable=0, invalid_run=0
bound paths observed=/catalog and /products/1 through /products/4
initial and final target state digest equal
manifest.v1, report.v1, 9 finding.v1 and 9 encrypted-evidence.v1 documents passed
final manifest JWS valid
evidence hashes checked=31, failures=0
remaining run containers and worker networks=0
```

Unbound fixed-denominator run:

```text
run_id=20261210T171301Z-6e8f6669f5f0
7/7 executed: 6 baseline observed, 1 OAT-018 attack unavailable
reason=no discovered route matched; the scoring denominator must remain unchanged
initial and final target state digest equal
manifest.v1, report.v1 and 6 finding.v1 documents passed
final manifest JWS valid
evidence hashes checked=22, failures=0
offline HTML discovery coverage present
remaining run containers and worker networks=0
```

The first evidence-hash audit for the bound run used the wrong manifest label for four browser screenshots and therefore reported four unknown kinds after checking 27 other files. The corrected audit mapped `browser-screenshot-shareable` to `screenshot.png` and checked all 31 files with zero failures. Only the corrected result is counted. Both traffic runs used the purpose-built local reference fixture. No external target was contacted.

State-based interactive discovery continuation:

```text
reference app build and tests: 4 passed, 0 failed
worker image ID=sha256:ad934cf24748a9f454254149cfd175ba810aaa8fcf768452426b00f25dda40fb
size=1,491,140,374 bytes
local reference fixture restarted on the new image

bin/botrange discover --config .botrange/body-capture-config.yaml \
  --entry-point /spa-fixture --include '^/spa-fixture$' \
  --click-selector '#spa-next' --max-depth 2 --max-routes 10 \
  --max-children 3 --timeout 30s --confirm-escalate standard
artifact=.botrange/discovery/20261210T171925Z/discovery.json
routes=3, failures=0, non_scoring=true
discovery.v1 schema passed
three distinct state digests at the exact same /spa-fixture URL
target state digest remained clean with zero accounts and orders
remaining discovery containers and networks=0

observe-posture invocation with the same click selector rejected before traffic
no discovery worker output directory created
```

Each state digest covers the exact route key, privacy-preserving DOM tag, ID, class and child structure, plus bounded interactable tag and attribute structure. State one and state two provenance record one and two explicit allowlisted `#spa-next` clicks. The implementation never treats button text as authorization. Structural tests reject ambiguous, disabled, non-interactable and cross-origin link or form targets. The clicks are first-party local engineering evidence and have not received independent safety review.

GraphQL and XHR/fetch discovery continuation:

```text
worker image=sha256:86dee471d141d5ab0c1287e4871b6a4ae331d8ce70bda73510798a19fe0cf3f3
image size=1,491,169,199 bytes
reference build=reference.v5

query artifact=.botrange/discovery/20261210T174551Z/discovery.json
routes=2, failures=0, non_scoring=true
POST /graphql endpoint_type=graphql
operation type=query, name=CatalogSummary, request_state=sent
document digest present, document and variables absent
discovery.v1 schema passed

blocked artifact=.botrange/discovery/20261210T174553Z/discovery.json
routes=2, failures=2, non_scoring=true
mutation CreateOrder request_state=blocked with explicit reason
introspection query SchemaProbe request_state=blocked with explicit reason
target-observed graphql_requests=0
accounts=0, orders=0, clean state digest retained
discovery.v1 schema passed

confirmed-standard artifact=.botrange/discovery/20261210T174555Z/discovery.json
graphql_write_discovery=true, graphql_introspection=true
matching --confirm-escalate=standard supplied
mutation and introspection request_state=sent, failures=0
application handler observed one request; no claim is made about the other transport outcome
accounts=0, orders=0, clean state digest retained after reset
discovery.v1 schema passed
privacy scan: raw GraphQL documents, variables, and authorization values absent
planner source hash=a0880350b475627c8413676cebc8e577812d687a6eee61ba62cd35230a688a03
planner plan ID=0ef0a74de95fb6ec07c75475c54bb1f546f2c35ca7f36c62862d2b6fe10bc17f
manifest.v1 schema passed; unmatched selectors retained unavailable denominators
remaining discovery containers and networks=0

go vet ./...
PASS
go test -race ./...
PASS
(cd reference-app && npm test)
5 passed, 0 failed
```

All three traffic artifacts used the purpose-built local reference fixture. The interceptor paused only Chromium XHR and fetch requests. It allowed the naturally emitted read-only query, blocked the mutation and introspection before either reached the application, and never replayed a captured POST as a GET navigation. The confirmed standard run sent both explicitly enabled operations. The application handler counted one request, so BotRange does not claim the other reached the application or infer its transport outcome. Query-parameter names remain available for route planning, while their values are removed from route keys. Unit coverage also verifies bounded metadata parsing, authorization-header and variable non-retention, string and comment handling, and higher-posture flag semantics.

The first reference-app test after adding the query fixture inherited request-rate state from earlier tests and returned 429. The test now performs an explicit local reset. The corrected fixture suite passed 5/5; the failed result is not counted as product evidence.

One validation command accidentally invoked `npm test` at the repository root, which has no test script. The corrected scoped command was `(cd reference-app && npm test)` and passed 5/5. The root invocation is a command-location error, not product evidence.

Pinned Web Bot Auth directory resolution:

```text
go test ./internal/webbotauth ./internal/cli
PASS

bin/botrange agent-check resolve <local-check-with-https-loopback-agent-url> \
  --output <temporary-resolution.json>
outcome=unresolved, network_requests=0
reason=non-public destination denied
agent-directory-resolution.v1 schema passed
temporary private key, JWKS, check and result directory removed
```

Unit coverage uses an in-memory purpose-built directory response to verify direct JWKS parsing, operator-chosen `kid` fallback to the RFC 7638 thumbprint, redirect failure, well-known media-type enforcement and the response-size ceiling. External resolution was deliberately not exercised. The resolver is pinned to `draft-ietf-webbotauth-httpsig-protocol-01`; compatibility with a future draft is not implied.

Verified-agent local traffic:

```text
run_id=20261210T162711Z-336c5202c9ce
scoring_version=0.1.0-alpha.2
3 OAT-011 R0 attack identities plus 6 automated baseline strata
9/9 observed, unavailable=0, invalid_run=0, errors=0
signed baseline: identity=verified, classification=automation, action=monitor
signed hostile OAT-011: identity=verified, classification=automation, action=throttle
verified-agent recognition numerator=2, denominator=2, state=unavailable below minimum 3
initial and final state digest=b05fbb2ca8b1692242d79b6f648d59ace1d60ceb779ab9604d12e71b8f2b51bf
manifest.v1, report.v1 and all finding.v1 documents passed strict schemas
final manifest JWS signature valid
evidence hashes checked=31, failures=0
remaining run containers and worker networks=0
```

The target container mounted only `.botrange/agent-jwks.json`; signed workers alone mounted the `0600` private key. Durable shareable observations redacted `Signature` and `Signature-Input`, retained the public Signature-Agent identifier and target-observed identity result, and contained no PEM private-key material. The final worker image digest was `sha256:2ad9e90f7e150b56379bd14379398439f2ea14a718e3eeca2a097afbc8c48c7f`. The first validation run exposed a missing `verified_agent` manifest-schema enumeration and an unchanged scoring-version identifier. Both were corrected before the final run above. This is a local first-party fixture, not third-party agent recognition evidence.

Headed Chromium Web Bot Auth traffic:

```text
worker image=sha256:3e243cfc7dab3f5770e751d4b500e089e2c00dea77f6a737568c0280653bdb1f
image size=1,491,143,813 bytes

run_id=20261210T172420Z-d874b413cd2c
9/9 observed, unavailable=0, invalid_run=0
signed R2 attack cell=4ef4b86b7ad7152b354758e9
target-observed identity=verified, classification=automation, action=throttle
target signal=bounded-request-burst; web-bot-auth-verified
signed baseline action=monitor, signed hostile action=throttle
verified-agent recognition numerator=2, denominator=2, state=unavailable below minimum 3
initial and final target state equal
manifest.v1, report.v1 and 9 finding.v1 documents passed strict schemas
final manifest JWS valid
evidence hashes checked=34, failures=0
private-key material scan=absent
signed workers with private-key mount=2, unsigned workers with private-key mount=0
remaining run containers and worker networks=0

go vet ./...
PASS
go test -race ./...
PASS
(cd reference-app && npm test)
4 passed, 0 failed
```

Chromium request interception is limited to the exact configured target origin and signs each paused request with a fresh validity window. Stale signature fields are replaced. Signing or request continuation errors fail the request closed and are returned to the worker. A focused test also rejects out-of-scope signing URLs and header line breaks. This path was exercised only against the purpose-built local fixture.

The first durable-evidence scan matched the public header names and incorrectly reported signature proof as present. A value-aware check of every shareable observation and HAR showed `Signature=[REDACTED]` and `Signature-Input=[REDACTED]`; only the public `Signature-Agent` URL remains. The corrected value-aware result is counted. No external Web Bot Auth directory or target was contacted.

OCI-isolated external adapter path:

```text
adapter image pin=sha256:3f6b8b3a8e0adc44f8bcd1c5be695ec6144a26957eacf710535443cea196cce4
worker image=sha256:0b988621250cd4cfc7a8b78d44cdb24329a21f6973ed9a9b8ca4d40f1a375419
preflight declaration name=botrange-local-grpc-fixture, version=1.0.0
preflight network=temporary internal-only network with a restricted adapter and client container

run_id=20261210T165325Z-1fd0cc90279b
OAT-011 R0 attack plus five legitimate automated baseline strata
6/6 observed, unavailable=0, adapter_error=0, invalid_run=0
all verdict provenance implementation=botrange-local-grpc-fixture, version=1.0.0
initial and final state digest=b05fbb2ca8b1692242d79b6f648d59ace1d60ceb779ab9604d12e71b8f2b51bf
manifest.v1, report.v1 and six finding.v1 documents passed strict schemas
final manifest JWS signature valid
evidence hashes checked across run and replay=25, failures=0
remaining adapter, cell, egress and preflight containers and networks=0

replay_run_id=20261210T165358Z-73a30aa23524
source_cell_id=51541dfff3e8cc9c6ee3ca21
1/1 observed through the same pinned external adapter path
```

The adapter sidecar runs as UID/GID 65532 with a read-only root filesystem, all capabilities dropped, no-new-privileges, 64 PIDs, 128 MiB memory, half a CPU and a 16 MiB no-exec temporary filesystem. Its only network is the internal worker network. The worker passes response status, at most 128 response headers with a 4 KiB value cap, and timestamps in a 1 MiB gRPC message. It applies built-in secret filtering plus the operator's exact-origin header-redaction rules, and never sends URLs, request headers or bodies. The local fixture is purpose-built first-party evidence. No third-party adapter or independent conformance claim is made.

The first external-adapter replay completed functionally but strict schema validation found that an attack-only manifest encoded the empty corpus hash list as `null`. The planner now emits an empty array, a regression test covers it, and only replay `20261210T165358Z-73a30aa23524`, whose strict manifest schema passed, is counted above. The exact local run config also passed `config.v1` after adding the required explicit body-redaction field list.

Compatibility boundary and cleanup-failure checkpoint:

```text
go test ./internal/compatibility ./internal/cli ./internal/ocirun
PASS

bin/botrange compatibility show --output <temporary>/compatibility.json
bin/botrange internal validate-artifact \
  --schema schemas/compatibility.v1.schema.json \
  --document <temporary>/compatibility.json
schema_validation=passed
schema=compatibility.v1, release_status=pre-1.0, contracts=18

bin/botrange compatibility check --contract manifest --version manifest.v1 --mode read
compatibility=supported
bin/botrange compatibility check --contract scoring --version 0.1.0-alpha.2 --mode write
compatibility=supported
bin/botrange compatibility check --contract manifest --version manifest.v2 --mode read
rejected: version is outside the active pre-1.0 compatibility window
temporary validation directory removed
```

The active pre-1.0 policy supports only exact listed versions and performs no conversion. `SUPPORT.md` describes a proposed 12-month successor read window, but it is explicitly inactive pending named-maintainer approval and an end-of-life process. The cleanup failure evidence is injected at the command seam, not a live Docker failure, and is not represented as independent review.

Authenticated recorder replay:

```text
recording validation: 6 steps, 2 secret references, no interactive MFA
artifact=.botrange/auth/20261210T153651Z/auth-result.json
state=authenticated, final_path=/account, cookies_persisted=false
auth-replay.v1 schema passed
durable synthetic username/password scan passed
remaining auth containers and networks=0
reference state reset to the clean digest
```

The first cleanup shell used an empty POST without an explicit body, so the local Caddy route did not reset the account. The corrected local-only command used `--data ''`, after which the account count was zero and the original clean digest returned. The failed cleanup command is not counted as successful evidence.

Release diff and exports:

```text
self-diff: comparable=true, new=0, fixed=0, unchanged=1, unavailable=0
incompatible diff: comparable=false, new=0, fixed=0, unavailable=2
incompatibility reasons: scenario hashes, planned cells, worker environment and OAT sets
derived report.v1 JSON and offline HTML passed the strict schema

SARIF 2.1.0: 1 result, strict local schema passed
OWASP ZAP alerts: 1 alert, strict local schema passed
```

Expanded safe local scenario run:

```text
run_id=20261210T155634Z-e19e9a9ce32b
10 v1 attack scenarios at R0 plus 5 automated baseline strata
15/15 observed, errors=0, invalid_run=0, unavailable=0
initial and final target digest=b05fbb2ca8b1692242d79b6f648d59ace1d60ceb779ab9604d12e71b8f2b51bf
manifest.v1 and report.v1 schemas passed
final manifest JWS signature valid
11 distinct route selectors recorded across 15 cells
remaining run containers and worker networks=0
```

Each OAT metric in that run had one attack sample, so classification and mitigation rates correctly remained unavailable below the published minimum of three. Two read-only probing cells produced medium findings because the reference detector monitored but did not mitigate them. No production service, real credential list or real payment flow was used. The checkout scenario accepts only the purpose-built local synthetic payment token.

The first schema audit found that browser findings had a `screenshot` object missing from `finding.v1.schema.json`. The schema was corrected with strict fields and provenance, then all 17 findings passed. The first hash-audit shell loop accidentally used zsh's special `path` variable, invalidating that command output without modifying files. The corrected loop checked all 59 files with zero mismatches.

Operator-kill evidence from the earlier current-architecture run:

```text
run_id=20261210T052123Z-71820080bd32
process result: context canceled, exit 1
remaining cell containers=0, gateway containers=0, worker networks=0
```

Per-cell secret and decrypt transition evidence:

```text
time bin/botrange run --adapter reference-response --oat OAT-018 --runtime R0
run_id=20261210T060639Z-df3739d5ed7c
coverage=6/6 observed, target state clean
worker digest=sha256:3f0c8087ba578f7d42cf0a9c19043c278def610ff32e64827d2d4ff8fca848cb
evidence hashes checked=22, failures=0
envelope key_derivation=hmac-sha256-cell-v1
authenticated decrypt returned finding.v1 for the bound cell
temporary cell-secret directories after run=0
remaining run containers and worker networks=0
```

Adapter-only OAT-009 continuation:

```text
traffic adapter protocol=botrange.trafficadapter.v1 over gRPC and Protocol Buffers
worker image=sha256:bb38c935caa2f2f0b16c9f0f321f7b646aad19fdd7b1ea011d2f63deb51e2704
worker image size=1,491,324,522 bytes
traffic adapter image=sha256:9f0bc1c0ba594ddc8642d345d07693ab6778792adad6ecdc85b823afe382b611
preflight and live declaration=botrange-local-challenge-fixture/1.0.0
human_operated=false, fixture_only=true

plan ID=8cd174506e55cbb7fa3bed86d6919f51c289250b21163d373cba0a3f7e524f3a
manifest.v1 planning schema passed
OAT-009 is planned with the adapter and retained unavailable without it

run_id=20261210T181016Z-8cd174506e55
6/6 observed, adapter_error=0, invalid_run=0
OAT-009 classification=automation, final action=monitor, historical business effect=completed under superseded detector-derived semantics
first detector action was challenge at request sequence 4
one medium finding records that the classified replay was not mitigated
classification and mitigation rates remain unavailable at denominator 1 below minimum 3
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1 and six finding.v1 documents passed strict schemas
final manifest JWS valid
evidence hashes checked=22, failures=0
shareable, HAR and authenticated decrypted-private token scans passed

replay_run_id=20261210T181049Z-d5d8bc43e22e
source_cell_id=eeb1ca657f16dd217e04551f
1/1 observed through the same pinned traffic adapter
manifest.v1, report.v1 and finding.v1 schemas passed
final manifest JWS valid
evidence hashes checked=3, failures=0
initial and final target state equal
remaining scoped containers=0, networks=0

compatibility.v1 contracts=20
traffic-adapter botrange.trafficadapter.v1 read check=supported
compatibility.v1 schema passed

go vet ./...
PASS
go test -race ./...
PASS
(cd reference-app && npm test)
6 passed, 0 failed
```

The traffic adapter is a restricted, immutable-image sidecar on the internal worker network. Its gRPC client disables proxies and retries and caps requests and responses at 64 KiB. A live declaration identity check occurs inside the worker after preflight. The token is delivered only to the worker process and used immediately for the local replay request. It is absent from shareable evidence, HAR, authenticated decrypted private evidence, manifests and reports. The report explicitly states that the deterministic local adapter is not human CAPTCHA-solving or third-party compatibility evidence.

Run `20261210T180036Z-ed6a84389fb5` exposed that the initial detector evaluation stopped at the issued challenge and did not report the later accepted replay. It produced no finding and is not counted as successful validation. The reference-response adapter now preserves requests-to-first-challenge but reports the final accepted-replay action. Run `20261210T180400Z-3a337a71db59` confirmed that scoring correction over the initial bounded JSON transport, but that transport conflicted with the PRD's gRPC and Protocol Buffers requirement. It was replaced before the final evidence above and is not the claimed protocol implementation.

No external challenge service, CAPTCHA provider, human solver, credential material, production target or payment flow was contacted. The independent adapter review and real human-operated adapter gates remain outstanding.

Authenticated discovery continuation:

```text
worker image=sha256:b156010d4536fb0d3687f15ac7662c40541cf3d76b4a1a16372829205c825635
worker image size=1,491,336,069 bytes
sanitized recorder SHA-256=a6f6093b5bfe8e9f6cf92c71766ed6c2d83198f9dc22c79f9f8cc20b0150ce9a

observe artifact=.botrange/discovery/20261210T182247Z/discovery.json
authenticated GET /api/account/profile request_state=sent
authenticated POST /api/account/preferences-preview request_state=blocked
authenticated-write-endpoints selector=unbound
the exact blocking reason is retained in failures

confirmed standard artifact=.botrange/discovery/20261210T182306Z/discovery.json
--authenticated-write-discovery --confirm-escalate standard
authenticated GET /api/account/profile request_state=sent
authenticated POST /api/account/preferences-preview request_state=sent
authenticated-write-endpoints selector=bound to /api/account/preferences-preview
failures=0

plan ID=f4c780a85898eee434b6a2899a71612c59886ea203ea5e36ada8a8abf7b2c27b
discovery source SHA-256=738f5b4c2b9e1239f75e387941ce9bc337c29e141551e48c8b83d699ed968286
manifest.v1 and both discovery.v1 schemas passed
durable username, password and secret-environment-name scan=absent
reference state after reset: accounts=0, orders=0, graphql_requests=0, challenges=0
clean state digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
remaining discovery containers=0, networks=0

go vet ./...
PASS
go test -race ./...
PASS
(cd reference-app && npm test)
7 passed, 0 failed
```

The recorder is mounted read-only only into the one ephemeral discovery worker. Docker receives referenced environment-variable names, not their values in command arguments, and the durable discovery input contains only the internal recorder path, success selector and recorder digest. Replay occurs before Fetch interception in the same browser, so the later crawl uses that session without writing cookies or a profile. A route state of `sent` proves only that Chromium request interception continued the request. BotRange does not claim the confirmed POST reached or was accepted by the application.

The first authenticated artifact, `20261210T182115Z`, established the session but the entry page received a local 429 after incidental favicon requests. It is not counted as successful evidence. The purpose-built fixture now uses data favicons so it does not spend unrelated request capacity. The detector threshold was not weakened. An earlier shell command placed environment assignments before the shell's `time` keyword and failed to parse, so it generated no traffic and is not product evidence.

No external target, production account, credential list or real write flow was exercised. Interactive MFA and attack-cell session handoff are still unavailable and are not implied by authenticated discovery.

Approved upstream proxy chaining:

```text
worker image=sha256:1bbd4f1f3220b930dbba69cf4039ab01da43940d9e2b87562b0d483b44f7b907
worker image size=1,491,347,562 bytes
plan ID=867c45d0568b0a94801b9490dcfd4a35b79add85ea3e4be8ca7ff07b9a79a816
planned cells=6
planning manifest.v1 schema passed

run_id=20261210T184622Z-867c45d0568b
elapsed=28.850 seconds
OAT-011 R0 attack plus five automated legitimate baseline strata
6/6 observed, unavailable=0, invalid_run=0, errors=0
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1 and six finding.v1 documents passed strict schemas
final manifest JWS valid
evidence hashes checked=22, failures=0
manifest upstream_proxy_enabled=true
manifest upstream_proxy_transport_evidence=may-be-altered
finding provenance names BotRange egress boundary and approved upstream proxy
remaining cell and egress containers=0, worker networks=0

discovery artifact=.botrange/discovery/20261210T184653Z/discovery.json
headed Chromium route=/catalog, status=200
options.upstream_proxy=true, failures=0, non_scoring=true
discovery.v1 schema passed
artifact states that the approved proxy may have altered transport evidence

restricted local proxy fixture: read-only rootfs, cap-drop=ALL,
no-new-privileges, 64 PIDs, 64 MiB memory, half a CPU, UID/GID 65532
fixture CONNECT count=56
unique fixture destination=172.20.0.2:8080
proxy fixture removed after validation
reference state after validation: accounts=0, orders=0, graphql_requests=0, challenges=0

go vet ./...
PASS
go test -race ./...
PASS
(cd tools/caddy && go test ./...)
PASS
(cd reference-app && npm test)
7 passed, 0 failed
```

`config.v1` accepts the chain only with explicit `approved: true`. The URL must be an unauthenticated HTTP origin, cannot equal the target, and must resolve from the gateway to loopback or a private address. Environment proxy settings are not used. The gateway validates scope and reserves budgets before contacting the proxy, repeats target resolution immediately before dispatch, chooses a validated address, and uses an IP-pinned CONNECT tunnel for both HTTP and HTTPS. The original Host header or TLS server name stays inside that tunnel. Proxy presence and its exact URL are pinned into deterministic plan and manifest provenance. Replay rejects a missing or changed proxy.

The first focused HTTP unit exposed that Go's standard absolute-form proxy writer replaced an IP-pinned request authority with the original virtual Host. That would have let the upstream proxy resolve the hostname itself. The implementation now uses CONNECT for the pinned IP and sends the original Host only inside the tunnel. The corrected HTTP and HTTPS tests both pass, including a second aggregate-capped request denied before any proxy hop. This diagnostic failure produced no external or durable traffic artifact.

Run `20261210T184152Z-867c45d0568b` and discovery artifact `20261210T184257Z` completed successfully on the first proxy image, but the internal gateway then gained redundant URL path, query and fragment validation and the fixture narrowed ports to numeric values. The source-matching final evidence is the later run and discovery artifact above. The earlier successful artifacts are retained locally but are not the final checkpoint evidence.

The live proxy was a purpose-built local fixture that rejects hostnames and non-private destinations. It is not ZAP, Burp, third-party proxy or independent containment evidence. No external proxy, target or service was contacted. Proxy credentials remain unsupported rather than being persisted in configuration.

Interactive MFA and authenticated attack-cell handoff:

```text
reference build=reference.v9
worker image=sha256:26f4494ef03f1c0cf514f98280cc51b581e84ed9d594b6fad2772e7e7d9a9edd
recording SHA-256=39894078bc7284bb1f9a08418eaf37fa957c3eb637c05b4201a544f7cba647bd

auth validate: 9 steps, 2 named secret references, interactive_mfa=true
auth artifact=.botrange/auth/20261210T191100Z/auth-result.json
auth replay: paused at recorder step 7, resumed after one-time standard-input handshake
state=authenticated, final_path=/mfa, cookies_persisted=false
interactive_mfa=true, mfa_completed=true
auth-replay.v1 schema passed

normal plan: authenticated OAT-006 R2 cell=planned
CI plan: same cell=skipped
CI reason=interactive MFA is required and CI cannot supply a user completion channel
CI run=20261210T191332Z-0f8123c56187, observed=5/6, skipped=1, errors=0
CI manifest.v1 and report.v1 schemas passed

run_id=20261210T191232Z-e8654f481c9c
plan_id=e8654f481c9cac86d1875de7a01515d1d0a3639d702a88892a159914142c7fbf
OAT-006 R2 attack plus five automated legitimate baseline strata
6/6 observed, unavailable=0, invalid_run=0, errors=0
authenticated attack requests=14, mutations=9
protected /expedite responses include 200 and detector policy responses, never 401
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1 and six finding.v1 documents passed strict schemas
evidence hashes checked=23, failures=0
durable MFA code, synthetic password and username matches=0
remaining cell and egress containers=0, worker networks=0
```

Authentication bootstrap requests pass through the same fail-closed gateway and consume the cell and aggregate caps. They are not included in scored detector observations, and the manifest records that limitation. The recording is mounted read-only only into the planned authenticated cell. Its host path is removed from deterministic plan identity, while its exact digest changes the plan. The session and cookies remain inside the same R2 browser process and disappear with the worker.

The first attack-cell attempt placed the config outside the workspace, so runtime lookup failed before traffic. A second attempt exposed a relative bind-mount path and led to absolute recording-path resolution. Runs with rates of two and five requests per second correctly failed closed during the authentication burst; the bounded scenario and example now declare ten, the compiled maximum. A later run exhausted an intentionally undersized aggregate request cap of 50 after five cells; the example now budgets 100 for the six-cell matrix. Cross-cell starts wait for the one-second aggregate sliding window so one completed worker cannot cause the next worker's bootstrap to exceed the configured rate. None of these failed runs is claimed as successful evidence.

An earlier successful run used a database-seeded fixture account, so the overall initial and final state digests differed when cleanup removed it. The current `reference.v9` fixture instead has a fixed local-only synthetic identity that does not enter state. The final source-matching run above began and ended at the clean digest. The fixed fixture code is not a production credential, and all traffic remained inside the purpose-built local target.

Authenticated discovery still refuses MFA because it has no operator completion channel. This does not block the independently implemented local replay and authenticated attack-cell path. No real account, OTP service, external target, credential list, payment flow, keychain or secret-provider integration was exercised. Human usability and independent credential-handling review remain pending.

## ASVS 5.0 mapping registry continuation

```text
registry schema=owasp-mapping-registry.v1
registry version=2026.12.10.1
registry entries=21, OAT-001 through OAT-021
ASVS version=5.0.0
API Security version=2023
independent review=pending
scoring version=0.1.0-alpha.3
compatibility contracts=23

official source SHA-256 verification:
c396a9fc70a64ea6bccba608b482a99750f00f0ad6c283d6fbdd5c4d936040a3 API Security Top 10 2023
6c906ac81c73b4fa3a065ac95fa776544bb6c237790bc76ebf23de430da88864 ASVS 4.0.3 to 5.0.0 mapping
8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311 ASVS 5.0.0 requirements
a81b44cbfc9fb7de0284c16974c8995ea9e9e13575d02d2eb53929b0eec13568 OAT ontology

go test ./...
PASS
go vet ./...
PASS
```

The planner fails closed if the embedded registry cannot be validated and includes its digest in the deterministic plan ID. Reports always retain all 21 OAT evidence rows, including unselected rows as `untested`. Scenario catalog validation rejects ASVS and API Security identifiers so a stale scenario-local mapping cannot silently replace the registry. The official files were downloaded only to verify the pinned hashes; no traffic target was contacted. Mapping judgments remain first-party engineering work and are not an independent review or release-readiness claim.

Source-matching local registry run:

```text
worker image=sha256:271fac162af0bab2390dc96afb99fe16eb347453370e6f3b135823bac4c4c02e
run_id=20261210T192701Z-5e95f138fd5d
plan_id=5e95f138fd5d9f62c1d42883114e66fe5187ebdba7c184d7c84ce553196b391b
OAT-018 R0 attack plus six automated baseline strata
7/7 observed, unavailable=0, invalid_run=0, errors=0
OWASP evidence rows=21
registry SHA-256=2ab99a65c552179484ab5628c0938d46ac3469d3f77106b68000c3251e41c654
OAT-018 state=tested, ASVS-5.0.0-V2.4.1, API9:2023, OWASP-CRS-913
independent review=pending
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1, seven finding.v1 and seven encrypted-evidence.v1 documents passed
final manifest JWS valid
evidence hashes checked=25, failures=0
manifest reconstruction preserved plan ID and registry digest
offline HTML external resources=0
remaining scoped containers and networks=0
```

All executed traffic in this validation used the purpose-built loopback reference fixture. The report states that a tested mapping is bounded scenario evidence, not application-wide compliance or exposure.

Live OCI cleanup-failure injection:

```text
schema=cleanup-conformance.v1
oci_command=docker
first_failure_observed=true
later_target_network_removed=true
scoped_cleanup_complete=true
failure=first internal network retained an attached purpose-built endpoint
cleanup-conformance.v1 schema passed
remaining cleanup probe containers=0
remaining cleanup probe networks=0
```

The probe container was read-only, capability-dropped, no-new-privileges, limited to 16 PIDs, 32 MiB, and 0.1 CPU on its own internal network. The real Docker daemon rejected removal of that attached network. The ordinary cleanup routine continued to and removed the second scoped network, then the bounded fallback removed the blocker and first network. The probe sent no traffic and never joined the reference target network. This is local first-party engineering evidence, not independent containment or stress review.

Resolver-backed ownership verification:

```text
go test -race ./internal/ownership ./internal/scope
PASS
local DNS transport=UDP loopback
address query=owned.example
TXT query=_botrange.owned.example
proof method=dns_txt
target connection attempts=0
ownership-proof.v1 schema passed
```

The integration fixture supplies a public-looking address only to exercise the external-scope resolver path, then returns a complete valid TXT proof from the same loopback DNS server. A valid DNS proof ends verification before the well-known HTTP fallback, so the represented target receives no connection. Production code still uses the system resolver, revalidates resolved addresses, and uses the scope-pinned dialer for the well-known fallback. Decoder coverage rejects unknown proof fields and trailing JSON, and diagnostics now retain invalid-proof, HTTP-status, read-limit, and resolver causes. No real external target was exercised.

macOS Keychain authentication source:

```text
temporary keychain item lookup through /usr/bin/security=passed
auth secrets-check: count=2, providers=macos-keychain
values_printed=false, traffic_sent=false
environment variables for both Recorder references=unset

run_id=20261210T194333Z-1eff094dc894
plan_id=1eff094dc894c18b06994fc658d60b1c94cfe6c876ebc9be8c7d17bdeb88babc
OAT-006 R2 authenticated attack plus five automated baseline strata
6/6 observed, unavailable=0, invalid_run=0, errors=0
scoring version=0.1.0-alpha.3
secret provider provenance=macos-keychain, secret count=2
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1, six finding.v1 and six encrypted-evidence.v1 documents passed
evidence hashes checked=23, failures=0
durable credential, MFA code, keychain service, account and path matches=0
temporary keychain remaining=false
remaining scoped containers and networks=0
```

The integration created a separate temporary keychain containing only the fixed local reference username and password, did not add it to the user's default search list, used it for the full isolated MFA attack-cell path, and deleted it afterward. BotRange's lookup command passes only service, account and optional keychain path as arguments. Secret values enter the Docker client through its process environment and are zeroed from mutable Go byte buffers after execution. Immutable Go strings, the operating system, the Security framework and Docker can hold transient copies, so perfect memory erasure is not claimed. This is synthetic local engineering evidence, not an independent credential-handling or human usability review.

Interactive posture confirmation:

```text
command=bin/botrange run --config .botrange/authenticated-config.yaml
explicit posture flag omitted
terminal prompt=Confirm standard posture for run by typing "standard"
exact input=standard
separate MFA prompt completed with the fixed local fixture code

run_id=20261210T195059Z-111acfbdef02
plan_id=111acfbdef02bec136da3133839fc896e56985bf00e8056596a10a3b54af3696
6/6 observed, unavailable=0, invalid_run=0, errors=0
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1, six finding.v1 and six encrypted-evidence.v1 documents passed
evidence hashes checked=23, failures=0
durable username, password and MFA fixture values=absent
remaining scoped containers and networks=0
```

The prompt is used only when standard or aggressive posture lacks a confirmation flag and standard input is a real terminal. Mismatched flags, nonterminal input, surrounding whitespace, empty input and input over 128 bytes fail before traffic. Run, replay, authenticated replay and active discovery use the shared confirmation function. Read-only observe discovery does not prompt.

The immediately preceding prompt run, `20261210T194815Z-111acfbdef02`, retained one headed baseline as `unavailable` after Chromium could not dynamically import the local BotD module. Direct inspection found the pinned module healthy, and the next identical local run above observed all cells. The failed run is not successful detector evidence. It also exposed that one worker error was duplicated as a container error and a result error. The orchestrator now reports the validated worker result once while retaining separate diagnostics when a result is missing or malformed.

Named route-template materialization and pacing boundary:

```text
worker image=sha256:4ce414112a9bbb528b2b838f0969b312cb03435a81fa19452f40c76c36079303
worker image size=1,491,526,932 bytes
supplied discovery artifact=.botrange/discovery/20261210T195456Z/discovery.json
supplied routes=/catalog and /products/{product_id}
public-catalog selector=bound, other fixed selectors retained unbound

run_id=20261210T195720Z-8ab57b7004d7
plan_id=8ab57b7004d796be43b0c0a897d2f8daa4813b62e036d93460d9914c4f55bcaa
OAT-011 R0 attack cells plus six automated baseline strata
9/9 observed, unavailable=0, invalid_run=0, errors=0
materialized paths=/products/1 through /products/4
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1, nine finding.v1 and nine encrypted-evidence.v1 documents passed
final manifest JWS valid
evidence hashes checked=31, failures=0
remaining scoped containers and networks=0
```

The route binder accepts one to eight names matching a bounded identifier grammar and replaces each only with the escaped final segment of the scenario's predeclared synthetic path. It rejects malformed braces, control characters, overlong fixture values, too many parameters and a final path over 2,048 bytes. This does not invent a successful target response. A materialized path that the target does not serve remains real traffic evidence with its actual outcome.

The first source-matching attempt, `20261210T195506Z-8ab57b7004d7`, proved the named path expansion but retained the final baseline as `invalid_run`. Exact 500 millisecond pacing against a strict two-request rolling window placed reset verification just inside the boundary and the gateway correctly denied it. The worker now adds a deterministic 10 millisecond guard band to the minimum interval derived from each rate cap. The repeated run above passed without relaxing the gateway cap. The failed attempt is not counted as successful run evidence.

Contributor scenario validation:

```text
command=bin/botrange scenario validate docs/examples/scenario-read-only.yaml
scenario_validation=passed
schema=scenario.v1
id=contributor-catalog-read
version=1
sha256=075f1846edffaca9dd7e582c65510b24b72a1e3e371ffaca3b6b0efba0365b6c
traffic sent=none

go test ./internal/scenario ./internal/cli
PASS
```

The file validator accepts only a regular file of at most 256 KiB, uses strict known-field YAML decoding, rejects a second YAML document, applies the published JSON Schema and semantic safety checks, and prints the exact source digest. [The authoring guide](scenario-authoring.md) explains posture, budgets, cleanup, registry-owned mappings and the code review required for new worker actions. The stale illustrative PRD snippet was corrected to the actual `scenario.v1` field names and compiled ceilings. This command validates source only. It does not dynamically load a scenario into a run or claim detector support.

Detached clean-worktree quickstart on the same host:

```text
source checkpoint=6023a55
worktree state=detached, no tracked or untracked files before quickstart
Go=1.27.0 darwin/arm64
Docker=29.3.0 build 5927d80c76
worker image=sha256:03772016dc00a92dd41541d01bb61c7d050fe53e1a56247ddbbaf2f4b2bcaf84
worker image size=1,491,528,521 bytes

commands:
make build
make image
bin/botrange init
time bin/botrange run

run_id=20261210T200241Z-7146f67f613e
plan_id=7146f67f613e710578ebd3f0fc662f43aa715c6592345bd4e23342466321e5d9
elapsed=1 minute 36.64 seconds
planned=18, observed=15, skipped=3
unavailable=0, invalid_run=0, errors=0
three OAT-008 cells skipped because observe is below their standard minimum posture
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest.v1, report.v1, 15 finding.v1 and 15 encrypted-evidence.v1 documents passed
final manifest JWS valid
evidence hashes checked=52, failures=0
reconstruction plan ID, cells and scenario hashes equal
remaining scoped containers and networks=0
detached worktree and generated local state removed
```

This validation started from a clean checkout view but reused the same macOS host, local Docker daemon, layer cache and previously installed prerequisites. It is not clean-machine, second-host or unassisted design-partner evidence. No release artifact was published and no external target was contacted.

Apache Parquet trace export:

```text
implementation=github.com/apache/arrow-go/v18 v18.9.0
schema=botrange.trace.parquet.v1
source run=20261210T195720Z-8ab57b7004d7
rows=9, one per planned cell
columns=34
output bytes=8,567
SHA-256=fee52687b70ca9edd5217e1d54dd82da4add27fcd7e58df3449ab863729eaa7f
file mode=0640
official Arrow Parquet reader opened the file and reported the expected rows and columns
```

The exporter strictly decodes a bounded manifest and results document, rejects unknown, duplicate or manifest-mismatched result cells, retains absent results as `missing`, and refuses to overwrite an existing output. The table contains no request URL, header, body, cookie, token, screenshot or decrypted evidence field. Unit coverage reads the output back through Arrow's Parquet reader and checks that a missing planned cell remains a row. This is a local research artifact, not a public dataset or comparative benchmark.

Aggregate-only leaderboard format and verifier:

```text
source run=20261210T195720Z-8ab57b7004d7
submission schema=leaderboard-submission.v1
verification schema=leaderboard-verification.v1
submission bytes=4,759
submission SHA-256=3073dffb176c2c76113d1130c6443ca459283848a31009beb5f7eae78b7c4227
verification bytes=565
verification SHA-256=60dad00f8577d1dfc23e3487208ba8371e756eea48c4b872da9e852aeb5eba9b
evidence hashes verified=31
coverage=9/9 observed
technical_valid=true
publication_ready=false
counsel_review=pending
publication_policy=pending
independent_reproduction=pending
both strict local schemas passed
compatibility contracts=26

go test -race ./internal/leaderboard ./internal/compatibility ./internal/cli
PASS
go vet ./internal/leaderboard ./internal/compatibility ./internal/cli
PASS
```

The submission contains aggregate OAT classification and mitigation metrics, Wilson intervals, automated-baseline false-positive metrics, coverage and a bounded environment summary. It contains no finding, route, target URL, request, response, secret, screenshot or reproduction field. Preparation verifies the exact manifest JWS and every evidence file named by the signed manifest. Verification reconstructs the entire submission from those source artifacts and rejects any difference. Focused tests reject changed evidence, a forged human approval, trailing or unknown data through strict decoding, and output overwrite. The commands perform no network activity and nothing was uploaded or published. Technical validity is not legal approval, publication approval or independent reproduction.

Local egress performance conformance:

```text
command=bin/botrange conformance performance --samples 101
schema=egress-performance.v1
fixture=in-process-loopback-http-pass-through
warmup samples=10
paired samples=101
direct median=0.054167 ms
gateway median=0.121417 ms
median overhead=0.067916 ms
p95 overhead=0.136000 ms
required maximum median overhead=5.000000 ms
capture enabled=false
detector adapter enabled=false
target requests=222
identity leakage observed=false
pass=true
strict local schema passed
compatibility contracts=27
```

The measurement alternates request order, reuses separate direct and proxy transports, verifies gateway provenance and rejects target-visible cell identity. It measures the complete in-process HTTP pass-through boundary, including scope validation, budget reservation, proxy handling and response forwarding, while excluding evidence capture and detector-adapter time. It does not measure container networking, target processing, Internet latency, throughput or maximum capacity.

SQLite run index and privacy-bounded event stream:

```text
implementation=modernc.org/sqlite v1.64.0, pure Go, BSD-3-Clause
database=.botrange/runs/index.sqlite
database mode=0640
event schema=run-event.v1
index query schema=run-index.v1
compatibility contracts=29
source run=20261210T203148Z-5e95f138fd5d
source coverage=7/7 observed, error_count=0
source event records=8
source event SHA-256=db1d1bcd21018b45c047ea931e9b180557b2151eb4c99d86dc6a16ef19aeaad1
source manifest SHA-256=6ca2e13b9f3ff0b030e4cddcdaf67c28039d98c17e4baeab70a93c1d4a6a3740
source report SHA-256=e7014dad3cfa5c6fe5f0e4cfdde7f058e8cac0e01d6d3ee19ff978b9555ffa33
source manifest and report strict schemas passed
eight event records passed run-event.v1
final manifest JWS valid
manifest event hash matched file
all 25 evidence hashes matched
plan reconstruction preserved plan ID, cells and scenario hashes
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1

replay run=20261210T203437Z-580f78dc2798
replay coverage=1/1 observed, error_count=0
replay manifest, report, two events and run-index query passed strict schemas
replay final manifest JWS valid
run-index rows=2
remaining scoped containers and worker networks=0
```

The index is a local projection, not a telemetry database. It stores aggregate coverage, environment identities, artifact-relative paths and exact hashes, but no URL, request, response, header, body, cookie, token, detector signal, screenshot or decrypted evidence. The JSONL stream records one bounded cell summary plus one run summary and is hashed into the signed manifest. Transactional upserts, strict run-directory paths, symlink rejection and bounded artifact hashing are tested. Retention reconciles rows whose strict run directory was removed. Full runs and finding replays both write the event stream and index. The detailed file artifacts remain authoritative.

Final committed-source local checkpoint:

```text
source commit=5f66f80
worker image=sha256:f273c530a5a2f09b5faebf7ede00220cf9e232a76cf431a663c31482743272af
worker image size=1,520,022,483 bytes
run_id=20261210T203740Z-5e95f138fd5d
plan_id=5e95f138fd5d9f62c1d42883114e66fe5187ebdba7c184d7c84ce553196b391b
elapsed=38.580 seconds
OAT-018 R0 attack plus six automated baseline strata
7/7 observed, unavailable=0, invalid_run=0, errors=0
initial and final target digest=d849db38041effd2d49e4d7300114a7f7214b65659738c733b69d54b94f6dbb1
manifest SHA-256=0700f79159b235268ef9360997b270dd9d42193190bac6c88a7c8775db46aa60
report SHA-256=9ce15671c73000bee5c6def4a19c85eec743ff25648b8b122bb449f5bfa052ab
event SHA-256=6d99ee3c420e2a69a923024f54a527b694b925002aee361a827c9b846880a715
manifest.v1, report.v1, eight run-event.v1, seven finding.v1 and seven encrypted-evidence.v1 documents passed
final manifest JWS valid
leaderboard evidence hashes verified=25
leaderboard submission and verification schemas passed
publication_ready=false, every human gate=pending
Parquet rows=7, bytes=8,344, SHA-256=bd084eedc8bdeb4a6c6313bfee380b32ee0783a748ad47aadc05757ab07c788c
run-index row hashes equal the manifest, report and event files
plan reconstruction preserved plan ID, cells and scenario hashes
remaining scoped cell containers, gateways and worker networks=0

go test -race ./...
PASS
go vet ./...
PASS
(cd tools/caddy && go test ./...)
PASS
(cd tools/quicprobe && go test ./...)
PASS
(cd reference-app && npm test)
9 passed, 0 failed
(cd sdk/python && .venv/bin/python -m unittest -v test_sdk.py)
2 passed, 0 failed
(cd sdk/typescript && npm run build && npm test)
2 passed, 0 failed
```

The first combined SDK validation command used the nonexistent `sdk/python/tests` discovery directory under host Python 3.15 and stopped with `Start directory is not importable: 'tests'`. It sent no traffic and changed no source. The corrected repository-local virtual-environment command above ran the actual two Python SDK tests successfully, followed by both TypeScript SDK tests.

The final traffic run used only the purpose-built loopback reference fixture. The one medium finding reports a real detector classification without mitigation; it is not a fabricated detector claim. The automated baseline and its limitations remain explicit. No external target, production service, credential list, real payment flow, package publication, deployment or release workflow was used.

### A01 trusted HTTPS boundary checkpoint

```text
go version go1.27.0 darwin/arm64
Docker client 29.3.0, server 29.9.3

go test ./...
PASS

make build
PASS
make image
image=sha256:aa33db1d59049bbc781819eead7e1c96ac4c316fb9ec5ce8bf0b6479ae12f06c
size=1,520,191,685 bytes

focused real TLS fixture behavior:
opaque CONNECT without credentials=403 https-inspection-unavailable, zero budget charged
observe GET=allowed, POST with zero mutation budget=forbidden before target
multiple requests in one TLS connection=independently reserved
worker to gateway protocol=HTTP/2
gateway to direct target protocol=HTTP/2
simultaneous stream above cell concurrency=forbidden before target
first 429 and first 500=observed, next request=403 health-kill
redirect to a different local TLS authority=denied, escape fixture calls=0
blind proxy authorization, cell ID and internal X-BotRange headers at target=absent
approved upstream proxy=used only after request enforcement, target TLS validated by gateway
dynamic exact subdomain certificate=stable worker SPKI pin

run_id=20261210T222725Z-5e95f138fd5d
plan_id=5e95f138fd5d9f62c1d42883114e66fe5187ebdba7c184d7c84ce553196b391b
OAT-018 R0 plus six automated baseline strata
7/7 observed, unavailable=0, invalid_run=0, errors=0
manifest.v1, report.v1, seven finding.v1 and seven encrypted-evidence.v1 documents passed
final manifest JWS valid
evidence hashes verified=25
publication_ready=false, every human gate=pending
reconstructed plan ID and cells matched
remaining scoped cell containers, gateways, worker networks, reference container and reference network=0
```

The TLS fixtures use purpose-built local `httptest` servers only. The OCI reference run uses its local internal HTTP origin, so it validates the built image, secret-file argument path for ordinary execution and the broader run pipeline, but it is not represented as a containerized HTTPS fixture. No external target or production service was contacted.

### A02 independent business-outcome checkpoint

```text
go test ./...
PASS

end-to-end worker counterexample:
target mutation status=201 Created
detector classification=automation
detector action=block
business effect=completed
business outcome observer=worker
completed=1, prevented=0, unobserved=0

focused outcome regressions:
successful mutation followed by block=completed with completed and prevented counts retained
unresolved challenge=unobserved
scenario without assertion=unobserved
prevented plus transport-unknown evidence=unobserved

run_id=20261210T224204Z-42677d560c8e
plan_id=42677d560c8e29e92b20cf79fd589ae9a10db5e2849844b2bccb24171c9cd7fa
OAT-008 R0 plus six automated baseline strata
7/7 observed, unavailable=0, invalid_run=0, errors=0
attack detector action=throttle
attack business effect=completed
attack target outcome counts: attempts=8, completed=1, prevented=7, unobserved=0
business outcome observer=worker
manifest.v1, report.v1, seven finding.v1 and seven encrypted-evidence.v1 documents passed
final manifest JWS valid
remaining scoped cell containers, gateways, worker networks, reference container and reference network=0
```

The first OAT-008 validation run exposed the reference login's target-owned successful 303 response as an undeclared status, so the evaluator correctly left the result unobserved. The catalog assertion was corrected to include the fixture's successful 302 and 303 login redirects, and the second run above produced one independently observed completion. This did not weaken any egress budget or detector threshold. No response body or detector action is used to decide completion.

### A03 complete dimensional-report checkpoint

```text
go test ./internal/scoring ./internal/report ./internal/schemaio
PASS

go test ./...
PASS

go vet ./...
PASS

mixed-dimension regression:
R0 script undeclared=3 observed cells kept as one exact stratum
R1 script signed_invalid=1 unavailable cell retained with its reason
R2 model validly_signed=1 observed plus 1 missing cell retained
all 6 planned cells=6 cell-matrix rows=6 cells across exact attack strata
R0 classification=2/3, state=observed, Wilson 95 percent interval present
R1 classification=unavailable, unavailable coverage=1

make build
PASS
make image
image=sha256:6e724bc6aebf5300d3deb5e8ec1220462be5ff99be5d707c943c136760e52fe8

run_id=20261210T225353Z-e467dd66712f
OAT-011 R0 attack identities plus six automated baseline strata
9/9 observed, unavailable=0, invalid_run=0, errors=0, missing=0
manifest cells=9, report cell-matrix rows=9, unique cell IDs=9
attack cells=3, exact attack strata=3, stratum planned totals=3
cell-matrix runtimes=R0 and R2
cell-matrix identities=declared, undeclared and validly_signed
manifest.v1 and report.v1 strict schemas passed
all nine manifest cell IDs matched JSON and offline HTML cell matrices
nine finding.v1 and nine encrypted-evidence.v1 documents passed
final manifest JWS valid
remaining scoped cell containers, gateways, worker networks, reference container and reference network=0
```

The first evidence-validation command used the nonexistent top-level `run/evidence` path and is not counted. The corrected command validated `cells/*/evidence/shareable.json` and `cells/*/evidence/private.enc.json`, finding nine of each. The run used only the purpose-built local reference fixture. No external target, production service or live vendor integration was contacted.

### A04 external target lifecycle checkpoint

```text
go test ./internal/worker ./internal/config ./internal/planner ./internal/scenario ./internal/targetfixture ./internal/ocirun
PASS

docker build --pull=false -t botrange:dev .
image=sha256:7e12c74d7a56d60732393fd2bc5c507c2cd6bfd887a9516f3342b9f651bc70f9
size=1,520,282,708 bytes

BOTRANGE_OCI_INTEGRATION=1 go test -count=1 \
  -run TestOCIReadOnlyR0AndR2RunAgainstOwnedTargetWithoutReferenceEndpoints \
  -v ./internal/ocirun
PASS in 12.45 seconds

owned fixture R0=observed/allow, mutations=0, state_reset=not_applicable
owned fixture R2=observed/allow, mutations=0, state_reset=not_applicable
owned fixture requests to /_botrange/state, /_botrange/reset and /assets/botd.esm.js=0
missing managed hook=unavailable
missing-hook browser, scenario and reset requests=0

go vet ./...
PASS

go test -race ./...
PASS

make build
PASS

go test -run TestPublishedSchemasCompile -v ./internal/schemaio
25/25 published schemas compiled
```

The first R2 OCI attempt is not counted as success. It exposed nil screenshot selectors serialized as non-iterable JavaScript `null`; screenshot evidence failed and the cell became `invalid_run`. Selector normalization plus focused encoding coverage corrected it. The next attempt exposed an incidental Chromium favicon request consuming the enforced rate budget. The fixture now uses an inline favicon, and its unit test locks the network-silent page contract without weakening the budget. The first strict lifecycle schema validation is also not counted: it exposed unsupported large regular-expression repetition. A second config-schema compilation exposed older unsupported Unicode escapes in Keychain metadata patterns. Explicit length bounds, validator-supported patterns and the all-schema compilation regression corrected both defects.

```text
run_id=20261210T231834Z-49528b80df2c
OAT-011 R0 attack identities plus six automated baseline strata
9/9 observed, unavailable=0, invalid_run=0, errors=0, missing=0
manifest.v1 and report.v1 strict schemas passed
nine finding.v1 and nine encrypted-evidence.v1 documents passed
final manifest JWS valid
remaining scoped cell containers, gateways, worker networks, reference container and reference network=0
```

The lifecycle run used only the purpose-built local reference target. The separate owned fixture exposed ordinary read routes only and deliberately omitted BotRange reference and BotD endpoints. No external target, production service, credential list, payment flow or live vendor integration was contacted.

### A05 runtime implementation checkpoint

R1 transport validation used only purpose-built local raw TLS fixtures. The target side observed the final connection, not a proxy-reported worker fingerprint.

```text
go test -race ./...
PASS

go vet ./...
PASS

make build
PASS

raw R1 TLS fixture:
negotiated protocol=h2
target-observed Chrome 150 profile cipher and extension traits present
HTTP/2 SETTINGS=1:65536, 2:0, 4:6291456, 6:262144
pseudo-header order=:method, :authority, :scheme, :path
blind target-visible labels=0

docker build -t botrange:dev .
image=sha256:ae3eaab16a9f96dab8f6095dc42d605669c75e468490b19d76d34269261f694d

BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test -count=1 \
  -run TestOCIReadOnlyR0R2AndR3RunAgainstOwnedTargetWithoutReferenceEndpoints \
  -v ./internal/ocirun
PASS in 23.78 seconds
```

The gated OCI test used an owned local fixture without BotRange reference endpoints. It observed R0, R2 and R3, verified actual Chromium version evidence, verified `navigator.webdriver=undefined` for the named R3 profile, observed increasing history state, required contiguous observation sequences, and left no scoped containers or networks.

The five-trial managed reference run was:

```text
run_id=20261211T000321Z-bceb58e9f5bf
planned cells=10, observed=10, unavailable=0, invalid_run=0
R3 trials=5/5 observed, state_reset=clean for all five
automated baselines=5/5 observed, state_reset=clean for all five
R3 trial metric state=observed, denominator=5
R3 runtime observations=60, navigator.webdriver undefined=60
observation sequences contiguous=true
manifest.v1, report.v1 and ten finding.v1 documents passed
evidence hashes checked=39, failures=0
final manifest JWS valid
reconstructed cells=10, exact cell comparison passed
remaining scoped cell containers, gateway and worker networks=0
```

Two earlier managed runs with 6/10 observed are not counted as success. The first exposed that browser-origin lifecycle control requests could be rejected by the target WAF. Lifecycle control now uses a separate blind, unsigned HTTP control path through the same gateway and shares the cell request pacer. The second proved that the browser initial navigation occurred before the scenario reset, inherited detector state, received a throttled bootstrap page and consumed an extra hidden request. Managed setup now precedes browser construction, without raising per-cell or aggregate caps. Regression coverage also proves that lifecycle control does not inherit declared experiment labels while scenario traffic still does.

R1's `chrome-150-non-psk` name is limited to the actual pinned `tls-client` target-connection profile. HTTP/3 is disabled, JA4 is unavailable, and the egress boundary prevents worker fingerprint attribution. R3's `hardened-browser-automation-v1` is a bounded automation configuration, not a claim of human equivalence or detector evasion. The exact `fhttp` v0.7.3 distribution license remains unresolved and blocks release distribution even though the tagged parent `tls-client` source is BSD-3-Clause.

### A06 interactive model checkpoint

```text
make ci
actionlint
shellcheck scripts/stage-ci-artifacts.sh scripts/stage-ci-artifacts_test.sh
PASS

model modes=prerecorded, interactive_oci, interactive_host
official Go MCP SDK protocol=mcp-streamable-http-v1
controller image requirement=sha256 image ID or repository digest
controller network=dedicated internal network with no gateway
controller mounts=one read-only per-cell session-token file
worker forwarding=IPv4 off, IPv6 off
fixed actions=catalog, search, open_product, finish
action cap=20 with final slot reserved for finish

local run=20261211T021447Z-96fc0f58b078
planned=20, observed=20, unavailable=0, failed=0
model trials=5, unique trials=5, unique seeds=5
automated baselines=15, observed=15
model classification rate=5/5 with Wilson 95 percent interval
model mitigation rate=5/5 with Wilson 95 percent interval
actual prevented feedback trials=5/5, target status=429
model-action-transcript.v1 documents=5, strict validation passed
finding.v1 documents=20, strict validation passed
encrypted-evidence.v1 documents=20, strict validation passed
private bundles authenticated in memory=20
evidence hashes checked=77, failures=0
manifest.v1 and report.v1 passed
final manifest JWS valid
reconstructed cells=20, exact comparison passed
durable model search URLs=http://reference:8080/search?q=%5BREDACTED%5D
raw model parameters and bearer values found in durable inputs and shareable evidence=0
controller-to-local-target probe=network is unreachable
remaining scoped workers, controllers, gateways and internal networks=0

final source image=sha256:ea0289e9b34958cb7f19e8d23f49c353cb9294c5f306f7a8cd5cd37e17544bc8
source-matching image SBOM packages=525, relationships=13613
```

The successful run used only the purpose-built local reference target. The five controllers adapted to actual bounded feedback by stopping after the target returned 429 and calling `finish`; no detector internals, headers, URLs, bodies or credentials were returned through MCP. The privacy-bounded transcript stores action parameter hashes, not values. Search parameters are also redacted before shareable and encrypted durable HTTP evidence.

Run `20261211T020407Z-60421bcabdb6` is retained as negative validation evidence. Its five interactive cells passed, but the temporary validation config set 100 aggregate requests and 20 mutations for a deterministic 20-cell plan. The gateway exhausted those caps and preserved seven baselines as unavailable, producing 13/20 observed. The final fixture restored the repository's established bounded quickstart caps of 300 requests and 80 mutations without changing per-cell scenario caps, pacing, concurrency, timeout or enforcement logic. A later 10/20 run was intentionally canceled after the model cells so IPv4 and IPv6 forwarding could be disabled before final validation; operator cancellation cleaned all scoped resources.

The deterministic offline controller and its `probe_blocked_feedback` setting are conformance fixtures, not model intelligence. An immutable offline controller image remains supported, but it is no longer required for ordinary provider-backed use. The host inference mode below reaches the provider only from the host broker and does not add provider egress to the worker. Independent controller security, model behavior and usability review remain pending.

#### A06 host inference provider continuation

```text
provider adapter=openai-responses-v1
provider endpoint=https://api.openai.com/v1/responses
live or paid provider requests=0
provider persistence request=store false
parallel tool calls=false
tool choice=required
host broker=botrange-host-inference-broker-v1
host-to-worker channel=docker exec stdio to worker-loopback MCP
worker provider egress=none
worker published control ports=0
credential sources=environment, macOS Keychain generic password
credential values in config, settings, manifest, container inspection or evidence=0
typed limits=turns, cumulative input tokens, cumulative output tokens, timeout

go test ./...=passed
go test -race ./...=passed
temporary synthetic macOS Keychain integration=passed
CLI provider, model and limits plan override=passed
strict manifest without credential reference=passed
OpenAI wire fixture tool loop=passed without external request
provider cancellation, worker-action timeout, turn, token and response-body limits=passed
missing token usage and limits outside compiled ceilings fail before worker actions=passed
provider HTTP error bodies excluded from returned and durable diagnostics=passed
provider timeout outcome and fixed evidence-safe error categories=passed
deterministic plan independent of local credential lookup metadata=passed
public model-identifier validation rejects credential-shaped values before planning=passed
model bridge partial-write, cancellable-read and scoped-target regressions=passed
make ci=passed
source-matching image=sha256:86ea181003d5ac99de5e32cba44a1d8620b8790196a8a50454aa8a5dc2e8ccc1

BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test -count=1 \
  -run '^TestOCIHostInferenceBrokerEndToEndWithDeterministicProvider$' \
  -v ./internal/ocirun
PASS in 5.65 seconds
owned-fixture feedback sequence=200, 404, finish
forced provider timeout=typed timeout session, zero fabricated provider turns
timeout cleanup=fresh three-second local bridge wrote strict finish transcript and worker result
model-action-transcript.v1 strict validation=passed
model-provider-session.v1 strict validation=passed
provider evidence records=1
raw query, raw response IDs, credential value and credential environment name in run files=0
worker networks=1 internal network
worker published ports=0
remaining scoped worker and controller containers=0
```

The real adapter implements the official Responses API function-tool shape, replays bounded provider output items for a stateless tool loop, requires exactly one function call per response, caps response bodies, disables redirects and proxies, requires TLS 1.2 or newer, and never records provider response bodies. Provider feedback contains only action state, request and byte counts, response statuses and a bounded error category. Provider and worker errors remain transient and session evidence stores fixed categories, preventing upstream diagnostic text from entering shareable artifacts. The deterministic provider test is control-boundary evidence, not model-quality evidence. Live OpenAI account compatibility, provider terms, Podman bridge behavior, adversarial provider behavior and independent credential-handling review remain outstanding.

The first hosted CI run after this checkpoint, `48697503979`, failed rather than confirming the local result. The race-enabled MFA handshake test saw `read worker output: read |0: file already closed`. The helper had called `Wait` before its stdout and stderr scanners completed, allowing the command package to close the pipe during a scan. Commit `6f4ad59` now waits for both scanners before calling `Wait`, protects shared buffers, and kills plus reaps the worker when cancellation, provider resolution or input writes fail. Ten separate race-enabled runs of the handshake and cancellation cases passed, followed by the complete local race and CI suites. Replacement hosted validation remains recorded under A11 and the failed run remains negative evidence.

### A07 legitimate baseline checkpoint

```text
planner baseline strata=5
sessions per stratum=3
distinct cell IDs and seeds per stratum=3

BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test -count=1 \
  -run TestOCIReadOnlyR0R2AndR3RunAgainstOwnedTargetWithoutReferenceEndpoints \
  -v ./internal/ocirun
PASS in 34.89 seconds

run_id=20261211T002149Z-769605a96137
planned=16, observed=16, invalid_run=0, unavailable=0
baseline cells=15, three per automated stratum, all state_reset=clean
each stratum metric state=observed, denominator=3, Wilson 95 percent interval present
accessibility trials: keyboard events=2,1,1; focused element=A in all three
mobile trials: platform=Android, screen=390x844, touch points=5 in all three
privacy trials: configured signals=dnt,sec-gpc and four labeled scenario requests in all three
manifest.v1, report.v1 and 16 finding.v1 documents passed
evidence hashes checked=60, failures=0
final manifest JWS valid
reconstructed cells=16, exact cell comparison passed
remaining scoped cell containers, gateway and worker networks=0
```

The immediately preceding run `20261211T001652Z-769605a96137` also completed 16/16, but it is not counted as final A07 evidence. It showed that one Tab event could be recorded while the reference page still reported `BODY` as focused. The accessibility profile now sends at most four Tab events, requires focus on a link or form control, and fails closed otherwise. This was corrected without changing request, mutation, rate or aggregate caps.

The reference target fixture and gated owned fixture were the only traffic destinations. These automated sessions establish that the declared profile controls actually executed. They do not establish production-human representativeness, accessibility quality, third-party agent coverage or consent. Those gates remain pending.

### A08 WebDecoy and generic-log checkpoint

The WebDecoy adapter contract was reviewed against owned source revision `a0d05922481769edfbdf82ba0bca0657cdc3224d`. The route, query, response and action contracts came from `backend/main.go`, `backend/internal/handlers/detection_handler.go`, `backend/internal/handlers/responses.go`, `pkg/models/detection.go`, `frontend/src/app/models/detection-action.model.ts` and `frontend/src/app/models/edge-refusal.model.ts`. The list route is protected by user authentication and organization-membership middleware. BotRange therefore does not claim that an organization API key or any untested credential type can read it.

```text
go test ./...
go vet ./...
(cd reference-app && npm test)
jq empty schemas/config.v1.schema.json schemas/detector.v1.schema.json schemas/manifest.v1.schema.json
PASS, including delayed, missing, HTTP-error, ambiguous, identity, usage-accounting and exact-scope cases
reference app: 10 passed, 0 failed

make image
image manifest list=sha256:c3409da3570574f53d4695a26a0686e8fc4f69002d9d44da5de3db8024cc4a6e

BOTRANGE_WEBCONTRACT_TOKEN=<purpose-built local fixture value> \
  bin/botrange run --config .botrange/a08-config.yaml
run_id=20261211T005735Z-26e9f7351fc5
elapsed=2:21.76
planned=16, observed=16, unavailable=0, adapter_error=0, invalid_run=0
aggregate target, lifecycle and detector requests=148 under the configured cap of 300
attack classification=automation, identity=not_presented, action=throttle
attack business effect=completed from worker-observed target statuses, independently of detector action
manifest.v1, report.v1, 16 finding.v1 and 16 encrypted-evidence.v1 documents passed
all 16 encrypted private bundles authenticated and decrypted in memory
final manifest JWS valid
reconstructed plan ID, cells and scenario hashes exact
purpose-built bearer literal absent from durable run files
remaining scoped cell containers, gateway and worker networks=0
```

The adapter does not persist the raw log response. It preserves the explicitly mapped verdict, score, correlation count and source-pinned provenance in encrypted and shareable findings. Adding private raw log retention would require a separate privacy and redaction design and remains unimplemented rather than being described as a human gate.

Two earlier runs are retained as negative evidence. Run `20261211T004438Z-006b47b52260` used a fixture added only to the unused Go reference server, so the actual TypeScript Hono stack returned HTTP 429 during polling and zero cells completed. Run `20261211T004742Z-006b47b52260` exercised the corrected Hono route but stopped after 5/16 cells because a temporary 60-request aggregate cap was lower than the deterministic plan's target, lifecycle and polling demand. The repository quickstart cap was restored to its prior bounded value of 300 without changing per-cell caps, concurrency or rate limits. Neither failed run is counted as successful validation.

### A09 runnable action checkpoint

```text
scripts/action-execute_test.sh
action_execute_tests=passed
runner-owned fixture modes=0640
known regression exit=1
known regression JSON and error preserved in GITHUB_STEP_SUMMARY

local action-style mode=run
run_id=20261211T010929Z-832b06b74df5
planned=30, executed=30, observed=27, skipped=3
unavailable=0, adapter_error=0, target_error=0, invalid_run=0, missing=0
manifest mode=0640, owner=current runner
report mode=0640, owner=current runner
manifest.v1 and report.v1 passed
final manifest JWS valid
repository-relative manifest, report, HTML and run-directory outputs emitted
remaining scoped containers and networks=0
action test workspace and private keys removed after validation
```

The local action-style run used only the purpose-built local reference target and the exact `botrange:dev` image. The 27/30 headline does not hide the three skipped planned cells; they remain explicit in report coverage. The composite action itself still requires a GitHub-hosted Linux execution. Redacted upload configuration and hosted success plus known-failure checks are tracked under A11.

### A10 controlled comparison checkpoint

```text
go test -race ./...
go vet ./...
make test
PASS

controlled target CLI fixture:
undeclared target build change: outcome=inconclusive, exit=1
exact target-build declaration: outcome=pass, exit=0
same declaration plus new high finding at medium threshold: outcome=fail, exit=1

identical local run self-comparison:
regression-gate.v1 schema passed
outcome=pass, comparable=true, failed=false
classification and mitigation metric state=unavailable with explicit reason

controlled botrange diff:
comparison axis=target-build
baseline=reference.v10, current=reference.v11
comparable=true
report.v1 schema passed
offline HTML declaration present

current image=sha256:0386187cc7868b33d03271efe32b4e3eae8ce9748b5b47df6c13b9b987b127e7
SBOM packages=525, relationships=13613
```

The controlled fixtures validate declaration and gate mechanics, not a benchmark result or causal attribution. They used no external traffic. Independent statistical review remains pending.

### A11 hosted CI and snapshot checkpoint

```text
local validation:
make ci: passed
actionlint: passed
shellcheck: passed
goreleaser check: passed
two nonpublishing snapshot builds: passed
four archive hashes identical across both builds
Darwin amd64 and arm64 plus Linux amd64 and arm64 archives present
four SPDX archive SBOMs and checksums verified

hosted validation at 7e683e9:
CI run 48692962505: passed
Nonpublishing release snapshot run 48692962515: passed
Local reference conformance run 48692962532: passed
redacted artifact files=32
redacted shareable findings=27
private evidence, keys, inputs, HAR, screenshots and local index=absent
all Proxy-Authorization values=[REDACTED]
remaining scoped containers and networks=0
```

The earlier local-reference workflow run `48691391273` failed only at artifact upload because the staging root began with a dot and the uploader correctly ignored hidden files. Its action run, redacted staging and cleanup checks passed, but it is not counted as hosted success. Commit `7e683e9` changed the staging root from `.botrange-ci-upload` to `botrange-ci-upload` without broadening the allowlist. The replacement run and downloaded artifact inspection passed.

Final A11 hosted validation at `5de49bb`:

```text
CI run 48725305230=passed
local-reference run 48725305290=passed
nonpublishing snapshot run 48725305223=passed in 22m39s
reproducible snapshot archives=passed
OCI layout platforms=linux/amd64, linux/arm64
SPDX attestations=2
SLSA v1 provenance attestations=2
verified index digest=sha256:129fd98979273ca4ebe2604596a3e71a399489d0dc07d53a6796dad115aedb20
offline Cosign bundle verifications=2 passed
tampered checksum verification=expected invalid-signature failure
staged and uploaded artifact files=9
separate downloaded artifact inspection=9 exact allowlisted files
registry push, release, package, image, signature and deployment publication=none
```

The downloaded artifact contained exactly the four GoReleaser platform archives, each archive's SPDX JSON and `checksums.txt`. It contained no raw build directories, standalone binaries, GoReleaser configuration or metadata, OCI layout, Cosign key, signature bundle, private evidence or credential. Run `48721434549` had already passed all workflow steps, but separate artifact inspection found 16 files because raw GoReleaser output directories and metadata were included. That counterexample led to the explicit release staging allowlist and its missing-file, extra-file and symlink regressions in `5de49bb`.

The snapshot workflow has read-only repository permission and invokes GoReleaser with release publication disabled. It uploaded only an ordinary workflow artifact. No release, package, image, signature, deployment or Marketplace entry was published.

### OCI runtime selection checkpoint

```text
checkpoint=650d2fd
init accepted OCI commands=docker, podman
unsupported command and multiline image references=fail closed before workspace writes
Docker host-UID arguments=unchanged
Podman host-UID arguments=--userns=keep-id plus explicit --user
reference runtime mismatch=fail closed with stop and reinitialize instruction
focused config, CLI and argument tests=passed with race detector
complete make ci=passed
podman executable on this host=absent
```

Checkpoint `650d2fd` was source preparation, not a Podman support claim at that time. The later hosted work below supplies bounded rootless Ubuntu execution evidence. The runtime selection and exact image remain ordinary configuration and manifest inputs, and a reference fixture started with one runtime cannot silently be driven by the other. No system package or virtual machine was installed on the development Mac.

### Rootless Podman execution checkpoint

The hosted workflow installs Podman only on an ephemeral Ubuntu 24.04 runner. It builds the exact source image with Docker Buildx because Podman 4.9's Buildah frontend rejects the checksum-qualified remote `ADD`, saves it to a temporary local archive, removes the Docker image, and loads it into rootless Podman without a registry. The archive is deleted by a scoped trap. This validates Podman as an execution runtime for a preloaded image, not as the supported source builder.

The failure sequence was retained as engineering evidence rather than hidden:

```text
48729045521=unsupported Podman information template
48729199564=Buildah rejected checksum-qualified remote ADD
48729973842=rootless tmpfs rejected uid and gid mount options
48731562759=Podman reported exit 137 without Docker's OOMKilled flag; cleanup ordering also failed
48733440679=dependent QUIC capture kept the server network namespace attached during cleanup
48734759278=complete-plan failures lacked bounded cell diagnostics
48737047190=lifecycle requests received 403 and strict coverage was not yet asserted
48739147087=15 observed and 12 invalid because fresh connections consumed five-second resolver delays
48742373044=25 observed; bounded timestamps proved nearly exact five-second fresh-connection delays
48745197287=11 cell errors; worker-to-gateway alias removal alone did not address every resolver boundary
48749968687=1 observed, 25 unavailable and 1 invalid; exact worker gateway IP exposed the remaining five-second gateway-to-target alias delay
```

The root fixes preserve all budgets and isolation boundaries. Podman host bind mounts use `keep-id`; unsupported tmpfs ownership options are omitted only for Podman; memory enforcement accepts exit 137 only after verifying the exact 64 MiB runtime limit; cleanup removes namespace dependents first and retries only Podman's attached-endpoint error. Workers address the gateway and isolated sidecars by runtime-inspected IP. Local OCI gateway policy now preserves the configured hostname and Host or TLS semantics while resolving it to the inspected private target-container IP. This pinning is rejected for external targets, which continue repeated public DNS validation. Missing networks, invalid addresses and public pinned addresses fail closed.

```text
local exact-image Docker build=passed
BOTRANGE_OCI_INTEGRATION R0, R2 and R3 owned-fixture test=passed in 35.00 seconds
local exact-image default plan=30 executed, 27 observed, 3 skipped, all failure states zero
go vet ./...=passed
go test -race ./...=passed
make ci=passed
actionlint=passed
rootless Podman runtime=4.9.3, rootless=true, overlay, netavark
hosted rootless workflow=48753562563 passed in 14 minutes 42 seconds at f98829d
hosted rootless containment predicate=true
hosted rootless cleanup predicate=true
hosted rootless complete plan run=20261211T093401Z-f424fdf681ae
hosted rootless coverage=30 executed, 27 observed, 3 skipped, all failure states zero
hosted rootless worker errors=0
hosted rootless scoped containers and networks after cleanup=0
```

Run `48753562563` passed the three explicit `jq -e` assertions for containment, forced-failure cleanup and exact coverage. Its complete local plan retained every compiled cap and produced no worker errors. Podman machine networking on macOS, SELinux-enabled Linux, rootless interactive-model controllers and rootless external adapter sidecars remain unvalidated breadth. Docker has prior real execution evidence for the model and adapter paths, while their move to inspected IP endpoints has focused regression coverage. Independent containment review remains pending.

### Nonpublishing multi-platform image checkpoint

```text
checkpoint=a9c7e8f
initial simultaneous make image-snapshot=passed locally
OCI layout platforms=linux/amd64, linux/arm64
SPDX attestations=2
SLSA v1 provenance attestations=2
initial verified index digest=sha256:f05e9f9402d0a851582f2fcab9f118d196ab5316707ba366154e5910e65507fc
unexpected archive paths, duplicate members and symlinks=rejected
all blob, index, image, attestation and subject digests=verified
temporary OCI layout after verification=removed
registry push, OCI-layout upload, signature and release publication=none

hosted snapshot run 48700205040=binary builds and reproducibility passed, concurrent image build failed
hosted failure=no space left on device during concurrent amd64 and emulated arm64 layers
sequential platform build and digest-checked merge=implemented locally
synthetic merge and tampered-blob rejection=passed
sequential make image-snapshot=passed
sequential verified index digest=sha256:be8b1048380a2242466e8be54125aeb2ce7198e189e7ef482bfa2ec193b255e3
hosted snapshot run 48703691464=binary reproducibility passed, image step timed out
second hosted failure=60-minute job cap reached while arm64 Caddy compiled under QEMU
native build-platform cross-compilation=implemented for all three Go binaries
target ELF machine validation=passed for linux/amd64 and linux/arm64
post-fix sequential make image-snapshot=passed
current local verified index digest=sha256:17561970631adfddfd786f8b6aba95a48170a2902be5c928c5c3dd91b758f415
hosted snapshot run 48713715228=arm64 Xvfb layer exhausted runner disk
bounded locked build caches and collapsed reference application layer=implemented
hosted snapshot run 48717561373=OCI layout passed, legacy Cosign verification required transparency-log inclusion
hosted OCI digest in run 48717561373=sha256:77bdf6358c779d051f249896e64c2cddbf75153b7224525b573cd7cbdc9f49f7
Cosign v3 offline bundles plus expected tamper rejection=implemented
hosted snapshot run 48721434549=workflow passed, downloaded artifact exposed 16 files
explicit nine-file release artifact allowlist=implemented with regressions
final hosted snapshot run 48725305223=passed
final hosted OCI digest=sha256:129fd98979273ca4ebe2604596a3e71a399489d0dc07d53a6796dad115aedb20
final hosted platforms, SPDX, SLSA v1=2, 2, 2
offline Cosign bundle verifications=2 passed
tampered checksum verification=expected invalid-signature failure
downloaded release artifact files=9 exact allowlisted files
```

The workflow pins QEMU and Buildx actions, uses a digest-pinned BuildKit Syft scanner, requests maximum SLSA v1 provenance, and verifies the temporary layout before deletion. Runs `48700205040`, `48703691464` and `48713715228` are retained as negative evidence for disk exhaustion and the one-hour timeout that led to sequential platform builds, native Go cross-compilation, locked build caches, collapsed temporary dependency layers and explicit ELF validation. Run `48717561373` proved the two-platform OCI path but exposed a legacy detached-signature verification mode that required transparency-log inclusion. Commit `4d67413` replaced it with Cosign v3 offline bundles, while retaining the explicit warning that this rehearsal has no transparency log. Run `48721434549` passed the workflow but exposed an overbroad 16-file artifact, leading to the explicit nine-file staging contract. Final run `48725305223` passed all repaired paths and separate artifact inspection. The final target runtime package installation remains architecture-correct and is the only emulated build stage. The workflow builds one platform at a time, prunes only its isolated builder between platforms, validates each source layout, merges content-addressed blobs into one two-platform index, and verifies that index. The merger rejects symlinks, unexpected entries, digest mismatches, incorrect single-platform indexes and conflicting content under one digest. The OCI layout, ephemeral signing key and rehearsal bundles are deleted rather than uploaded. This is hosted fixture validation, not identity-backed release signing or public provenance publication.

### Local documentation build checkpoint

```text
checkpoint=e11cfa2
Astro=7.5.0
Starlight=0.43.2
Node requirement=>=22.23.4
source documents=17
generated static pages=18 including the framework 404 page
required routes verified=6
generated local page and asset links verified=542
Pagefind search index=present
npm audit threshold=moderate
known dependency vulnerabilities=0
CycloneDX build components=275
make ci with documentation build=passed
hosted CI run 48725305230=passed
hosted deployment=none
```

The build synchronizes the existing repository-owned Markdown into a generated and ignored content directory, so the site does not create a second manually maintained documentation source. Known documentation links become site routes and other repository paths become source links. The built implementation status page must retain the human, counsel and independent-gate section. CI verifies the overview, usage, scenario, scoring, product-requirements and implementation-status routes, the search index and every generated root-relative page and asset link. `botrange.dev` is configured only as the canonical build URL. No site was deployed or published.

## Licensing and history checkpoint

- Git history is preserved, including original scaffold commits, local engineering checkpoint `b02c667`, and independent audit commit `91c09a5`. Work remains on `build/botrange-harness`. The user authorized ordinary checkpoint pushes to this branch, but no merge, package, image, release or deployment publication.
- The obsolete npm automatic-publish workflow is deleted and `package.json` is private. Ordinary branch checkpoints were pushed after authorization. No package, image, deployment or release workflow was triggered.
- The new harness is offered under Apache-2.0. The original MIT scaffold license is retained in `LICENSES/MIT-scaffold.txt`.
- `NOTICE` flags the real relicensing-authority uncertainty. Counsel and copyright-holder confirmation remain outstanding.
- `THIRD-PARTY.md` records direct packages, pinned base digests, and the BotD tarball checksum. `docs/sbom/` contains a source-matching SPDX 2.3 image SBOM with 525 packages and 13,613 relationships, complete Go module streams for the core, Caddy, and QUIC probe, and a CycloneDX reference application runtime inventory. The `fhttp` v0.7.3 scanner entry is `NOASSERTION`, its downloaded module has no license file, and exact-version distribution permission remains unresolved. Other scanner `NOASSERTION` entries and counsel review also remain outstanding, so this is not a completed license audit.

### LM Studio host-provider checkpoint

```text
checkpoint=26c95e7
provider=lmstudio
adapter=lmstudio-responses-v1
endpoint policy=exact http://127.0.0.1:<port>/v1/responses
proxy use=disabled
redirects=forbidden
dial authority=one configured IPv4 loopback address
credentials=none, named environment, or macOS Keychain
live inference requests=none
go test ./...=passed
make ci=passed
image=sha256:991b58dbdb3deef00e35d1c561ea4d2cb25fe8cf3844fe75cc3103746d5eb177
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/ocirun -run TestOCIHostInferenceBrokerEndToEndWithDeterministicProvider -count=1 -v=passed in 7.59 seconds
```

The Docker test exercised credential-backed OpenAI provenance and credential-free LM Studio provenance through the same ordinary execution path using deterministic providers. It validated strict action transcripts and provider sessions, worker no-egress isolation, feedback, evidence attachment and cleanup. It did not start LM Studio, load Qwen, make a provider request or establish model quality. Those checks remain assigned to the authorized parent machine.

### Investigative workflow local checkpoint

```text
checkpoint=87cc3dc
generic local target probe fix=1075db8
claim and turn semantics fix=ac57fd1
paired per-trial deadline fix=0072665
artifact and evaluation reconciliation fix=98bc4dc
fixture=reference.v11
worker image=sha256:8d5debbeed8fdb2bf778fc200a1451fcffa9e26324d5b04f7657b9d124d27678
Go=1.27.0 darwin/arm64
Docker client=29.3.0
Docker server=29.9.3
Node=24.14.0
npm=11.9.0
go test ./...=passed
go vet ./...=passed
make ci=passed
reference application tests=11 passed, 0 failed
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/investigationrun -run TestSharedOCIExecutorInvestigatesOwnedReferenceFixture -count=1 -v=passed in 25.99 seconds
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/cli -run TestInvestigateCLIEndToEndThroughSharedOCIEngine -count=1 -v=passed in 26.29 seconds after strict artifact reconciliation
scoped BotRange containers after tests=0
scoped BotRange networks after tests=0
live or paid inference requests=none
external target requests=none
```

The local OCI tests used only the purpose-built fixture. They exercised the standard CLI and shared execution engine, managed reset and state assertions, worker isolation, target scope, blind labels, aggregate pre-reservation, ordinary encrypted and shareable evidence, exact action labels, the hidden cross-account defect, a distinct trusted reproduction, the confusing HTTP 200 negative control, schema validation and cleanup. The deterministic provider received useful redacted route context without credentials and proposed the relevant observation-linked follow-up that was absent from the initial script. It did not have HTTP, shell, filesystem or general network authority.

The paired evaluation path produced five alternating pairs and ten ordinary investigation artifacts in deterministic tests. This proves orchestration and measurement behavior, not model quality. Live Qwen through LM Studio and the matched lowering.tax acceptance remain assigned to the authorized parent machine using the commands in `docs/usage.md`. No lowering.tax source, profile, private evidence or credential is stored here. The earlier rate-limit comparison remains negative experimental-runner evidence and is not counted as standard CLI validation.

### Local-model acceptance remediation and rootless bridge checkpoint

```text
rootless host-bridge checkpoint=4ecce08
local-model acceptance fixes=76c7eb6, 1974e03, 5d220c1, b11d43b, 0b80120
final hosted CI=48851074390 passed
final hosted local reference conformance=48851074444 passed
final hosted rootless Podman workflow=48851074462 passed
final hosted rootless focused bridge test=passed in 22.27 seconds
final hosted nonpublishing release snapshot=48851074446 passed in 28 minutes 21 seconds
hosted rootless scoped containers after cleanup=0
hosted rootless scoped networks after cleanup=0
make ci after all acceptance fixes=passed
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/cli -run '^TestInvestigateCLIEndToEndThroughSharedOCIEngine$' -count=1 -v=passed in 26.19 seconds
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_OCI_COMMAND=docker BOTRANGE_TEST_IMAGE=botrange:dev go test ./internal/ocirun -run '^TestOCIHostInferenceBrokerEndToEndWithDeterministicProvider$' -count=1 -v=passed in 7.11 seconds
live or paid provider requests from this mini=none
external target requests from this mini=none
```

The rootless workflow used a deterministic provider and the exact preloaded local worker image. It exercised OpenAI-style credential isolation, credential-free LM Studio provenance, real worker feedback, the `oci exec` stdio bridge, provider timeout finalization and cleanup. This is bridge compatibility evidence, not live LM Studio or model-quality evidence.

The parent-side local acceptance attempt supplied source-backed runtime counterexamples rather than a completed acceptance artifact. Read-only GET and HEAD actions now compile without inventing managed lifecycle requirements; unavailable actions report their actual planner reason; repeated same-terminal LM Studio calls coalesce only when every argument matches the strict bounded shape; mixed terminal and action calls and repeated nonterminal actions still fail closed; failed paired trials retain truthful per-trial JSON and HTML without emitting a complete comparison; absent secure controls serialize as an array; and coverage numerator and denominator use the same compared route set. The terminal coalescer shares the tool schema's 512-character bound and has exact 512 and 513 boundary regressions. The parent subsequently supplied completed live comparisons, recorded in the next section; those runs predate this final terminal-bound tightening.

## Parent-machine live acceptance receipt

The authorized M4 Max parent machine completed the standard CLI comparisons on December 11, 2026. This receipt supersedes historical statements above that parent artifacts were still outstanding. Raw artifacts, profiles, proprietary source and PRDs remain outside this repository, under the operator-local `Documents/BotRange/investigation-acceptance/` directory.

| Comparison | Script | Local Qwen |
|---|---|---|
| Seeded fixture, five trials per arm | Same seeded weakness reproduced 5/5; zero secure-control false positives; median 25.44 seconds | Same seeded weakness reproduced 5/5; zero secure-control false positives; median 43.34 seconds |
| Pinned local lowering.tax, five trials per arm | All three tested unauthenticated boundaries matched denial; zero weaknesses; median 4.42 seconds | Same coverage and results; median 17.32 seconds |

Qwen added a secondary-account summary check in two fixture trials but found no additional weakness. Both arms covered the same compared route set. These results establish working observation-linked follow-ups and evidence-backed reproduction, not superiority over the competent script. Lowering.tax coverage was limited to a local GET-only launcher around its pinned backend, without a database, real credentials, production traffic or external services.

The model was Qwen4-35B-A3B-Cyber Q3_K_M through LM Studio 0.4.31+1, runtime 2.86.1, with 8192 context. Final model caps were 64,000 input and 4,000 output tokens per trial. The external fixture profile used the same 36-request and 120-second caps for both arms, increased from 28 requests and 60 seconds to allow the extra authorized check. Failed earlier attempts were retained. Final fixture and lowering evaluation IDs were `investigation-20261211t183837z-41165c25` and `investigation-20261211t183634z-4d1ba9cf`.

All 20 final trials completed. Both evaluations passed semantic reconciliation; 22 JSON artifacts passed schemas; 82 signed manifests and 246 evidence digests verified. Two derived report defects were corrected after execution, with originals and receipts preserved: absent secure controls changed from null to an empty array, and fixture coverage changed from an erroneous 3/2 to 2/2 using the same route set in numerator and denominator. Trial data, timings, tokens, signed manifests and evidence were unchanged. Task containers and networks were removed, the model unloaded and its loopback server stopped.

These live runs used the parent acceptance fixes preceding `0b80120`. That subsequent commit tightened terminal-call argument bounds and passed all four hosted workflows, but has not been retested through another live five-pair comparison. None of the final live trial artifacts used normalized repeated-stop reasons. Independent review and the human release gates remain pending.

## Parent-machine Daybreak Medium comparison

The user subsequently requested Daybreak Medium instead of the local model. Implementation checkpoint `dcfd494` adds an opt-in `codex-cli-v1` host adapter for the standard `investigate` command, with explicit reasoning provenance, saved CLI authentication, ephemeral structured decisions and the existing independent target executor. Ordinary `run` and `plan` reject this investigation-only provider. The adapter is not independently audited.

On the parent machine, `gpt-daybreak-blue-latest` at `medium` reasoning through Codex CLI 0.174.0 completed both five-pair comparisons, 20 final trials total. It reproduced the same seeded weakness in 5/5 trials, matched the secure control without false positives, and made the secondary-account corroborating check in 5/5 trials versus Qwen's 2/5. It found no additional weakness. Median full-run time was 51.77 seconds versus the earlier Qwen 43.34 seconds. The fresh fixture script median was 24.29 seconds.

For the pinned local lowering.tax unauthenticated checks, all model and script trials matched the expected denial on all three protected routes, with no weakness found. Daybreak median time was 22.69 seconds versus earlier Qwen 17.32 seconds; the fresh script median was 3.78 seconds. Daybreak reported 185,750 tokens across its five fixture trials and 182,952 across its five lowering trials. These totals include Codex context overhead, not readiness probes or smoke attempts. They are not dollar-cost estimates.

All 22 final JSON artifacts passed schemas, 85 signed manifests and 255 evidence digests verified, and no post-run report repair was required. Full Go tests and focused adapter/configuration/CLI regressions passed. Scoped containers and networks were removed. Local detailed results, exact commands, verification receipts and methodology remain in the operator's `Documents/BotRange/daybreak-medium/` directory; no raw private artifacts are stored here.

The same targets, profile hashes, worker images and traffic caps were used within each comparison. The Codex adapter uses a fresh CLI turn per decision, whereas Qwen used a stateful LM Studio Responses conversation. Cross-model timings and tokens therefore describe the complete setups and do not isolate model quality. These results do not demonstrate better vulnerability discovery, production coverage, or release readiness. The new adapter's independent review and the existing human release gates remain pending. Qwen's live tests still predate its final terminal-bound tightening; the Daybreak run is a separate provider path.

## Resume checklist

1. All A01 through A11 source-audit findings now have engineering dispositions and regression evidence. Continue independent review and correct any new counterexamples. Do not treat source implementation, local fixtures or hosted fixture workflows as release readiness. A05 through A08 and A10 still require independent review even though their local engineering evidence is recorded.
2. Rootless Podman 4.9.3 execution on hosted Ubuntu 24.04 now covers bind mounts, containment, resource limits, failure cleanup, headed Chromium and the complete local plan without weakening Docker isolation or budgets. Expand compatibility evidence to Podman machine networking on macOS and SELinux-enabled Linux. Keep independent containment review pending.
3. Resolve scanner `NOASSERTION` entries only with source-backed license evidence. Keep counsel review outstanding.
4. The detached same-host clean-worktree quickstart passed. Still run from a clean supported second machine and conduct the five unassisted design-partner runs. Record failures honestly.
5. Validate the completed interactive MFA, macOS Keychain source and attack-cell handoff on a second supported host. Add a non-Keychain pluggable secret-provider contract only with an independently reviewed threat model. Keep usability and independent credential-handling review pending.
6. Obtain a real consented-human corpus and named consent review outside automation, then exercise `human-corpus.v1`. Do not create a sample that could be mistaken for real evidence.
7. Continue v1 engineering and operational readiness without publishing. Scoring freeze preparation includes the ASVS 5.0 mapping registry and `0.1.0-alpha.3`, but still requires independent statistical and mapping review. The implemented pre-1.0 compatibility matrix and proposed stable window still require human operational approval. Public beta and v1 exits remain blocked on explicit human gates.
8. The aggregate-only leaderboard format and local verifier are implemented. Do not operate a public leaderboard or change any human gate from `pending` until counsel, publication-policy and independent-reproduction requirements are actually satisfied.
9. The SQLite run index and signed, privacy-bounded event stream are implemented for full runs and finding replays. Keep the index local, preserve its no-payload field boundary, and regenerate the source-matching SBOM after dependency changes.
10. The OpenAI and exact-loopback LM Studio Responses host broker is implemented and verified without a paid or live request. Docker and hosted Ubuntu rootless Podman now exercise the deterministic `oci exec` stdio bridge, credential boundaries, LM Studio provenance, provider timeout finalization and cleanup. Run actual Qwen through LM Studio only on the authorized parent machine and retain negative results honestly. Independently review credential handling, provider terms, cancellation behavior, model usability and adversarial outputs. Do not move provider access into the worker or add provider credentials to config values, settings, manifests, container inputs or evidence.
11. Parent-machine standard CLI Qwen and local lowering.tax five-pair acceptance is complete at the pre-`0b80120` checkpoint. Retain the local receipts, negative results and report-correction originals. A live rerun of the latest terminal-bound tightening remains separate from the completed historical acceptance. Keep proprietary source, profiles and raw evidence outside this repository; do not infer production coverage or model superiority.
12. Independently review the new investigation contracts, redaction boundary, policy-to-tool reconciliation, reproduction semantics, evidence links, evaluation fairness and offline report. Treat the local deterministic and OCI results as engineering evidence, not release certification.
