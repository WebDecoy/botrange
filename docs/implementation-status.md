# BotRange implementation status

Last updated: 2026-12-10

Branch: `build/botrange-harness`

The native persistent implementation goal is active. This is the engineering checkpoint and requirement ledger for another authorized session. It records completed behavior, validation evidence, failures, deviations, and remaining work. It does not treat a stub, an adapter contract, or an unavailable integration as complete.

## Authority and scope decisions

- `docs/product/PRD.md` is authoritative where it conflicts with `docs/product/SPEC.md`.
- The core is Go and the repository license target is Apache-2.0.
- The v0.1 scenario scope is OAT-008, OAT-011, and OAT-018. OAT-007 and OAT-014 in the older SPEC roadmap do not replace the PRD alpha scope.
- The alpha is R0 through R2 with script controllers. R3, model-driven cells, Web Bot Auth, replay, discovery, authenticated recorder flows, diffs, exports, and signed manifests are later milestones.
- All executed traffic validation used the purpose-built local reference fixture. External ownership verification is implemented but no external target was exercised.
- WebDecoy remains P1 under the PRD priority text. No Hermes or other mini-project was changed.
- The local Coraza integration is real embedded Go middleware. It is not the PRD's Caddy topology. Caddy compatibility remains an explicit engineering item.
- BotD runs the real pinned browser module with monitoring disabled. It supplies classification, not a mitigation action. BotRange reports its mitigation component as unavailable.

## Requirement mapping

Status meanings: `implemented` has working code plus focused or end-to-end evidence, `partial` has aligned implementation but missing required breadth or validation, `deferred` belongs to a later PRD milestone, and `outstanding gate` requires a real human or independent action.

| Requirement | Status | Implementation and validation evidence | Remaining work |
| --- | --- | --- | --- |
| FR-01 distribution and first run | partial | Go CLI, pinned multi-stage Dockerfile, Makefile, and local quickstart work. A complete standard run finished in 1 minute 36 seconds after build on this host. | Validate from a clean supported host, produce release artifacts only after approval, and complete the five unassisted design-partner runs. |
| FR-02 local reference target | implemented | Restricted OCI reference target implements login, signup, checkout, search, catalog, API, reset, state digest, pinned BotD 2.0.0, and real Coraza 3.8.1 with CRS 4.31.0. Start, stop, and restart were exercised. | Add more representative fixture content as required by design-partner feedback. |
| FR-03 ownership verification | partial | DNS TXT and well-known JSON proofs bind nonce, exact scheme, host, port, subdomain authorization, posture, and expiry of at most 30 days. Scope is checked before proof fetch and again before every run. | Exercise only against a separately authorized staging fixture in a future session. Add resolver-backed integration coverage without using a real target. |
| FR-04 fail-closed egress | partial | Exact scheme, host, port, repeated DNS answer, reserved range, NAT64, redirect, and gateway policy exist. Workers use an internal network and a dual-homed gateway. A local private-IP bypass probe returned `network is unreachable`. Chunked or indeterminate request bodies and conflicting framing fail closed before upstream handling. | Add packet-level blind-label and bypass review, CONNECT accounting, QUIC conformance, and stronger local-only UDP integration fixtures. |
| FR-05 caps | implemented | Aggregate and per-cell request, byte, mutation, concurrency, rate, and timeout ceilings are charged before forwarding. Redirects and retries are separately charged. Aggregate and health-kill tests pass. | Add decompression-bomb and CONNECT byte-cap integration fixtures. |
| FR-06 scenario schema | implemented | Strict versioned YAML catalog, published JSON Schema, OAT validation, action allowlist, secret-like literal rejection, setup, cleanup, reset, budgets, and pass declarations are tested. | Add contributor-facing scenario authoring examples and release compatibility fixtures. |
| FR-07 deterministic planner | implemented | Stable plan IDs, cell IDs, seeds, sorted dimensions, no-traffic planning, and manifest reconstruction are tested. The final 17-cell manifest reconstructed with identical plan ID, cells, seeds, and scenario hashes. | Add versioned golden manifests at release time. |
| FR-08 isolated workers | partial | Docker launches one read-only, capability-dropped, no-new-privileges, PID, CPU, and memory-bounded container per cell on an internal network. Each worker receives only a temporary HMAC-derived cell evidence key, not the master or another cell's key. Full matrices and interruption cleanup were exercised. | Podman is not installed or validated. Add resource-exhaustion and independent containment tests. |
| FR-09 ground-truth labels | partial | Cell identity reaches only the gateway through proxy authentication or the browser-only internal routing header, both stripped before target forwarding. Declared mode uses an explicit target-visible marker. | Add a packet-capture assertion that blind mode has no target-visible run or cell label. |
| FR-10 detector adapters | partial | Real reference-response, BotD, Coraza CRS, and generic response adapters implement explicit declarations and unavailable semantics. Real BotD and Coraza evidence were observed locally. | Validate the Caddy topology or document an approved PRD amendment. WebDecoy is P1. Publish broader conformance fixtures later. |
| FR-11 provenance capture | partial | HTTP and browser observations, redacted HAR 1.2 files, detector signals, screenshots, and verdicts record observer, implementation, time, connection alteration, and transport limits. | Add real target-observed transport instrumentation. Never attribute proxy fingerprints to the worker or target. |
| FR-12 scoring | implemented | Component-specific classification and mitigation denominators, business effect, requests, latency, coverage, minimum samples, baseline FPR, Wilson intervals, and unavailable semantics are implemented and documented. | Independent statistical review is outstanding. |
| FR-13 JSON and offline HTML | implemented | Strict JSON report and single-file offline HTML lead with the worst finding and full coverage. HTML has a restrictive CSP, no external resource tags, and escaping tests. Actual manifest, report, and 17 findings passed their published schemas. | Add versioned golden rendering fixtures and human usability review. |
| FR-14 replay | deferred | v0.5 scope. | Implement after alpha acceptance. |
| FR-15 signed manifests | deferred | Alpha manifests are intentionally unsigned. Evidence hashes are recorded and verified. | v0.5 scope. |
| FR-16 OWASP evidence view | deferred | OAT IDs and OWASP references are present in scenarios. | v0.5 scope and mapping review. |
| FR-17 Web Bot Auth | deferred | Not implemented. | v0.5 scope. |
| FR-18 GitHub Action regression gate | deferred | The obsolete automatic npm publishing workflow was removed. | v0.5 scope after comparable baselines exist. Do not add release automation during private alpha. |
| FR-19 MCP action server | deferred | Not implemented. | v0.5 scope. |
| FR-20 legitimate baseline | partial | Versioned automated cells cover headed desktop, mobile emulation, privacy headers, an accessibility keyboard fixture, and benign declared automation. Reports state that this is not production-human traffic. | Independent accessibility and corpus review, plus the later consented human-operated corpus, remain outstanding. |
| FR-21 adapter SDKs | deferred | Internal Go interface only. | v0.5 scope for Go, Python, TypeScript, and independent conformance. |
| FR-22 Parquet | deferred | P2. | After v1. |
| FR-23 leaderboard | deferred | P2. | After v1 and legal review. |
| FR-24 discovery | deferred | Not implemented. | v0.5 scope. |
| FR-25 graduated posture | implemented | Observe is the default. Scenario minimum posture, explicit skipped states, compiled ceilings, and exact `--confirm-escalate` confirmation for standard and aggressive are enforced. | Add an optional interactive local confirmation and verified-external posture integration tests. |
| FR-26 finding evidence | partial | Each cell writes a redacted shareable finding, per-cell AES-256-GCM private bundle, HAR without bodies, and optional screenshot captured after DOM selector masking. Files and hashes are recorded with provenance. A stdout-only decrypt command authenticates current, transition, and legacy bundles. | Implement bounded body redaction before allowing body capture, and add finding replay in v0.5. |
| FR-27 release diff | deferred | Stable finding fingerprints exist. | Full comparison and comparability checks are v0.5. |
| FR-28 authenticated flows | deferred | Not implemented. | v0.5 scope. |
| FR-29 SARIF and ZAP | deferred | Not implemented. | v0.5 scope. |
| FR-30 detector contract | implemented | Versioned declarations and verdicts include capability, evidence plane, applicable runtime and OAT, classification, identity, action, state, score, threshold, signal, latency, applicability, and provenance. | Publish SDK conformance in v0.5. |
| FR-31 health and kill | implemented | Gateway 429, 5xx, and latency guards fail closed. A live integration test proves a first 429 kills the run and a second request receives a 403 health-kill denial. SIGINT cleanup removed workers, gateway, and worker network. | Independent stress and failure-injection review remains outstanding. |
| FR-32 containment conformance | partial | Tests cover exact scope, repeated DNS rebinding answers, NAT64 and special ranges, UDP and Unix dial denial, redirect escape, conflicting and indeterminate request framing, non-decompression of oversized compressed HTTP responses, concurrency, aggregate caps, health kill, and local Docker direct-network denial. | Complete resource exhaustion, broader smuggling, browser decompression, packet capture, QUIC, and independent containment review. |
| FR-33 statistical validity | implemented | Minimum 3 samples, Wilson 95 percent intervals, explicit strata, separate baseline, component-specific denominators, and unavailable semantics are versioned. | Human statistical review remains outstanding and may change the scoring version. |
| FR-34 provenance contract | implemented | Every verdict and evidence summary records observer and connection alteration. Transport evidence is explicitly unavailable when absent. | Add target-side transport evidence as a separate capability, not an inferred claim. |
| FR-35 privacy and retention | partial | Header and query redaction occurs before durable shareable writes, unsupported body capture is rejected by config, screenshots are masked before capture, private evidence uses per-cell authenticated encryption keys, and strict run-ID directories can be pruned. The prune output states that backup copies are unknown. | Implement bounded body capture redaction, target-specific rule overlays, filesystem failure behavior, and organizational backup deletion separately. |
| FR-36 failure taxonomy | implemented | Observed, unavailable, not applicable, skipped, adapter error, target error, invalid run, and missing remain distinct coverage states. None is converted to a detector miss or pass. | Add golden reports for every state. |
| FR-37 environment manifest | partial | Manifest records host OS and architecture, Go, locale, timezone, start and finish, OCI command and version, image digest, worker OS, Chromium version, concurrency, gateway IPs on worker and target networks, corpus and scenario hashes, target build and state, detector version and capabilities, config digest, and evidence hashes. | Add fuller detector policy and target build metadata. |
| FR-38 setup, cleanup, reset | implemented | Setup and cleanup traverse the gateway. State is captured after reset setup and compared after cleanup. The final full matrix had identical initial and final target digests with no dirty cell. Operator interruption cleanup was also exercised. | Add forced cleanup-failure injection and more cross-cell contamination fixtures. |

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
image ID sha256:3f0c8087ba578f7d42cf0a9c19043c278def610ff32e64827d2d4ff8fca848cb
size 1,180,654,540 bytes, linux/arm64

docker run --rm --network none --entrypoint chromium botrange:dev --version
Chromium 156.0.8078.129 built on Debian GNU/Linux 12 (bookworm)
```

The reference container was inspected with read-only rootfs, `cap-drop=ALL`, no-new-privileges, 128 PID limit, 256 MiB memory, one CPU, and UID/GID 65532. Its health endpoint reported BotD 2.0.0, Coraza v3.8.1, and CRS v4.31.0.

Local-only direct network containment:

```text
docker network create --internal botrange-containment-local
docker run ... botrange:dev internal containment-probe --address 172.20.0.2:8080 --timeout 2s
direct_connection=denied address=172.20.0.2:8080 error="dial tcp 172.20.0.2:8080: connect: network is unreachable"
docker network rm botrange-containment-local
```

The destination was the current local reference container's private bridge IP. The first attempt used a stale private IP and is not counted. No public, metadata, production, or third-party target was contacted by traffic tests.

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

## Licensing and history checkpoint

- Git history remains at the original two commits and the work is on local branch `build/botrange-harness`.
- The obsolete npm automatic-publish workflow is deleted and `package.json` is private. No push, publish, deployment, or release workflow was triggered.
- The new harness is offered under Apache-2.0. The original MIT scaffold license is retained in `LICENSES/MIT-scaffold.txt`.
- `NOTICE` flags the real relicensing-authority uncertainty. Counsel and copyright-holder confirmation remain outstanding.
- `THIRD-PARTY.md` records direct packages, pinned base digests, and the BotD tarball checksum. It is not a complete license audit or SBOM.

## Resume checklist

1. Add local-only packet-capture assertions for blind labels and gateway bypass. Do not use public or metadata destinations.
2. Add local fixtures for broader request-smuggling forms, browser decompression limits, CONNECT accounting, resource exhaustion, and QUIC or UDP denial.
3. Implement bounded body redaction before changing `capture_bodies` from its fail-closed `false` requirement.
4. Decide whether to implement the PRD Caddy topology or obtain an explicit approved architecture amendment. Do not claim embedded Coraza is Caddy.
5. Add target-observed transport evidence as a separate capability, keeping R1 transport unavailable until real evidence exists.
6. Tighten report, manifest, and observation schemas and add golden compatibility fixtures for every failure state.
7. Validate Podman on a supported host without weakening Docker isolation.
8. Generate an SBOM and complete transitive Go and Debian package license inventories. Keep counsel review outstanding.
9. Run the quickstart from a clean supported machine and conduct the five unassisted design-partner runs. Record failures honestly.
10. Proceed to v0.5 only after remaining v0.1 engineering requirements and real alpha gates are satisfied.
