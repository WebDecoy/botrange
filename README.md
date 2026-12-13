<p align="center">
  <img src="docs/assets/botrange-banner.png" alt="BotRange. Test your bot defenses. Keep the evidence." width="100%">
</p>

<p align="center">
  <strong>An open-source harness for testing bot defenses against labeled automated traffic.</strong><br>
  Run controlled scenarios. Inspect what happened. Compare the evidence.
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#what-you-get">Features</a> ·
  <a href="#how-it-works">Architecture</a> ·
  <a href="docs/usage.md">Usage guide</a> ·
  <a href="docs/assessment.md">Offline assessment</a> ·
  <a href="docs/first-success.md">Offline first success</a> ·
  <a href="#project-status">Status</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

<p align="center">
  <img alt="Stage: development preview" src="https://img.shields.io/badge/stage-development_preview-fc519a?style=flat-square">
  <img alt="Core: Go" src="https://img.shields.io/badge/core-Go-00ADD8?style=flat-square">
  <img alt="Workers: Docker and Podman" src="https://img.shields.io/badge/workers-Docker_%7C_Podman-2496ED?style=flat-square">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-a99adc?style=flat-square"></a>
</p>

---

Bot defenses change. Rules change. Your tests should tell you what changed with them.

**BotRange brings scenarios, isolated execution, detector observations, and evidence into one local workflow.** It is built for application-security engineers, platform teams, and detector developers who want to inspect how a defense handles automated traffic.

> [!IMPORTANT]
> **Development preview.** Start with the bundled local reference target. The [release-readiness checklist](docs/release-readiness.md) tracks remaining validation and human gates. This is not yet a production-ready benchmark or a completed security certification.

## Quickstart

**You need:** Git, Make, Go **1.27+**, a supported Docker or rootless Podman runtime, and at least **4 GB of free memory** for browser workers. Source image builds currently require Docker Buildx because the checksum-qualified Dockerfile is not accepted by the validated Podman 4.9 builder. Runtime validation covers macOS arm64 with Docker 29 and hosted Ubuntu 24.04 with rootless Podman 4.9. See [supported environments](SUPPORT.md).

```bash
# Use the development branch while the harness is being finalized.
git clone --branch build/botrange-harness https://github.com/WebDecoy/botrange.git
cd botrange

# Build the CLI and worker image. The first image build downloads dependencies.
make build image

# Start the local target and run the default scenarios.
bin/botrange init
bin/botrange run
```

The CLI prints the paths to your reports. Open `report.html` from the run directory in your browser; it is a standalone offline file.

```text
.botrange/runs/<run-id>/
├── report.html       # Offline report
├── report.json       # Machine-readable results
├── manifest.json     # Plan, environment, and evidence hashes
├── manifest.jws      # Signed final manifest
├── events.jsonl      # Bounded run events
└── cells/            # Per-cell evidence bundles
```

The default `observe` posture runs read-only scenarios and automated baselines. Scenarios that need a higher posture remain explicitly skipped. To exercise the local fixture's write flows, confirm the posture:

```bash
bin/botrange run --posture standard --confirm-escalate standard
```

When you are done:

```bash
bin/botrange stop
```

## What you get

| Capability | What it gives you |
| --- | --- |
| **OWASP-tagged scenarios** | A catalog of automated behaviors, including scraping, footprinting, synthetic account abuse, and checkout flows. |
| **Isolated execution** | Short-lived container workers, explicit target scope, budgets, and recorded cleanup outcomes. |
| **Detector adapters** | Local BotD and Coraza/OWASP CRS integrations, bounded WebDecoy and generic log polling, a reference fixture, generic HTTP response handling, and a gRPC adapter interface. |
| **Evidence you can inspect** | Redacted findings, encrypted private bundles, HAR captures, screenshots, signed manifests, and a local SQLite run index. |
| **Replay and comparison** | Reconstruct a plan, rerun a finding, and compare results against an explicitly pinned baseline. |
| **Portable outputs** | Offline HTML, JSON, SARIF, ZAP alerts, and Parquet traces. |
| **Extension points** | Go, Python, and TypeScript adapter SDKs; scenario schemas; bounded prerecorded and interactive MCP action control. |

Feature presence is not the same as completed validation. The [release-readiness checklist](docs/release-readiness.md) tracks remaining engineering and human review.

## Try a focused run

```bash
# Browser classification using the local BotD integration.
bin/botrange run --adapter botd-response --oat OAT-011 --runtime R2

# Footprinting traffic against the local Coraza/CRS integration.
bin/botrange run --adapter coraza-crs-response --oat OAT-018 --runtime R2

# Inspect the plan without sending traffic.
bin/botrange plan

# List your local runs.
bin/botrange runs list --limit 20
```

BotD supplies classification, not a mitigation action. Reports retain that distinction. The reference-response fixture is deterministic test infrastructure, not an independent detector benchmark.

For discovery, authenticated flows, signed agents, replay, redaction, exports, and the exact asynchronous detector contracts, see the [usage guide](docs/usage.md) and [adapter guide](docs/adapters.md).

## How it works

```mermaid
flowchart LR
    A[Config + scenarios] --> B[Verify scope + plan]
    B --> C[Isolated workers]
    C --> D[Egress boundary]
    D --> E[Target + detector]
    C --> F[Evidence store]
    E --> F
    F --> G[Score + report]
```

Each planned **cell** identifies a scenario, runtime, controller, identity, and execution conditions. The manifest records the plan and environment so a later run can reconstruct them. Reconstruction does not promise identical detector or network outcomes.

The measurement model separates **classification**, **identity**, **mitigation**, and **business effect**. Missing evidence belongs in an explicit unavailable state. Reports retain the complete planned-cell matrix, independently measured target outcomes, and exact repeated-trial distributions.

Read the [scoring method](SCORING.md) before interpreting rates or comparing runs. Automated baseline results are not estimates of false positives across real production users.

## Review a report locally

Build the Angular workbench with Go 1.27 and Node 24.16+ in the 24.x line, or Node 26+. It opens with synthetic examples and needs no Docker service, API key or model. The [offline first-success guide](docs/first-success.md) also documents a CLI-only path and five-trial measurement rubric.

```sh
make ui
bin/botrange ui --read-only
```

Open the one-time loopback link in your terminal. Select **Import report** to inspect a saved `assessment.json` or `report.json`. Open a finding to follow the evidence, or choose **Compare** to check two assessments with the same Go comparison engine as the CLI.

[Workbench guide](docs/workbench.md) · [Design system](ui/DESIGN-SYSTEM.md)

## GitHub Actions

[Try the five-minute example](examples/assessment-action/README.md) · [Action guide](docs/github-action.md) · [Inputs and outputs](action.yml)

Use `mode: assess` to review saved evidence in CI. The job summary shows confirmed issues, severity, workflow coverage and any baseline changes. Set `artifact-name` to download the HTML report, JSON and linked evidence even when the assessment blocks the job. The default gate requires full workflow coverage and fails on any confirmed issue.

The default `compare` mode and local Docker modes `run` and `run-and-compare` remain available. The Action is in private preview. Marketplace publication is pending.

## Project status

| Area | Current boundary |
| --- | --- |
| Local reference workflow | Implemented and exercised with purpose-built local fixtures. |
| External targets and HTTPS | External execution does not require published ownership proof. Exact target scope and inspected HTTPS enforcement remain in place; optional domain verification is available. |
| Runtime coverage | R0 HTTP, pinned R1 target-connection mimicry, stock Chromium R2, and an explicitly bounded R3 profile exist. Local target fixtures verify R1 TLS and HTTP/2 characteristics, while worker transport fingerprints remain unavailable after trusted egress termination. |
| Baselines and model control | Automated baselines, five-trial R3 and model strata, prerecorded traces, isolated OCI control, and a host broker for OpenAI or loopback-only LM Studio Responses providers are implemented. The CLI investigative workflow is validated with deterministic providers and the local OCI fixture. External model-quality and private-application acceptance remain outside the public distribution. |
| Integrations | Source-backed WebDecoy and generic-log adapters have local contract coverage. Live credentials and third-party adoption remain unvalidated. |
| Release readiness | Nonpublishing hosted CI and four-platform snapshot archives are validated. Publication, license resolution, independent reviews, and design-partner validation remain open. |

The [usage guide](docs/usage.md) describes current behavior. The [release-readiness checklist](docs/release-readiness.md) separates locally verified engineering from work that still needs owners, independent reviewers or external trials.

## Documentation

| Start here | Go deeper |
| --- | --- |
| [Usage and command examples](docs/usage.md) | [Scoring and uncertainty](SCORING.md) |
| [Write a scenario](docs/scenario-authoring.md) | [Adapter SDKs](sdk/README.md) |
| [Support and compatibility](SUPPORT.md) | [Versioned schemas](schemas/) |
| [Security policy](SECURITY.md) | [OWASP mapping registry](mappings/owasp-mapping-registry.v1.json) |
| [Acceptable use](ACCEPTABLE_USE.md) | [Dependency inventory](THIRD-PARTY.md) |

Run `make docs-check` to build the pinned Astro Starlight site into `docs-site/dist`, generate its local Pagefind index, audit its production dependencies, and verify required routes plus generated local links. The site is a local build artifact only. No `botrange.dev` deployment is configured or claimed.

## Contributing

Useful contributions include reproducible bugs, realistic local fixtures, scenario improvements, adapters, and reviews of measurement behavior. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [release-readiness checklist](docs/release-readiness.md).

For a documentation issue or reproducible bug, [open an issue](https://github.com/WebDecoy/botrange/issues). Report security issues through [SECURITY.md](SECURITY.md).

## License

The harness is offered under [Apache License 2.0](LICENSE). The original npm placeholder's MIT notice is retained in [LICENSES/MIT-scaffold.txt](LICENSES/MIT-scaffold.txt); see [NOTICE](NOTICE) for the outstanding licensing clarification.

Built by [WebDecoy](https://github.com/WebDecoy).
