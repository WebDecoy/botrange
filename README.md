<p align="center">
  <img src="docs/assets/botrange-banner.png" alt="BotRange. Test your bot defenses. Keep the evidence." width="100%">
</p>

<p align="center">
  <strong>Did your bot defense stop the workflow?</strong><br>
  Compare what the detector reported with what the application actually allowed.
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#review-a-report-locally">Workbench</a> ·
  <a href="#github-actions">GitHub Action</a> ·
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img alt="Stage: development preview" src="https://img.shields.io/badge/stage-development_preview-fc519a?style=flat-square">
  <img alt="Core: Go" src="https://img.shields.io/badge/core-Go-00ADD8?style=flat-square">
  <img alt="Workers: Docker and Podman" src="https://img.shields.io/badge/workers-Docker_%7C_Podman-2496ED?style=flat-square">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-a99adc?style=flat-square"></a>
</p>

---

BotRange is an open-source harness for testing bot defenses, with a Go CLI and an Angular workbench. Follow a finding from the policy it violated to the recorded application outcome. After a fix, compare the new evidence with the original run to see which workflows recovered and which still need testing.

## Install

On macOS or Linux (ARM64 or x64), any of these puts `botrange` on your machine:

```sh
# Install script: downloads the binary for your machine and checks it against the release's checksums
curl -fsSL https://raw.githubusercontent.com/WebDecoy/botrange/main/install.sh | sh

# Homebrew
brew install webdecoy/tap/botrange

# npm, with no install step
npx --yes botrange@next check example.com
```

The script installs to `~/.local/bin`; set `BOTRANGE_INSTALL_DIR` to choose another directory and `BOTRANGE_VERSION` to choose a release. Each [release](https://github.com/WebDecoy/botrange/releases) also lists the archives, their checksums and an SBOM for each.

## Quickstart

**Open the workbench with npm.** On macOS or Linux (ARM64 or x64) with Node.js 18+, run:

```sh
npx --yes botrange ui --read-only
```

Open the one-time local link printed in your terminal to explore the sample reports. For a global CLI install, use `npm install -g botrange`. The [npm package](https://www.npmjs.com/package/botrange) bundles the native binaries. For the legacy IP-range checker, pin `botrange@0.0.1`.

### Check any site in one command

`check` asks for a page of a site as five kinds of automated visitor and shows which ones got through. It then does the same for the sign-in, sign-up, checkout or search pages that page links to. It needs no config file, no container runtime and no account, and nothing installed on the site.

```sh
botrange check example.com
```

```text
https://example.com/  (behind Cloudflare)
  VISITOR            GOT THROUGH  ANSWER
  Simple script      0/3          blocked (HTTP 403 Forbidden)
  Fake Chrome        3/3          allowed (HTTP 200 OK)
  Fake Googlebot     0/3          challenged (Cloudflare challenge)
  Fake AI agent      3/3          allowed (HTTP 200 OK)
  Automated browser  3/3          allowed (HTTP 200 OK)
Partly protected: 3 of 5 kinds of automated visitor got through at least once.
```

Add `--subdomains` to check the common subdomains that serve a site, `--output report.html` for a report to share, and `--fail-on exposed` to fail a CI job. See a [sample HTML report](examples/action-check/page-report.html) from a local storefront fixture. Check only sites you own or are authorized to test; see [acceptable use](ACCEPTABLE_USE.md). `check` is in the `0.2.0` preview, so run it with `npx --yes botrange@next check example.com` until the next stable release. See the [usage guide](docs/usage.md#check-any-site).

### Test what happens after the page loads

An exposed sign-in page can still reject an automated sign-in. From a source checkout with Go 1.27+, Make and Node.js 24 with npm, run the local action checks.

```sh
make check-actions
```

Both sign-in tests load the form. The first verifies access to the synthetic account. The second reaches the fixture’s rate limit on submission and verifies that no session was issued. A third test checks for a cart reservation receipt.

Open the [combined report](examples/action-check/check.html) to see page and action results side by side. The demo runs on loopback with a fresh in-memory database.

For your own staging app, [connect a trusted test executable](examples/action-check/README.md) to the CLI built from this checkout. Replace the sample host, runner path and workflow ID with your own.

```sh
bin/botrange check https://staging.example.test/login \
  --actions ./tests/actions --require-prevented sign-in-at-limit --output check.html
```

The page can load and the check can still pass. The CI requirement applies to every reported attempt of the named action. A missing action fails the check.

### Build from source

**Start with a saved checkout regression.** From a source checkout, this exercise needs Go 1.27+, Make, Python 3 and `shasum`. It runs offline after build dependencies are available.

```sh
git clone https://github.com/WebDecoy/botrange.git
cd botrange
make build
./scripts/offline-first-success.sh
```

| What to look for | What the demo proves |
| --- | --- |
| `failing_code=2` | The order workflow violated its policy and the CI gate caught it. |
| `repair=resolved` | A second assessment compared against the pinned baseline verifies the repair to `place-order`. |
| `unknown=view-catalog` | Neither run established what happened in the catalog workflow. |

The demo writes both reports and their portable evidence bundles under `.botrange/offline-first-success/`. To inspect them visually, build the workbench with `make ui` and run the viewer command the demo printed. If you already have a workbench ZIP, its README walks through the same exercise with the bundled binary and fixtures.

## Run the local reference target

For a fresh measurement from the bundled application, install a supported container runtime. Browser workers require at least 4 GB of free memory. Source image builds use Docker Buildx. See [supported environments](SUPPORT.md).

```sh
make image
bin/botrange init
bin/botrange run
```

The CLI prints the paths to your reports. Open `report.html` from the run directory in your browser to inspect the results offline.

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

The default `compare` mode and local Docker modes `run` and `run-and-compare` remain available. The Action is in development preview and listed on the [GitHub Marketplace](https://github.com/marketplace/actions/botrange-by-webdecoy).

## Project status

BotRange is in development preview. Hosted checks cover the local reference application, assessment Action, workbench and release packaging. Independent adapter validation, unaided user trials and third-party dependency license review are still open. See the [release checklist](docs/release-readiness.md) for details.

## Documentation

| Start here | Go deeper |
| --- | --- |
| [Usage and command examples](docs/usage.md) | [Scoring and uncertainty](SCORING.md) |
| [Write a scenario](docs/scenario-authoring.md) | [Adapter SDKs](sdk/README.md) |
| [Support and compatibility](SUPPORT.md) | [Versioned schemas](schemas/) |
| [Security policy](SECURITY.md) | [OWASP mapping registry](mappings/owasp-mapping-registry.v1.json) |
| [Acceptable use](ACCEPTABLE_USE.md) | [Dependency inventory](THIRD-PARTY.md) |

## Contributing

Useful contributions include reproducible bugs, realistic local fixtures, scenario improvements, adapters, and reviews of measurement behavior. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [release-readiness checklist](docs/release-readiness.md).

For a documentation issue or reproducible bug, [open an issue](https://github.com/WebDecoy/botrange/issues). Report security issues through [SECURITY.md](SECURITY.md).

## License

The BotRange harness uses the [Apache License 2.0](LICENSE). The earlier npm placeholder retains its [MIT license](LICENSES/MIT-scaffold.txt). See [NOTICE](NOTICE) for attribution.

Built by [WebDecoy](https://github.com/WebDecoy).
