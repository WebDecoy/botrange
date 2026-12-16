<h1 align="center">
  <img src="docs/assets/botrange-hero.jpg" alt="BotRange by WebDecoy. Which bots get through?" width="100%">
</h1>

<p align="center">
  <a href="https://github.com/WebDecoy/botrange/releases/latest"><img alt="Latest GitHub release" height="24" src="https://img.shields.io/github/v/release/WebDecoy/botrange?logo=github&amp;label=Release&amp;color=c7026e&amp;style=for-the-badge&amp;labelColor=151322&amp;logoColor=white"></a>
  <a href="https://www.npmjs.com/package/botrange"><img alt="Monthly npm downloads" height="24" src="https://img.shields.io/npm/dm/botrange?logo=npm&amp;label=npm&amp;color=7843cb&amp;style=for-the-badge&amp;labelColor=151322&amp;logoColor=white"></a>
  <a href="https://github.com/WebDecoy/botrange/actions/workflows/ci.yml"><img alt="CI on main" height="24" src="https://img.shields.io/github/actions/workflow/status/WebDecoy/botrange/ci.yml?branch=main&amp;logo=githubactions&amp;label=CI&amp;style=for-the-badge&amp;labelColor=151322&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="Apache 2.0 license" height="24" src="https://img.shields.io/github/license/WebDecoy/botrange?label=License&amp;color=006b80&amp;style=for-the-badge&amp;labelColor=151322&amp;logoColor=white"></a>
</p>

`botrange check` shows which automated visitors your site lets through, challenges or blocks. Give it a URL and see the result for each visitor on each page. No Docker, account or site changes required.

```sh
npx --yes botrange@latest check https://staging.example.test
```

Replace the URL with a site you own or have permission to test. Use macOS or Linux with Node.js 18+ for npm. Install Chrome or Chromium to include the automated browser.

<img src="docs/assets/check.gif" alt="BotRange checks a local store. All five visitors reach the homepage and receive HTTP 403 on the sign-in page." width="100%">

[Run the demo](#quickstart) · [Install](#install) · [Test actions](#test-what-happens-after-the-page-loads) · [Workbench](#review-a-report-locally) · [Documentation](#documentation)

## Quickstart

### Reproduce the recording

From a source checkout, start the [local demo store](examples/check/site.py) with Python 3. It serves the homepage and deliberately returns HTTP 403 for every visit to the sign-in page.

```sh
python3 examples/check/site.py
```

In another terminal, run the following command with the [CLI installed](#install).

```sh
botrange check http://127.0.0.1:8731 --requests 1 --pause 200ms
```

<details>
<summary>Recorded stdout with Chrome installed</summary>

```text
http://127.0.0.1:8731/
  VISITOR            GOT THROUGH  ANSWER
  Simple script      1/1          allowed (HTTP 200 OK)
  Fake Chrome        1/1          allowed (HTTP 200 OK)
  Fake Googlebot     1/1          allowed (HTTP 200 OK)
  Fake AI agent      1/1          allowed (HTTP 200 OK)
  Automated browser  1/1          allowed (HTTP 200 OK)
Exposed: every automated visitor got through.

http://127.0.0.1:8731/login  (sign-in page)
  VISITOR            GOT THROUGH  ANSWER
  Simple script      0/1          blocked (HTTP 403 Forbidden)
  Fake Chrome        0/1          blocked (HTTP 403 Forbidden)
  Fake Googlebot     0/1          blocked (HTTP 403 Forbidden)
  Fake AI agent      0/1          blocked (HTTP 403 Forbidden)
  Automated browser  0/1          blocked (HTTP 403 Forbidden)
Protected: no automated visitor got through.

Summary: 2 pages checked: 1 exposed, 1 protected.
These verdicts cover page loads only. Use --actions with your application test runner to check what happens after a page loads.
```

</details>

The demo shows how BotRange reads responses. An HTTP 403 alone cannot tell you why a request was refused. A page that loads can still block the next action.

By default, `check` tries each visitor three times and follows up to two linked pages such as sign-in or checkout. Add `--output report.html` to save a report, `--json` for machine-readable results or `--fail-on exposed` to gate a CI job. See the [usage guide](docs/usage.md#check-any-site) and [acceptable use](ACCEPTABLE_USE.md).

## Install

The stable CLI supports macOS and Linux on ARM64 and x64. Choose one installation method.

```sh
# npm
npm install -g botrange

# Homebrew
brew install webdecoy/tap/botrange

# Install script with checksum verification
curl -fsSL https://raw.githubusercontent.com/WebDecoy/botrange/main/install.sh | sh
```

The script installs to `~/.local/bin`. Set `BOTRANGE_INSTALL_DIR` to choose another directory and `BOTRANGE_VERSION` to choose a release. The [release archives](https://github.com/WebDecoy/botrange/releases) include checksums and an SBOM for each platform. The [npm package](https://www.npmjs.com/package/botrange) bundles the native binaries. For the legacy IP-range checker, pin `botrange@0.0.1`.

## Test what happens after the page loads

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

## Build from source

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

For deeper testing, the open-source harness compares detector decisions with the actions your application allowed.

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

Run `npx --yes botrange@latest ui --read-only` to open the bundled workbench, or build the Angular workbench with Go 1.27 and Node 24.16+ in the 24.x line, or Node 26+. It opens with synthetic examples and needs no Docker service, API key or model. The [offline first-success guide](docs/first-success.md) also documents a CLI-only path and five-trial measurement rubric.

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

BotRange 0.2.0 is a stable CLI release. The GitHub Action and advanced assessment workflows remain in preview. Hosted checks cover the local reference application, assessment Action, workbench and release packaging. Independent adapter validation, unaided user trials and third-party dependency license review are still open. See the [release checklist](docs/release-readiness.md) for details.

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
