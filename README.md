<h1 align="center">
  <img src="docs/assets/botrange-hero.jpg" alt="BotRange by WebDecoy. Which bots get through?" width="100%">
</h1>

[![Release](https://img.shields.io/github/v/release/WebDecoy/botrange?label=release&color=fc519a)](https://github.com/WebDecoy/botrange/releases/latest)
[![npm](https://img.shields.io/npm/v/botrange?logo=npm)](https://www.npmjs.com/package/botrange)
[![Homebrew](https://img.shields.io/badge/Homebrew-webdecoy%2Ftap-FBB040?logo=homebrew&logoColor=white)](https://github.com/WebDecoy/homebrew-tap)
[![CI](https://img.shields.io/github/actions/workflow/status/WebDecoy/botrange/ci.yml?branch=main&event=push&label=CI&logo=githubactions&logoColor=white)](https://github.com/WebDecoy/botrange/actions/workflows/ci.yml?query=branch%3Amain)
![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-555)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`botrange check` shows which automated visitors your site lets through, challenges or blocks. Give it a URL and see the result for each visitor on each page. No Docker, account or site changes required.

## Install

On macOS or Linux (ARM64 or x64):

```sh
# Homebrew
brew install webdecoy/tap/botrange

# Install script: downloads the binary for your machine and verifies its checksum
curl -fsSL https://raw.githubusercontent.com/WebDecoy/botrange/main/install.sh | sh

# npm
npm install -g botrange
```

Then check a site you own or have permission to test:

```sh
botrange check https://staging.example.test
```

To try it without installing, run `npx --yes botrange@latest check https://staging.example.test` (Node.js 18+). The npm package is a 15 kB launcher: on first run it downloads the binary for your machine from the GitHub release and checks it against the checksum published with the package. Install Chrome or Chromium to include the automated browser.

The script installs to `~/.local/bin`. Set `BOTRANGE_INSTALL_DIR` to choose another directory and `BOTRANGE_VERSION` to choose a release. The [release archives](https://github.com/WebDecoy/botrange/releases) include checksums and an SBOM for each platform. For the legacy IP-range checker, pin `botrange@0.0.1`.

<img src="docs/assets/check.gif" alt="BotRange checks a local store. All five visitors reach the homepage and receive HTTP 403 on the sign-in page." width="100%">

[Run the demo](#quickstart) · [Client profiles](#client-profiles) · [Install](#install) · [Test actions](#test-what-happens-after-the-page-loads) · [Workbench](#review-a-report-locally) · [Documentation](#documentation)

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

## Client profiles

`botrange check` runs four HTTP probes and one automated browser. **Only the automated browser runs page JavaScript.** A block on the Simple script row tells you how the site treated that client. Read the Automated browser row to see how headless Chrome or Chromium fared.

| Visitor | Client and claimed identity | TLS and HTTP/2 profile | Runs JavaScript |
| --- | --- | --- | --- |
| Simple script | Go’s `net/http` client identifying as curl | Go defaults | No |
| Fake Chrome | Go HTTP client with Chrome-style headers | Chrome 150 profile | No |
| Fake Googlebot | Go’s `net/http` client claiming Googlebot | Go defaults | No |
| Fake AI agent | Go’s `net/http` client claiming `ChatGPT-User` | Go defaults | No |
| Automated browser | Locally installed headless Chrome or Chromium | Installed browser’s network stack | Yes |

**Browser version matters.** Both Chrome rows advertise Chrome 150 in the User-Agent. The installed browser version can differ. The table describes configured profiles. BotRange does not capture a wire fingerprint or verify an exact match. If the browser is unavailable or disabled, the report marks it as skipped and gives the reason.

The Googlebot and AI rows test self-declared identities. They cannot establish how the site treats verified Google or OpenAI traffic.

[WebDecoy](https://github.com/WebDecoy) builds and maintains BotRange. See the [usage guide](docs/usage.md#check-any-site) for how BotRange interprets responses.

## Test what happens after the page loads

An exposed sign-in page can still reject an automated sign-in. From a source checkout with Go 1.27+, Make and Node.js 24 with npm, run the local action checks.

```sh
make check-actions
```

Both sign-in tests load the form. The first verifies access to the synthetic account. The second reaches the fixture’s rate limit on submission and verifies that no session was issued.

Open the [combined report](examples/action-check/check.html) to see page and action results side by side. The demo runs on loopback with a fresh in-memory database.

For your own staging app, [connect a trusted test executable](examples/action-check/README.md) to the CLI built from this checkout. Replace the sample host, runner path and workflow ID with your own.

```sh
bin/botrange check https://staging.example.test/login \
  --actions ./tests/actions --require-prevented sign-in-at-limit --output check.html
```

The page can load and the check can still pass. The CI requirement applies to every reported attempt of the named action. A missing action fails the check.

## Test your site with AI-driven visitors

The AI visitor in `check` sends a request that claims an AI identity. In the full harness, a model can choose each step based on the site's previous response. It can browse the catalog, search, open a product or finish. Compare how the site handles those visits with how it handles a fixed script.

- **Providers:** OpenAI, or a local model served by LM Studio on loopback.
- **Tightly scoped:** the model gets four MCP actions and short summaries of what happened (status codes, byte counts). It never sees page content, URLs, headers, credentials or detector signals.
- **Bounded and recorded:** turn, token and time limits are enforced outside the provider, and the signed manifest records the provider, model and settings.
- **Replay mode:** a prerecorded action trace runs the same steps without a model.

Each model setup runs five independently seeded trials. The repository's tests use deterministic stand-ins, not a live model, so your first run against a real model is your own measurement. See [model control](docs/usage.md#model-control) in the usage guide.

### Compare saved visits offline

**New in 0.5.0.** Use one `evaluation.json` from a [paired evaluation](docs/usage.md#investigative-workflow) to see scripted and AI visits side by side. Supply two files in before-and-after order to count changed sequences, changed responses, and trials with missing evidence. Both commands work offline without a model.

```sh
botrange investigate compare evaluation.json
botrange investigate compare before/evaluation.json after/evaluation.json
```

Add `--json` for machine-readable output. The two-run report compares responses only when both trials are complete and their step sequences match. A deviation from the expected result alone does not establish a vulnerability.

## Try three local visitors

Run a synthetic uptime monitor, link preview and declared QA browser against a temporary site on your computer. The site normally allows all three. The second run blocks only the monitor so you can see how a policy regression appears.

```sh
botrange visitors
botrange visitors --block-monitor
```

Chrome or Chromium runs the QA visit. If unavailable, that case stays untested. This [local demo](docs/usage.md#run-the-local-visitors) accepts no target URL and leaves the five visitors in `check` unchanged.

**New in 0.5.0.** [Replay the three local visitors](docs/usage.md#repeat-visits-on-a-fresh-fixture) on a fresh fixture to see whether their order or responses changed. Replay uses the saved visit order and collects new responses. The offline comparison above reads existing responses.

```sh
botrange visitors --observations > visits.json
botrange visitors replay visits.json
```

## Check automation policy offline

Can an email scanner open an invitation without using it up? Does an AI reader see the same ticket price as a browser? Run `make coverage-demo` from this checkout with Go 1.27+, Make and Python 3. It checks 12 synthetic cases against a separate policy, including permitted clients and expected restrictions.

[Try three regressions or supply your own evidence](examples/coverage/README.md). Run `botrange coverage policy.json observations.json --strict` with the installed CLI. It reads local files and sends no requests.

### Review the evidence behind a result

**New in 0.9.0.** [Export a coverage review](docs/usage.md#export-a-coverage-review) from the same local inputs as `coverage`. Each case shows the expected result, what was observed and why it received its verdict.

```sh
demo=examples/coverage/review
bin/botrange coverage "$demo/policy.json" "$demo/observations.json" --report review
```

Open `review/report.html` offline or use `review/report.json` in CI. The terminal summary and `review/report.txt` match. The [six-case example](examples/coverage/review) has two passes, one failure, one inconclusive result, one skipped visit and one untested case.

### Track coverage across deployments

**New in 0.9.0.** Save a snapshot of local policy results with `--record`. The history shows how many cases regressed, recovered or lost coverage. Missing evidence leaves earlier failures unresolved.

```sh
make ui
demo=$(mktemp -d)
python3 examples/coverage/demo.py > "$demo/first.json"
python3 examples/coverage/demo.py --broken > "$demo/second.json"
bin/botrange coverage examples/coverage/policy.json "$demo/first.json" --record build-231 --history-dir "$demo/runs"
bin/botrange coverage examples/coverage/policy.json "$demo/second.json" --record build-232 --history-dir "$demo/runs"
bin/botrange history "$demo/runs"
```

The second deployment shows three regressions across 12 synthetic cases. Add `--ui` to the last command to review both runs in the workbench. Without `--history-dir`, snapshots stay in `.botrange/history/`. [Try the three-deployment demo](docs/usage.md#track-coverage-history) or use `history --json --fail-on-regression` in CI.

### Did permitted visitors get interrupted?

**New in 0.9.0.** A monitor can trigger a detector flag and still receive service. The [offline interruptions report](docs/usage.md#review-permitted-automation) shows both outcomes by visitor purpose and identity.

```sh
demo=examples/coverage/interruptions
bin/botrange coverage "$demo/policy.json" "$demo/observations.json" --interruptions
```

Of four planned monitor visits in this synthetic example, three have results. The detector flagged two. One received service and one was blocked. The fourth stays unavailable.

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
| **LLM-driven agents** | A model (OpenAI or a local LM Studio model) chooses each step through four MCP actions, or a prerecorded trace replays them. |
| **Extension points** | Go, Python, and TypeScript adapter SDKs, and scenario schemas. |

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

Run `botrange ui` or `npx --yes botrange@latest ui` and open the private link printed in your terminal. The run library starts empty. You can [review a report offline](docs/first-success.md) without Docker, an API key or a model.

**New in 0.9.0.** Add `--open` to launch the browser automatically. To build from source instead, use Go 1.27 and Node 24.16+ in the 24.x line or Node 26+.

```sh
make ui
bin/botrange ui --open
```

Select **Import report** to inspect a saved `assessment.json` or `report.json`. Choose **Compare** to check two assessments with the CLI comparison engine. Open [**Local models**](docs/workbench.md#choose-a-local-model) to inspect models listed by LM Studio or Ollama and copy a model ID. Selection stays in this tab and leaves reports unchanged.

To [run a live site check](docs/workbench.md#run-a-bot-check), run `bin/botrange ui --open`. Open **Site checks → Bot check**, enter a site URL and choose **Run bot check** to see the CLI’s page and visitor results. Open **Site checks → AI visitor** for a model-guided visit to the built-in store, or **Site health** to read a public HTTPS status feed.

[Workbench guide](docs/workbench.md) · [Design system](ui/DESIGN-SYSTEM.md)

## GitHub Actions

[Try the five-minute example](examples/assessment-action/README.md) · [Action guide](docs/github-action.md) · [Inputs and outputs](action.yml)

Use `mode: assess` to review saved evidence in CI. The job summary shows confirmed issues, severity, workflow coverage and any baseline changes. Set `artifact-name` to download the HTML report, JSON and linked evidence even when the assessment blocks the job. The default gate requires full workflow coverage and fails on any confirmed issue.

The default `compare` mode and local Docker modes `run` and `run-and-compare` remain available. The Action is in development preview and listed on the [GitHub Marketplace](https://github.com/marketplace/actions/botrange-by-webdecoy).

## Project status

BotRange 0.92.0 is the stable CLI release. It adds live bot checks, an AI visitor and investigation review to the workbench, and explains missing browser API coverage in `check` reports. Version 0.91.1 corrected how `check` reads a browser that a site sends to another site. Version 0.91.0 added owner-supplied integration reports and script-reported browser API interactions, and corrected block and challenge page classification in `check`. The 0.9.0 coverage and compatibility commands remain available. [Check supported versions and exit codes](SUPPORT.md#check-a-build-before-upgrading) before upgrading CI. The GitHub Action and advanced assessment workflows remain in preview. Hosted checks cover the local reference application, assessment Action, workbench and release packaging. Independent adapter validation, unaided user trials and third-party dependency license review are still open. See the [release checklist](docs/release-readiness.md) for details.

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

For a documentation issue or reproducible bug, [open an issue](https://github.com/WebDecoy/botrange/issues). Report security issues through [SECURITY.md](SECURITY.md). Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md), and [ACCESSIBILITY.md](ACCESSIBILITY.md) covers what is tested for accessibility and how to report a barrier.

## License

The BotRange harness uses the [Apache License 2.0](LICENSE). The earlier npm placeholder retains its [MIT license](LICENSES/MIT-scaffold.txt). See [NOTICE](NOTICE) for attribution.

Built by [WebDecoy](https://github.com/WebDecoy).
