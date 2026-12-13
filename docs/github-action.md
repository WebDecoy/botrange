# BotRange by WebDecoy

Review saved bot defense evidence in GitHub Actions. See which business workflows were assessed, which expectations failed and what to retest. Download an offline HTML report with linked evidence and machine-readable JSON, even when a finding blocks the build.

## Five-minute quickstart

Use the [example repository template](https://github.com/WebDecoy/botrange/tree/build/botrange-harness/examples/assessment-action) or extract `botrange-quickstart.zip` into a private repository. Keep the hidden `.github` folder. The ZIP bundles BotRange locally. The template below uses a pinned private Action and requires access to the source repository.

On push, the example assesses a saved scheduling fixture. In **Actions**, open **BotRange quickstart**, read the job summary and download the artifact. Extract it and open `index.html`. To demonstrate a failed check, select **Run workflow** and enable the regression checkbox. A synthetic commerce policy violation fails the job after the upload.

Here is the minimal passing workflow for a repository with the example's `fixtures/` directory.

```yaml
name: Check saved evidence
on: [push]
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: WebDecoy/botrange@97748cb1529929ecb94e234bb938399e076d2378
        with:
          mode: assess
          investigation: fixtures/scheduling-observations.json
          workflows: fixtures/scheduling-workflows.yaml
          fail-severity: low
          minimum-coverage: '100'
          artifact-name: botrange-${{ github.run_attempt }}
```

For a checked-out copy of BotRange, use `uses: ./` with the corresponding files in `testdata/assessment/domains/`. For the standalone Action ZIP extracted under `botrange-action/`, use `uses: ./botrange-action`. Pin a reviewed revision when using the hosted Action.

## Use your own evidence

Replace the example paths with observations from the build under review and the matching expectations. Replaying the demo files always checks the same synthetic results. The runner needs Bash and Python 3.9 or newer. It sets up Go 1.27 and builds from the Action source. Setup can download dependencies. The assessment itself reads local files without starting Docker, contacting a target or calling an LLM.

All file inputs are relative to the checkout. Keep referenced evidence with the corresponding inputs. Provide at least one of `investigation` or `discovery`.

| Input | Purpose |
| --- | --- |
| `investigation` | Saved investigation JSON or normalized `assessment-observations.v1` JSON |
| `discovery` | Saved discovery JSON |
| `workflows` | YAML or JSON expectations declaring the workflows used to calculate coverage |
| `control` and `control-sha256` | Optional approved synthetic control and its lowercase SHA-256 digest |
| `baseline-report` and `baseline-sha256` | Optional prior `assessment.v1` JSON and its lowercase SHA-256 digest |
| `fail-severity` | Lowest confirmed issue level that blocks the job. Defaults to `low`. Also accepts `medium`, `high`, `critical` or `none` |
| `minimum-coverage` | Whole percentage from 1 to 100. Defaults to 100. Only untested workflows can be excused |
| `ci-policy` | Optional repository-relative `assessment-ci-policy.v1` JSON. A named required workflow fails closed when missing, untested or inconclusive unless an exact owner-justified exception is still unexpired |
| `artifact-name` | Optional unique name for a seven-day upload. Use letters, numbers, dots, dashes and underscores. Start with a letter or digit |

Keep policy files and trusted digests under independent review. A digest provided by the same untrusted change as its evidence cannot establish trust. Review the full report and evidence for sensitive information before enabling uploads. Anyone able to download a run artifact can read its contents. Use unique names across matrix jobs and attempts.

## Read the result

| Code | Decision | What to do |
| --- | --- | --- |
| 0 | Gate passed | Check the summary for any issues below the threshold |
| 2 | Confirmed issue meets the threshold | Review the affected workflow and retest condition |
| 3 | Insufficient evidence | Restore missing coverage or resolve inconclusive observations and baseline differences |
| 4 | Execution failed | Correct the tooling failure before interpreting the result |
| 5 | Integrity failed | Verify evidence and digests before using the report |

The gate considers both new and persistent issues. Lowering coverage cannot excuse lost baseline coverage, incompatible comparisons, ambiguous measured outcomes or an unknown denominator. Setting severity to `none` still enforces evidence quality. A threshold changes the decision only. All confirmed issues remain in the report.

Each completed assessment writes a job summary. Outputs are `assessment-code`, `confirmed-issues`, `workflow-coverage` (integer percent or `unknown`), `assessment-directory` (runner-local), `evidence-bundle` (runner-local) and `artifact-url` (empty unless uploaded). The uploaded `.brbundle` contains a versioned inventory, `index.html`, `assessment.json` and the report's linked evidence JSON files. Every payload has an exact size and SHA-256 digest. These digests detect changes but do not authenticate an author. Current Action bundles are explicitly unsigned. Invalid configuration, build errors and runner failures can stop the step before a report exists. An upload error also fails the job.

Open the downloaded ZIP with **Import report** in the Angular workbench. Keep the single `assessment.brbundle` inside it. You can also pass either the ZIP or the extracted bundle to the CLI.

```console
botrange bundle verify --bundle assessment.brbundle
botrange ui --read-only --report assessment.brbundle
```

The verifier rejects links, unsafe or duplicate names, files absent from the inventory, unexpected files, changed content, oversized archives and excessive decompression. The older `botrange ui --report assessment.json` path remains supported.

## Existing modes

The default mode is still `compare`. It evaluates a baseline and current run using the existing rate and severity settings. The `run` and `run-and-compare` modes use Docker and the bundled local reference application. See the [Action metadata](https://github.com/WebDecoy/botrange/blob/build/botrange-harness/action.yml) for their inputs and outputs.
