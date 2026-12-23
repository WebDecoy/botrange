# BotRange workbench

The workbench opens on **Overview**. Import a report to see its coverage, findings and evidence. A preloaded report or history directory opens directly on the selected report’s dashboard. **Site checks** contains **Bot check**, **AI visitor** and **Site health**. No Docker service, model or cloud account is needed for review.

## Build and start

With the packaged CLI, run `botrange ui` and open the private link printed in the terminal. Read-only mode is the default.

From 0.9.0, `--open` also launches the default browser. To build from source, from the repository root, use Go 1.27 and Node 24.16 or newer in the 24.x series with npm. Node 24.14 is too old for this build. The viewer was also tested locally on Node 26.5. The build downloads pinned dependencies unless the pinned cache is already present. The viewer embeds its assets in the resulting binary.

```sh
make ui
bin/botrange ui --open
```

If an older Node version is on your path, you can run `npm exec --offline --yes --package=node@24.16.0 --call="make ui"` for this build without replacing the system installation. Run `scripts/check-prerequisites.sh --viewer` for actionable version diagnostics.

If the browser does not open, follow the private link in the terminal within five minutes. Omit `--open` to print the link only. Only one browser session can redeem it. Reloading that tab keeps the original library. Stop the process with Ctrl+C. It also stops after eight hours. Run the command again for a fresh session.

A plain Go build in a clean checkout has a smaller CLI without the Angular assets. Rebuild with `make ui` to enable the viewer. The standard Action requires no UI build.

## Check a live health feed

In a source checkout, build once with `make ui`, then open the workbench.

```sh
bin/botrange ui --open
```

1. Choose **Site checks → Site health** and paste a public HTTPS JSON feed URL. To start on this page, run `bin/botrange ui --health --open`.
2. Select **Check now**. The browser reads that feed once. **Cancel** stops the request without adding a result.
3. Review the service’s reported status and the elapsed time to read its feed. This measures the feed request from your browser. It cannot predict how fast a page will load for other users or how a bot defense will respond.

Use a DNS hostname on the default HTTPS port and a path ending in `.json`, `/health`, `/healthz` or `/status`. Omit login details, query strings and fragments. The feed must permit cross-origin browser reads (CORS) and return JSON of at most 64 KiB. A regular HTML page cannot provide a health result.

| Display | JSON `status` string | Statuspage `status.indicator` |
| --- | --- | --- |
| Operational | `ok`, `pass`, `healthy`, `up` | `none` |
| Degraded | `warn`, `degraded`, `maintenance` | `minor`, `maintenance` |
| Outage | `fail`, `unhealthy`, `down` | `major`, `critical` |

An operational status also requires a successful HTTP response. **Unknown** means no usable status was available. Examples include unsupported documents, blocked cross-origin access, redirects and the 10-second timeout. The dashboard only shows a duration when it reads a recognized status.

The browser contacts the feed directly without cookies or a referrer. The feed provider sees the request. The last 20 results stay in this tab until you clear history or reload. Use the sidebar to switch between **Site checks** and **Local models**. On narrow screens, select **Toggle navigation** in the header. Your current site check stays available when you return.

## Run a bot check

Choose **Site checks → Bot check**, enter a site you own or have permission to test, and select **Run bot check**. You can switch modes with a URL already in the field. The local BotRange process runs the default `botrange check <site>`, including up to two linked pages and the automated browser when available. Each page shows its verdict and the outcome of each visitor’s attempts. **Cancel** stops the check.

### Review a recorded investigation

From **Bot check**, choose **Review a saved investigation** and import the CLI’s `investigation.json` (`investigation.v1`). **Import report** also opens this file directly. Use **Next** and **Previous** to inspect the recorded decisions, policy outcomes, responses and evidence. Expand a finding to read its remediation and inspect the supporting decision.

Use **Import retest** to compare a later run from the same target origin, source and profile ID. Revisions can differ. Steps are paired by action, account, variant, phase and occurrence. **Now meets expectation** means the retest recorded the expected behavior for a previously deviating step with the same assertion. Missing responses, changed expectations and incomplete coverage remain visible. Both runs stay in this tab until reload or replacement. Review reads the files locally and makes no requests to the target or model.

### Run the AI visitor

Open **Site checks → AI visitor**, choose an LM Studio language model or enter its ID, and select **Start visit**. The visitor uses the CLI’s model broker and its catalog, search, open-product and finish tools. Each run shows its model, outcome, actions, HTTP statuses and token usage. It has an eight-turn, two-minute budget.

Leave **Address to visit** empty to run against an in-process BotRange reference store. Enter the address of a site you own or have permission to test to run the same four actions there:

- **Browse catalog** requests the page you entered.
- **Search catalog** submits that page’s own search form when it has one that uses GET. Otherwise it adds `q=` to the address you entered.
- **Open product** requests one of the pages the entered page links to on the same site. The product number the model picks selects the link.

Every request is a GET with Chrome’s headers and TLS handshake and no AI name in the User-Agent, so a block shows that the site recognized the behavior. Redirects are followed only within the site. The model still receives only status codes and byte counts, never an address or page content. The results list the page each action reached and how the site answered it: allowed, challenged or blocked, with any bot defense the response showed. The bot check’s **Site URL** field is separate.

When the visit ends, the same model writes a short **Analysis** of it. It reads only a summary of the actions, status codes and how each answer was classified, with no address, page content or tools. Its tokens are added to the visit’s total. If the model returns nothing, the visit’s results still appear.

### Run the next test

On a site you entered, the first visit uses Chrome’s headers. After it, BotRange offers further tests, each changing one thing from that first visit:

| Test | What changes |
|---|---|
| Named AI agent | A plain HTTP client whose User-Agent names ChatGPT’s browsing agent |
| Plain script | A plain HTTP client that says it is curl |
| Burst of requests | Each action’s request is sent five times in a row |
| Deep link first | The visit starts on an inner page an earlier test reached and never requests the page you entered |

The model’s analysis ends by choosing one of the tests still available. It can only choose from this list: if it names anything else, BotRange offers the next test in the order above. Select **Run next test** to run it. The model then reads the results of the earlier tests as well, still without addresses or page content, and says what the one change did. Each test runs once, so a series ends after at most five visits. Every request is still a GET. **Start visit** begins a new series. All tests come from your address, so a site that starts refusing it during one test may still refuse it in the next. When a test is refused from its first request, start a new series later to check that test alone.

## Choose a local model

Choose **Settings → Local models**. On a narrow screen, open the navigation menu first. Select a discovered model to see its provider, ID, size and type when available, or enter a **Custom model ID** even when both catalogs are offline. **Copy model ID** copies the exact identifier. Switching views keeps your selection. Clearing it, reloading the tab or refreshing after a selected catalog model disappears removes that selection. A custom ID survives catalog refreshes.

For discovery the workbench requests the [LM Studio model list](https://lmstudio.ai/docs/developer/rest/list) at `127.0.0.1:1234` and the [Ollama model list](https://docs.ollama.com/api/tags) at `127.0.0.1:11434`. It checks when you first select **Local models** or click **Refresh models**. Starting an AI visit sends tool definitions and bounded feedback to the LM Studio Responses endpoint on port 1234. Choosing an ID here does not configure CLI runs.

If a server is unavailable, start it on its default local port and refresh. A connected server can list zero models. **Access restricted** means the server declined the request. This viewer sends no credentials. You can use either server independently or continue reviewing reports with both offline.

## Open saved results

Select **Import report** to open a GitHub Action ZIP, a standalone `.brbundle`, or `assessment.json`. The ZIP must contain exactly one file named `assessment.brbundle`. The verifier checks that bundle in memory without opening archived HTML. To authenticate a signed bundle, start the viewer with `--trusted-public-key` and a public key obtained independently. An unsigned or untrusted bundle does not establish who produced it. Full runs use `report.json`. Select more than one JSON file to populate the library. Browser imports last only until reload. To preload reports, pass one or more explicit paths.

```sh
bin/botrange ui --report current/assessment.json --report prior/assessment.json
bin/botrange ui --report downloaded/assessment.brbundle
```

Only import reports appropriate for local review. The viewer sends selected files to the local process for schema checks and comparisons. It does not upload to a hosted service, persist imports or load linked files from the filesystem. The limits are 64 MiB per archive, 16 MiB per report and 48 MiB of JSON across up to 20 standalone reports. History records are counted separately. Integrity errors and unverified evidence remain review concerns. A digest identifies the exact bytes. It cannot authenticate their origin.

The comparison uses the CLI's workflow rules. Revision changes require an explicit selection. For full run comparisons use the CLI with the corresponding manifests. A matrix covers the cells present in a saved report and checks their count against the declared plan. Signature verification requires an explicitly trusted public key. Raw evidence review and run control are outside this read-only viewer.

## Coverage history

From 0.9.0, or in a source build with the workbench embedded, run `bin/botrange history --ui` to review [locally recorded coverage](usage.md#track-coverage-history). For a different directory, use `bin/botrange history path/to/snapshots --ui`.

The viewer reads the directory once at startup. Select a deployment to inspect its results, change counts and policy fingerprint. **Export JSON** saves the same aggregate summary as `history --json`. The summary contains deployment labels. Keep it outside the snapshot directory. Start a new session to pick up later runs.

## Opt-in workflow history

Select a local history root explicitly when you want the run library to include saved attempts and interrupted records:

```console
bin/botrange ui --read-only --history-root .botrange/assessment-history
```

The reader examines only immediate child directories for `assessment.json` and `manifest.json`, plus immediate `.brbundle` files. It does not follow links, recurse into arbitrary paths, expose a file-browsing endpoint or write to the history. A history root is bounded to 1,000 immediate records, 256 MiB of stored source files and 48 MiB of validated report JSON. Missing, invalid and manifest-only interrupted attempts remain visible. When a report has a paired manifest, the reader applies bounded `manifest.v1` schema validation and requires the assessment revision to match the manifest target build. The run library labels the manifest missing, partial, validated, invalid or incompatible. Retries stay independent instead of being deduplicated. The newest lexical record is labeled current and earlier records are labeled previous. A report becomes a comparison baseline only after the reviewer selects it. Policy digest, target identity, revision, environment, session state and observation window compatibility still use the Go comparison rules. An unresolved, incompatible, inconclusive or coverage-lost workflow cannot become resolved.

## Development

`make ui-test` builds the viewer and runs Go and Playwright checks. The default browser is installed Google Chrome. Hosted CI installs the exact Chromium revision selected by the locked Playwright package and sets `BROWSER_CHANNEL=chromium`, so its accessibility result does not depend on the runner's moving system Chrome. For the same local path, first run `ui/node_modules/.bin/playwright install chromium`, then use `BROWSER_CHANNEL=chromium make ui-test`. Browser installation and unrestricted launch are not part of the offline first-success path. See [design and asset provenance](../ui/DESIGN-SYSTEM.md).
