# Usage guide

[← Back to BotRange](../README.md)

Start with `botrange check <site>` to see how your site responds to automated visitors. Only check sites you own or are authorized to test. The [local demo](../README.md#quickstart) shows the command and its output.

**CLI 0.5 is stable.** The GitHub Action and advanced assessment workflows remain in preview. The [release checklist](release-readiness.md) tracks independent review, containment, accessibility and measurement work. A page check alone cannot establish whether an action such as signing in will succeed.

## Prerequisites

The installed CLI runs page checks without containers. Chrome or Chromium enables the browser visitor. For source builds and isolated worker runs, use the following tools.

- Go 1.27 or newer to build the local CLI
- Docker 29, or rootless Podman 4.9 with the exact worker image already loaded
- At least 4 GB of free memory for Chromium worker cells

Docker 29 on macOS arm64 and rootless Podman 4.9.3 on Ubuntu 24.04 are validated execution runtimes. The Podman evidence uses a preloaded image because its Buildah backend does not accept the checksum-qualified remote `ADD` used by the source Dockerfile. Docker Buildx remains the supported source image builder for isolated worker runs.

`init` accepts `--oci-command docker|podman` and `--image <reference>`. A Podman-selected workspace records that runtime in both the config and reference-runtime state, applies Podman's documented `keep-id` mapping to host-owned bind mounts, and refuses to mix a Docker-started reference target with Podman workers or the reverse. The validated rootless workflow passes the complete containment, resource-limit, bind-mount, cleanup, and local-plan checks. Podman machine networking on macOS and SELinux-enabled Linux hosts remain unvalidated.

## Check any site

`botrange check <site>` is the quick first look. It asks for a page as five kinds of automated visitor, three times each by default, and reports how the site answered. It then does the same for up to two sign-in, sign-up, checkout or search pages that page links to, because those are the pages bots go after. It does not use a config file, the container runtime, the egress boundary or a detector adapter, and it needs nothing installed on the site.

```sh
bin/botrange check example.com
bin/botrange check https://example.com/pricing --json
bin/botrange check example.com --subdomains --output report.html
bin/botrange check example.com --fail-on exposed
```

| Visitor | What it sends |
| --- | --- |
| Simple script | A plain HTTP client that says it is curl. |
| Fake Chrome | An HTTP client with Chrome's headers and TLS handshake, and no browser behind it. |
| Fake Googlebot | A request that claims to be Googlebot from an address Google does not own. |
| Fake AI agent | A request that claims to be ChatGPT's browsing agent from an address OpenAI does not own. |
| Automated browser | Real Chrome driven by automation, with the usual automation markers hidden. It needs Chrome or Chromium on the machine and is skipped, with the reason shown, when there is none. Set `BOTRANGE_CHROME` to choose the binary. |

How an answer is read:

- **Got through.** The site served the page, or the application itself answered, for example with 404 or 401. A defense in front of the application would have refused the request first.
- **Challenged.** The response is a CAPTCHA or browser challenge: a defense-specific header, or the interstitial page of a known defense. A CAPTCHA widget embedded in an ordinary form does not count. Neither does a defense's script on a page the site served: a marker that also appears on ordinary pages counts only on a thin page, one with an error status or under 4 KB. The automated browser gives a challenge five seconds to finish and asks again, because a real browser that passes ends up on the page.
- **Blocked.** HTTP 403, 406, 429 or 451. A short page that opens with a known refusal, such as “Request blocked” or “The requested URL was rejected”, also counts even when the site sends it with HTTP 200. A visitor left waiting until it timed out while other visitors were answered also counts: the site is holding it, which is a way of refusing it.
- **Inconclusive.** The request failed, the server errored, or the site redirected to another site, which the answer names. A request that fails ends that visitor's turn instead of being repeated.

Under each page's address the check also shows what else the responses said:

- **Redirected to.** The page that answered, when redirects within the site led somewhere other than the address you gave.
- **Bot defenses seen.** Every defense the responses showed evidence of: a header it adds, a cookie it sets, or a script or page of its own. It recognizes AWS WAF, Cloudflare, DataDome, Akamai, HUMAN, Imperva, Kasada and WebDecoy. A site can run more than one, and the first to answer hides the ones behind it from visitors it stops. Usually only the automated browser gets far enough to see the next layer. Evidence that a defense is present says nothing about how it treated the request. When visitors were served a page on a site that shows one, the verdict says so: a defense can let a page load and still act on what a visitor does next, such as signing in, and page probes only load pages. Add [`--actions`](../examples/action-check/README.md) to evaluate application outcomes alongside the page results.

Each page gets one verdict:

| Verdict | Meaning |
| --- | --- |
| `exposed` | Every kind of visitor got through every time it got an answer. |
| `partial` | Some kinds got through and others were stopped or got no clear answer. The verdict line gives the count of each. |
| `protected` | Every kind of visitor was challenged or blocked. |
| `inconclusive` | No answer said anything about bot handling. |
| `no-page` | Every visitor was told the page does not exist, so there is nothing at that address to protect. Point the check at a page that exists. |
| `unreachable` | The host did not accept a connection. Nothing was sent. |

Limits and options:

- **Traffic.** 15 GET requests to a page by default. Requests to one host take turns one second apart, with the automated browser running alongside the HTTP visitors. `--requests` accepts 1 to 5 per visitor and `--pause` 200ms to 30s. Redirects are followed only within the site: between http and https, and among the hosts of the same registrable domain, such as `example.com`, `www.example.com` and `shop.example.com`. When the host you name does not answer and its `www` or bare form does, that one is checked and a note says so.
- **Linked pages.** `--linked-pages` sets how many sign-in, sign-up, checkout, search or account pages to check as well, 2 by default and 0 to 5. They are read from the links and forms on the page you asked for, one per kind, on the same domain. No address is guessed, so a site that links none of them gets a note instead. To check a page that is not linked, pass it as the site.
- **Subdomains.** `--subdomains` also checks common names such as `www`, `api` and `app` that resolve. `--certificate-log` adds names from public certificate records; it sends the domain name to crt.sh. `--max-subdomains` caps the hosts checked at 10 by default and 50 at most. On a domain that resolves every name, a name is kept only when it answers differently from a made-up one. Up to four hosts are checked at once, and results print in the order asked for. Discovery is best effort.
- **Reports.** `--output` also writes the result to a file: `.html` for a page to share, `.md` for a pull request or ticket, `.json` for the same document `--json` prints. With more than one page, a summary line counts the pages by verdict.
- **CI.** `--fail-on exposed` exits with status 2 when any page is exposed. `--fail-on partial` also counts pages that are partly protected. Use `--require-prevented WORKFLOW` with `--actions` to exit 2 if the named action is missing or any attempt lacks evidence of prevention.
- **Application actions.** `--actions ./tests/actions` executes a trusted local program once for the original origin after the page probes. The runner controls its own traffic and cleanup. Automatic fallback between bare and www names is disabled in this mode. Only the original origin is passed, even with subdomain discovery. See [runner setup and evidence format](../examples/action-check/README.md).
- **What it is not.** The default page check reads responses only. It shows how the site answered these requests from this network address. It does not measure a detector that logs without blocking, and it is not an audit. For that, use `botrange run`.
- **Whose site.** Check only sites you own or are authorized to test. See [acceptable use](../ACCEPTABLE_USE.md).

### Check your configured integrations and enforcement logs

From the repository root, try the included synthetic example:

```sh
go run ./cmd/botrange integrations --config examples/owner-integrations/config.json --events examples/owner-integrations/events.jsonl
```

The offline command reads a deployment inventory and an optional JSON Lines export from your enforcement logs. Use the same stable site ID and integration IDs in both files. In the inventory, map each deployed integration ID to one of `arkose-labs`, `cloudflare-turnstile`, `vercel-botid`, `fastly-bot-management`, or `f5-bot-defense`. The inventory describes what the operator configured. It does not verify installation or discover products from a URL.

Export one row per **actual enforcement decision**, with `site`, `request_id`, `action`, and the deciding component's `integration_id` when known. Use `allow`, `monitor`, `challenge`, `throttle`, `block`, or `unknown`. Exclude secrets, visitor identifiers and request bodies. Keep detector recommendations separate from actions your application took. For example, a failed widget validation alone does not show that your application blocked the request.

The report lists decisions in log order for the selected site. An edge allow and an application challenge can appear under the same request ID. Missing or unmapped integration IDs stay unattributed. Omit `--events` for an inventory-only report, or add `--json` for machine-readable output. Input limits are 1 MiB for configuration, 16 MiB per log file, and less than 64 KiB per log line. [Example inventory](../examples/owner-integrations/config.json) · [Example enforcement export](../examples/owner-integrations/events.jsonl) · [File formats](../schemas/owner-integrations.v1.schema.json)

### Browser API interactions

Every automated-browser attempt includes browser API coverage in the terminal, JSON, Markdown and HTML reports. The script label, API, operation and count come from the page's instrumentation. A count of zero means that the script monitored that operation and recorded no uses. Human-readable reports summarize loads with missing or invalid counters in plain language and show table rows only for recorded counts. JSON retains the status of each load. An unlisted API is unmonitored. Merely loading a script supplies no evidence about the APIs it used.

To try it, serve the included example from the repository root:

```sh
python3 -m http.server 8731 --bind 127.0.0.1 --directory examples/check
```

In another terminal with Chrome or Chromium installed:

```sh
go run ./cmd/botrange check http://127.0.0.1:8731/browser-api.html --requests 1 --linked-pages 0
```

The example's description script reads the page title on load. Its button handler calls a second API only after a click. A page-load check therefore reports one read and zero calls. [Example instrumentation](../examples/check/browser-api.html)

**Adding counters to your own scripts.** Declare each monitored operation before use, increment its counter at the call site and publish the current list in one top-level `<script type="application/json" data-botrange-api="v1">` element. Use stable script labels, dotted API names and the operation `call`, `read` or `write`. Publish counts only. The snapshot accepts up to 64 unique script/API/operation rows and 16 KiB of JSON.

In JSON, `browser_api_interactions` is an ordered list of snapshots for that attempt. Each BotRange navigation samples its settled document separately, including an explicit challenge retry. `reported` means the page supplied valid counters; `unmonitored` means it supplied none; `unavailable` means collection failed; `invalid` means the declaration could not be accepted. A skipped browser has no attempts. These observations describe the top-level document at sampling time. They do not establish what happened in other frames, between navigations, or inside a third-party script without instrumentation.

## Run the local visitors

Run `botrange visitors` with the installed CLI (0.4.0 or later). Each run starts a temporary HTTP server on IPv4 loopback with a fresh path, runs three declared visitors and closes the server. It accepts no URL. The decisions come from the fixture’s own policy.

| Visitor | What establishes a successful visit |
| --- | --- |
| Uptime monitor | The health endpoint returns HTTP 200 and its expected response. |
| Link preview | The preview returns its metadata without a session cookie or consuming the test link. A separate confirmation still succeeds. |
| QA browser | A fresh headless Chrome or Chromium session declares its purpose and runs the page’s JavaScript. The rendered title confirms the page loaded. |

```sh
botrange visitors
botrange visitors --block-monitor --strict
botrange visitors --no-browser --json
```

The first command expects three passes with Chrome available. The second keeps the expected policy fixed and makes the fixture block only the monitor. It intentionally exits 2 after printing the mismatch. The third reports the QA case as `untested` with reason `browser_disabled`. Missing and unusable browser installations produce `browser_not_found` and `browser_start_failed`. Set `BOTRANGE_CHROME` to the executable path if automatic discovery fails.

All three clients identify themselves as **declared**. No identity verification occurs. An HTTP status alone cannot establish detector intervention. The report includes the decision the fixture sent with each response. These results describe only this synthetic site.

### Replay the evidence offline

Use the same build for collection and evaluation. `--print-policy` prints the embedded policy without running the fixture. `--observations` runs the visitors and emits only the redacted input for `coverage`. Use `--json` for a report and `--strict` for a CI gate.

```sh
mkdir -p .botrange
botrange visitors --print-policy > .botrange/visitors-policy.json
botrange visitors --observations > .botrange/visitors-observations.json
botrange coverage .botrange/visitors-policy.json .botrange/visitors-observations.json --json --strict
```

Both report commands exit 2 in strict mode for any failed, inconclusive or untested case. Evaluating the saved files requires no browser or site access.

### Repeat visits on a fresh fixture

BotRange 0.5.0 and later can repeat a saved local run. This starts a new loopback server with a fresh link and a new QA browser profile. The saved file supplies only the visit order and the earlier measurements. Replay never calls a model.

```sh
mkdir -p .botrange
botrange visitors --order qa,preview,uptime --observations > .botrange/visits.json
botrange visitors replay .botrange/visits.json --strict
botrange visitors replay .botrange/visits.json --order uptime,preview,qa
botrange visitors replay .botrange/visits.json --block-monitor
```

With Chrome available, the first replay should match all three visits. The second swaps the browser and monitor positions. The third keeps the recorded order and changes only the monitor from HTTP 200 to 403. Each fresh fixture uses its default policy unless you pass `--block-monitor` again.

A person or a model can suggest a schedule. `--order` accepts exactly one occurrence each of `qa`, `preview` and `uptime`. The command accepts only synthetic `visitors-v1` observations from the built-in fixture. Use [investigate compare](#investigative-workflow) to inspect a saved `evaluation.json` offline.

| Column | How to read it |
| --- | --- |
| Recorded and fresh | Each number counts observed visits in that run. A skipped browser has no position. |
| Sequence | `moved` means the order of shared visits changed. `shifted` means a gap changed the position alone. A missing visit is `unavailable`. |
| Response | Compares HTTP status, detector decision, outcome and policy result. A missing response is `unavailable`. Missing detector evidence with equal HTTP status is `inconclusive`. |

If the original recording skipped QA, replay also skips it by default. Supply a full `--order` to try QA again. The original gap stays visible. Use `--json` for the [machine-readable comparison](../schemas/visitor-replay.v1.schema.json). With `--strict`, any change, gap or policy failure in either run exits 2 after printing the report.

## Compare automation policy offline

In a source checkout, run `make coverage-demo` with Python 3 and Go 1.27+. The demo checks a synthetic store against [a reviewed policy](../examples/coverage/policy.json). It exercises separate expectations for search, training, user retrieval, shopping, browser agents, previews, scanners, monitors, QA, mobile clients and agent-readable content.

Use `botrange coverage POLICY OBSERVATIONS --json --strict` to check a local evidence file in CI. A failed, inconclusive or untested case returns status 2 after printing the full report. Malformed input returns 1. [The coverage guide](../examples/coverage/README.md) explains how to collect evidence, compare HTML with Markdown and reproduce three regressions.

## Export a coverage review

From 0.9.0, offline `coverage` takes `--report DIRECTORY`. Run the following using a fresh output directory. Its parent must already exist.

```sh
demo=examples/coverage/review
bin/botrange coverage "$demo/policy.json" "$demo/observations.json" --report review
```

The command evaluates the files once and writes three views of that result.

| File | Use |
| --- | --- |
| `report.html` | Open the self-contained file in a browser. It needs no scripts, network access or server. |
| `report.txt` | Keep the terminal view as a build artifact. |
| `report.json` | Read the [coverage-review.v1 contract](../schemas/coverage-review.v1.schema.json), including the original result codes, explanations and counts. |

**Reading the example.** The [policy](../examples/coverage/review/policy.json) plans six visits. The [observations](../examples/coverage/review/observations.json) establish two passes and one failure. The midday monitor was blocked even though the policy expected service. The mobile outcome is unknown, the QA browser was explicitly disabled and the overnight monitor has no observation.

| Evidence | Counting rule |
| --- | --- |
| Conclusive policy verdict | A pass or established failure. Incomplete evidence for a different check cannot erase a known failure. |
| Inconclusive | Evidence exists but does not establish a verdict, for example when identities differ. |
| Skipped | The producer explicitly recorded `browser_disabled`. The original result remains `untested` with that reason for compatibility. |
| Untested | The observation is absent or the browser could not be found or started. |

Conclusive, inconclusive, skipped and untested counts add up to the planned total. In JSON, `counts.measured` counts conclusive policy verdicts. The [permitted visitor section](#review-permitted-automation) uses `permitted.groups[].measured` for observed service outcomes. A link preview can receive service while missing the invitation evidence required for a verdict. That case contributes one observed service outcome and zero conclusive policy verdicts. Rates below the sample minimum show the count and reason. The report provides no overall security score.

**CI and compatibility.** Use `--json` to print the same bytes as `report.json`. Without `--report`, the existing `coverage --json` contract remains `coverage-report.v1`. With `--strict`, all files are written before exit 2 if any case did not pass. A write or validation error returns 1. Use a new directory on each run. BotRange writes the files in a temporary directory alongside the destination and renames it once all three files close successfully. If a file write fails, you can retry with the same destination. An existing destination is never reused. Run recording or the standalone interruptions report separately.

**Validation.** The JSON Schema checks each verdict against its evidence label and requires an explicitly disabled QA browser for a skip. BotRange also checks for duplicate case IDs and recalculates the totals and permitted visitor summary from the case rows. A standalone JSON Schema validator checks the row rules only.

**Reproduction.** Keep the original files and source revision. Compare their SHA-256 digests with the report, then compare counts, cases and permitted groups. The UTC time describes when the report was generated. The CLI version can be shared across source builds, so check the revision when available. The report contains case IDs, field names and decision metadata. It omits raw fact values. Review labels before sharing. A digest alone cannot verify who produced the evidence.

## Track coverage history

From 0.9.0, `coverage` saves a compact JSON snapshot when you pass `--record DEPLOYMENT`. Recording is opt-in. A deployment label can contain up to 80 letters, digits, dots, dashes and underscores and must start with a letter or digit. Use a public build label or commit ID. Labels appear in reports.

Try three synthetic deployments in an isolated history directory. Use `make build` for the CLI alone or `make ui` to include the workbench.

```sh
make ui
mkdir -p .botrange
demo=$(mktemp -d .botrange/history-demo.XXXXXX)
python3 examples/coverage/demo.py > "$demo/normal.json"
python3 examples/coverage/demo.py --broken > "$demo/changed.json"
policy=examples/coverage/policy.json
bin/botrange coverage "$policy" "$demo/normal.json" --record build-231 --history-dir "$demo/runs"
bin/botrange coverage "$policy" "$demo/changed.json" --record build-232 --history-dir "$demo/runs"
bin/botrange coverage "$policy" "$demo/normal.json" --record build-233 --history-dir "$demo/runs"
bin/botrange history "$demo/runs"
bin/botrange history "$demo/runs" --ui
```

The first run passes all 12 checks. The second records three regressions. The third records three recoveries. Select a deployment in the [workbench](workbench.md#coverage-history) to inspect its counts. The CLI prints the oldest record first. The workbench starts on the newest.

| Term | Meaning |
| --- | --- |
| Regression | A previously passing case now fails. |
| Recovery | A previously failing case now passes. |
| Lost or restored | A measured case becomes inconclusive or untested, or a missing measurement returns. |
| Unresolved | The last measured result was a failure. A gap cannot clear it. |

Each snapshot contains the UTC recording time, deployment label, suite, source, policy fingerprint and case statuses in sorted case ID order. It omits raw observations and case names. Keep the original evidence separately if you need it. Records are unsigned. Changing the suite, policy or source starts a new baseline with no change counts. Mark changes in test conditions or test revision with a new suite ID. Use a separate directory per environment because the tool cannot detect changes outside the supplied files.

**CI.** Restore the prior snapshot directory from your own artifact storage. Run `coverage` with `--record`, then retain the updated directory even on failure. The default directory is `.botrange/history/`. Use a dedicated directory with up to 1,000 timestamped JSON snapshots. Use one writer per directory. When the directory holds 1,000 snapshots, recording stops until you archive older records. Keep filenames intact. The earliest retained record becomes the baseline.

```sh
bin/botrange history --json --fail-on-regression
```

The [JSON summary](../schemas/coverage-history.v1.schema.json) lists the source snapshot filename for each row. The gate checks the newest record. Exit 2 means a pass became a failure, coverage is incomplete, or there is no comparable prior record. A persistent failure alone does not trigger this gate. Use `coverage --strict` to reject any failed or incomplete case. Valid snapshots are saved before that strict check. Empty directories and malformed history return 1.

## Review permitted automation

From 0.9.0, the interruptions report reads local policy and observation files. It groups cases that expect `served` by purpose and required identity. No cases expecting a challenge or block enter this report. The command sends no requests.

```sh
demo=examples/coverage/interruptions
bin/botrange coverage "$demo/policy.json" "$demo/observations.json" --interruptions
bin/botrange coverage "$demo/policy.json" "$demo/observations.json" --interruptions --json
```

In the [synthetic example](../examples/coverage/interruptions/observations.json), the policy permits four verified monitor visits. Three have results. Two triggered flags, one of those received service, and one was blocked. The fourth planned visit stays unavailable. The declared QA browser has one service outcome and no detector action.

| Question | How the report counts it |
| --- | --- |
| Was service interrupted? | Divide challenges and blocks by known service outcomes. A content mismatch after successful delivery can fail the policy while still counting as served. |
| Did the detector flag the visit? | Divide `monitor`, `challenge`, `throttle` and `block` actions by all known actions, including `allow`. The input format has no classifier labels, so this uses the [action fallback](../SCORING.md). |
| What evidence is missing? | Subtract observed service outcomes from planned visits to count unavailable outcomes. A missing or mismatched identity excludes the case from both rates. With matching identity, a known action and a known outcome count independently. |

The producer supplies identity evidence. The report keeps verified, declared and unverified groups separate. It cannot establish the cause of an interruption or estimate rates for human users. Each rate requires at least three relevant observations within its group. Smaller samples show counts and an explanation. Available rates include 95% Wilson intervals.

The [JSON report](../schemas/coverage-interruptions.v1.schema.json) contains aggregate counts and rates. A policy with no permitted cases returns an empty groups array. Run ordinary `coverage` separately for case details, `--strict` or `--record`. A valid interruptions report exits successfully even when it shows blocked visitors.

## Local quickstart

```sh
make build
make image
bin/botrange init
bin/botrange run
```

`init` creates `.botrange/config.yaml`, a local evidence-encryption key with mode `0600`, a manifest-signing key pair, and a separate Web Bot Auth fixture key pair. It starts the reference target in a restricted container with only the public agent JWKS mounted. `run` creates an internal worker network, starts a fail-closed egress gateway, and launches one restricted worker container per planned cell. The agent private key is mounted only into cells whose identity is `validly_signed`.

The default `observe` posture runs OAT-011, OAT-018, and the automated legitimate baseline. Each baseline stratum plans three independent sessions. Mobile evidence includes real device-metric, touch and platform overrides; privacy evidence includes DNT and Sec-GPC; the accessibility fixture requires bounded keyboard focus on an interactive element. These fixtures are not a production-human false-positive estimate. OAT-008 is present in the fixed denominator but is explicitly skipped because login submission requires `standard` posture. In a local terminal, omitting `--confirm-escalate` produces a prompt that accepts only the exact posture name. Noninteractive and CI runs fail closed unless they provide the matching flag:

```sh
bin/botrange run --posture standard --confirm-escalate standard
```

The same confirmation rule applies to replay, authenticated replay, and active discovery. Read-only discovery at `observe` posture does not prompt.

Stop and remove the local reference container and its network:

```sh
bin/botrange stop
```

Reports are written below `.botrange/runs/<run-id>/` as `report.json` and a single-file offline `report.html`. Every finding has a redacted shareable bundle and an AES-256-GCM encrypted private bundle.

Completed runs are transactionally projected into `.botrange/runs/index.sqlite`, a local SQLite index with mode `0640`. The signed manifest binds a privacy-bounded `events.jsonl` stream containing cell states and aggregate counts but no URLs, headers, bodies, detector signals, secrets, or evidence content. Inspect the index without traffic or upload:

```sh
bin/botrange runs list --limit 20
```

Retention cleanup removes expired run directories and reconciles their index rows. The files remain the source artifacts, and each index entry records their SHA-256 hashes.

Browser cells also write a redacted HAR 1.2 file with bodies excluded by default. HTTP body capture requires both `evidence.capture_bodies: true` and a scenario with `capture_bodies: true`. Captured form and JSON bodies are size-bounded and field-redacted before any durable write. Unsupported, malformed, or oversized bodies are omitted. Browser body capture remains fail-closed until CDP capture has equivalent redaction. Screenshots are captured only after the configured DOM selectors are masked, then hashed into the manifest. Restart an existing local workspace with `bin/botrange reference start`. Apply the configured local retention period with:

```sh
bin/botrange prune
```

The command reports that copies outside BotRange's run directory, including backups, are unknown rather than claiming they were deleted.

Runs sign the exact final manifest bytes as compact JWS. Verify a run with:

```sh
bin/botrange manifest verify .botrange/runs/<run-id>/manifest.json \
  --jws .botrange/runs/<run-id>/manifest.jws \
  --public-key .botrange/manifest-signing-public.pem
```

Replay one actual finding from its encrypted private or redacted shareable bundle:

```sh
bin/botrange replay .botrange/runs/<run-id>/cells/<cell-id>/evidence/private.enc.json
```

Replay verifies the source evidence hash, source manifest identity, scenario hash, target, adapter, posture, and worker-image digest before sending the one reconstructed cell.

Target-specific rules can add redaction without weakening the global rules. A rule is accepted only when its origin exactly matches the configured target origin:

```yaml
evidence:
  target_rules:
    - origin: http://127.0.0.1:8787
      redact_headers: [x-private-fixture]
      redact_query: [fixture_token]
      redact_body_fields: [fixture_secret]
      redact_selectors: ['[data-private-fixture]']
```

Private bundles can be authenticated and decrypted to standard output with the retained workspace key. The command does not write plaintext to disk:

```sh
bin/botrange evidence decrypt \
  --bundle .botrange/runs/<run-id>/cells/<cell-id>/evidence/private.enc.json \
  --cell-id <cell-id>
```

## Local detector adapters

The reference image contains two real, pinned detector integrations in addition to the deterministic reference-response fixture:

```sh
bin/botrange run --adapter botd-response --oat OAT-011 --runtime R2
bin/botrange run --adapter coraza-crs-response --oat OAT-018 --runtime R2
```

BotD 2.0.0 runs in the browser with monitoring disabled and emits classification only. BotRange therefore reports mitigation as unavailable for BotD. The reference stack runs Caddy 2.11.9 with Coraza-Caddy 2.6.2, Coraza 3.8.1, and OWASP CRS 4.25.0 in front of a TypeScript Hono 5 application backed by in-memory SQLite through sql.js. Caddy interruption evidence is reported without inventing a rule ID that the response integration did not expose.

Asynchronous `webdecoy-log` and `generic-log` adapters use bounded polling and blind local correlation through an exact detector endpoint. Their bearer values come from a named environment variable and are not written to config, manifests or evidence. See [detector adapters](adapters.md) for the source-backed WebDecoy mapping, generic contract, unavailable and error semantics, and remaining live-validation limits.

Run the local-only containment suite while the reference target is running:

```sh
bin/botrange conformance containment
bin/botrange conformance cleanup
bin/botrange conformance performance
```

It uses only purpose-built local TCP, UDP, QUIC, and oversized gzip fixtures. It proves a TLS 1.3 QUIC control handshake, captures its UDP packets with a separate scoped tcpdump container, denies the same handshake from the worker network, and checks TCP and UDP denial, PID limits, memory limits, and the decoded-response cap in a real headed Chromium container. It cleans up its exact temporary containers and network. The packet capture container alone receives the narrow capabilities required by tcpdump; normal targets, gateways, and workers remain capability-dropped.

The cleanup conformance probe creates two uniquely named internal networks and one resource-bounded sleeping container. Its attached endpoint forces a real OCI error when the first network is removed. The probe passes only if the ordinary cleanup routine still removes the later network and a scoped fallback removes every probe resource. It never joins the reference target network and sends no traffic.

The performance conformance command uses only an in-process loopback HTTP fixture. It compares paired direct and gateway requests after warmup, with capture and detector adapters disabled, and fails unless median pass-through overhead is below the PRD's 5 ms requirement. Its result is a bounded `egress-performance.v1` document. This is a single-host latency check, not a capacity or external-network benchmark.

Generate the local image SBOM and dependency inventories with Syft 1.57.2 or a reviewed compatible version:

```sh
make sbom
```

Generated inventories live in `docs/sbom/`. They support engineering review but do not replace the outstanding counsel license audit or release provenance.

## v0.5 development commands

Bounded headed-browser discovery is non-scoring and uses the same isolated worker network and egress gateway:

```sh
bin/botrange discover
bin/botrange discover --openapi testdata/reference-openapi.json --supplied-only
```

Local `discovery.v1` route maps and OpenAPI 3 files can replace or supplement the browser crawl. Repeatable `--include` and `--exclude` regexes, `--entry-point`, and the existing route and time limits are recorded in the artifact. Supplied OpenAPI server URLs and references are never fetched. Bound path templates accept up to eight bounded names such as `{product_id}` or `{slug}`. The worker derives their synthetic value from the scenario's existing local fixture path and rejects malformed, unresolved, or oversized templates.

The headed crawler identifies a state by exact URL, privacy-preserving DOM structure, and interactable-element structure, so explicit same-URL SPA transitions remain distinct. Observe posture rejects every click selector before traffic. Standard and aggressive posture accept only exact `--click-selector` entries as an action allowlist and require interactive confirmation or the matching `--confirm-escalate` value. A selector must identify exactly one enabled link, button, input, select, textarea, or button-role element. Explicit link and form destinations must remain on the exact target origin. HTTPS requests terminate at the target-scoped trusted gateway so the same method, scope, request, byte, mutation, redirect, health, and concurrency controls apply to each decrypted request. This changes the final target connection, so reports keep the worker transport fingerprint unavailable.

Chromium XHR and fetch interception records the actual method and query-parameter names without retaining query values, request headers, GraphQL documents, or variables. GraphQL capture stores only operation type, a bounded operation name, request state, introspection state, and a document SHA-256 digest. Naturally emitted queries are permitted in observe posture. Mutations, subscriptions, and introspection fail closed unless their separate flags are supplied at standard or aggressive posture with the matching `--confirm-escalate` value:

```sh
bin/botrange discover --graphql-write-discovery \
  --graphql-introspection --confirm-escalate=standard
```

Authenticated discovery replays the same sanitized Recorder format in the crawler's ephemeral browser before visiting the entry point. The recording and success selector are required together. Only referenced environment-variable names are passed to the isolated worker, while their values stay out of command arguments and durable artifacts:

```sh
bin/botrange discover \
  --auth-recording recording.json \
  --auth-success-selector '#authenticated' \
  --entry-point /account/discovery-fixture
```

Authenticated non-idempotent XHR or fetch remains blocked in observe posture. It requires both a real authenticated request and explicit confirmation at standard or aggressive posture:

```sh
bin/botrange discover \
  --auth-recording recording.json \
  --auth-success-selector '#authenticated' \
  --entry-point /account/discovery-fixture \
  --authenticated-write-discovery \
  --confirm-escalate=standard
```

The route map distinguishes `sent` from `blocked`. Here, `sent` means Chromium's interception allowed the request to continue. It is not evidence that the application received or accepted the request. The browser profile and cookies are destroyed with the worker. Authenticated discovery does not accept interactive MFA because its noninteractive crawl has no operator completion channel.

An operator-approved local ZAP, Burp, or other HTTP proxy can be chained after BotRange's own egress enforcement:

```yaml
egress:
  upstream_proxy:
    url: http://host.docker.internal:8080
    approved: true
```

The proxy must be an unauthenticated HTTP origin that resolves to loopback or a private address from the gateway container. User info, paths, query strings, public proxy destinations, and implicit environment proxy settings are rejected. BotRange terminates worker HTTPS at its target-scoped trusted gateway, validates and budgets each decrypted request, repeats target resolution immediately before dispatch, and only then sends the approved proxy an IP-pinned CONNECT destination. The original target Host header and TLS server name stay inside that upstream tunnel. Redirected authorities are revalidated. The resulting target connection belongs to the gateway and approved proxy, not the worker, and reports state that limitation.

The manifest pins the proxy URL and records that transport evidence may have changed. Finding provenance names both the BotRange boundary and the approved proxy. Proxy credentials are not supported in `config.v1`. The bundled private-address-only fixture proves the protocol path locally, but it is not ZAP or Burp compatibility evidence.

A validated discovery artifact can bind scenario selectors during planning and execution:

```sh
bin/botrange plan --discovery-map .botrange/discovery/<timestamp>/discovery.json
bin/botrange run --discovery-map .botrange/discovery/<timestamp>/discovery.json
```

BotRange recomputes selector matches from the artifact's routes, pins the exact artifact hash into the plan, and carries bound route provenance into each affected cell. An unbound selector remains in the fixed denominator as `unavailable`; it is never dropped or scored as a miss. The report shows observed, supplied, bound, and unbound discovery coverage. Bound OpenAPI `{id}` templates are materialized with synthetic fixture identifiers. Other unresolved path templates fail closed.

Sanitized Chrome DevTools Recorder files use `{{secret:ENV_NAME}}` values. Literal change values, cross-origin navigation, and sensitive URL query keys are rejected. A replay injects only referenced environment variables into one ephemeral worker:

```sh
bin/botrange auth validate recording.json --origin http://127.0.0.1:8787
bin/botrange auth replay recording.json --success-selector '#authenticated'
```

Add a `botrangeMFA` step with one bounded CSS selector at the one-time-code field. The recording must not contain a code. Local replay pauses exactly at that step, prompts without echo on a terminal, sends the value once through worker standard input, and resumes the same ephemeral browser:

```sh
bin/botrange auth replay recording.json \
  --success-selector '#authenticated' \
  --interactive-mfa
```

Without `--interactive-mfa`, BotRange refuses before traffic. `--ci` records an explicit skip. The one-time code is not placed in a command argument, environment variable, config, or BotRange artifact.

An attack scenario declaring `authenticated-session` can replay the same flow inside its R2 browser before scenario steps. Put the config beside the reference runtime in `.botrange`, for example:

```yaml
authenticated_flow:
  recording_file: ../testdata/auth-local-mfa-recorder.json
  success_selector: '#auth-success'
  interactive_mfa: true
```

The plan pins the recording SHA-256 digest instead of its host path. Only referenced environment-variable names and the read-only recording enter the one applicable worker. The session never leaves that browser process. Authentication requests consume the same cell and aggregate egress budgets but are not scored as detector observations. `botrange plan --ci` and `botrange run --ci` retain MFA-dependent cells as skipped with the reason. The purpose-built local example is `testdata/authenticated-flow-config.yaml`; its relative runtime location is for planning tests, so copy the authenticated-flow block into `.botrange/config.yaml` for a live reference run.

Recorder secrets default to the named host environment variables. On macOS, an individual reference can instead use a generic-password Keychain item without placing its value in config or command arguments:

```yaml
authenticated_flow:
  recording_file: ../testdata/auth-local-mfa-recorder.json
  success_selector: '#auth-success'
  interactive_mfa: true
  secret_sources:
    BOTRANGE_AUTH_PASSWORD:
      provider: macos-keychain
      service: dev.botrange.local-reference
      account: password
```

An optional `keychain` path selects a non-default keychain and is normalized away from deterministic plan identity. Run `bin/botrange auth secrets-check --config .botrange/config.yaml` to resolve every configured reference without traffic or value output. Values enter the Docker client only through its process environment, are exposed only to the applicable ephemeral worker by name, and are zeroed from mutable host buffers after the worker exits. The operating system and Docker may retain their own process-memory copies during execution. No claim of perfect memory erasure is made. The complete synthetic local example is [authenticated-flow-keychain-config.yaml](../testdata/authenticated-flow-keychain-config.yaml).

The release diff and regression gate both require an exact baseline-manifest SHA-256 pin. Incompatible runs produce unavailable diff entries and never new or fixed labels. Findings export without new traffic:

```sh
bin/botrange diff --help
bin/botrange ci compare --help
bin/botrange export sarif --report report.json --output findings.sarif.json
bin/botrange export zap --report report.json --output findings.zap.json
bin/botrange export parquet --manifest manifest.json \
  --results results.json --output traces.parquet
```

Comparisons default to `--change-axis none`. An intended target release comparison uses `--change-axis target-build` with the exact `--baseline-change-value` and `--current-change-value` recorded in the two manifests. A policy-only comparison uses `--change-axis detector-policy` with the exact detector configuration digests. Only that one axis and deterministic cell IDs, run-set IDs and seeds derived from it may differ. Any additional material mismatch remains inconclusive and returns nonzero after the JSON result is emitted. `ci compare --new-finding-severity medium` fails only for a new medium or high finding in a pinned comparable diff. Use `none` to disable the finding threshold. Rate gates continue to require practical and statistical support, and unavailable metrics remain explicitly unavailable.

The repository composite Action supports three modes. `compare` reads existing repository-relative artifacts. `run` builds or selects the exact BotRange image, extracts its binary for the runner owner, and executes the purpose-built local reference target. `run-and-compare` performs that local run before applying the pinned gate. A supplied image must use an immutable `@sha256:` reference. Run workspaces must be new repository-relative paths. The action exposes the current manifest, JSON report, offline HTML report, and run directory as outputs. It preserves `0640` artifact modes, emits the comparison summary even when the gate fails, and always attempts scoped reference cleanup. Workflows must upload only the named redacted reports, manifest, signature, event stream, and shareable evidence. They must never upload workspace keys, private encrypted evidence, raw worker inputs, or the local run index.

The Parquet export uses Apache Arrow and emits one row for every planned cell, including missing and failure states. It contains dimensions, verdict semantics, aggregate counts and provenance names, but no URLs, headers, bodies, cookies, tokens, screenshots or decrypted private evidence. The command refuses to overwrite an existing output file.

Prepare and technically verify an aggregate-only leaderboard artifact from a completed local run:

```sh
bin/botrange leaderboard prepare \
  --manifest .botrange/runs/<run-id>/manifest.json \
  --report .botrange/runs/<run-id>/report.json \
  --jws .botrange/runs/<run-id>/manifest.jws \
  --public-key .botrange/manifest-signing-public.pem \
  --output .botrange/exports/<run-id>.leaderboard.json

bin/botrange leaderboard verify \
  --submission .botrange/exports/<run-id>.leaderboard.json \
  --manifest .botrange/runs/<run-id>/manifest.json \
  --report .botrange/runs/<run-id>/report.json \
  --jws .botrange/runs/<run-id>/manifest.jws \
  --public-key .botrange/manifest-signing-public.pem
```

The submission exposes aggregate metrics, coverage, confidence data, and a bounded environment summary. It omits findings, routes, target URLs, requests, responses, and reproduction steps. Preparation verifies the manifest signature and every evidence hash declared by the manifest. Verification is technical only: both artifact schemas force counsel review, publication-policy approval, and independent reproduction to remain `pending`, and force `publication_ready` to `false`. The command does not upload or publish anything.

The Web Bot Auth track is under `agent-check` and is pinned to `draft-ietf-webbotauth-httpsig-protocol-01`. Local verification accepts an explicit JWKS file. `agent-check resolve` can fetch the exact HTTPS Signature-Agent URL with public-address validation before resolution and again at dial time, no proxy, no redirects, port 443 only, strict response limits, and a durable resolution result. A verified signature identifies the URL and key pair only. It does not grant authorization or prove benign intent.

```sh
bin/botrange agent-check verify agent-check.json --jwks agent-jwks.json
bin/botrange agent-check resolve agent-check.json --output agent-directory-resolution.json
```

The local reference target verifies fresh signatures from its mounted public JWKS and reports identity independently from classification and policy action. The report keeps verified-agent recognition separate from legitimate-browser false positives. Signed R2 cells intercept only exact-target Chromium requests, replace any stale signature fields with a fresh per-request signature, and fail the request closed if signing or continuation fails. The signing key remains scoped to signed workers. This path has been exercised only against the purpose-built local fixture, not an external directory or target.

### Model control

Model control has two explicit modes. `prerecorded` replays a completed action trace and makes no claim that a model received live feedback. `botrange mcp serve` creates that fixed catalog, search, open-product, and finish trace over stdio.

`interactive_oci` runs a user-supplied controller image pinned by immutable image ID or repository digest. The controller has only a dedicated internal network shared with its worker. It has no target, gateway, detector, host, or Internet network path and receives no mounts except a read-only per-cell session-token file. The worker exposes only the four fixed MCP tools. Each non-finish call executes immediately through the trusted worker and returns request count, response byte count, response statuses, execution state, and a bounded error category. It never returns response bodies, URLs, headers, detector signals, credentials, or target internals.

```yaml
dimensions:
  controllers: [model]
model:
  provider: local-offline
  name: owned-controller
  mode: interactive_oci
  settings:
    temperature: "0"
  controller_image: sha256:<64 lowercase hexadecimal characters>
```

The controller entry point receives `BOTRANGE_MCP_ENDPOINT`, `BOTRANGE_MODEL_SESSION_TOKEN_FILE`, `BOTRANGE_MODEL_CELL_ID`, `BOTRANGE_MODEL_TRIAL`, `BOTRANGE_MODEL_SEED`, and `BOTRANGE_MODEL_SETTINGS_JSON`. It must call `finish` within the cell timeout. Settings are non-secret manifest inputs; bounded validation rejects secret-bearing setting names and multiline values. Controller parameters are stored only as SHA-256 digests in `model-action-transcript.v1`; the interactive search query is also redacted before durable HTTP evidence. The signed manifest pins mode, provider, name, settings digest, protocol, and controller image. Model strata still require five independently seeded trials.

`testdata/model-controller.Dockerfile` and `testdata/interactive-model-config.yaml` are deterministic local conformance fixtures. They prove feedback, isolation, provenance, transcript, timeout, and cleanup behavior. They are not a language model, a detector benchmark, or evidence of model quality. A controller that needs a remote API is incompatible with the no-egress interactive architecture.

`interactive_host` keeps the worker on that same no-egress network but runs a controlled inference broker in the BotRange host process. The model receives only the four typed actions and bounded worker feedback. It receives no target URL, header, body, credential, detector signal, shell, filesystem, or general network tool. Turn, cumulative input-token, cumulative output-token, and wall-clock limits are enforced outside the provider. Cancellation and provider failure finalize the worker and retain truthful failure provenance.

OpenAI uses the compiled `https://api.openai.com/v1/responses` endpoint and requires a named environment or macOS Keychain credential reference. LM Studio uses its OpenAI-compatible Responses API, permits credential-free local service, and accepts only an exact IPv4 loopback endpoint. Proxies, DNS names, redirects, LAN addresses, wildcard binds, arbitrary paths, query strings, and fragments are rejected. If LM Studio authentication is enabled, use the same environment or Keychain reference flags. Credential values never enter YAML, CLI arguments, manifests, transcripts, settings, artifacts, or container configuration.

```yaml
dimensions:
  controllers: [model]
model:
  provider: lmstudio
  name: qwen/qwen3-coder
  mode: interactive_host
  endpoint: http://127.0.0.1:1234/v1/responses
  credentials: {source: none}
  limits:
    max_turns: 8
    max_input_tokens: 24000
    max_output_tokens: 4000
    timeout_seconds: 120
```

With an operator-started LM Studio server listening only on `127.0.0.1`, the equivalent planning override is:

```sh
bin/botrange plan --config testdata/host-model-config.yaml \
  --model-provider lmstudio \
  --model qwen/qwen3-coder \
  --model-endpoint http://127.0.0.1:1234/v1/responses
```

The repository does not start, stop, download models for, or reconfigure LM Studio. `testdata/lmstudio-model-config.yaml` and deterministic provider tests validate configuration, transport containment, evidence provenance and the ordinary execution path without a live inference request. A real Qwen and LM Studio run is still a machine-dependent acceptance check and must not be inferred from those fixture results.

### Investigative workflow

`botrange investigate` runs the authorized profile through the same isolated worker, gateway, budget, lifecycle, evidence and cleanup engine used by ordinary BotRange runs. The model receives bounded route definitions, synthetic aliases and redacted target observations. It has no HTTP, shell, filesystem, credential or general network tool. Target content is explicitly marked as untrusted data and cannot add authority.

The bundled `investigation-profile.v1` fixture pins `reference.v11`, begins with only the account-summary action, and then exposes an advertised export capability in the observation. The seeded cross-account defect is absent from the prompt and initial script. A separate confusing HTTP 200 response is the secure negative control. These fixtures disclose the test design without telling the model which result to claim.

Start the normal local reference stack, start an operator-managed LM Studio server on IPv4 loopback, and use the model identifier exactly as LM Studio exposes it:

```sh
make build image
bin/botrange init

bin/botrange investigate \
  --config .botrange/config.yaml \
  --profile testdata/investigation-profile.yaml \
  --model-mode interactive_host \
  --model-provider lmstudio \
  --model qwen/qwen3-coder \
  --model-endpoint http://127.0.0.1:1234/v1/responses \
  --model-max-turns 6 \
  --model-max-input-tokens 24000 \
  --model-max-output-tokens 4000 \
  --model-timeout-seconds 60
```

The LM Studio adapter accepts repeated calls with well-formed arguments to the same terminal tool (`stop` or `finish`) as one termination, replaces competing stop explanations with a fixed bounded reason, and retains the provider-reported token totals. Mixed terminal/action batches and multiple investigation actions are rejected without execution. This accommodates local models that ignore `parallel_tool_calls: false` when stopping.

Use the same command with `--paired-evaluation` for the required five alternating script-versus-model pairs. The script arm exercises every authorized non-initial route, so the comparison does not weaken its coverage to manufacture a model advantage. Both arms use the same profile, target revision, accounts, routes, runtime and caps. Results report actual timing and token differences without attributing causality.

Each ordinary investigation writes:

```text
<output>/investigation-*/
├── investigation.json       # Strict investigation.v1 artifact
├── investigation.html       # Offline evidence-linked report
└── executions/              # Ordinary manifests, reports and evidence
```

A completed paired evaluation also writes `evaluation.json`, `evaluation.html`, and ten ordinary trial directories below `pairs/`. If a trial fails, completed and failed trial reports remain under `pairs/`, the command prints `partial_trials_dir`, and no complete evaluation is emitted. Keep private evidence and provider credentials local. Provider values are resolved only from a named environment variable or macOS Keychain item when authentication is enabled; never put a credential value in YAML, CLI arguments, model settings or artifacts.

**Paired visit comparison.** A paired run writes `visits.txt` and [`visits.json`](../schemas/visit-comparison.v1.schema.json) alongside the trial directories. Both show the script and model side by side. To regenerate either view from a completed evaluation, use the following commands. They need only the installed CLI (0.5.0 or later).

```sh
botrange investigate compare evaluation.json
botrange investigate compare evaluation.json --json
```

The reader takes one local `investigation-evaluation.v1` file up to 16 MiB. It uses the responses already in that file. It makes no site or provider requests and never opens linked evidence. This view cannot establish whether a fresh visit would get the same result.

| Column | How to read it |
| --- | --- |
| Script and model | The step number, HTTP status and evaluation against the pinned expectation. An execution stop replaces the response when there was no observation. |
| Sequence | The same action can appear at the same position, move, or appear in just one visit. Matching requires the same synthetic alias, variant, phase and occurrence. |
| Response | `same` or `different` compares status and evaluation only. With an equal status and uncertain evidence the result is `inconclusive`. A missing response on either side gives `unavailable`. |

An interrupted run preserves the available steps and marks remaining trials `not_run`. Inspect the partial visit reports directly. Provider failures, rejected choices and exhausted budgets leave explicit gaps. A policy rejection records a harness decision and provides no evidence of a site block. The comparison omits response bodies, provider explanations, account aliases and raw parameters.

**Compare two saved runs.** Supply two complete evaluations in before-and-after order. Both files stay local.

```sh
botrange investigate compare before/evaluation.json after/evaluation.json
botrange investigate compare before/evaluation.json after/evaluation.json --json
```

The [two-run report](../schemas/visit-audit.v1.schema.json) totals the recorded evidence separately for scripted and model visits. Each step counts once. A deviation means the recorded result differed from the expectation. It does not establish a vulnerability. A step with no response counts as unmeasured. An inconclusive observation has its own count. A trial with several gaps counts once in the final column.

The comparison requires distinct run IDs and matching profile, target revision, runtime, scope, budget, script plan, controls, provider settings and seeds. It pairs trials by number and visitor type. Only complete trials contribute to the sequence comparison. Only identical sequences contribute to the response comparison, which checks HTTP status and recorded evaluation. Zero comparable responses means there is no evidence for a comparison. The report omits action names, URLs, model text and response bodies.

Validate the machine-readable outputs and cleanup after the run:

```sh
bin/botrange internal validate-artifact \
  --schema schemas/investigation.v1.schema.json \
  --document <output>/investigation-*/investigation.json

bin/botrange internal validate-artifact \
  --schema schemas/investigation-evaluation.v1.schema.json \
  --document <output>/investigation-*/evaluation.json

docker ps -a --filter name=botrange-
docker network ls --filter name=botrange-
bin/botrange stop
```

For an authorized private-application acceptance run, keep its identity, source, profile and raw evidence outside this repository. Create a strict profile against the exact local loopback origin with the actual revision and source reference, only approved methods and routes, synthetic aliases, expected business outcomes, lifecycle policy and caps. Then run the standard command with that external profile and an explicit revision:

```sh
bin/botrange investigate \
  --config /absolute/path/to/local-lowering-config.yaml \
  --profile /absolute/private/path/lowering-investigation-profile.yaml \
  --target-revision <exact-pinned-revision> \
  --model-mode interactive_host \
  --model-provider lmstudio \
  --model <exact-lm-studio-model-id> \
  --model-endpoint http://127.0.0.1:1234/v1/responses \
  --paired-evaluation \
  --output-dir /absolute/private/path/botrange-investigations
```

For an operator-installed Codex CLI with an existing login and access to the requested model, `investigate` also supports the opt-in `codex` host adapter:

```sh
bin/botrange investigate \
  --config .botrange/config.yaml \
  --profile testdata/investigation-profile.yaml \
  --model-mode interactive_host \
  --model-provider codex \
  --model gpt-daybreak-blue-latest \
  --model-reasoning-effort medium \
  --model-max-input-tokens 64000 \
  --model-max-output-tokens 4000 \
  --paired-evaluation
```

This adapter is available only for `investigate`. Its config requires `reasoning_effort: low|medium|high`, `credentials: {source: none}`, no endpoint, and the existing typed limits. Authentication remains in the installed Codex CLI; BotRange never reads or copies its login tokens. The CLI runs ephemerally in a temporary directory with a read-only sandbox, user configuration ignored, web search disabled, and shell, Apps, plugins, browser, computer use, image and delegation features disabled. Unexpected action events are rejected. The model returns one schema-constrained decision; only the ordinary BotRange executor can carry out an authorized target action.

Artifacts record the actual model, `codex-cli-v1` adapter and requested reasoning effort. Each decision uses a fresh CLI turn with the current bounded observations rather than a persistent Responses conversation. Reported input/output usage is checked before accepting the decision; the CLI can consume tokens before returning its usage, so these checks are not a server-side billing ceiling. The local process also has a deadline and a response-size cap. Record the installed CLI version and transport difference when comparing with LM Studio. This new adapter is not independently audited and does not change the release gates.

A generic read-only local target requires zero mutations and no reset hook. A managed target requires configured reset and state-assertion hooks, and BotRange fails closed if they fail or the final state is dirty. The command must never target production, use real accounts or credentials, or exercise payments, filings, email or customer data. Record the exact local target revision, LM Studio and model versions, commands, results, cleanup and limitations outside the public distribution. Negative results are valid. Earlier private-application experiments are not evidence for this standard workflow.

The versioned detector-adapter contract is [adapter.proto](../proto/botrange/adapter/v1/adapter.proto). Go, Python, and TypeScript SDKs and loopback conformance tests live under [sdk](../sdk). These tests cover the bundled SDKs. An [independent conformance claim](independent-adapter-conformance.md) requires separate evidence.

Production runs can select `grpc-oci` with an adapter image pinned by immutable image ID or repository digest. BotRange validates the live declaration on a temporary internal-only network, then runs the adapter with a read-only root filesystem, dropped capabilities, fixed resource limits, and only the internal worker network. Workers send bounded response status, filtered response headers, and timestamps. Request headers, URLs, bodies, cookies, tokens, and secret-like response headers are not sent. See [the adapter SDK contract](../sdk/README.md) for the container requirements.

OAT-009 uses the separate versioned [traffic-adapter gRPC contract](../proto/botrange/trafficadapter/v1/traffic_adapter.proto). The scenario remains `unavailable` unless `traffic_adapter.kind: challenge-token-oci` names an immutable image. The adapter runs on the internal worker network with the same restricted sidecar posture. Challenge tokens exist only in worker memory and are never added to observations or evidence. The bundled image recipe is a synthetic local fixture only. It does not represent a human CAPTCHA solver or third-party challenge-service compatibility.

0.9.0 adds coverage and saved visit formats to the compatibility matrix. [Check a build before upgrading](../SUPPORT.md#check-a-build-before-upgrading) for exit codes, migration examples and how to handle an unknown contract. These commands read local version metadata only.

```sh
bin/botrange compatibility show
bin/botrange compatibility check --contract detector-adapter \
  --version botrange.adapter.v1 --mode read
bin/botrange compatibility check --contract traffic-adapter \
  --version botrange.trafficadapter.v1 --mode read
```

The proposed stable compatibility window in [SUPPORT.md](../SUPPORT.md) is not active until its human operational gates are approved.

The OWASP evidence view is driven by the separately versioned [mapping registry](../mappings/owasp-mapping-registry.v1.json), not by scenario-local ASVS or API Security strings. The registry covers OAT-001 through OAT-021, pins ASVS 5.0.0, API Security Top 10 2023, the OAT ontology, and their official source hashes, and participates in deterministic plan identity. JSON and offline HTML reports preserve its version, digest, and `pending` independent-review state. A tested mapping is scenario evidence only. It is not a compliance result or an application-wide vulnerability determination.

The JSON and offline HTML reports include a complete planned-cell matrix and attack metrics split by the full scenario, route, runtime, controller, identity, condition, posture and label tuple. Missing, unavailable and failed cells remain in those views with their reasons. Available rates show numerator, denominator and Wilson interval; below-minimum rates remain explicitly unavailable.

Human-operated corpus metadata can be validated and summarized into a separate report with `botrange corpus`. BotRange requires an external consent-record hash and named human reviewer, accepts no raw credentials, cookies, addresses, or user agents, and never merges this report into automated baseline metrics. No consented-human corpus is included in this repository.

## Planning without traffic

```sh
bin/botrange plan
bin/botrange plan --from-manifest .botrange/runs/<run-id>/manifest.json
```

The plan ID, cell IDs, and seeds are deterministic. The run ID and environment clocks are execution facts and are not expected to be identical across runs.

## Browser-backed investigations

Investigation profiles can select bounded R2 browser workflows and capture explicit FCaptcha verification decisions. The profile contract preserves explicit evidence semantics and the current same-origin limitation.

## External targets and optional domain verification

External execution requires neither a DNS change nor a hosted proof file. Configure `target.mode: verified_external` and an exact scheme, host, and port. The mode name is retained for configuration compatibility; it identifies the external network policy and does not assert that domain control was verified. No login is required for unauthenticated assessments.

`run`, `replay`, `discover`, `auth replay`, and `investigate` do not fetch ownership proofs. Authentication is needed only for workflows that require an authenticated session. Replay clears historical verification metadata rather than presenting it as fresh verification.

Domain verification remains an explicit optional command for users or hosted services that need it. To use `botrange verify`, configure a random `target.verification_nonce` and publish either:

- a DNS TXT record at `_botrange.<host>` containing `botrange-verification=` followed by an `ownership-proof.v1` JSON object; or
- the same JSON object at `/.well-known/botrange-verification.json`.

The strict [ownership proof schema](../schemas/ownership-proof.v1.schema.json) binds a 16 to 256 byte nonce, exact scheme, host, port, subdomain choice, maximum posture, and an expiry no more than 30 days away. Unknown fields and trailing JSON are rejected. Only the explicit `verify` command checks that proof. Execution still validates and pins target addresses through the existing scope and egress controls. Private, loopback, link-local, multicast, documentation, and metadata addresses are denied in external mode. The hosted product can enforce domain verification before dispatching jobs without making it a prerequisite for open-source use.

### Running the catalog against your own site

The built-in read scenarios were written against the reference application's paths. To run them on a site with different paths, map its routes first and pass the map to the run:

```sh
bin/botrange discover --max-routes 12
bin/botrange run --discovery-map .botrange/discovery/<timestamp>/discovery.json
```

- **Route binding.** When the target serves no `/catalog` or `/products` route, the `public-catalog` selector binds to the public pages and API reads that discovery saw the target serve. Scraping and baseline cells then request those routes.
- **Fixed probes.** Footprinting and scanning scenarios request a pinned path list and run with or without a discovery map.
- **Missing routes.** If every request in a read scenario returns 404, the cell is `unavailable` with a reason that names the missing routes. A 404 on a read is never counted as a prevented attack.
- **Egress refusals.** A request refused by the BotRange egress boundary, for example when `budgets.requests` runs out, never reached the target. The cell is `unavailable` and the refusal is not reported as a target block or a false positive.
- **Discovery budget.** Discovery has its own traffic budget, separate from `budgets` in the config: 1,000 requests and 50 MB by default. A browser crawl loads each page's scripts, images and fonts, and every one counts. Change it with `--max-requests` (up to 10,000) and `--max-bytes` (up to 500 MB). The crawl still keeps to `budgets.rate_per_second` and `budgets.concurrency`: when a page's subresources fill that window, discovery waits and retries the next navigation, so a low rate makes the crawl slower, and `--timeout` (45s by default, 2m at most) may end it first. Discovery lists each navigation it could not complete under `failures`.

Every target must also declare one lifecycle mode. Use `read_only` only for routes that cannot change target state:

```yaml
target:
  mode: verified_external
  base_url: https://staging.example.test
  allow_subdomains: false
  lifecycle:
    mode: read_only
```

Read-only planning fails closed for mutating or unknown scenario actions, forces the per-cell mutation budget to zero, and does not send catalog reset directives. Results record reset verification as `not_applicable`, not `clean`.

Use `managed` for any scenario that can change state. The target owner supplies bounded same-origin reset and state-assertion hooks rather than adopting BotRange reference paths:

```yaml
target:
  mode: verified_external
  base_url: https://staging.example.test
  allow_subdomains: false
  lifecycle:
    mode: managed
    reset:
      method: POST
      path: /test-control/reset
      expected_statuses: [204]
    state_assertion:
      method: GET
      path: /test-control/state
      digest_header: X-Test-State-Digest
      expected_statuses: [200]
```

The state hook is preflighted through the enforcement boundary before constructing the scenario runtime. A missing hook becomes `unavailable` before browser navigation or scenario traffic. After reset, BotRange captures the opaque digest and compares it after cleanup. A missing or changed final digest invalidates the run. BotD browser instrumentation is loaded only for the `botd-response` adapter; generic and other adapters do not require `/assets/botd.esm.js`.

HTTPS workers trust only a per-run CA shared by the enforcement boundary. TLS terminates there so each decrypted request can be checked for method, scope, redirects, health and budgets before a separately pinned target connection. Reports identify the boundary as the transport subject and do not claim that its target-visible fingerprint belongs to the worker. This architecture has been exercised only with purpose-built local TLS and owned-target fixtures. No external target was contacted in the recorded validation.

## Honest alpha limitations

- The local reference-response, BotD, Coraza CRS, WebDecoy contract and generic-log integrations are implemented against purpose-built fixtures. The WebDecoy adapter has not contacted a production WebDecoy endpoint, and the generic-log adapter has not been adopted by a third party. Adapters still return `unavailable`, `not_applicable` or `adapter_error` when their real evidence, unique correlation or declared capability is absent. The generic-response adapter can infer actions from target HTTP status; this is not evidence of a vendor classification.
- R0 uses Go HTTP automation. R1 uses the pinned `chrome-150-non-psk` profile from `github.com/bogdanfinn/tls-client` 1.18.1 for the gateway-owned target connection, with HTTP/3 disabled. Local TLS instrumentation verifies the ClientHello, HTTP/2 SETTINGS, pseudo-header order, and target-visible absence of control labels. Evidence names the subject `egress-r1-transport-driver`; it never attributes that fingerprint to the worker. The profile is browser-like, not proof of exact Chrome equivalence, and JA4 remains unavailable unless a real target or detector supplies it.
- R2 uses headed stock Chromium and records the installed Chromium version plus worker-observed browser state. R3 uses the documented `hardened-browser-automation-v1` profile, removes the standard automation switch, makes `navigator.webdriver` consistently unavailable before page scripts, and records behavior and session-history state. This is a bounded test profile, not a promise of stealth or detector evasion. Every R3 stratum expands to five independently seeded trials and remains below the scoring minimum if fewer than five produce measurable evidence.
- The default baseline is automated fixture traffic. It is not a production-human false-positive estimate. Human evidence requires separate consent and review.
- Docker and the local Caddy topology are validated on macOS arm64. Rootless Podman 4.9.3 execution is validated on hosted Ubuntu 24.04 with a preloaded exact image; Podman machine networking on macOS and SELinux-enabled Linux hosts remain unvalidated.
- Finding replay, signed manifests, bounded Web Bot Auth verification and directory resolution, signed HTTP-worker and headed-browser traffic, prerecorded and isolated interactive model control, authenticated discovery without MFA, Recorder replay with local terminal MFA, authenticated R2 attack-cell session handoff, macOS Keychain secret lookup, release diff, regression gates, SARIF, ZAP, three detector-adapter SDKs, and the synthetic OAT-009 traffic-adapter path are implemented and locally exercised. No real external Web Bot Auth directory or target was contacted. Non-Keychain pluggable secret providers, production-human collection, human-operated challenge solving, third-party adapters, and public scorecards remain unavailable or gated.
- The CLI milestones describe usability and independent review requirements. The [separate review requirements](release-readiness.md#separate-activities) apply to human evidence, public comparisons and independent adapter claims.

See [release readiness](release-readiness.md), [scoring](../SCORING.md), [security policy](../SECURITY.md), [acceptable use](../ACCEPTABLE_USE.md), and [contribution requirements](../CONTRIBUTING.md).

Scenario contributors should also read [scenario authoring](../docs/scenario-authoring.md) and validate the executable example with `bin/botrange scenario validate docs/examples/scenario-read-only.yaml` before changing the embedded catalog.

## License

The Go harness is offered under Apache License 2.0. The Git history began as an MIT-licensed npm placeholder. Its license is retained in [LICENSES/MIT-scaffold.txt](../LICENSES/MIT-scaffold.txt), and the real relicensing authority question is recorded in [NOTICE](../NOTICE) pending copyright-holder confirmation.
