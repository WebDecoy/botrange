# Check actions in an application test

Run `make check-actions` from the repository root with Go 1.27+, Make, Node.js 24 and npm. It builds the CLI and reference app, then starts the app on an ephemeral loopback port and runs `botrange check` with [a local test executable](runner.mjs). Each run has a fresh directory under `.botrange/actions-*`. Open [`check.html`](check.html) for the combined result. The separate policy assessment is in `report/index.html` and `report/assessment.json`. The original redacted observations are in `observations.json`.

| Workflow | What the test verifies | Expected outcome |
| --- | --- | --- |
| `sign-in` | The session issued on submit opens the synthetic account page. | Completed |
| `sign-in-at-limit` | The form loads on request six. The fixture throttles request seven and issues no session. | Prevented |
| `reserve-cart` | The app acknowledges the requested fixture SKU. The fixture has no persistent cart ledger. | Completed |

The reference app limits all requests in a short window. The second case demonstrates how the page and action can differ. It does not establish an action-specific rule. The [sample page report](page-report.html) comes from a separate loopback storefront with an open sign-in page and a restricted checkout page.

## Run an application test with check

```sh
bin/botrange check https://staging.example.test/login \
  --actions ./tests/actions --require-prevented sign-in-at-limit --output check.html
```

Supply an executable file you trust. BotRange runs it once after the page checks with your privileges, working directory and environment. There is no shell expansion or sandbox. It receives `BOTRANGE_CHECK_ORIGIN` containing the requested scheme, host and non-default port. Compare that value with the environment your tests are configured to exercise **before** starting them. Use synthetic data and a clean, isolated test session.

The executable has 90 seconds to exit successfully and print one [observations document](../../schemas/assessment-observations.v1.schema.json) to stdout, up to 1 MiB. Other stdout text breaks JSON decoding. Stderr is discarded. Keep secrets out of workflow IDs. The runner is responsible for the truth of its observations and for cleanup. BotRange checks that the declared origin matches and validates observation fields and evidence references. It cannot authenticate a runner's claims.

For a Node test executable, end the test with the following pattern. Here `appOrigin` is the configured origin checked before the tests, and `items` contains the observations produced by your callbacks.

```js
const document = observations(target, items, requests)
document.source.origin = appOrigin
process.stdout.write(JSON.stringify(document))
```

The combined report keeps page verdicts separate from action outcomes. `--require-prevented` exits 2 when the workflow is absent or any attempt lacks evidence of prevention. Repeat the flag for multiple workflows. An unsuccessful runner, malformed document or mismatched origin fails the command. Run the executable directly to diagnose runner errors.

## Use your own integration tests

Use [observe.mjs](observe.mjs) in your test process. [reference.mjs](reference.mjs) shows the callbacks. Use an isolated test app and synthetic data. The helper accepts no target URL and executes your callbacks with the permissions of your test process.

1. Give each case a short, unique `id` such as `reserve-cart`. In [workflows.yaml](workflows.yaml), use that ID and a policy ID ending in `-policy` appended to the case ID. Declare the expected outcome before running the test.
2. Have `load()` return `true` only after the expected page state appears. Otherwise the helper skips the action. The helper calls `submit()` once and passes its response to `verify(response)`.
3. In `verify`, check a business result such as a newly created reservation in a clean test ledger. Return `{ committed, decision }`. Use `true` for a confirmed effect, `false` for a verified absence and `undefined` when uncertain. Supply a correlated detector decision when available (`allow`, `monitor`, `block`, `throttle` or `challenge`). For redirects, optionally include `redirect` as `same_origin` or `different_origin`.
4. Implement `reset()` to clean up and verify the fixture. It runs even if the test throws. Throw on cleanup failure to abort the run.
5. Pass the results to `observations(target, items, requests)`. Use the same non-sensitive target metadata as your workflow file. For a separate policy assessment, also save the JSON to a file and run the following command with a fresh output directory.

```sh
bin/botrange assess --ci --investigation observations.json \
  --workflows workflows.yaml --output-dir action-report
```

A block, throttle or challenge counts as prevention only with verified absence of the intended effect. A confirmed effect despite an intervention gives conflicting detector evidence. The sample policies require both business and detector evidence. Missing or conflicting evidence leaves the workflow inconclusive. For an application-only assertion, declare just `business_outcome` and avoid attributing results to a detector.

The [runner](run.mjs) also fails if any observation differs from expected behavior. A single contradiction can fail a regression test even when [assessment](../../docs/assessment.md) requires independent reproduction to confirm a weakness.
