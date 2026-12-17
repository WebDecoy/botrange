# Check automation policy offline

An email scanner can receive a perfectly ordinary page and still consume a one-use invitation. A Markdown reader can see the correct item at the wrong price. `botrange coverage` evaluates the facts your tests collect about those outcomes. It reads two local files. It never connects to a target, starts a browser or calls a model.

To collect observations over loopback with BotRange 0.4.0 or later, try the [three local visitors](../../docs/usage.md#run-the-local-visitors). The existing store example below runs entirely in memory.

## Run the store fixture

Use Go 1.27+, Make and Python 3 from the repository root. This command builds the CLI from source and runs the [in-memory store](demo.py) against the [example policy](policy.json).

```sh
make coverage-demo
```

The fixture models eleven purposes across twelve cases. The shopping assistant has two identity states. Ten cases expect service, one expects a block and one expects a challenge. To see a regression, keep the policy unchanged and alter the store behavior.

```sh
mkdir -p .botrange
python3 examples/coverage/demo.py --broken > .botrange/store.json
bin/botrange coverage examples/coverage/policy.json .botrange/store.json --strict
```

The broken run exits 2. The scanner starts a session and consumes the invitation before the user can confirm it. The monitor receives a challenge. Markdown includes a staff-only field and a different price. The report counts each failing case once even if several assertions fail.

```text
Served controls   7 pass, 3 fail, 0 inconclusive, 0 untested
Restrictions      2 pass, 0 fail, 0 inconclusive, 0 untested
All cases         9 pass, 3 fail, 0 inconclusive, 0 untested
```

## Supply your own evidence

Keep a reviewed policy in source control. Have a separate trusted test produce observations for one run of that policy. Use synthetic aliases for IDs, names and fields. Change the suite revision when the reviewed policy changes. For a minimal example, save this as `policy.json`.

```json
{
  "schema": "coverage-policy.v1",
  "suite": "status-v1",
  "cases": [
    {"id": "uptime", "purpose": "monitor", "identity": "verified", "expect": "served"}
  ]
}
```

Your test writes `observations.json`. Use `source` of `owner` for first-party observations or `synthetic` for a fixture.

```json
{
  "schema": "coverage-observations.v1",
  "suite": "status-v1",
  "source": "owner",
  "observations": [
    {"id": "uptime", "purpose": "monitor", "identity": "verified", "outcome": "served"}
  ]
}
```

```sh
bin/botrange coverage policy.json observations.json --json --strict > report.json
```

The [JSON Schema](../../schemas/coverage.v1.schema.json) covers both files and `coverage-report.v1`. Each input must be a regular file of at most 1 MiB. Plan 1–256 cases. Use one unique ID per case and at most one observation per ID. The CLI rejects duplicate keys, mismatched suites, extra observations, mismatched purposes and unexpected fields. Use separate evidence files for repeated runs.

| Purpose | Evidence to collect |
| --- | --- |
| `ai-search`, `ai-training`, `user-retrieval` | Record the intended use and the treatment of the request independently. |
| `ai-shopping`, `browser-agent` | Check whether the requested content was served. A successful read says nothing about authorization to commit a transaction. |
| `monitor`, `qa-browser`, `mobile-client` | Record outcomes from the owner's service checks, declared QA runs or mobile test traces. |
| `link-preview`, `email-scanner` | Use a fresh synthetic invitation per case. Record `invitation.session_created` and `invitation.consumed` immediately after the preview, then `invitation.user_confirmed` after the intended user's attempt. Require false, false, true respectively. |
| `agent-reader` | For a served expectation, compare two independently extracted views using the policy's `compare` block. See the catalog case in [policy.json](policy.json). |

**Identity** comes from the producer. Use `verified` only when the owner has independent verification, `declared` for a self-identified client, `unverified` for an unsuccessful verification and `unknown` for missing evidence. A client name alone cannot prove identity. The CLI accepts the producer's labels as supplied. It does not establish provenance, freshness, user permission or the cause of a denial.

**Outcome** is `served`, `challenged`, `blocked` or `unknown`. Select one of the first three as the expectation. Omit a case from observations when it was never attempted. Use `unknown` for an attempted case without a reliable result.

**Optional evidence since 0.4.0.** Each observation can include `http_status` (100–599) and a correlated `detector_action` (`allow`, `monitor`, `challenge`, `throttle` or `block`). Both appear in the report. The evaluator compares the supplied outcome with policy and never infers a decision from a status code.

For an unattempted QA browser case, omit its observation. An optional top-level `unavailable` object can map its case ID to `browser_disabled`, `browser_not_found` or `browser_start_failed`. A case cannot appear in both places. Older evidence files remain valid. Version 0.3.0 rejects the new optional fields.

**Content** requires a matching item, role and revision in each view. Normalize prices to minor units, currencies to one code and other values to stable tokens before comparison. Supply `html` and `markdown` with `context` and `facts` as shown by the demo. Omit a whole view if extraction was unreliable. An empty facts object means a successful extraction found no fields. Every required field must be present and equal across views. Any forbidden field present in either matching view fails the case. Other fields are ignored. Equal values can still be wrong in both views.

**Privacy** depends on the producer. Use synthetic data or opaque equality tokens. Never include credentials, session identifiers, user details, raw URLs, bodies or headers. Reports contain policy IDs, purposes, expected and observed labels, statuses and reasons, including names of affected policy fields. They omit fact values.

## Interpret a report

| Status | Meaning |
| --- | --- |
| `pass` | All required evidence matched. |
| `fail` | An observed outcome violated the applicable expectation, a preview changed state, the valid confirmation failed or a content assertion failed. |
| `inconclusive` | Evidence was insufficient, identity differed, or view contexts could not be compared. Independent known violations still fail. |
| `untested` | The policy case had no observation. |

By default a valid report exits 0. With `--strict`, every planned case must pass or the command exits 2 after emitting the report. Input and execution errors exit 1. The summary counts policy cases. These counts carry no detector attribution or estimate of how often legitimate people are blocked.
