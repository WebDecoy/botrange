# Assessment benchmark v1

**Keep model interpretation opt-in.** On December 12, 2026, a simple review rule matched 22 of 24 expected decisions, compared with 19 for Daybreak and 18 for Qwen. All three methods matched 18 of 20 specific evidence requests. Most of the difference came from knowing when to abstain.

The [frozen labels](../testdata/assessment/benchmark-v1.csv) cover 40 synthetic cases across billing, booking, delivery and export. The offline CLI reproduced all expected verdict classes, issue counts, workflow coverage counts and CI exit codes. It confirmed eight policy contradictions, identified eight expected controls, left 19 evidence gaps open and recorded five tooling failures. The eight confirmed issues included all eight labeled positives and no false positives in this set. These are reporting checks on supplied evidence. They do not measure live detection or discovery rates.

## Review quality

The CLI skipped interpretation for all 16 conclusive cases. The other 24 comprised five unresolved redirects, five conflicts, five requests for outcome evidence, five tooling failures and four cases where no offered action fit. We awarded one point for the expected action **and** the right citation, or for intentional abstention where required. A rejected output scored zero. The [case results](../testdata/assessment/benchmark-v1-results.csv) show every choice after validation.

| Method | Exact decision | Correct evidence requests | Correct abstentions | Rejected | Accepted but lower priority |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fixed rule | 22/24 (91.7%) | 18/20 | 4/4 | 2 | 0 |
| Daybreak Blue Medium | 19/24 (79.2%) | 18/20 | 1/4 | 4 | 1 |
| Qwen4 local | 18/24 (75.0%) | 18/20 | 0/4 | 6 | 0 |

The fixed rule is a benchmark comparator. It prioritizes browser failures, conflicting records, redirects and unknown outcomes in that order, then abstains. The default CLI still uses its existing deterministic action queues. The models select one review template and a citation. All measured facts, queues, limitations, severities and coverage remained identical to the offline reports.

### What to improve

1. The review payload omits whether a redirect destination class is known. All three methods missed the known-redirect case. Supply this category without exposing URLs.
2. The current action menu lacks options for missing independent reproduction and unapproved expectations. The rule abstained in all four cases. Daybreak abstained once and Qwen never did. Make these gaps explicit before asking a model to choose.
3. Daybreak selected a valid redirect follow-up in a mixed case where reconciling contradictory records was the higher priority. Preserve both facts and make prioritization explicit.

## Procedure and limits

The case labels and fixed rule were written before the model runs. The 24 categorical requests were distinct, with no exact matches in the previous six tuning cases. The benchmark reuses the same general task and action menu. It is a small, single-pass engineering check without independent human adjudication. A one-case difference between models is insufficient to rank them generally.

The original runner captured the actual CLI prompt, categorical facts and response schema on loopback. Qwen4-35B-A3B-Cyber ran in LM Studio with temperature zero and reasoning disabled. On a Mac Mini, the Codex CLI used its existing ChatGPT login and gpt-daybreak-blue-latest at medium effort. Each ephemeral turn used the same instruction, facts and response schema without the labels, file paths or application text. The [saved Daybreak choices](../testdata/assessment/benchmark-v1-daybreak.json) are keyed to that exact request contract. Current fixed-rule and saved-choice reruns convert the alias-only choice to a strict typed fixture and pass it through `--interpretation-response`, so they need no socket or model while retaining the normal grounding and rejection boundary. No production requests, customer artifacts or paid API keys were used.

| Runtime | Calls | Input tokens | Output tokens | Median per call | Sum |
| --- | ---: | ---: | ---: | ---: | ---: |
| Qwen via LM Studio | 24 | 4,867 | 451 | 1.034 s | 25.974 s |
| Daybreak via Codex CLI | 24 | 267,881 | 515 | 4.622 s | 114.089 s |

Daybreak usage includes CLI context and process startup overhead. Qwen timings exclude model loading. Token totals and runtimes reflect different environments and cannot establish relative model efficiency. The results CSV counts rejected choices as failures. The raw replay file records CLI transport failures separately. In replay mode the individual HTML bundles display replay timing. Use the results CSV for the original provider measurements.

## Reproduce

Use the repository root and fresh output directories. The offline, fixed-rule and saved-choice runs need no socket, model, credentials or external service. A changed prompt, categorical context or response schema changes the keyed request digest and fails the saved replay.

```sh
go build -o bin/botrange ./cmd/botrange
python3 scripts/benchmark-assessment.py --out .botrange/bench/offline
python3 scripts/benchmark-assessment.py --rules \
  --baseline .botrange/bench/offline/results.json --out .botrange/bench/rules
python3 scripts/benchmark-assessment.py \
  --answers testdata/assessment/benchmark-v1-daybreak.json \
  --expected-exact 19 \
  --baseline .botrange/bench/offline/results.json --out .botrange/bench/daybreak
```

For a new local evaluation, start a compatible model service on loopback and pass its loaded model ID.

```sh
python3 scripts/benchmark-assessment.py --model local-model --port 1234 \
  --baseline .botrange/bench/offline/results.json --out .botrange/bench/local
```

## Held-out local cases

Eight additional frozen cases in `testdata/assessment/heldout-v1.csv` cover new workflow names and combinations. They were added after the original 40-case action menu and are not evidence of independent evaluation. Run their deterministic offline baseline with `python3 scripts/benchmark-assessment.py --heldout --out .botrange/bench/heldout-offline`. Add `--rules` with a different fresh output directory to measure the fixed comparator. The current typed fixture replay preserves all 8 deterministic conclusions and matches all 6 applicable action-and-citation labels. Preserve abstention credit for the single-reproduction and unapproved-expectation cases. Real independent adjudication remains pending.

CI runs the offline suite only. A changed verdict, issue count, workflow coverage count or exit code fails the benchmark. A changed prompt invalidates the keyed replay. Future experiments should use a separately labeled set.
