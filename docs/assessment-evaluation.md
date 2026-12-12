# Local interpretation evaluation

On December 12, 2026, LM Studio ran the local Qwen4-35B-A3B-Cyber model against six synthetic cases. The final configuration kept all six deterministic conclusions unchanged. It added specific review guidance in three cases. Keep interpretation opt-in.

## Grading

The [runner](../scripts/evaluate-assessment.py) defines expected outcomes, review actions and which actions add detail before making calls. Each pair uses the same source bytes and workflow. Comparison excludes the timestamp, interpretation and model costs. It retains measured facts, coverage, limitations, issue severity, queues and measurement costs. Each recommendation requires a valid citation and a matching fact. The model only selects an action. BotRange supplies the wording.

The final review found zero unsupported factual claims in the accepted suggestions and zero missed case limitations. This grades the rendered reports. It does not evaluate unconstrained model output.

| Case | Conclusion in both reports | Review action and limitation | Added detail | Tokens in / out | Time |
| --- | --- | --- | --- | --- | --- |
| Ambiguity | Inconclusive | Ask for destination class and final state. A redirect leaves both unknown. | Yes | 186 / 22 | 823 ms |
| Conflict | Inconclusive | Reconcile the detector record with the application ledger for the same attempt. The disagreement stays open. | Yes | 205 / 24 | 570 ms |
| Missing evidence | Inconclusive | Request the redacted before-and-after state. A response alone cannot establish completion. | Yes | 186 / 23 | 543 ms |
| Tool failure | Execution failed | Compare the failed stage with a local browser check. The existing queue already calls for diagnostics. | No | 179 / 15 | 398 ms |
| Reproduced outcome | Confirmed policy contradiction | Two synthetic attempts support the finding. Interpretation skipped. | No | 0 / 0 | 0 ms |
| Clean control | Expected behavior | The observed refusal matches the fixture policy. Interpretation skipped. | No | 0 / 0 | 0 ms |

The four final calls took 2.334 seconds in total with 756 input tokens and 84 output tokens. Model loading time is excluded. The offline comparison used zero calls. The [recorded results](../testdata/assessment/local-evaluation.json) include source hashes, citations, actions and baseline queues.

## Configuration changes

The fixtures stayed fixed across four runs. We used a 2,048-token context, temperature zero and one request at a time.

| Run | Configuration | Fallbacks out of four calls | Input / output tokens | Total time |
| --- | --- | --- | --- | --- |
| 1 | 192 output tokens | 2 | 736 / 522 | 9.815 s |
| 2 | 512 output tokens | 1 | 736 / 845 | 14.970 s |
| 3 | 512 output tokens with reasoning disabled | 1 | 740 / 52 | 1.696 s |
| 4 | 192 output tokens with reasoning disabled, clearer failure instructions and constrained reference choices | 0 | 756 / 84 | 2.334 s |

The first two runs exhausted output limits. The third produced an unsupported action for the failure case. The harness discarded invalid responses. Tuning used these same six fixtures, so this small sample cannot establish performance on unseen cases or an advantage over equivalent deterministic templates.

## Reproduce

With the CLI built and a local model loaded, use a fresh output directory. The runner generates synthetic inputs and validates the twelve JSON reports.

```sh
python3 scripts/evaluate-assessment.py --model local-model --out .botrange/evaluation
```
