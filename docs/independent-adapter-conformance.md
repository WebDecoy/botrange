# Independent adapter conformance guide

This guide is for a third party implementing the detector contract without a WebDecoy account. The repository provides frozen synthetic requests, expected states and SDKs. Those are first-party materials, not an independent result or endorsement.

## Minimal contract

Implement `proto/botrange/adapter/v1/adapter.proto`. `Declare` returns a stable name, version, supported evidence planes, runtimes and OAT IDs. `Evaluate` accepts bounded saved observations and returns one explicit state: `observed`, `not_applicable`, `unavailable` or `adapter_error`. Never infer a detector verdict from an HTTP status alone. Do not return a detection miss when evidence is absent.

Run the offline frozen check first:

```console
python3 scripts/check-adapter-contract.py
for template in docs/templates/adapter-evidence-detector-{a,b,c}.json docs/templates/independent-conformance-evidence.json; do
  bin/botrange internal validate-artifact --schema schemas/adapter-adoption-evidence.v1.schema.json --document "$template"
done
```

Then start the implementation only on loopback or a local Unix socket and run `botrange conformance adapter --address ...`. The runner checks the observed, unsupported-runtime and missing-evidence cases. It makes no target, account, cloud or paid API call. Record exact source revision, dependency lock, platform, command, output JSON and per-file SHA-256 digests.

## Evidence classes

- Synthetic evidence comes only from frozen fixtures. It can establish deterministic mapping behavior, not production compatibility.
- Automated evidence is produced by a repeatable conformance execution. State the implementation, environment and exact artifact digests. Automation is not human consent.
- Consented-human evidence requires a real participant, informed consent, a retention boundary and an honest record of what they reviewed. Never infer consent from automated activity.

## Independence boundary

An independent implementation must be authored and operated by an identified external owner under their own review process. Copying the bundled SDK example or changing its name is not independent. BotRange maintainers may supply the contract and answer public technical questions, but must not fill in the independent result. Use one of the three blank templates in `docs/templates/` only after replacing its placeholder, recording a real owner, and attaching digest-pinned evidence. Keep `independent_implementation` false until that owner attests to the boundary. Keep human review `not_requested` or `pending` until consented review actually occurs.

The four templates are preparation artifacts. They do not claim three integrations or an independent implementation exist. An actual adoption gate needs three distinct detector implementations plus a separate independent conformance implementation and review.
