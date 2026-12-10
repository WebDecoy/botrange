# Scenario authoring

BotRange scenarios are versioned, bounded traffic programs. Adding a file does not make a detector result exist. A scenario becomes runnable only after its actions have real worker implementations, target fixtures, cleanup assertions, and tests.

Start from [the validated read-only example](examples/scenario-read-only.yaml), then run:

```sh
bin/botrange scenario validate docs/examples/scenario-read-only.yaml
```

Validation sends no traffic. It applies the published `scenario.v1` JSON Schema, rejects unknown fields and trailing YAML documents, checks compiled budget ceilings, limits actions to the worker allowlist, rejects secret-like literal parameters, and prints the SHA-256 digest of the exact source.

Every scenario must:

- use a stable lowercase ID and increment `version` whenever traffic or pass semantics change;
- declare at least one valid OAT ID, but keep ASVS and API Security mappings in the separate versioned mapping registry;
- select only purpose-built target behavior and the lowest sufficient posture;
- set request, byte, mutation, concurrency, rate, and timeout limits at or below the compiled ceilings;
- include setup and cleanup that produce a verifiable state digest;
- declare target outcome assertions for scenario-step actions using disjoint completed, partially completed, and prevented HTTP statuses. These assertions produce per-action counts from target-runner observations and never infer business completion from a detector action;
- use only implemented actions and never embed credentials, authorization values, cookies, or tokens;
- keep unsupported detector evidence `unavailable` or `not_applicable` instead of inferring a result;
- add planner, worker, schema, cleanup, and local reference tests before entering the embedded catalog.

The public schema is [scenario.v1.schema.json](../schemas/scenario.v1.schema.json). The executable catalog is under `internal/scenario/catalog/`. Catalog inclusion requires a Go rebuild because the sources are embedded into the binary. This prevents an unreviewed runtime file from silently changing a planned matrix.

For a new action, add a narrow worker expansion, a purpose-built local fixture route, explicit mutation accounting, target outcome semantics, evidence redaction, and cleanup coverage. Any status outside the declared assertion remains `unobserved`. Do not make arbitrary URLs, shell commands, payload files, or secrets scenario parameters.
