# OWASP mapping registry

`owasp-mapping-registry.v1.json` is the authoritative BotRange mapping from OAT-001 through OAT-021 to OWASP ASVS 5.0.0, OWASP API Security Top 10 2023, and related references.

The registry pins immutable official source URLs and SHA-256 digests. `registry.go` rejects source changes, missing OAT entries, stale ASVS versions, malformed references, duplicate values, and any claim that the pending independent review is complete. A changed mapping requires a new registry version and scoring-version review.

Reports use these mappings only to describe the relevance and coverage of bounded scenario evidence. They do not establish that an ASVS requirement passes, that an API is vulnerable, or that an application is compliant. Independent review remains pending.
