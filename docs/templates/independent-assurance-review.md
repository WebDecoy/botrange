# Independent assurance review record

Use this template only for an actual review by an identified reviewer operating outside the implementation decision path. A blank or first-party-completed copy is preparation material, not independent assurance.

## Review boundary

- Reviewed source revision: pending
- Allowlisted source-export SHA-256: pending
- Validation-material manifest SHA-256: pending
- Reviewer identity and organization: pending reviewer consent
- Independence statement and conflicts: pending
- Review start and completion dates: pending
- Evidence retention and deletion date: pending privacy approval
- Evidence class: pending, choose synthetic, automated, or consented-human

Do not attach credentials, private keys, customer data, real target identifiers, raw network captures, full URLs, private application evidence or unredacted logs. Record bounded conclusions and artifact digests only. A digest establishes the reviewed bytes, not reviewer identity or approval.

## Required findings

For each row choose `pending`, `pass`, `fail`, or `inconclusive`. A pass requires a digest-pinned, privacy-reviewed artifact and a bounded rationale. Local first-party tests may be inputs but cannot establish independence.

| Review area | Status | Digest-pinned evidence | Bounded rationale or unresolved action |
| --- | --- | --- | --- |
| Public-export privacy and retained-artifact handling | pending | pending | Independent privacy review required |
| Runtime containment and cleanup | pending | pending | Independent containment review required |
| Credential sourcing, redaction and non-retention | pending | pending | Independent credential-handling review required |
| Scoring, uncertainty and comparison semantics | pending | pending | Independent scoring review required |
| Consented-human evidence and retention | pending | pending | Privacy and consent approval required |
| Supported host and architecture claims | pending | pending | Test every claimed host independently |
| Three third-party detector adapters | pending | pending | Actual external implementations required |
| Separately owned conformance implementation | pending | pending | Independent implementation required |
| Five unaided first-success trials | pending | pending | Consented participants required |
| Zero open P0 defects | pending | pending | Authorized issue-triage record required |
| Rights, dependency license and trademark | pending | pending | Actual owner and legal decisions required |
| Security primary, backup and response commitments | pending | pending | Accepted ownership required |
| Protected branch, secret and dependency settings | pending | pending | Redacted remote-settings receipt required |
| Release, provenance and rollback approval | pending | pending | Authorized release decision required |
| Marketplace requirements and listing approval | pending | pending | Marketplace review required |

## Closeout

- Open critical findings and owners: pending
- Limitations and excluded systems: pending
- Reviewer conclusion: pending
- Reviewer-approved public summary: pending
- Approval authority and date: pending

Do not convert `pending` or `inconclusive` to `pass` because a check was skipped, a fixture passed, a limitation was documented, or an owner is expected to approve later.
