# Security policy

Do not test a production target while BotRange is in private alpha. Use the purpose-built local fixture or a verified staging system you own and are authorized to test.

## Reporting a BotRange vulnerability

The final security contact and first-response service level are launch gates and have not yet been approved. Until maintainers publish those details, use the repository's private security-reporting channel if one is enabled. Do not include secrets or live target evidence in a public issue.

This missing named contact remains an explicit release gate and must be resolved before public release.

The [security coverage template](docs/templates/security-coverage.md) keeps primary owner, backup owner, intake verification and response targets explicitly pending. It is not a contact list or commitment. Actual owners must accept and approve every field before publication.

## Detector bypass disclosure

Report a bypass to the affected vendor privately before publication. The proposed disclosure window is 90 days from vendor receipt, or earlier when the vendor ships a fix. Public material must omit reproduction details until that window closes.

Counsel must review comparative-score publication and third-party terms before any public scorecard. No public scorecard is authorized by this repository state.

## Evidence handling

BotRange redacts configured headers and query fields before durable capture. Private evidence is encrypted with AES-256-GCM and written with restrictive permissions. Shareable bundles omit encrypted raw material. Operators remain responsible for target-specific redaction rules, retention, backups, and external tooling.
