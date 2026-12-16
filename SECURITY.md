# Security policy

Check only sites you own or are authorized to test. See [acceptable use](ACCEPTABLE_USE.md).

## Reporting a BotRange vulnerability

Email **hello@webdecoy.com** with `BotRange security` in the subject. Do not open a public issue for a vulnerability, and do not include secrets or evidence from a live site in any report.

## Detector bypass disclosure

Report a bypass to the affected vendor privately before publication. The proposed disclosure window is 90 days from vendor receipt, or earlier when the vendor ships a fix. Public material must omit reproduction details until that window closes.

Counsel must review comparative-score publication and third-party terms before any public scorecard. No public scorecard is authorized by this repository state.

## Evidence handling

BotRange redacts configured headers and query fields before durable capture. Private evidence is encrypted with AES-256-GCM and written with restrictive permissions. Shareable bundles omit encrypted raw material. Operators remain responsible for target-specific redaction rules, retention, backups, and external tooling.
