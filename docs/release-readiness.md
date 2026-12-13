# Open-source release readiness

This checklist prepares a reviewed migration and release. It does not change repository settings, publish artifacts, sign a release, approve licensing or clear a human gate.

## Default-branch migration

1. Confirm the reviewed source export contains this Go harness README, expected local links, exactly the allowlisted workflows and no npm publishing trigger.
2. Inventory the legacy default-branch npm package name, registry owner, tags, downloads, dependent repositories and automation. An actual registry owner must decide whether to deprecate, transfer, retain or archive each tag.
3. Compare default branch protections, required checks and merge rules with the proposed `main` settings below. Preserve a recoverable branch and exact commit reference for the legacy tree.
4. Open a reviewed migration change from the approved harness revision. Do not force-push, rewrite history or change the default branch as part of an unreviewed automation.
5. After owner approval, change the default branch through the hosting UI, verify links and required checks, then retain the rollback branch until the rollback window chosen by owners expires.
6. Rollback means restoring the recorded default branch through the hosting UI. Never delete user data, tags or the legacy package during rollback.

Run the local rehearsal twice and compare its digest:

```console
python3 scripts/stage-public-source.py /tmp/botrange-source-a.zip
python3 scripts/stage-public-source.py /tmp/botrange-source-b.zip
shasum -a 256 /tmp/botrange-source-a.zip /tmp/botrange-source-b.zip
python3 scripts/verify-public-source.py /tmp/botrange-source-a.zip
scripts/rehearse-public-source.sh /tmp/botrange-source-a.zip
```

The archive is unsigned. `MANIFEST.sha256` proves per-file integrity only and includes `SOURCE-EXPORT.json`; it does not authenticate a publisher. The verifier rejects missing, changed, duplicate, unsafe and unexpected-mode entries before extraction. The clean-room rehearsal then extracts only the verified archive into a fresh temporary directory, builds the CLI with read-only modules and runs representative tests from the exported source. Executable files are normalized to mode 0755 and other files to 0644. `SOURCE-EXPORT.json` records the current HEAD, whether tracked and untracked source was clean, and that no Git history is included. A dirty local rehearsal is labeled as a working-tree snapshot and must not be represented as the HEAD commit alone. Historical cleanup or a decision to expose existing history requires repository-owner, privacy and legal approval.

## Privacy and retained artifacts

- Run `python3 scripts/check-public-privacy.py` on every proposed source export.
- Review every ref intended for publication, including tags and release branches. The local export check does not inspect excluded history.
- Review Actions step summaries, annotations, caches and retained artifacts for private paths, target identifiers, tokens and raw evidence before changing repository visibility.
- Confirm artifact retention and deletion settings with an actual owner. Do not claim deletion of external copies.
- Keep internal audits, private product material, raw receipts and private-application evidence outside the allowlisted export. The local checkout may retain excluded original material for review.
- Regenerate Go module inventories through `scripts/generate-sbom.sh`; its sanitizer removes machine-local `Dir` and `GoMod` paths.

## Hosting safeguards to configure and verify manually

- Protect `main`; require pull requests, code-owner review, conversation resolution, linear history if chosen, and no force pushes or deletions.
- Require exact CI, DCO, workbench and nonpublishing snapshot checks after observing their real check names.
- Enable automated secret scanning, push protection and dependency security updates if the repository plan supports them.
- Restrict Actions token permissions to read by default and approve the minimal exceptions per workflow.
- Restrict releases and environments to named actual owners. Require reviewed tags and optional release provenance verification.
- Verify every setting in the hosting UI and with a read-only API query. Store a redacted settings receipt. These controls are not represented as enabled by this repository.

## Licensing and provenance

- Regenerate path-safe dependency inventories and inspect every `NOASSERTION` using authoritative source evidence. Do not guess.
- An actual rights owner must decide the legacy MIT placeholder, Apache-2.0 transition, dependency blockers, UI asset rights and trademark policy.
- Audit DCO trailers with `scripts/check-dco.sh <base>..<head>`. Missing trailers remain missing. Do not add, forge or certify trailers for another author.
- Verify unsigned local archives against checksums. Optional provenance verification requires an independently trusted identity. Release signing credentials and public signing remain outside this rehearsal.
- Rehearse rollback using retained local copies and recorded digests. Do not delete published artifacts or tags without owner approval.

## Human gates that local tests cannot clear

Use the [independent assurance review record](templates/independent-assurance-review.md) to capture bounded, digest-pinned conclusions without raw evidence. The blank template is not assurance.

- Actual primary and backup security ownership, intake access and response commitments
- Privacy, containment, credential-handling and scoring review by independent reviewers
- Consent and retention review for human evidence
- Verification on each claimed supported host
- Three external detector adapters and a separate independent conformance implementation
- Five consented unaided user trials
- Zero open P0 bugs based on an approved issue triage record
- Rights, license and trademark decisions by actual owners and counsel where needed
- Default-branch, protected-branch, release, provenance and Marketplace approvals

Track each gate as pending until a named authorized reviewer supplies evidence. Synthetic tests, first-party automation and this checklist cannot substitute for those decisions.
