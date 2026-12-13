# Offline first success

This exercise uses frozen synthetic saved data. It sends no traffic, needs no account, model, credential, detector or container runtime, and leaves one workflow unknown on purpose.

## Run from an extracted workbench ZIP

Open a terminal in the extracted folder. With Python 3 installed, run:

```sh
BOTRANGE_BINARY="$PWD/botrange" ./scripts/offline-first-success.sh
```

Run the viewer command printed at the end and open its local link. In the run library, select a report to inspect its workflow outcomes. The source-build instructions below apply to a repository checkout.

## Choose a distribution

- Viewer-enabled: use an archive explicitly labeled `workbench`, or build it with `make ui` using Go 1.27 and Node 24.16+ in the 24.x line or Node 26+. This binary includes the local Angular assets.
- CLI-only: use the smaller CLI archive or run `make build`. Assessment, bundle creation, verification and comparison work without Node. `botrange ui` explains that viewer assets are absent.

Maintainers can reproduce an unsigned current-host viewer archive with `make workbench-package`. The archive includes the embedded Angular binary, the first-success guide, license, notice, per-file checksums and a provenance statement that clearly says unsigned and unpublished. `python3 scripts/verify-workbench-package.py botrange-workbench.zip` verifies the bounded archive and every packaged file before extraction. Integrity verification does not authenticate a publisher. Public distribution and release signing require separate approval.

Check source-build prerequisites with `scripts/check-prerequisites.sh --viewer` or `scripts/check-prerequisites.sh --cli-only`. For a host with an older Node on `PATH`, use the pinned cached runtime without replacing the system installation:

```console
npm exec --offline --yes --package=node@24.16.0 --call="make ui"
```

## Run the saved-data repair

```console
make build
scripts/offline-first-success.sh
```

The script first proves a repeatable synthetic order-policy failure and records CI result code 2. It then assesses a comparable saved repair against the exact SHA-256-pinned first result. `place-order` becomes resolved only because current evidence is conclusive and comparable. `view-catalog` remains untested. Both results become deterministic unsigned `.brbundle` files and are verified before the viewer command is printed.

Do not interpret `integrity=verified` as author authentication. The demo bundles are intentionally unsigned.

## Five unaided user trials

Real participants and consent are external prerequisites. Do not replace them with simulated results. Give each participant a clean local folder, the selected distribution, this page and no verbal help. Record only consented, non-sensitive aggregates.

| Measure | Start | Stop | Record |
| --- | --- | --- | --- |
| Setup success | Participant opens this page | Prerequisite check passes | success, failure class, elapsed minutes |
| First result | Prerequisites pass | Participant identifies the failing workflow | correct workflow, elapsed minutes, hints requested |
| Verification | Artifact exists | Participant distinguishes integrity from authentication | correct, incorrect, exact confusing label |
| Repair | Failure identified | Participant identifies `place-order` as resolved | correct, elapsed minutes |
| Uncertainty | Repair identified | Participant identifies `view-catalog` as untested | correct, incorrect |
| Accessibility | First interaction | Exercise complete | keyboard-only completion, blocker category, assistive technology if voluntarily disclosed |

Choose success criteria before recruitment. A suggested review threshold is at least four of five participants completing without a blocking setup error, with all five preserving the unknown. Report participant count, recruitment boundary, consent/retention handling, median and range. Never claim trials occurred until consented humans actually completed them.
