# Support and compatibility

**0.92.0 is the current packaged CLI.** A source build may print the same CLI version as the last package. Use its compatibility matrix to check the formats it understands. Record the source revision alongside the CLI version when comparing builds.

## Interface status

| Interface | Status | Output contract |
| --- | --- | --- |
| `version` | Released | One CLI version on stdout |
| `compatibility show` and `compatibility check` | Released, expanded matrix in 0.9.0 | [compatibility.v1](schemas/compatibility.v1.schema.json) and a supported-version confirmation |
| `coverage` | Released | [coverage-report.v1](schemas/coverage.v1.schema.json) from `coverage-policy.v1` and `coverage-observations.v1` |
| `visitors` and local replay | Released | The same coverage documents and [visitor-replay.v1](schemas/visitor-replay.v1.schema.json) for replay |
| Saved visit comparison | Released | One evaluation produces [visit-comparison.v1](schemas/visit-comparison.v1.schema.json). Two produce [visit-audit.v1](schemas/visit-audit.v1.schema.json). |
| `coverage --record` and `history` | Released in 0.9.0 | [coverage-snapshot.v1](schemas/coverage-snapshot.v1.schema.json) on disk and [coverage-history.v1](schemas/coverage-history.v1.schema.json) for the summary |
| `coverage --interruptions` | Released in 0.9.0 | [coverage-interruptions.v1](schemas/coverage-interruptions.v1.schema.json) |
| `coverage --report` | Released in 0.9.0 | [coverage-review.v1](schemas/coverage-review.v1.schema.json), HTML and text |
| `integrations` | Released in 0.91.0 | [owner-integrations.v1](schemas/owner-integrations.v1.schema.json) inventory, enforcement export, and report |

The released page check identifies its JSON as `botrange.check.v1`. Version 0.91.0 adds script-reported browser API interactions and corrects classification of HTTP 200 block pages and browser challenges. Version 0.91.1 stops counting another site's page as an answer from the site being checked. Version 0.92.0 explains missing browser API coverage in the terminal, Markdown and HTML reports and leaves the JSON unchanged. The check has a separate output format outside this offline matrix. The GitHub Action, advanced assessments and experimental workbench views remain in preview. Preview behavior may change before 1.0. The supported machine interface for reports is the versioned JSON document. Terminal wording, column positions and HTML layout can change.

## Check a build before upgrading

Use the binary from the checkout for these examples. They only read local metadata and files.

```sh
bin/botrange version
bin/botrange compatibility show
bin/botrange compatibility check --contract coverage-review --version coverage-review.v1 --mode write
bin/botrange compatibility check --contract coverage-snapshot --version coverage-snapshot.v1 --mode read
bin/botrange compatibility check --contract scoring --version 0.1.0-alpha.3 --mode read
```

Use the exact contract name and version. The default mode is `read`. For report formats, read support includes schema validation. Each command still accepts only its documented input types. Write support means the build can produce that format. A successful check confirms a version pair only. It does not inspect the contents of a file.

This negative example must return 1. The error names the supported version on this build.

```sh
bin/botrange compatibility check --contract coverage-review --version coverage-review.v2 --mode write
```

Older builds may report an unknown contract even for a format they already produce. Treat that as unconfirmed support. Inspect the build's own versioned documentation before relying on it. Never substitute a different schema label to make a check pass.

## Exit codes and incomplete evidence

| Exit | Meaning | How a consumer should respond |
| --- | --- | --- |
| 0 | The command completed and any requested gate passed. | Inspect the JSON for missing cases. Reporting without a gate can succeed with failed or untested cases. |
| 1 | Invalid input, unknown contract, unsupported version or mode, or an execution error. | Correct the input or use a compatible build. Do not interpret an error as a policy result. |
| 2 | A requested policy or regression gate failed. | Keep the report and inspect the reason. A failed gate can reflect insufficient evidence. |

These codes cover the interfaces above. Diagnostics go to stderr. The compatibility commands return 0 or 1. The strict coverage and local visitor checks return 2 for any failed, inconclusive or untested case. Strict local replay also requires matching order and responses. The page check uses 2 for an unmet explicit gate. Saved visit comparisons report differences in their output. The [history gate](docs/usage.md#track-coverage-history) returns 2 for a new regression, incomplete latest coverage or no comparable baseline. A persistent failure alone does not trip that gate.

### Example with missing evidence

The [six-case fixture](examples/coverage/review) contains two passes, one failure, one inconclusive result, one explicitly skipped browser and one untested visit. From the repository root the first command returns 0. The second prints the same JSON and returns 2.

```sh
bin/botrange coverage examples/coverage/review/policy.json examples/coverage/review/observations.json --json
bin/botrange coverage examples/coverage/review/policy.json examples/coverage/review/observations.json --json --strict
```

The original report groups both missing visits under `untested`. The review export separates the explicit skip using the recorded reason. Neither is a pass. A known service outcome can coexist with an inconclusive policy verdict when other required evidence is missing.

## Migration rules

1. Save a representative fixture, the producer's version and the consumer's expected schema. Check the old and new matrices by contract name. Contract order and total count can change.
2. Match the producer's writable version to a readable version in the consumer. Check the document's `schema` field and validate its contents separately. Stop on an unsupported version. Keep the old reader or regenerate from the original evidence with a compatible writer.
3. For the [review export](docs/usage.md#export-a-coverage-review), keep the original `coverage --json` invocation until the consumer handles `coverage-review.v1`. The old `results[]` entries appear under `cases[].result` in the review. Use `cases[].evidence` for the skipped distinction. The aggregate fields change from `total.pass` and `total.fail` to `counts.passed` and `counts.failed`.
4. Retain timestamped snapshot files for history. A summary cannot reconstruct them. Compare only matching suite, policy digest and evidence source. A change starts a new baseline.
5. Compare fixture results, denominators and exit codes before switching CI. Input hashes should match for identical files. Timestamps and build revisions can differ. Document any breaking change, its replacement and the affected versions.

## Version policy

CLI, schemas, protocols and [scoring](SCORING.md) have separate versions. The active scoring method is `0.1.0-alpha.3`. Pre-1.0 builds support the exact versions listed by their matrix. They perform no implicit upgrades, downgrades or scoring conversions. Compare scores only within a single scoring method and comparable inputs. Preserve missing observations and withheld rates when migrating stored reports.

The proposed 1.0 policy would keep a schema or adapter-protocol major version readable for at least 12 months after its successor ships. Writers would emit the current version. This window needs named-maintainer approval and an end-of-life announcement process. It is not in effect. Security response times and support periods for third-party adapters and scenarios also await maintainer review. See [SECURITY.md](SECURITY.md) for the current contact.

## Recorded host support

The recorded development environments are macOS arm64 with Go 1.27 and Docker 29 and an ephemeral Ubuntu 24.04 GitHub runner with rootless Podman 4.9.3. The source declares Go 1.27 as its minimum language toolchain. Linux container workers use the pinned Debian and Chromium packages resolved during the image build.

Docker 29 is the supported local development runtime. Rootless Podman 4.9.3 on Ubuntu 24.04 is a validated execution runtime for a preloaded BotRange image. The Podman conformance job exercises internal networks, host-owned bind mounts, read-only filesystems, dropped capabilities, configured CPU limits, enforced PID and memory limits, headed Chromium, QUIC capture, failure cleanup, and the complete local plan. Podman machine networking on macOS and SELinux-enabled Linux hosts remain unvalidated.

The source image build uses Docker Buildx and a checksum-qualified remote `ADD`. Podman 4.9's Buildah backend does not accept that Dockerfile instruction. The hosted Podman test therefore builds the exact image with Buildx, exports it as a local archive, removes the Docker image, and loads the archive into rootless Podman without a registry. A public image is not available in this development preview.
