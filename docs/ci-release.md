# CI and nonpublishing release preparation

BotRange CI is deliberately limited to read-only repository access. It does not receive deployment, package, release, identity-token or production credentials.

## Pull request and branch checks

`.github/workflows/ci.yml` runs Go vet and race-enabled tests, compiles every published JSON Schema through the Go schema suite, checks action failure handling and artifact staging, and tests the local reference application plus Go, Python and TypeScript adapter contracts. Dependency caches are disabled so untrusted pull request code cannot seed a privileged cache.

`.github/workflows/local-reference.yml` invokes the repository's composite action against only the purpose-built local reference fixture. The artifact upload is assembled by `scripts/stage-ci-artifacts.sh`. Its allowlist contains only the manifest, detached manifest signature, JSON and offline HTML reports, privacy-bounded event stream and redacted per-cell `shareable.json` findings. Worker inputs, keys, encrypted private evidence, HAR files, screenshots, local indexes and raw logs are excluded. The workflow also exercises the constructed known-regression path and fails if any scoped BotRange container or network remains.

The scheduled local-reference job is conformance evidence for the bundled fixture. It is not a production detector test, a third-party adapter result or a benchmark.

## Snapshot release engineering

`.goreleaser.yaml` builds CGO-disabled binaries and deterministic `tar.gz` archives for Darwin and Linux on amd64 and arm64. Every archive includes the license, notice, support policy and third-party inventory. GoReleaser creates checksums and one Syft SPDX SBOM per archive. The snapshot workflow validates all four platform records, archive contents and SBOM documents, then rebuilds and compares archive hashes.

The same nonpublishing workflow builds `linux/amd64` and `linux/arm64` one at a time to bound peak runner disk use. It prunes only its isolated Buildx builder between platforms. BuildKit attaches one SPDX SBOM and one SLSA v1 provenance statement to each platform manifest. `scripts/merge-image-snapshots.sh` validates both source layouts and merges their content-addressed blobs into one two-platform OCI index. `scripts/verify-image-snapshot.sh` then checks every OCI blob digest, both platform descriptors, subject binding and both attestation types. The workflow deletes the layout after verification and does not upload it as an artifact or push it to a registry. The pinned SBOM generator digest and max-level provenance contain no build arguments or secrets in the current Dockerfile.

The workflow also installs Cosign from the pinned official installer and exercises an explicitly offline signing rehearsal. It creates a temporary password-protected key, signs the exact GoReleaser checksum file and the verified OCI index digest, verifies both signatures, proves a modified checksum file is rejected, then deletes the key and signatures. The rehearsal disables signing-service, transparency-log and upload behavior. Its ephemeral public key is not a release identity, and its signatures are never uploaded.

The release pipe is disabled in the checked-in configuration and the workflow also passes `--snapshot --skip=publish`. Its token has `contents: read`, so it cannot create or upload a GitHub Release. The uploaded `dist/` directory is a short-lived workflow artifact, not a public release.

Container publication and identity-backed release signing remain disabled. The temporary image layout proves that unsigned SLSA provenance and SPDX attestations can be generated, and the ephemeral rehearsal proves only the offline Cosign command and tamper-detection path. Neither is a published or independently verified release chain. Enabling container publication and identity-backed signing requires explicit publication approval, resolved license uncertainty and a separately reviewed workflow with `id-token: write` and narrowly scoped release permissions. A successful snapshot must not be described as release readiness.

## Published release archives

Publishing a GitHub release starts two workflows. `.github/workflows/publish-npm.yml` publishes the npm package once the archives are attached. The package holds no binaries: it carries a small launcher and the SHA-256 of each archive, and on first run the launcher downloads the archive for that machine from the release, refuses it unless the checksum matches, and caches the binary per version (`~/Library/Caches/botrange` on macOS, `~/.cache/botrange` on Linux, or `BOTRANGE_CACHE_DIR`). Before publishing, the workflow installs the package and runs it against the real release archives. `.github/workflows/release-binaries.yml` checks out the released tag, builds the workbench the binary embeds, builds the same four archives the snapshot job rehearses, and attaches them to the release with `checksums.txt` and one SPDX SBOM per archive. Before attaching anything it confirms every archive's contents and checksum and that the Linux binary reports the released version. Only that job holds `contents: write`, and it holds no other credential. The archives are not signed; the checksums guard against a corrupted or swapped download, not against a compromised release.

Three install paths read those archives:

- `install.sh` at the repository root picks the archive for the machine, checks it against `checksums.txt` and installs the binary. It installs the newest stable release that ships archives, or the newest preview while no stable release does.
- The Homebrew formula in the `WebDecoy/homebrew-tap` repository. After a release, `scripts/homebrew-formula.sh <version>` prints the formula from the published checksums.
- A direct download from the release page.

The workflow can also be run by hand with a tag, to attach archives to a release that predates it or to replace a failed upload.

`.github/workflows/update-homebrew-tap.yml` writes `Formula/botrange.rb` in [WebDecoy/homebrew-tap](https://github.com/WebDecoy/homebrew-tap) for each stable release, from the published checksums, and commits it with a deploy key that can write to that repository only. Previews are left off the tap. It can also be run by hand with a tag.

`.github/workflows/install-check.yml` then installs the release the way a reader would. On Linux and macOS, x64 and ARM64, it runs `install.sh`, confirms the installed version, checks a page served on the runner with every visitor that machine can run, and runs the same version from npm. It holds read-only access. It can also be run by hand with a tag.

## Local validation

```sh
make ci
goreleaser check
goreleaser release --snapshot --clean --skip=publish
scripts/verify-release-snapshot.sh dist
make image-snapshot
make docs-check
actionlint
```

The full composite-action run requires Docker. All traffic generated by it is confined to the purpose-built local reference fixture. `make docs-check` builds the static site locally, creates its Pagefind index, runs the dependency audit, and verifies generated routes and local links. It does not deploy the site.

## Action preview packages

The [Action guide](github-action.md) covers the offline assessment and its inputs. The assessment workflow exercises both a passing case without upload and an expected failure with a downloadable synthetic report. The test job checks the actual outcome, code, counts and artifact URL.

Build the two ZIP files from a reviewed commit in a fresh output directory.

```sh
python3 scripts/package-action.py HEAD dist/action-preview
(cd dist/action-preview && shasum -a 256 -c SHA256SUMS)
```

The source ZIP includes the composite Action, its build inputs, documentation, licensing and revision. The quickstart ZIP also includes the example workflow and fixtures with a local copy of the Action. Extract it into a separate private repository for an access-independent demonstration. Both archives include source code. Keep them private during preview.

### Marketplace release checklist

- Use **BotRange by WebDecoy**, the purple shield in `action.yml` and the summary in the [Action guide](github-action.md). Suggested categories are Security and Testing.
- Draft release note: Review saved evidence in CI, set coverage and severity thresholds, and download a linked HTML report when the check fails. Existing comparison workflows retain their defaults.
- Verify both archives, run the quickstart in both modes, and confirm the hosted workflows pass at the selected revision. Update template pins and links to the reviewed release revision.
- Resolve the project's existing release approvals. Confirm the name is available, review [GitHub's Marketplace requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace) and obtain explicit approval for public source and release publication. No packaging script changes visibility, creates a tag, or publishes a listing.
