# Supply-chain inventory checkpoint

These files are generated engineering inventories for the local `botrange:dev` image. They are not signed release attestations and they are not a completed legal review.

Validated generation command:

```sh
SYFT_BIN=/tmp/botrange-tools/syft scripts/generate-sbom.sh botrange:dev
```

The validated scanner source pin was Syft v1.57.2. The local binary was built with `go install`, so its self-reported build version was unavailable. The source version is recorded by the installation command and must be independently pinned in any release process.

The 2026-12-10 A07 source-matching checkpoint scanned image ID `sha256:9f95ec5b0fe72a1ac5b16b8026259184b2839a958295b271eb6f88df0537a9c0`, linux/arm64. The SPDX image inventory contains 525 package records and 13,613 relationships. It includes installed Debian packages, linked Go modules, Go 1.27.5 standard-library records, the pure-Go SQLite run-index dependency, Node.js, Chromium, `tls-client` v1.18.1, `fhttp` v0.7.3, and other detected runtime packages. Of those package records, 181 have a scanner-detected declared license and the remainder retain `NOASSERTION` or otherwise incomplete license data.

The tagged `tls-client` v1.18.1 source declares BSD-3-Clause. The downloaded `fhttp` v0.7.3 Go module snapshot does not contain a license file, and the generated scanner record is `NOASSERTION`. Confirming the distributable license for that exact `fhttp` version is an unresolved release blocker. It must not be converted into a human-review-only feature gate or treated as resolved by the `tls-client` license.

Files:

- `botrange-image.spdx.json`: Syft SPDX 2.3 inventory of the built OCI image.
- `core-go-modules.json`: complete `go list -m -json all` stream for the Go core module.
- `caddy-go-modules.json`: complete `go list -m -json all` stream for the isolated Caddy module.
- `quic-probe-go-modules.json`: complete `go list -m -json all` stream for the isolated local QUIC conformance probe.
- `workbench.cdx.json` inventories the Angular viewer runtime, build and test dependencies from the separate UI lockfile.
- `reference-app.cdx.json`: npm CycloneDX 1.6 runtime dependency inventory generated from the lockfile.
- `docs-site.cdx.json`: npm CycloneDX 1.5 host-resolved build dependency inventory generated after `npm ci` from the pinned documentation lockfile on macOS arm64. Platform-specific optional packages differ on Linux, so this is not a universal release SBOM.

The image was built locally, not pushed or published. A temporary two-platform OCI layout with unsigned SLSA v1 and SPDX attestations has separate local verification, but it is not a signed or published release chain. Counsel review, resolution of all `NOASSERTION` entries, base-image package terms review, identity-backed release signing, independent provenance verification, and release attachment remain outstanding gates.
