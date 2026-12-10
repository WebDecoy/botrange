# Supply-chain inventory checkpoint

These files are generated engineering inventories for the local `botrange:dev` image. They are not signed release attestations and they are not a completed legal review.

Validated generation command:

```sh
SYFT_BIN=/tmp/botrange-tools/syft scripts/generate-sbom.sh botrange:dev
```

The validated scanner source pin was Syft v1.57.2. The local binary was built with `go install`, so its self-reported build version was unavailable. The source version is recorded by the installation command and must be independently pinned in any release process.

The 2026-12-10 checkpoint scanned image ID `sha256:ef288702f5cba5d711984a467917078a4897bd66f934422a10017c3f132b900c`, linux/arm64. The SPDX image inventory contains 478 package records and 13,445 relationships. It includes installed Debian packages, linked Go modules, Node.js, Chromium, and other detected runtime packages. Of those package records, 180 have a scanner-detected declared license and the remainder retain `NOASSERTION` or otherwise incomplete license data.

Files:

- `botrange-image.spdx.json`: Syft SPDX 2.3 inventory of the built OCI image.
- `core-go-modules.json`: complete `go list -m -json all` stream for the Go core module.
- `caddy-go-modules.json`: complete `go list -m -json all` stream for the isolated Caddy module.
- `reference-app.cdx.json`: npm CycloneDX 1.6 runtime dependency inventory generated from the lockfile.

The image was built locally, not pushed or published. Counsel review, resolution of all `NOASSERTION` entries, base-image package terms review, cryptographic signing, SLSA provenance, multi-architecture comparison, and release attachment remain outstanding gates.
