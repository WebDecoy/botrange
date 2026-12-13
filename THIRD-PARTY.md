# Third-party software

This inventory covers Go packages linked into the current binary and major packages installed in the worker image. It is an engineering inventory, not a completed legal audit.

| Component | Version | License observed in source | Use |
| --- | --- | --- | --- |
| github.com/chromedp/chromedp | v0.24.8 | MIT | Headed Chromium runner |
| github.com/chromedp/cdproto | v0.161.4 | MIT | Chrome DevTools protocol |
| github.com/apache/arrow-go/v18 | v18.9.0 | Apache-2.0 | Versioned Apache Parquet research trace export |
| github.com/bogdanfinn/tls-client | v1.18.1 | BSD-3-Clause in the pinned tag and downloaded module | Pinned R1 TLS and HTTP/2 target-connection profile with HTTP/3 disabled |
| github.com/bogdanfinn/fhttp | v0.7.3 | Unresolved: no license file was present in the downloaded module snapshot and the tagged upstream source was not independently accessible during this checkpoint | Ordered HTTP/1 and HTTP/2 requests used by the R1 transport dependency |
| github.com/corazawaf/coraza/v3 | v3.8.1 | Apache-2.0 | Embedded local WAF engine |
| github.com/corazawaf/coraza-coreruleset/crs/v4 | v4.31.0 | Apache-2.0 | Embedded OWASP Core Rule Set |
| github.com/corazawaf/coraza-coreruleset/coraza/v3 | v3.8.1 | Apache-2.0 | Recommended Coraza CRS configuration |
| github.com/jcchavezs/mergefs | v0.1.1 | Apache-2.0 | Embedded filesystem assembly for CRS |
| github.com/modelcontextprotocol/go-sdk | v1.9.1 | Mixed Apache-2.0 and legacy MIT during the upstream licensing transition | Local stdio MCP action server |
| google.golang.org/grpc | v1.85.0 | Apache-2.0 | Go adapter SDK and conformance client |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause | Generated adapter protocol messages |
| modernc.org/sqlite | v1.64.0 | BSD-3-Clause | Pure Go local SQLite run index |
| Caddy | v2.11.9 | Apache-2.0 | Local reference front proxy, built as a separate binary |
| Coraza-Caddy | v2.6.2 | Apache-2.0 | Caddy WAF integration for the local reference target |
| OWASP Core Rule Set in Coraza-Caddy | v4.25.0 | Apache-2.0 | Caddy reference-target ruleset |
| github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | Apache-2.0 | Published scenario schema validation |
| github.com/spf13/cobra | v1.10.1 | Apache-2.0 | CLI |
| github.com/spf13/pflag | v1.0.9 | BSD-3-Clause | CLI flags |
| golang.org/x/text | v0.43.0 | BSD-3-Clause | Transitive text support |
| gopkg.in/yaml.v3 | v3.0.1 | MIT and Apache-2.0 notices in source | Strict YAML decoding |
| FingerprintJS BotD | v2.0.0, tarball SHA-256 `0bd58c59ee27d9bd6e355a2803a76b81bcdb7683b031ac7b6200346ee4a84af7` | MIT | Browser bot classification with monitoring disabled |
| Node.js | v24.24.0 in the pinned runtime image | MIT plus bundled third-party notices | TypeScript reference application runtime |
| Hono | v5.0.0 | MIT | Reference application framework |
| @hono/node-server | v2.1.11 | MIT | Node.js server adapter for Hono |
| sql.js | v1.17.0 | MIT; its SQLite dependency is public domain | In-memory SQLite reference state |
| esbuild | v0.28.2 | MIT | Build-only TypeScript bundler |
| TypeScript | v7.0.2 | Apache-2.0 | Build-only type tooling |
| @grpc/grpc-js | v1.14.7 | Apache-2.0 | TypeScript adapter SDK transport |
| @grpc/proto-loader | v0.8.1 | Apache-2.0 | TypeScript adapter Protocol Buffers loader |
| tsx | v4.23.15 | MIT | TypeScript SDK test runner |
| Astro | v7.5.0 | MIT | Build-only static documentation framework |
| @astrojs/starlight | v0.43.2 | MIT | Build-only documentation theme and search integration |
| sharp | v0.35.6 | Apache-2.0 | Build-only documentation image processing |
| css-what | v8.1.0 | BSD-2-Clause | Security-fixed selector parser override in the documentation build graph |
| grpcio | v1.86.0 | Apache-2.0 | Python adapter SDK transport |
| protobuf for Python | v7.37.0 | BSD-3-Clause | Python generated adapter protocol messages |
| quic-go | v0.66.0 | MIT | Isolated local QUIC handshake conformance fixture |
| tcpdump | Debian bookworm package 4.99.3 at validation | BSD-3-Clause | Scoped local QUIC packet capture in the conformance command |
| golang:1.27-bookworm | digest `sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` | Multiple | Build-stage base image for the core and isolated Caddy module |
| node:24-bookworm-slim | digest `sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8` | Multiple | Runtime base image and isolated reference application build stage |
| Debian bookworm-slim | digest `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | Multiple | BotD retrieval stage |
| Chromium from Debian | resolved at build time | Multiple, including BSD and LGPL components | R2 browser runtime |
| Xvfb from Debian | resolved at build time | X11 family | Headed browser display |

The core `go.sum`, isolated `tools/caddy/go.sum`, `reference-app/package-lock.json`, and `docs-site/package-lock.json` record dependency checksums. Build and runtime base images are pinned by digest. BotD is downloaded from its package registry URL and checked against the recorded SHA-256 before extraction. `docs/sbom/` contains a generated SPDX image SBOM, path-sanitized Go module streams for the core, Caddy and QUIC probe, and CycloneDX dependency inventories for the reference application, workbench and static documentation build. The image inventory includes Debian packages and detected license expressions, including explicit `NOASSERTION` gaps. Run `python3 scripts/audit-provenance.py` to list unresolved packages without guessing their licenses. The missing `fhttp` license declaration is a real distribution blocker pending authoritative upstream clarification or replacement. Dependency-license counsel review, unresolved license assertions, third-party terms review, signed release SBOMs, and published release provenance remain outstanding.

## Optional local Angular workbench

The viewer uses Angular 22.3.3 and Material/CDK 22.3.3 (MIT), RxJS 7.8.2 (Apache-2.0), tslib 2.8.1 (0BSD), Lucide Angular 1.91.0 (ISC and the bundled Feather MIT notice), and IBM Plex Sans Variable via Fontsource 5.3.1 (SIL OFL 1.1). See `ui/package-lock.json` and `docs/sbom/workbench.cdx.json`. Preserve font and icon notices with any distributed build. The WebDecoy duck remains subject to the project's trademark policy.
