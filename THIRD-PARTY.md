# Third-party software

This inventory covers Go packages linked into the current binary and major packages installed in the worker image. It is an engineering inventory, not a completed legal audit.

| Component | Version | License observed in source | Use |
| --- | --- | --- | --- |
| github.com/chromedp/chromedp | v0.24.8 | MIT | Headed Chromium runner |
| github.com/chromedp/cdproto | v0.161.4 | MIT | Chrome DevTools protocol |
| github.com/corazawaf/coraza/v3 | v3.8.1 | Apache-2.0 | Embedded local WAF engine |
| github.com/corazawaf/coraza-coreruleset/crs/v4 | v4.31.0 | Apache-2.0 | Embedded OWASP Core Rule Set |
| github.com/corazawaf/coraza-coreruleset/coraza/v3 | v3.8.1 | Apache-2.0 | Recommended Coraza CRS configuration |
| github.com/jcchavezs/mergefs | v0.1.1 | Apache-2.0 | Embedded filesystem assembly for CRS |
| Caddy | v2.11.9 | Apache-2.0 | Local reference front proxy, built as a separate binary |
| Coraza-Caddy | v2.6.2 | Apache-2.0 | Caddy WAF integration for the local reference target |
| OWASP Core Rule Set in Coraza-Caddy | v4.25.0 | Apache-2.0 | Caddy reference-target ruleset |
| github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | Apache-2.0 | Published scenario schema validation |
| github.com/spf13/cobra | v1.10.1 | Apache-2.0 | CLI |
| github.com/spf13/pflag | v1.0.9 | BSD-3-Clause | CLI flags |
| golang.org/x/text | v0.41.0 | BSD-3-Clause | Transitive text support |
| gopkg.in/yaml.v3 | v3.0.1 | MIT and Apache-2.0 notices in source | Strict YAML decoding |
| FingerprintJS BotD | v2.0.0, tarball SHA-256 `0bd58c59ee27d9bd6e355a2803a76b81bcdb7683b031ac7b6200346ee4a84af7` | MIT | Browser bot classification with monitoring disabled |
| golang:1.27-bookworm | digest `sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` | Multiple | Build-stage base image for the core and isolated Caddy module |
| Debian bookworm-slim | digest `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | Multiple | Runtime base image |
| Chromium from Debian | resolved at build time | Multiple, including BSD and LGPL components | R2 browser runtime |
| Xvfb from Debian | resolved at build time | X11 family | Headed browser display |

The core `go.sum` and the isolated `tools/caddy/go.sum` record module checksums. The Go builder and Debian runtime base images are pinned by digest. BotD is downloaded from its package registry URL and checked against the recorded SHA-256 before extraction. The build does not yet emit an SBOM. This table is not a complete transitive or Debian package inventory. Dependency-license counsel review, Debian package license extraction, SBOM generation, third-party terms review, and release provenance remain P0 release work.
