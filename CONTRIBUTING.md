# Contributing to BotRange

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Interface and report changes should follow [ACCESSIBILITY.md](ACCESSIBILITY.md).

BotRange is an Apache-2.0 project in development preview. Contributions must preserve its target-ownership, containment, measurement, privacy, and unavailable-evidence semantics.

## Developer Certificate of Origin

Every commit must include a `Signed-off-by` trailer certifying the Developer Certificate of Origin 1.1. Use `git commit -s`. A sign-off records contribution provenance; it is not a substitute for review.

## Local development

Prerequisites and the runnable reference workflow are in `README.md`. Before proposing a change, run:

```sh
gofmt -w ./cmd ./internal
go vet ./...
go test -race ./...
```

Traffic tests must use purpose-built local fixtures unless a separately documented, current ownership proof and authorization cover the exact staging target. Never contribute credential lists, real payment data, production target details, private evidence, or secrets.

## Compatibility and review

- The PRD controls conflicts with the older SPEC.
- Scenario and output contracts are versioned in `schemas/`.
- Scoring changes require a scoring-version change, tests, and statistical review.
- Unsupported evidence stays `unavailable` or `not_applicable`; it must not be inferred or converted to a pass, miss, or zero.
- Safety ceilings cannot be weakened by configuration, flags, scenarios, adapters, or models.
- New bundled or fetched dependencies require version, digest where applicable, license, and use documentation in `THIRD-PARTY.md`.
- User-authored prose must avoid claims of counsel, design-partner, statistical, accessibility, or independent-review approval unless that review actually occurred and is documented.

Public contribution and merge processes, maintainer authority, security response commitments, and trademark terms remain launch gates in `docs/release-readiness.md`.

## Documentation

Run `make docs-check` to build the Astro Starlight site into `docs-site/dist`, generate the Pagefind search index, audit production dependencies, and check routes and local links. This target builds the site locally. Deployment to `botrange.dev` is currently unconfigured.

## Publishing the CLI to npm

Use a GitHub Release with a new semantic version tag, such as `v0.2.0-beta.1`. Publishing the release starts `publish-npm.yml`. Prereleases and tags with a prerelease suffix update `botrange@next`. Stable releases update `botrange@latest`. The release tag supplies the package version. Each version can be published once.

Run **Publish BotRange to npm** manually in Actions for a dry run. The workflow builds the workbench and four native executables, installs the packed archive and runs the offline demo. The release job uses npm trusted publishing with GitHub OIDC and records provenance. A tag push alone leaves the registry untouched.
