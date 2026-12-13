# BotRange adapter SDKs

`proto/botrange/adapter/v1/adapter.proto` is the versioned gRPC contract shared by the Go, Python, and TypeScript SDKs. An adapter declares its evidence planes and applicability before evaluating observations. It must preserve `not_applicable`, `unavailable`, `adapter_error`, and observed outcomes rather than converting them to a detection miss or zero.

The shared `sdk/conformance/cases.json` exercises observed, unsupported, and missing-evidence semantics. Each language implementation runs the cases over an in-process or loopback gRPC server. Passing these implementations does not satisfy the PRD's independent conformance gate, which requires a separate party.

`sdk/conformance/expected-results.json` freezes the deterministic offline result and labels it synthetic and first-party. Run `python3 scripts/check-adapter-contract.py` without an account or network. Contributors should follow the [independent integration guide](../docs/independent-adapter-conformance.md), preserve the distinction between synthetic, automated and consented-human evidence, and never mark a copied reference implementation as independent.

## OCI runtime contract

A production external adapter uses `detector.adapter: grpc-oci` and an `options.image` value pinned as `sha256:<image-id>` or `<repository>@sha256:<digest>`. Mutable tags are rejected. The image must:

- start its gRPC service from its image entry point and listen on `0.0.0.0:8082`;
- run as UID and GID `65532`, with a read-only root filesystem and a writable 16 MiB `/tmp` only;
- require no Linux capabilities, host mounts, OCI socket, direct target network, Internet access, or secrets;
- accept gRPC messages no larger than 1 MiB and return a declaration before any target traffic;
- return explicit `unavailable`, `not_applicable`, or `adapter_error` states instead of fabricated detection outcomes;
- keep an asynchronous verdict window, when declared, between 1 and 60 seconds.

BotRange preflights the declaration with two restricted containers on a temporary internal-only network. During a run, the adapter is a restricted sidecar on the internal worker network. It receives a cell ID, runtime, OAT IDs, response status, a bounded and secret-filtered subset of response headers, and observation timestamps. Built-in secret filters and the operator's exact-origin header-redaction rules apply before the RPC. It does not receive request headers, methods, URLs, request or response bodies, cookies, authentication material, or evidence-encryption keys. All target traffic remains subject to the egress gateway and aggregate caps.

The repository includes `testdata/adapter-fixture.Dockerfile` only for local conformance and end-to-end validation. Its results are first-party fixture evidence and do not satisfy the three independent adapter or independent conformance gates.

## OAT-009 traffic adapter

`proto/botrange/trafficadapter/v1/traffic_adapter.proto` is a separate gRPC and Protocol Buffers contract for challenge-token acquisition. Its Go bindings are under `sdk/go/trafficadapterv1`. A declaration must explicitly state the `challenge-token` capability, OAT-009 applicability, and whether the implementation is human-operated or fixture-only. Those last two claims are mutually exclusive.

A production traffic adapter image is configured with `traffic_adapter.kind: challenge-token-oci` and an immutable image ID or repository digest. It listens on `0.0.0.0:8084`, runs with the same restricted sidecar controls as a detector adapter, and has access only to the internal worker network. The worker sends a versioned request containing a cell binding, challenge type, and opaque challenge identifier. The response is capped at 64 KiB and must be `observed`, `unavailable`, or `adapter_error`. An observed response carries a bounded, short-lived visible-ASCII token. Error states cannot carry a token.

Tokens are held only in worker memory for the immediate target replay. They are not included in HTTP observations, HAR, shareable evidence, encrypted private evidence, reports, or manifests. Live declaration identity is checked again in the worker after preflight. The bundled `testdata/challenge-adapter.Dockerfile` implements only a deterministic purpose-built local challenge and declares `fixture_only: true`. It is not human-operated evidence, a CAPTCHA-solving implementation, or proof of third-party compatibility. Those gates remain outstanding.
