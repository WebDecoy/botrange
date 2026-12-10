# BotRange adapter SDKs

`proto/botrange/adapter/v1/adapter.proto` is the versioned gRPC contract shared by the Go, Python, and TypeScript SDKs. An adapter declares its evidence planes and applicability before evaluating observations. It must preserve `not_applicable`, `unavailable`, `adapter_error`, and observed outcomes rather than converting them to a detection miss or zero.

The shared `sdk/conformance/cases.json` exercises observed, unsupported, and missing-evidence semantics. Each language implementation runs the cases over an in-process or loopback gRPC server. Passing these implementations does not satisfy the PRD's independent conformance gate, which requires a separate party.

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
