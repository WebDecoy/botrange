# BotRange adapter SDKs

`proto/botrange/adapter/v1/adapter.proto` is the versioned gRPC contract shared by the Go, Python, and TypeScript SDKs. An adapter declares its evidence planes and applicability before evaluating observations. It must preserve `not_applicable`, `unavailable`, `adapter_error`, and observed outcomes rather than converting them to a detection miss or zero.

The shared `sdk/conformance/cases.json` exercises observed, unsupported, and missing-evidence semantics. Each language implementation runs the cases over an in-process or loopback gRPC server. Passing these implementations does not satisfy the PRD's independent conformance gate, which requires a separate party.
