"""Local-only reference adapter for cross-language SDK conformance."""

import argparse
from concurrent import futures

import grpc

from botrange.adapter.v1 import adapter_pb2, adapter_pb2_grpc


class FixtureAdapter(adapter_pb2_grpc.DetectorAdapterServicer):
    def Declare(self, request, context):
        return adapter_pb2.Declaration(schema="detector.v1", name="python-conformance-fixture", version="1.0.0", evidence_planes=["target"], applicable_runtimes=["R0", "R1", "R2"], applicable_oat=["OAT-008", "OAT-011", "OAT-018"])

    def Evaluate(self, request, context):
        verdict = adapter_pb2.Verdict(schema="verdict.v1", cell_id=request.cell_id, classification="unknown", identity="unresolved", action="unknown")
        if request.runtime == "R3":
            verdict.state, verdict.reason = "not_applicable", "runtime is not declared by adapter"
        elif not request.observations or request.observations[0].response_status != 403:
            verdict.state, verdict.reason = "unavailable", "detector evidence was not supplied"
        else:
            verdict.state, verdict.classification, verdict.action = "observed", "automation", "block"
        return verdict


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=50071)
    args = parser.parse_args()
    if args.port < 1024 or args.port > 65535:
        raise SystemExit("port must be 1024..65535")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    adapter_pb2_grpc.add_DetectorAdapterServicer_to_server(FixtureAdapter(), server)
    if server.add_insecure_port(f"127.0.0.1:{args.port}") != args.port:
        raise SystemExit("failed to bind requested loopback port")
    server.start()
    print(f"ready=127.0.0.1:{args.port}", flush=True)
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(0).wait()


if __name__ == "__main__":
    main()
