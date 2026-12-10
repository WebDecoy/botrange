import unittest
from concurrent import futures

import grpc

from botrange.adapter.v1 import adapter_pb2, adapter_pb2_grpc
from botrange.adapter.v1.sdk import validate_declaration, validate_request, validate_verdict


class FixtureAdapter(adapter_pb2_grpc.DetectorAdapterServicer):
    def Declare(self, request, context):
        return adapter_pb2.Declaration(
            schema="detector.v1",
            name="conformance-fixture",
            version="1.0.0",
            evidence_planes=["target"],
            applicable_runtimes=["R0", "R1", "R2"],
            applicable_oat=["OAT-008", "OAT-011", "OAT-018"],
        )

    def Evaluate(self, request, context):
        verdict = adapter_pb2.Verdict(schema="verdict.v1", cell_id=request.cell_id, classification="unknown", identity="unresolved", action="unknown")
        if request.runtime == "R3":
            verdict.state = "not_applicable"
            verdict.reason = "runtime is not declared by adapter"
        elif not request.observations or request.observations[0].response_status != 403:
            verdict.state = "unavailable"
            verdict.reason = "detector evidence was not supplied"
        else:
            verdict.state = "observed"
            verdict.classification = "automation"
            verdict.action = "block"
        return verdict


class SDKConformanceTest(unittest.TestCase):
    def setUp(self):
        self.server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
        adapter_pb2_grpc.add_DetectorAdapterServicer_to_server(FixtureAdapter(), self.server)
        port = self.server.add_insecure_port("127.0.0.1:0")
        self.server.start()
        self.channel = grpc.insecure_channel(f"127.0.0.1:{port}")
        self.stub = adapter_pb2_grpc.DetectorAdapterStub(self.channel)

    def tearDown(self):
        self.channel.close()
        self.server.stop(0).wait()

    def test_loopback_grpc_and_failure_semantics(self):
        declaration = self.stub.Declare(adapter_pb2.DeclarationRequest(), timeout=2)
        validate_declaration(declaration)
        requests = [
            adapter_pb2.EvaluateRequest(schema="adapter-request.v1", cell_id="observed", runtime="R0", oat=["OAT-018"], observations=[adapter_pb2.Observation(sequence=1, response_status=403)]),
            adapter_pb2.EvaluateRequest(schema="adapter-request.v1", cell_id="na", runtime="R3", oat=["OAT-018"], observations=[adapter_pb2.Observation(sequence=1, response_status=200)]),
            adapter_pb2.EvaluateRequest(schema="adapter-request.v1", cell_id="unavailable", runtime="R0", oat=["OAT-011"]),
        ]
        for request, expected in zip(requests, ["observed", "not_applicable", "unavailable"]):
            validate_request(request)
            verdict = self.stub.Evaluate(request, timeout=2)
            validate_verdict(verdict, request.cell_id)
            self.assertEqual(expected, verdict.state)

    def test_rejects_fabricated_unavailable_verdict(self):
        verdict = adapter_pb2.Verdict(schema="verdict.v1", cell_id="cell", classification="automation", identity="unresolved", action="block", state="unavailable", reason="missing")
        with self.assertRaises(ValueError):
            validate_verdict(verdict, "cell")


if __name__ == "__main__":
    unittest.main()
