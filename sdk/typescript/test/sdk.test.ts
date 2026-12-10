import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import test from 'node:test'
import * as grpc from '@grpc/grpc-js'

import { type Declaration, type EvaluateRequest, loadContract, validateDeclaration, validateRequest, validateVerdict, type Verdict } from '../src/index.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const protoPath = path.resolve(here, '../../../proto/botrange/adapter/v1/adapter.proto')
const loaded = loadContract(protoPath) as any
const Adapter = loaded.botrange.adapter.v1.DetectorAdapter

function evaluate(request: EvaluateRequest): Verdict {
  const verdict: Verdict = { schema: 'verdict.v1', cellId: request.cellId, classification: 'unknown', identity: 'unresolved', action: 'unknown', state: 'unavailable', reason: 'detector evidence was not supplied' }
  if (request.runtime === 'R3') {
    verdict.state = 'not_applicable'
    verdict.reason = 'runtime is not declared by adapter'
  } else if (request.observations[0]?.responseStatus === 403) {
    verdict.state = 'observed'
    verdict.classification = 'automation'
    verdict.action = 'block'
    verdict.reason = ''
  }
  return verdict
}

async function withServer(run: (client: any) => Promise<void>): Promise<void> {
  const server = new grpc.Server()
  server.addService(Adapter.service, {
    declare: (_call: grpc.ServerUnaryCall<unknown, Declaration>, callback: grpc.sendUnaryData<Declaration>) => callback(null, { schema: 'detector.v1', name: 'conformance-fixture', version: '1.0.0', evidencePlanes: ['target'], applicableRuntimes: ['R0', 'R1', 'R2'], applicableOat: ['OAT-008', 'OAT-011', 'OAT-018'], supportsAsync: false, verdictWindowSeconds: 0 }),
    evaluate: (call: grpc.ServerUnaryCall<EvaluateRequest, Verdict>, callback: grpc.sendUnaryData<Verdict>) => callback(null, evaluate(call.request)),
  })
  const port = await new Promise<number>((resolve, reject) => server.bindAsync('127.0.0.1:0', grpc.ServerCredentials.createInsecure(), (error, value) => error ? reject(error) : resolve(value)))
  const client = new Adapter(`127.0.0.1:${port}`, grpc.credentials.createInsecure())
  try {
    await run(client)
  } finally {
    client.close()
    await new Promise<void>((resolve) => server.tryShutdown(() => resolve()))
  }
}

function unary<T>(invoke: (callback: (error: grpc.ServiceError | null, value: T) => void) => void): Promise<T> {
  return new Promise((resolve, reject) => invoke((error, value) => error ? reject(error) : resolve(value)))
}

test('loopback gRPC preserves observed, not-applicable, and unavailable states', async () => {
  await withServer(async (client) => {
    const declaration = await unary<Declaration>((callback) => client.declare({}, callback))
    validateDeclaration(declaration)
    const requests: EvaluateRequest[] = [
      { schema: 'adapter-request.v1', cellId: 'observed', runtime: 'R0', oat: ['OAT-018'], observations: [{ sequence: 1, responseStatus: 403 }] },
      { schema: 'adapter-request.v1', cellId: 'na', runtime: 'R3', oat: ['OAT-018'], observations: [{ sequence: 1, responseStatus: 200 }] },
      { schema: 'adapter-request.v1', cellId: 'unavailable', runtime: 'R0', oat: ['OAT-011'], observations: [] },
    ]
    for (const [index, request] of requests.entries()) {
      validateRequest(request)
      const verdict = await unary<Verdict>((callback) => client.evaluate(request, callback))
      validateVerdict(verdict, request.cellId)
      assert.equal(verdict.state, ['observed', 'not_applicable', 'unavailable'][index])
    }
  })
})

test('unavailable verdict cannot fabricate a detection outcome', () => {
  assert.throws(() => validateVerdict({ schema: 'verdict.v1', cellId: 'cell', classification: 'automation', identity: 'unresolved', action: 'block', state: 'unavailable', reason: 'missing' }, 'cell'))
})
