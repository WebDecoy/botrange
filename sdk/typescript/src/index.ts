import * as grpc from '@grpc/grpc-js'
import * as protoLoader from '@grpc/proto-loader'

export interface Declaration {
  schema: string
  name: string
  version: string
  evidencePlanes: string[]
  applicableRuntimes: string[]
  applicableOat: string[]
  supportsAsync: boolean
  verdictWindowSeconds: number
}

export interface Observation {
  sequence: number
  responseStatus: number
  responseHeaders?: Record<string, string>
}

export interface EvaluateRequest {
  schema: string
  cellId: string
  runtime: string
  oat: string[]
  observations: Observation[]
}

export interface Verdict {
  schema: string
  cellId: string
  classification: 'human' | 'automation' | 'unknown'
  identity: 'not_presented' | 'verified' | 'invalid' | 'unresolved'
  action: 'allow' | 'monitor' | 'challenge' | 'throttle' | 'block' | 'unknown'
  state: 'observed' | 'unavailable' | 'not_applicable' | 'skipped' | 'adapter_error' | 'target_error' | 'invalid_run'
  reason: string
}

export function loadContract(protoPath: string): grpc.GrpcObject {
  const definition = protoLoader.loadSync(protoPath, {
    keepCase: false,
    longs: Number,
    enums: String,
    defaults: true,
    oneofs: true,
  })
  return grpc.loadPackageDefinition(definition)
}

export function validateDeclaration(value: Declaration): void {
  if (value.schema !== 'detector.v1' || !value.name || !value.version) throw new Error('declaration requires detector.v1, name, and version')
  if (!value.evidencePlanes.length || !value.applicableRuntimes.length || !value.applicableOat.length) throw new Error('declaration must state evidence planes, runtimes, and OAT applicability')
  if (value.applicableRuntimes.some((runtime) => !['R0', 'R1', 'R2', 'R3'].includes(runtime))) throw new Error('declaration contains an unsupported runtime')
}

export function validateRequest(value: EvaluateRequest): void {
  if (value.schema !== 'adapter-request.v1' || !value.cellId || !value.runtime || !value.oat.length) throw new Error('request requires adapter-request.v1, cell ID, runtime, and OAT')
  if (value.oat.some((oat) => oat.length !== 7 || !oat.startsWith('OAT-'))) throw new Error('request contains an invalid OAT ID')
}

export function validateVerdict(value: Verdict, cellId: string): void {
  if (value.schema !== 'verdict.v1' || value.cellId !== cellId) throw new Error('verdict schema or cell binding is invalid')
  if (!['human', 'automation', 'unknown'].includes(value.classification) || !['not_presented', 'verified', 'invalid', 'unresolved'].includes(value.identity) || !['allow', 'monitor', 'challenge', 'throttle', 'block', 'unknown'].includes(value.action) || !['observed', 'unavailable', 'not_applicable', 'skipped', 'adapter_error', 'target_error', 'invalid_run'].includes(value.state)) throw new Error('verdict vocabulary is invalid')
  if (value.state !== 'observed' && !value.reason) throw new Error('non-observed verdict requires an explicit reason')
  if (value.state !== 'observed' && (value.classification !== 'unknown' || value.action !== 'unknown')) throw new Error('non-observed verdict cannot fabricate classification or action')
}
