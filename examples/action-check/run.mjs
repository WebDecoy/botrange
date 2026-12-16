import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { mkdir, mkdtemp, readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
process.env.NODE_ENV = 'test'
const { default: app } = await import('../../reference-app/dist/index.mjs')
const require = createRequire(new URL('../../reference-app/package.json', import.meta.url))
const { serve } = require('@hono/node-server')

const root = fileURLToPath(new URL('../../', import.meta.url))
process.chdir(root)
await mkdir('.botrange', { recursive: true })
const dir = await mkdtemp('.botrange/actions-')
const input = dir + '/observations.json'
async function run(args, env = process.env) {
  const child = spawn(process.env.BOTRANGE_BINARY || 'bin/botrange', args, { stdio: 'inherit', env })
  const [status] = await once(child, 'exit')
  if (status !== 0) throw Error('BotRange failed with status ' + status)
}

const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: 0 })
try {
  await once(server, 'listening')
  const origin = 'http://127.0.0.1:' + server.address().port
  await run([
    'check', origin + '/login', '--requests', '1', '--pause', '200ms', '--linked-pages', '0',
    '--no-browser', '--actions', './examples/action-check/runner.mjs',
    '--require-prevented', 'sign-in-at-limit', '--output', dir + '/check.html',
  ], { ...process.env, BOTRANGE_FIXTURE_ORIGIN: origin, BOTRANGE_FIXTURE_INPUT: input })
} finally {
  server.close()
}

await run(['internal', 'validate-artifact', '--schema', 'schemas/assessment-observations.v1.schema.json', '--document', input])
await run([
  'assess', '--ci', '--investigation', input,
  '--workflows', 'examples/action-check/workflows.yaml', '--output-dir', dir + '/report',
])

// A single unexpected outcome warrants a failed fixture test even when
// assess correctly withholds a confirmed finding pending reproduction.
const report = JSON.parse(await readFile(dir + '/report/assessment.json', 'utf8'))
for (const item of report.observations) {
  console.log(item.workflow_id, item.business_outcome, item.detector_reason)
  if (item.confirmation !== 'expected_behavior') process.exitCode = 1
}
