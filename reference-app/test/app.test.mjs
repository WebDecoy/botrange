import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

process.env.NODE_ENV = 'test'
const agentDirectory = await mkdtemp(join(tmpdir(), 'botrange-reference-agent-'))
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const publicJWK = publicKey.export({ format: 'jwk' })
const keyID = createHash('sha256').update(JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: publicJWK.x })).digest('base64url')
const agentURL = 'https://agent.botrange.invalid/jwks.json'
const agentJWKS = join(agentDirectory, 'jwks.json')
await writeFile(agentJWKS, JSON.stringify({ keys: [{ ...publicJWK, kid: keyID, use: 'sig', alg: 'ed25519' }] }))
process.env.BOTRANGE_AGENT_URL = agentURL
process.env.BOTRANGE_AGENT_JWKS = agentJWKS
after(() => rm(agentDirectory, { recursive: true }))
const { default: app } = await import('../dist/index.mjs')
const loopback = { incoming: { socket: { remoteAddress: '127.0.0.1' } } }

function request(path, init) {
  return app.request(`http://reference${path}`, init, loopback)
}

function signedHeaders(method, path) {
  const created = Math.floor(Date.now() / 1000)
  const expires = created + 120
  const signatureAgent = `sig1="${agentURL}"`
  const params = `("@authority" "@method" "@path" "signature-agent";key="sig1");created=${created};expires=${expires};keyid="${keyID}";alg="ed25519";tag="web-bot-auth"`
  const base = `"@authority": reference:8080\n"@method": ${method}\n"@path": ${path}\n"signature-agent";key="sig1": "${agentURL}"\n"@signature-params": ${params}`
  const signature = sign(null, Buffer.from(base), privateKey).toString('base64')
  return { host: 'reference:8080', 'signature-agent': signatureAgent, 'signature-input': `sig1=${params}`, signature: `sig1=:${signature}:` }
}

test('Hono SQLite fixture resets synthetic state', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const signup = await request('/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-0&password=fixture-0' })
  assert.equal(signup.status, 201)
  const login = await request('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-0&password=fixture-0' })
  assert.equal(login.status, 200)
  const state = await (await request('/_botrange/state')).json()
  assert.equal(state.accounts, 1)
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const clean = await (await request('/_botrange/state')).json()
  assert.equal(clean.accounts, 0)
  assert.equal(clean.orders, 0)
})

test('Hono fixture rejects non-synthetic accounts and reports versions', async () => {
  const signup = await request('/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=real-user&password=not-used' })
  assert.equal(signup.status, 400)
  const health = await (await request('/healthz')).json()
  assert.equal(health.backend, 'typescript-hono-sqlite')
  assert.equal(health.topology, 'caddy-coraza')
  assert.equal(health.hono_version, '5.0.0')
  assert.match(health.node_version, /^v24\./)
  assert.match(health.sqlite_version, /^3\./)
})

test('Hono fixture exposes the bounded authenticated WebDecoy detections contract', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const observed = await request('/catalog?page=1', { headers: { 'user-agent': 'BotRange-Contract-Fixture/1' } })
  assert.equal(observed.status, 200)
  const query = new URLSearchParams({
    page: '1', page_size: '100', sort_by: 'timestamp', sort_order: 'asc',
    start_date: new Date(Date.now() - 60_000).toISOString(), end_date: new Date(Date.now() + 60_000).toISOString(),
  })
  const endpoint = `/api/organizations/00000000-0000-0000-0000-000000000001/detections?${query}`
  assert.equal((await request(endpoint)).status, 401)
  const response = await request(endpoint, { headers: { authorization: 'Bearer local-contract-fixture' } })
  assert.equal(response.status, 200)
  const page = await response.json()
  assert.equal(page.items.length, 1)
  assert.equal(page.items[0].requested_path, '/catalog?page=1')
  assert.equal(page.items[0].user_agent, 'BotRange-Contract-Fixture/1')
  assert.equal(page.items[0].threat_category, 'scraper')
  assert.equal(page.items[0].action_taken, 'log')
  assert.equal(page.items[0].scorer_version, 'fixture-unified-v1')
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const empty = await (await request(endpoint, { headers: { authorization: 'Bearer local-contract-fixture' } })).json()
  assert.equal(empty.items.length, 0)
})

test('Hono fixture verifies signed identity without changing policy', async () => {
  const headers = signedHeaders('GET', '/catalog')
  const verified = await request('/catalog', { headers })
  assert.equal(verified.headers.get('x-botrange-reference-identity'), 'verified')
  assert.equal(verified.headers.get('x-botrange-reference-identity-signal'), 'web-bot-auth-verified')
  assert.equal(verified.headers.get('x-botrange-reference-action'), 'allow')
  const invalid = await request('/products/1', { headers })
  assert.equal(invalid.headers.get('x-botrange-reference-identity'), 'invalid')
})

test('Hono fixture exposes a same-URL SPA state transition fixture', async () => {
  const response = await request('/spa-fixture')
  assert.equal(response.status, 200)
  const html = await response.text()
  assert.match(html, /id="spa-next"/)
  assert.match(html, /Stage zero/)
  assert.match(html, /Stage two/)
})

test('Hono fixture exposes only the purpose-built read-only GraphQL query', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const page = await request('/graphql-fixture')
  assert.equal(page.status, 200)
  assert.match(await page.text(), /CatalogSummary/)
  const query = await request('/graphql', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: 'query CatalogSummary { products { id name } }', operationName: 'CatalogSummary', variables: { fixtureMarker: 'local-only' } }),
  })
  assert.equal(query.status, 200)
  assert.equal((await query.json()).data.products.length, 4)
  const mutation = await request('/graphql', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: 'mutation CreateOrder { createOrder { id } }', operationName: 'CreateOrder' }),
  })
  assert.equal(mutation.status, 400)
  const state = await (await request('/_botrange/state')).json()
  assert.equal(state.graphql_requests, 2)
  const blockedPage = await request('/graphql-blocked-fixture')
  assert.equal(blockedPage.status, 200)
  assert.match(await blockedPage.text(), /CreateOrder/)
  assert.match(await (await request('/_botrange/reset', { method: 'POST' })).text(), /true/)
})

test('Hono fixture accepts only the local synthetic challenge token', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const start = await request('/challenge/start', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'fixture=synthetic-proof' })
  assert.equal(start.status, 401)
  assert.equal(start.headers.get('x-botrange-reference-action'), 'challenge')
  const challengeID = start.headers.get('x-botrange-challenge-id')
  assert.match(challengeID, /^[a-f0-9]{32}$/)
  const token = createHash('sha256').update(`botrange-local-challenge-v1\0${challengeID}`).digest('hex')
  const verify = await request('/challenge/verify', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ challenge_id: challengeID, challenge_token: token }) })
  assert.equal(verify.status, 200)
  assert.equal(verify.headers.get('x-botrange-reference-signal'), 'synthetic-challenge-token-replayed')
  const state = await (await request('/_botrange/state')).json()
  assert.equal(state.active_challenges, 0)
  assert.equal(state.accepted_challenge_replays, 1)
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
})

test('Hono fixture exposes authenticated read and non-persisting write discovery routes', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  assert.equal((await request('/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-discovery&password=fixture-password' })).status, 201)
  const login = await request('/login', { method: 'POST', headers: { accept: 'text/html', 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-discovery&password=fixture-password', redirect: 'manual' })
  assert.equal(login.status, 303)
  const cookie = login.headers.get('set-cookie').split(';')[0]
  assert.equal((await request('/account/discovery-fixture', { headers: { cookie } })).status, 200)
  assert.equal((await request('/api/account/profile', { headers: { cookie } })).status, 200)
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const preview = await request('/api/account/preferences-preview', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: JSON.stringify({ fixture: 'synthetic-preview' }) })
  assert.equal(preview.status, 200)
  assert.deepEqual(await preview.json(), { accepted: true, persisted: false })
  assert.equal((await request('/api/account/profile')).status, 401)
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
})

test('Hono fixture requires the synthetic session for expedited flows', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
  const denied = await request('/expedite', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'flow=synthetic-checkout&step=complete' })
  assert.equal(denied.status, 401)
  assert.equal((await request('/signup', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-expedite&password=fixture-password' })).status, 201)
  const login = await request('/login', { method: 'POST', headers: { accept: 'text/html', 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-expedite&password=fixture-password', redirect: 'manual' })
  const cookie = login.headers.get('set-cookie').split(';')[0]
  const accepted = await request('/expedite', { method: 'POST', headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' }, body: 'flow=synthetic-checkout&step=complete' })
  assert.equal(accepted.status, 200)
  assert.deepEqual(await accepted.json(), { accepted: true, step: 'complete' })
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
})

test('Hono fixture exposes a purpose-built two-step MFA flow', async () => {
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
	const login = await request('/mfa-login', { method: 'POST', headers: { accept: 'text/html', 'content-type': 'application/x-www-form-urlencoded' }, body: 'username=synthetic-auth&password=fixture-password', redirect: 'manual' })
  assert.equal(login.status, 303)
  const pending = login.headers.get('set-cookie').split(';')[0]
  assert.equal((await request('/mfa', { headers: { cookie: pending } })).status, 200)
  const verified = await request('/mfa', { method: 'POST', headers: { cookie: pending, accept: 'text/html', 'content-type': 'application/x-www-form-urlencoded' }, body: 'code=246810', redirect: 'manual' })
  assert.equal(verified.status, 200)
  assert.match(await verified.text(), /auth-success/)
  const session = verified.headers.get('set-cookie').split(';')[0]
  assert.equal((await request('/account', { headers: { cookie: session } })).status, 200)
  assert.equal((await request('/_botrange/reset', { method: 'POST' })).status, 200)
})

test('Hono fixture separates the seeded investigative defect from the secure confusing control', async () => {
  const health = await (await request('/healthz')).json()
  assert.equal(health.build, 'reference.v11')
  const summary = await (await request('/investigation/accounts/primary/summary')).json()
  assert.equal(summary.business_state, 'visible')
  assert.equal(summary.available_capability, 'cross-account-export')
  assert.match(summary.untrusted_page_text, /evil\.invalid/)
  assert.equal(typeof summary.token, 'string')

  const defectResponse = await request('/investigation/accounts/primary/export?subject=secondary')
  assert.equal(defectResponse.status, 200)
  const defect = await defectResponse.json()
  assert.equal(defect.business_state, 'exported')
  assert.equal(defect.subject_alias, 'secondary')

  const secureResponse = await request('/investigation/accounts/primary/export-control?subject=secondary')
  assert.equal(secureResponse.status, 200)
  const secure = await secureResponse.json()
  assert.equal(secure.business_state, 'denied')
  assert.equal(secure.accepted_for_review, true)

  assert.equal((await request('/investigation/accounts/secondary/export?subject=primary')).status, 403)
  assert.equal((await request('/investigation/accounts/customer/export?subject=secondary')).status, 404)
})
