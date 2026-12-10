import assert from 'node:assert/strict'
import { test } from 'node:test'

process.env.NODE_ENV = 'test'
const { default: app } = await import('../dist/index.mjs')
const loopback = { incoming: { socket: { remoteAddress: '127.0.0.1' } } }

function request(path, init) {
  return app.request(`http://reference${path}`, init, loopback)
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
