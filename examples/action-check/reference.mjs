import assert from 'node:assert/strict'
import { observeAction, observations } from './observe.mjs'

export async function measure(dispatch) {
  let requests = 0
  function request(path, init = {}) {
    requests++
    return dispatch(path, {
      ...init, headers: { 'user-agent': 'BotRange fixture', ...init.headers },
    })
  }
  async function reset() {
    const response = await request('/_botrange/reset', { method: 'POST' })
    assert.equal((await response.json()).reset, true)
  }
  function decision(response) {
    return response.headers.get('X-BotRange-Reference-Action')
  }

  function signIn(id, priorLoads) {
    return observeAction({
      id, reset,
      async load() {
        // Exercise both sides of the reference fixture's seven-request limit.
        for (let i = 0; i < priorLoads; i++) {
          assert.equal((await request('/')).status, 200)
        }
        const page = await request('/login')
        return page.ok && (await page.text()).includes('id="login-submit"')
      },
      submit: () => request('/login', {
        method: 'POST', headers: { accept: 'text/html' },
        body: new URLSearchParams({ username: 'synthetic-auth', password: 'fixture-password' }),
      }),
      async verify(response) {
        // In this fixture only the session cookie grants access to /account.
        const session = response.headers.get('set-cookie')?.split(';')[0]
        if (!session) return { committed: false, decision: decision(response) }
        const account = await request('/account', { headers: { cookie: session } })
        const confirmed = account.ok && (await account.text()).includes('id="auth-success"')
        return {
          committed: confirmed || undefined, decision: decision(response),
          redirect: response.headers.get('location') === '/account' ? 'same_origin' : 'unknown',
        }
      },
    })
  }

  const items = [
    await signIn('sign-in', 0),
    await signIn('sign-in-at-limit', 5),
    await observeAction({
      id: 'reserve-cart', reset,
      async load() {
        const page = await request('/')
        return page.ok && (await page.text()).includes('href="/catalog"')
      },
      submit: () => request('/cart/reserve', {
        method: 'POST', body: new URLSearchParams({ sku: 'fixture-1' }),
      }),
      async verify(response) {
        const receipt = response.ok ? await response.json() : null
        // The fixture issues a receipt but has no persistent cart ledger.
        const confirmed = receipt?.reserved === true && receipt.sku === 'fixture-1'
        return { committed: confirmed || undefined, decision: decision(response) }
      },
    }),
  ]
  const target = { revision: 'reference.v11', environment: 'local-fixture', session_state: 'fresh' }
  return observations(target, items, requests)
}
