import assert from 'node:assert/strict'
import { test } from 'node:test'
import { observeAction } from './observe.mjs'

const defaults = {
  id: 'fixture', load: () => true, submit: () => ({ status: 200 }),
  verify: () => ({}), reset: () => {},
}

test('a page that never became ready skips submission and still resets', async () => {
  let resets = 0
  const result = await observeAction({
    ...defaults, load: () => false, submit: () => assert.fail(), reset: () => resets++,
  })
  assert.equal(resets, 1)
  assert.equal(result.business_outcome, 'not_attempted')
})

test('a failed verifier resets the fixture and a failed reset aborts the run', async () => {
  let resets = 0
  await assert.rejects(observeAction({
    ...defaults, verify: () => { throw Error('verification failed') }, reset: () => resets++,
  }), /verification failed/)
  assert.equal(resets, 1)
  await assert.rejects(observeAction({ ...defaults, reset: () => { throw Error('dirty') } }), /dirty/)
})

test('status and detector decisions alone cannot establish the outcome', async () => {
  for (const [status, decision, committed, expected] of [
    [200, 'allow', undefined, 'unknown'],
    [403, 'block', undefined, 'unknown'],
    [401, undefined, false, 'unknown'],
    [429, 'throttle', false, 'prevented'],
    [200, 'challenge', false, 'prevented'],
    [403, 'block', true, 'completed'],
    [303, 'monitor', true, 'completed'],
  ]) {
    const result = await observeAction({
      ...defaults, submit: () => ({ status }), verify: () => ({ committed, decision }),
    })
    assert.equal(result.business_outcome, expected)
    if (status === 403 && committed) assert.equal(result.detector_evidence, 'conflicting')
  }
})

test('response data and unrecognized decisions stay out of evidence', async () => {
  const result = await observeAction({
    ...defaults, submit: () => ({ status: 303, body: 'private' }),
    verify: () => ({ decision: 'private', redirect: 'private', committed: 'private' }),
  })
  assert.equal(result.redirect, 'unknown')
  assert.equal(result.business_outcome, 'unknown')
  assert.doesNotMatch(JSON.stringify(result), /private/)
})

test('the reference sign-in verifies account access and distinguishes a throttled action', async () => {
  process.env.NODE_ENV = 'test'
  const { default: app } = await import('../../reference-app/dist/index.mjs')
  const { measure } = await import('./reference.mjs')
  const loopback = { incoming: { socket: { remoteAddress: '127.0.0.1' } } }
  const evidence = await measure((path, init) => app.request('http://reference' + path, init, loopback))
  assert.deepEqual(evidence.observations.map(item => [
    item.workflow_id, item.status, item.redirect, item.business_outcome,
  ]), [
    ['sign-in', 303, 'same_origin', 'completed'],
    ['sign-in-at-limit', 429, undefined, 'prevented'],
    ['reserve-cart', 200, undefined, 'completed'],
  ])
  assert.match(evidence.observations[1].detector_reason, /throttle/)
  assert.doesNotMatch(JSON.stringify(evidence), /fixture-password|botrange_session|synthetic-auth/)
})
