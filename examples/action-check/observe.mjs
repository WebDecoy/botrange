// Run inside the application's test suite. Keep responses, cookies and test data
// inside its callbacks. Only bounded facts cross into the assessment.
export async function observeAction({ id, load, submit, verify, reset }) {
  if (typeof id !== 'string' || !/^[a-z][a-z0-9_-]{0,100}$/.test(id)) throw new Error('Invalid workflow ID')
  const observation = {
    id: id + '-attempt', workflow_id: id, policy_id: id + '-policy',
    execution: 'skipped', observed: 'no_response',
    business_outcome: 'not_attempted',
    business_outcome_reason: 'The page did not reach its expected state. No action was attempted.',
    detector_evidence: 'unavailable', detector_reason: 'No action decision was recorded.',
    evidence_refs: [id + '-result'],
  }
  try {
    if (await load() !== true) return observation
    const response = await submit()
    const { committed, decision, redirect } = await verify(response)
    const { status } = response
    if (!Number.isInteger(status) || status < 100 || status > 599) throw new Error('Invalid response status')
    observation.status = status
    observation.execution = 'completed'
    observation.observed = status >= 500 ? 'server_error' : status === 429 ? 'throttled'
      : status >= 300 && status < 400 ? 'redirect' : 'response'
    if (observation.observed === 'redirect') {
      observation.redirect = ['same_origin', 'different_origin'].includes(redirect) ? redirect : 'unknown'
    }

    const known = ['allow', 'monitor', 'block', 'throttle', 'challenge'].includes(decision)
    const stopped = ['block', 'throttle', 'challenge'].includes(decision)
    if (known) {
      observation.detector_evidence = stopped && committed === true ? 'conflicting' : 'observed_action'
      observation.detector_reason = 'The application recorded the action decision "' + decision + '".'
    }
    // A refusal alone cannot establish that a write did not happen.
    if (committed === true) {
      observation.business_outcome = 'completed'
      observation.business_outcome_reason = 'The page loaded and the application confirmed the action took effect.'
    } else if (committed === false && stopped) {
      observation.business_outcome = 'prevented'
      observation.business_outcome_reason = 'The page loaded. The defense intervened and the application confirmed no effect.'
    } else {
      observation.business_outcome = 'unknown'
      observation.business_outcome_reason = 'The page loaded, but the evidence could establish neither completion nor prevention.'
    }
    return observation
  } finally {
    await reset()
  }
}

export function observations(target, items, requests) {
  return {
    schema: 'assessment-observations.v1',
    source: { id: 'action-check', role: 'investigation', integrity: 'unsigned_evidence', target },
    observations: items, tooling_failures: [],
    evidence: items.map(item => ({
      id: item.evidence_refs[0], kind: 'owner_supplied_result', integrity: 'unsigned_evidence',
    })),
    costs: { measurement_requests: requests, measurement_bytes: 0, model_calls: 0,
      model_input_tokens: 0, model_output_tokens: 0, model_latency_ms: 0 },
  }
}
