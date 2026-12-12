# Browser investigations with FCaptcha responses

`botrange investigate` can execute profile-authored browser workflows through the existing isolated R2 worker. A model chooses a pinned action, receives a bounded normalized response, and can propose another pinned action. The trusted executor runs the workflow and reproduces deviations before confirming a finding.

This is a browser action catalog, not an unrestricted visual browsing agent. Models cannot invent JavaScript, selectors, destinations, form values, or additional network authority. R0 HTTP investigations remain the default for routes without `browser`.

## Profile contract

A browser route describes the expected POST response path. Its `browser.page_path` describes the page to navigate to on the **same origin**. Preparation consists of up to seven synthetic fills followed by exactly one click. The response must come from the pinned POST URL after preparation, not from an earlier page-load request.

```yaml
- id: checkbox-verification
  method: POST
  path: /api/verify
  effect: mutation
  purpose: Check whether automated checkbox verification issues a token.
  source: Owner-reviewed demo workflow.
  bounded_impact: Token issuance only; no protected application action is attempted.
  severity: informational
  remediation: Review detector evidence and server-side token verification.
  retest_guidance: Repeat with a fresh browser and the same pinned target revision.
  accounts: []
  variants:
    - id: default
  browser:
    page_path: /demo/
    response_adapter: fcaptcha-v1
    steps:
      - action: click
        selector: '#checkbox-captcha [role="checkbox"]'
  expected_behavior:
    outcome: denied
    statuses: [200]
    json_field: success
    equals: 'false'
    confusing_success: true
```

Selectors are owner-authored and must match the deployed page. This excerpt is not a complete profile. The enclosing profile must declare `lifecycle.mode: managed`, `reset_after_each: true`, and sufficient traffic/mutation budgets. Configuration must supply working reset and state-assertion hooks and standard posture. POST verification is never relabeled as read-only. External targets still require the ordinary short-lived ownership proof and an explicitly pinned revision.

Existing `investigate` model flags apply, including Codex Daybreak Medium:

```sh
bin/botrange investigate --config .botrange/config.yaml \
  --profile browser-profile.yaml --target-revision YOUR_PINNED_REVISION \
  --model-mode interactive_host --model-provider codex \
  --model gpt-daybreak-blue-latest --model-reasoning-effort medium \
  --confirm-escalate standard
```

## Evidence and accounting

The browser captures the matching network response over CDP. `fcaptcha-v1` retains only a schema marker, `success`, `token_issued`, and optional bot `score`. It rejects missing decisions, contradictory success/token states, duplicate top-level fields, invalid scores, oversized bodies, and ambiguous responses. Experimental or observe-only fields do not become enforcement decisions.

HTTP 200 alone is not an allow. Native reports and investigation findings use the explicit token decision. A refused response is `block`; an issued token is `allow`. Human-versus-automation classification and a decision threshold remain unknown rather than being inferred from score. Token issuance is not proof that a protected backend accepted the token or that an application was compromised.

The response body is capped at 64 KiB before normalization. Token values and arbitrary response text are not written to evidence. Screenshots are omitted for these workflows because the page can display bearer tokens. Generic browser response-body capture remains disabled.

All browser requests share the worker's request pacer. The existing gateway enforces origin, methods, budgets and health constraints. Final gateway counters replace incomplete worker totals, including navigation, assets, challenges and lifecycle hooks. Their separate `gateway-usage` evidence is hashed and included in the signed manifest. In-flight or missing final accounting fails the run.

Each action uses a fresh isolated browser. Worker transport still terminates at the egress boundary; these results do not claim to measure the browser's own TLS fingerprint.

## Validation and limitations

A local synthetic contract fixture contains a blocked flow and a deliberately permissive flow. Both the deterministic controller and Daybreak Blue Medium completed a blocked control, selected the permissive flow, and reproduced token issuance. Each completed run used three signed manifests, 27 gateway-counted requests and 9 mutations. The fixture is not FCaptcha and does not measure its detection accuracy or prove model uplift.

Run the deterministic container integration:

```sh
docker build -t botrange:browser-investigation .
BOTRANGE_OCI_INTEGRATION=1 BOTRANGE_TEST_IMAGE=botrange:browser-investigation \
  go test ./internal/investigationrun -run TestOCIBrowserInvestigation -v -count=1
```

Set `BOTRANGE_BROWSER_CODEX=1` to use Daybreak Medium through an existing Codex login. `BOTRANGE_BROWSER_RECEIPTS` can point to a new local directory to retain reports and signed evidence. This optional test invokes a model and consumes its usage allowance.

The hosted WebDecoy demo loads its page and FCaptcha API from different origins. This implementation does **not** widen that scope or bypass proof requirements. A live harness run still needs explicitly approved multi-origin support or a same-origin owner-controlled deployment, plus a suitable challenge-state lifecycle contract. The earlier standalone live browser smoke test is not a BotRange acceptance run. Human controls, live paired model comparisons and independent review remain outstanding.
