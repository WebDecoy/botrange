# Detector adapters

BotRange keeps detector evidence separate from target outcomes. A detector adapter supplies classification, identity and action. Scenario assertions independently determine business effect. A polling response status is transport evidence only and is never converted into a detector result.

## WebDecoy detections adapter

`webdecoy-log` implements the owned WebDecoy detections-list contract as it exists at source revision `a0d05922481769edfbdf82ba0bca0657cdc3224d`:

- `GET /api/organizations/:organization_id/detections`
- bounded `page=1`, `page_size=100`, `start_date`, `end_date`, `sort_by=timestamp` and `sort_order=asc` parameters
- the `items` response and its `id`, `timestamp`, `user_agent`, `requested_path`, `metadata`, `unified_score`, `bot_score`, `threat_category`, `threat_level`, `action_taken`, `edge_refusal_*`, `scorer_version` and `evidence_completeness` fields

The authoritative route and response implementation are in the owned WebDecoy backend at `backend/main.go`, `backend/internal/handlers/detection_handler.go`, `backend/internal/handlers/responses.go`, and `pkg/models/detection.go`. The action mapping also follows the owned frontend contract in `frontend/src/app/models/detection-action.model.ts` and `edge-refusal.model.ts`.

Example configuration:

```yaml
detector:
  adapter: webdecoy-log
  options:
    endpoint: https://webdecoy.example/api/organizations/00000000-0000-0000-0000-000000000001/detections
    token_env: BOTRANGE_WEBDECOY_BEARER_TOKEN
    property_id: 00000000-0000-0000-0000-000000000002
    max_polls: "3"
    poll_interval_ms: "250"
    clock_skew_ms: "2000"
    max_response_bytes: "1048576"
```

The environment variable contains the bearer credential. Only its name appears in config and manifests. The orchestrator verifies that the value exists before creating run networks, passes it only into each short-lived worker, and never writes it to worker input or evidence. The current owned route is protected by WebDecoy's user authentication and organization-membership middleware. BotRange does not claim that an organization API key or another credential type works for this route.

External detector endpoints must use HTTPS. Plain HTTP is accepted only when its origin exactly equals the isolated local reference origin. The gateway permits one exact detector path, disables redirects, pins DNS through the scope policy, strips BotRange control headers, and charges every poll to the calling cell's and the aggregate request budget. Poll response bytes are charged to the aggregate byte budget only: a cell's byte budget bounds what it draws from the target, and on a real site the pages alone can use all of it. A poll the gateway refuses because the rate window is full is retried at the next poll. Detector HTTP errors do not trip the target health guard.

Blind correlation is local. BotRange does not send the cell ID, run ID or expected label to WebDecoy. It polls the bounded observation window, then matches on timestamp, requested path and target-observed user agent. Duplicate events with the same correlation evidence are an `adapter_error`. No unique match by the deadline is `unavailable`. HTTP failures, malformed payloads, missing credentials and ambiguous matches are `adapter_error`. None becomes a miss or zero.

WebDecoy field mapping is deliberately narrow:

- `legitimate` maps to `human`; `bot`, `crawler`, `scraper` and `scanner` map to `automation`; other categories remain `unknown`.
- verified or invalid signature metadata maps to the matching identity result. Missing signature metadata remains `not_presented`.
- an enforced edge refusal maps to `block`; monitor-mode refusal maps to `monitor`; `block` and `rate_limit` map to `block` and `throttle`; absent, `none` or `log` maps to `monitor`; other actions remain `unknown`.
- `unified_score` is preserved on WebDecoy's 0 through 100 scale, falling back to `bot_score`. BotRange does not invent a universal threshold.

The repository validates this path against a purpose-built local contract fixture. No production WebDecoy endpoint or data was contacted. Live credential compatibility and real asynchronous delay behavior remain separate validation dependencies.

## Generic log adapter

`generic-log` polls an exact endpoint using the same bounded transport and correlation controls. Its response must use the BotRange-owned contract below. Explicit fields prevent BotRange from guessing a classification or action from an HTTP status.

```json
{
  "schema": "botrange.generic-log.v1",
  "implementation": "example-detector",
  "implementation_version": "2.3.4",
  "events": [
    {
      "id": "event-1",
      "observed_at": "2026-12-11T00:00:00Z",
      "method": "GET",
      "path": "/catalog?page=1",
      "user_agent": "Example/1",
      "classification": "automation",
      "identity": "unresolved",
      "action": "challenge",
      "raw_score": 0.8,
      "threshold": 0.7,
      "signal": "provider-defined signal"
    }
  ]
}
```

Classification must be `human`, `automation` or `unknown`. Identity must be `not_presented`, `verified`, `invalid` or `unresolved`. Action must be `allow`, `monitor`, `challenge`, `throttle`, `block` or `unknown`. Implementation identity and version are required for an observed result. Correlation requires a unique timestamp, method, path and user agent match. `token_env` is optional for a local unauthenticated fixture and otherwise has the same secret handling as `webdecoy-log`.

The generic adapter has local contract, delay, missing-result, ambiguity, identity, error and gateway-containment regression coverage. It has not been validated against a third-party detector. That adoption and independent conformance gate remains outstanding.
