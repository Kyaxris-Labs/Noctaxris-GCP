# Cloud Scheduler

Lab Cloud Scheduler v1 REST for jobs. Cron is a 5-field expression (`minute hour dom mon dow`) with best-effort `scheduleTime` next-run. Targets fire best-effort on `:run`, and an in-process ticker for every-N-minute cron theatre (`* * * * *` / `*/N * * * *`).

## Status

**lab** — jobs CRUD, `:run` / `:pause` / `:resume`, HTTP and Pub/Sub targets, `httpTarget.oidcToken` / `oauthToken` persisted and echoed, next-run metadata.

## Wire protocol

REST on the shared listener (`http://127.0.0.1:4588`).

| Method | Path |
|--------|------|
| `POST` | `/v1/projects/{p}/locations/{loc}/jobs?jobId=` |
| `GET` | `/v1/projects/{p}/locations/{loc}/jobs` |
| `GET` | `/v1/projects/{p}/locations/{loc}/jobs/{job}` |
| `PATCH` | `/v1/projects/{p}/locations/{loc}/jobs/{job}` |
| `DELETE` | `/v1/projects/{p}/locations/{loc}/jobs/{job}` |
| `POST` | `.../jobs/{job}:run` |
| `POST` | `.../jobs/{job}:pause` / `:resume` |

Job body fields used: `schedule`, `timeZone`, `description`, `attemptDeadline`, `retryConfig`, `state`, `httpTarget` (`uri`, `httpMethod`, `headers`, `body`, optional `oidcToken` / `oauthToken`), `pubsubTarget` (`topicName`, `data`). `description`, `retryConfig`, and `attemptDeadline` are persisted, returned on get/list, patchable through `updateMask`, and validated when present. Body/data may be base64 (Google JSON bytes) or plain text; `state` accepts `ENABLED`, `PAUSED`, or `STATE_UNSPECIFIED`. A body `name` must match the exact `projects/{project}/locations/{location}/jobs/{jobId}` path on create and patch (no silent rewrite of a mismatched location/name).

`httpTarget.oidcToken` and `oauthToken` are mutually exclusive. Create and update that set both return HTTP 400 and do not mint a token. A job that sets one of them persists that token object (`serviceAccountEmail`, and `audience` or `scope` when present) and returns it on get. `scheduleTime` is the computed next run (best-effort), and `lastAttemptTime` is omitted until a job has fired.

Job list accepts `pageSize` / `pageToken` and returns `nextPageToken`. PATCH honors `updateMask` (query or body): nested `httpTarget.*` masks merge individual fields into the stored HTTP target, while a whole `httpTarget` mask replaces it; unknown mask fields return HTTP 400. `:run` records `lastAttemptTime` and the next `scheduleTime` without rewriting `userUpdateTime`. Create and patch validate the five-field cron expression, IANA `timeZone`, required `httpTarget.uri`, supported `httpMethod` values, base64 request bodies/data, and unknown custom actions/methods (`GET` on `:run` returns 405). Malformed JSON bodies return HTTP 400 `INVALID_ARGUMENT`.

Create, patch, `:run`, and `:resume` that name `oidcToken` or `oauthToken` `serviceAccountEmail` require `iam.serviceAccounts.actAs` on that account before the job is stored, enabled, or fired. `:resume` checks that before it changes state, so a caller who can update jobs but cannot act as the account cannot start the ticker. On `:run` and ticker fire, `oidcToken` mints an RS256 lab OIDC token. Its `aud` is `oidcToken.audience` when set, otherwise the target URL. That token is not an access token from Secret Manager or `generateAccessToken`. When `oauthToken.scope` is omitted, the Cloud Scheduler default is `https://www.googleapis.com/auth/cloud-platform`. This emulator does not mint a Google-signed token for that scope. `oauthToken` dispatch stores a lab access token from the same `access_tokens` table as IAM `generateAccessToken`. The scheduler sets `Authorization: Bearer …` from the minted token after copying user headers, so a caller-supplied `Authorization` header does not replace it. When the target is the lab catcher, that minted value is recorded on the delivery and the catcher request is not sent outbound. A job that names no service account records the body and stores no `Authorization`.

`pubsubTarget.topicName` must be exactly `projects/{project}/topics/{topic}`. Create, patch, and `:run` require `pubsub.topics.publish` on that topic. A project-level binding still allows the topic through parent inheritance. Any other name, including one that only starts with `projects/{project}`, fails with `invalid pubsubTarget.topicName` and is not authorized as the project. Pub/Sub publish uses the existing store when the topic exists; missing topics fail silently on fire.

## Authz

- `cloudscheduler.jobs.create|get|list|update|delete|run` on `projects/{project}`
- `iam.serviceAccounts.actAs` on create, patch, `:run`, and `:resume` when `httpTarget` names a service account for OIDC/OAuth
- `pubsub.topics.publish` on `projects/{project}/topics/{topic}` only. A binding on the topic project still allows that topic. Any other `topicName` is an invalid argument.

## Emulator limits

- HTTP `httpTarget.uri` must pass the HTTP egress gate (catcher on loopback `:4588` by default)
- Lab catcher URIs (`…/_noctaxris-gcp/http-catcher…`, `…/_lab/http-catcher…`, or `…/deliveries…`) are an unauthenticated in-process lab sink. `:run` and the ticker record them in-process and do not send that request outbound, regardless of the URI host and port. `GET /_lab/http-catcher` and `GET /deliveries` stay public and return `{"deliveries":[{"body":"…","authorization":"Bearer …"}]}` (the branded path works too unless `NOCTAXRIS_GCP_STRIP_PRODUCT=1`, which serves only the neutral aliases). `authorization` is the minted bearer when the job names `oidcToken` or `oauthToken`, and is omitted when the job names no token.
- `oidcToken` dispatch is an RS256 lab OIDC token, not an access token from `generateAccessToken`. `oauthToken` dispatch is a registered lab access token. Both require actAs. Grant `roles/run.invoker` / project invoke when targeting Cloud Run `:invoke`
- Cron ticker runs in-process for `* * * * *` and `*/N * * * *` only; other schedules rely on `:run` or stored `scheduleTime`
- Pub/Sub publish on fire is best-effort; missing topics fail silently
- App Engine HTTP targets are not implemented

## Deferred depth

- App Engine HTTP targets
- gRPC surface
- Real Google-signed OIDC JWTs

## Verification / CLI smoke

```bash
go test ./internal/services/scheduler/ ./internal/kernel/labtoken/ ./internal/server/ -run 'Scheduler|HTTPCatcher|OIDC|labtoken' -count=1
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/us-central1/jobs?jobId=daily" \
  -d '{"schedule":"0 9 * * 1","httpTarget":{"uri":"http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/sched-smoke","httpMethod":"POST"}}'
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/us-central1/jobs/daily:run"
curl -s http://127.0.0.1:4588/_noctaxris-gcp/http-catcher
```
