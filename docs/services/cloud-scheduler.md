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

Job body fields used: `schedule`, `timeZone`, `httpTarget` (`uri`, `httpMethod`, `headers`, `body`, optional `oidcToken` / `oauthToken`), `pubsubTarget` (`topicName`, `data`). Body/data may be base64 (Google JSON bytes) or plain text.

`httpTarget.oidcToken` and `oauthToken` (including `serviceAccountEmail` and `audience`) are persisted and returned on get. `oidcToken.audience` is also echoed as `oidcTokenAudience` for convenience. `scheduleTime` is the computed next run (best-effort).

Create, patch, and `:run` that name `oidcToken` / `oauthToken` `serviceAccountEmail` require `iam.serviceAccounts.actAs` on that account (or the parent project). On `:run` and ticker fire, `oidcToken` mints an RS256 lab OIDC token. Its `aud` is `oidcToken.audience` when set, otherwise the target URL. That token is not an OAuth access token from `generateAccessToken`. `oauthToken` mints a lab access token from the same `access_tokens` table as IAM `generateAccessToken`. Non-catcher HTTP requests set `Authorization: Bearer …` from that mint. When the target is the lab catcher, the catcher delivery includes the same `Authorization` value when the job names `oidcToken` or `oauthToken`. A job that names neither records the body and does not add an Authorization header.

`pubsubTarget` create, patch, and `:run` require `pubsub.topics.publish` on the topic resource `projects/{project}/topics/{topic}` when `topicName` is that shape. A project-level binding still allows the topic. Pub/Sub publish uses the existing store when the topic exists; missing topics fail silently on fire.

## Authz

- `cloudscheduler.jobs.create|get|list|update|delete|run` on `projects/{project}`
- `iam.serviceAccounts.actAs` when `httpTarget` names a service account for OIDC/OAuth
- `pubsub.topics.publish` on `projects/{project}/topics/{topic}` when `pubsubTarget.topicName` is that name. A binding on the topic project still allows the topic.

## Emulator limits

- HTTP `httpTarget.uri` must pass the HTTP egress gate (catcher on loopback `:4588` by default)
- Lab catcher URIs (`http://127.0.0.1:4588/_noctaxris-gcp/http-catcher…`) are recorded in-process on `:run` / ticker (no outbound HTTP). `GET /_noctaxris-gcp/http-catcher` returns `{"deliveries":[{"body":"…","authorization":"Bearer …"}]}`. `authorization` is included when the job names `oidcToken` or `oauthToken`, and omitted when absent.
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
