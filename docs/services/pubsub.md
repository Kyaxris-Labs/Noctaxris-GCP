# Pub/Sub

**Status:** lab

gRPC `google.pubsub.v1.Publisher` / `Subscriber` and a REST mirror under
`/v1/projects/{project}/topics|subscriptions|snapshots` on the shared port.
Official Go clients that honor `PUBSUB_EMULATOR_HOST` can target the same
address; Terraform typically uses the REST surface.

## Implemented

| Area | Surface |
|------|---------|
| Topics | Create / Get / List / Delete / Update (gRPC + REST); Publish; REST `:testIamPermissions` |
| Subscriptions | Create / Get / List / Delete / Update (gRPC + REST); Pull; Acknowledge; ModifyAckDeadline; REST `:testIamPermissions` |
| Snapshots | Create / Get / List / Delete (gRPC + REST); metadata only |
| Dead letter | `deadLetterPolicy.deadLetterTopic` + `maxDeliveryAttempts` (5–100); after max pull or failed push attempts, message is published to the DL topic and removed |
| Exactly-once | `enableExactlyOnceDelivery` stored and returned (theatre flag; no ordering/EOS lease semantics beyond storage) |
| Filters | Attribute equality: `attributes.key = "value"` (AND-combined terms); non-matching messages are not delivered |
| Seek | Seek to time (gRPC + REST `:seek`); clears ack state for later messages, deletes earlier backlog |
| StreamingPull | Long-lived loop: recv acks/modacks, send messages until client cancels |
| Push | If `pushConfig.pushEndpoint` is set, best-effort HTTP POST on publish (2xx acks that copy); endpoints gated by shared `httpegress` (lab catcher paths `/_noctaxris-gcp/http-catcher...`, `/_lab/http-catcher...`, `/deliveries...` / loopback `:4588` default; open internet only with opt-in egress + exact allowlist) |
| Push OIDC | `pushConfig.oidcToken` (`serviceAccountEmail`, `audience`) stored and returned; push sets `Authorization: Bearer` with RS256 lab JWT (jose; `alg=none` rejected) |
| Push update | REST `PATCH` and `:modifyPushConfig` (including OIDC fields); setting a reachable push endpoint immediately redelivers queued copies on that subscription |

REST paths (colon actions live inside path wildcards):

- `PUT|GET|PATCH|DELETE /v1/projects/{p}/topics/{topic}`
- `POST /v1/projects/{p}/topics/{topic}:publish|:testIamPermissions`
- `PUT|GET|PATCH|DELETE /v1/projects/{p}/subscriptions/{sub}`
- `POST .../subscriptions/{sub}:pull|:acknowledge|:modifyAckDeadline|:modifyPushConfig|:seek|:testIamPermissions`
- `PUT|GET|DELETE /v1/projects/{p}/snapshots/{snap}`
- `GET /v1/projects/{p}/snapshots`

REST `:publish` message `data` accepts a base64 JSON string (standard or raw
alphabet); an invalid base64 string, number, or boolean is rejected with HTTP
400, while a JSON object or array is normalized to compact UTF-8 JSON bytes.
Missing or `null` data is empty, and an empty `messages` list is rejected.

Create snapshot body: `{"subscription":"projects/.../subscriptions/...","labels":{...}}`.
Response includes `name`, `topic` (from the subscription), `expireTime` (lab: create+7d), and `labels`.

Publish fans out one stored copy per matching subscription. Pull leases messages for the
subscription ack deadline; Acknowledge deletes them. Push delivery is best-effort
and does not block publish success when the endpoint is unreachable. Failed push
attempts (HTTP error or non-2xx) increment the same `delivery_attempts` counter as
Pull; when `deadLetterPolicy` is set and attempts reach `maxDeliveryAttempts`, the
message is published to the dead-letter topic and removed from the source subscription.

When `pushConfig.oidcToken.serviceAccountEmail` is set, create/update /
`modifyPushConfig` require `iam.serviceAccounts.actAs` on that account (or the
parent project). Push requests then include `Authorization: Bearer <lab JWT>`.
The lab JWT is RS256-signed with the per-instance oidc-lab key (jose; not
`alg=none`, persisted under the data root) with `aud` = audience (or the push endpoint when audience is empty),
and `email` / `sub` = the service account email. This is not Google-signed OIDC.
Unlike Cloud Scheduler, Pub/Sub returns `oidcToken` on get (API-shaped config).
Pub/Sub catcher deliveries embed the push `authorization` header value in the
wrapped delivery body for tests. Dump the shared delivery log with
`GET /deliveries` or `GET /_lab/http-catcher`; with
`NOCTAXRIS_GCP_STRIP_PRODUCT=1` the product-prefixed catcher and oidc-lab
discovery routes are not registered.

### Authz

`pubsub.topics.publish` is checked on the topic resource `projects/{projectId}/topics/{topicId}`. `pubsub.subscriptions.consume` (Pull, Acknowledge, ModifyAckDeadline, StreamingPull, Seek) and `pubsub.subscriptions.update` (REST `PATCH`, `:modifyPushConfig`, gRPC UpdateSubscription and ModifyPushConfig) are checked on the subscription resource `projects/{projectId}/subscriptions/{subscriptionId}`. gRPC uses the caller-supplied name. REST builds that name from the project and id in the path. The name has to be those four segments, with a non-empty project and id. An empty string, a project-only `projects/{projectId}`, a missing id, an extra segment, or any other shape is rejected with invalid argument before IAM is evaluated, on both gRPC and REST. A project binding still grants publish, consume, or update for every well-formed topic or subscription in that project, because the evaluator walks the parent project. Permission is checked before existence, so a well-formed name the caller cannot use is permission denied even when the topic or subscription is absent. `roles/pubsub.publisher` grants only `pubsub.topics.publish`; `roles/pubsub.subscriber` grants `pubsub.subscriptions.consume`, `pubsub.snapshots.seek`, and `pubsub.topics.attachSubscription`; metadata reads need a viewer role.

REST topic GET and subscription GET check `pubsub.topics.get` / `pubsub.subscriptions.get` on the topic or subscription resource; project bindings still grant through the parent. gRPC GetTopic and GetSubscription remain project-scoped (`projects/{projectId}`). List, create, delete, topic PATCH, snapshots, and `pubsub.topics.attachSubscription` stay on `projects/{projectId}`; REST subscription PATCH stays on the subscription resource. CreateSubscription also requires `pubsub.topics.attachSubscription` on the topic's project. OIDC push config requires `iam.serviceAccounts.actAs` as above.

Subscription JSON includes `state: "ACTIVE"`, default `messageRetentionDuration` (`604800s`), and default `expirationPolicy` (`ttl: "2678400s"`) alongside the stored topic, ack deadline, pushConfig, labels, filter, dead-letter, and exactly-once fields.

REST custom IAM methods accept `POST` on topics/subscriptions for `:getIamPolicy`, `:setIamPolicy`, and `:testIamPermissions` (GET resource paths also accept `:getIamPolicy` for compatibility). Policy writes enforce etag concurrency and return the stored policy; `testIamPermissions` rejects empty or wildcard permission names and returns an empty list for a missing resource. Topic and subscription list calls accept `pageSize` / `pageToken` and return `nextPageToken`. REST subscription `PATCH` rejects unknown `updateMask` fields with HTTP 400 and merges only the fields named by a supplied mask; an omitted mask updates the supplied fields for lab compatibility. REST `:publish` rejects an empty `messages` list and invalid base64 or non-object/array JSON `data`.

When `NOCTAXRIS_GCP_VPCSC_ENFORCE` is on, publish (gRPC and REST) also checks VPC
Service Controls for `pubsub.googleapis.com`. The caller project is the SA email
project, or the WIF pool project for `wif:{providerId}:{subject}`. A caller that
cannot be placed is outside the perimeter, not treated as the topic project.
Operator root skips the check (lab provisioning). STS is not
perimeter-restricted. See [access-context-manager.md](access-context-manager.md).

gRPC Bearer auth is applied by the shared server interceptor. Handlers also
re-check IAM when a principal is present.

## Emulator limits

- No ordering keys or schemas; exactly-once is a stored flag only (no EOS ack semantics)
- Snapshots are metadata-only (no backlog retention); seek-to-snapshot returns invalid argument
- Filter language is attribute equality only (no HAS, OR, NOT)
- Message retention and backlog quotas are not enforced
- Push OIDC uses lab RS256 JWTs (jose / oidc-lab key), not Google-signed tokens; `alg=none` is rejected at mint
- Dead-letter publishes when pull or failed-push attempt count reaches `maxDeliveryAttempts` (no separate deliveryAttempt metric API)
- Push endpoints use the shared HTTP egress gate (metadata / link-local / private hosts fail closed even when egress is enabled)

## Pointing clients

```bash
export PUBSUB_EMULATOR_HOST=127.0.0.1:4588
export GOOGLE_CLOUD_PROJECT=noctaxris-gcp-local
```

gcloud:

```bash
gcloud config set api_endpoint_overrides/pubsub http://127.0.0.1:4588/
```

Terraform:

```hcl
provider "google" {
  pubsub_custom_endpoint = "http://127.0.0.1:4588/v1/"
}
```

## Verification / CLI smoke

```bash
export TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
export EP=http://127.0.0.1:4588
export PROJECT=noctaxris-gcp-local

curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{}' "$EP/v1/projects/$PROJECT/topics/lab-topic"

curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{}' "$EP/v1/projects/$PROJECT/topics/lab-dlq"

curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"topic\":\"projects/$PROJECT/topics/lab-topic\",\"filter\":\"attributes.region = \\\"us\\\"\",\"deadLetterPolicy\":{\"deadLetterTopic\":\"projects/$PROJECT/topics/lab-dlq\",\"maxDeliveryAttempts\":5},\"enableExactlyOnceDelivery\":true}" \
  "$EP/v1/projects/$PROJECT/subscriptions/lab-sub"

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"messages":[{"data":"aGVsbG8=","attributes":{"region":"us"}}]}' \
  "$EP/v1/projects/$PROJECT/topics/lab-topic:publish"

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"maxMessages":10}' \
  "$EP/v1/projects/$PROJECT/subscriptions/lab-sub:pull"

curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"subscription\":\"projects/$PROJECT/subscriptions/lab-sub\"}" \
  "$EP/v1/projects/$PROJECT/snapshots/lab-snap"

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"pushConfig":{"pushEndpoint":"http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/push","oidcToken":{"serviceAccountEmail":"push-sa@noctaxris-gcp-local.iam.gserviceaccount.com","audience":"https://example.com"}}}' \
  "$EP/v1/projects/$PROJECT/subscriptions/lab-sub:modifyPushConfig"
```

Also: `go test ./internal/services/pubsub/ ./internal/store/ -run 'PubSub|DeadLetter|OIDC|Push|Deliver|VPCSC' -count=1`
(Pull DLQ redelivery needs repeated pull + `modifyAckDeadline` 0 or expired lease; push DLQ needs repeated failed push attempts; see store and `TestDeliverPushDeadLetterAfterMaxAttempts`.)

Live SDK OIDC push smokes (soft-skip without endpoint; hard-fail `oidcToken` round-trip + publish; catcher Bearer soft-skips when dump empty or unavailable):

```bash
go test ./tests/sdk/go/ -run TestPubSubOIDCPushSmoke -count=1
# node --test tests/sdk/nodejs/pubsub.test.mjs
# pytest tests/sdk/python/ -k oidc_push
```

## Deferred depth

- Ordering keys / full exactly-once ack semantics / schemas
- Snapshot backlog retention and seek-to-snapshot
- Full filter language (OR / NOT / HAS)
- Real Google-signed push OIDC (lab uses jose RS256 with the oidc-lab key)
- Operator root skips VPC-SC on publish; pull and subscribe are not perimeter-checked
- STS stays unrestricted
