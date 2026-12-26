# Cloud Storage

**Status:** lab

JSON API v1 emulator for buckets and objects. Clients that honor
`STORAGE_EMULATOR_HOST` talk to the same host and port as the rest of
Noctaxris-GCP (`127.0.0.1:4588` by default).

## Implemented

| Area | Methods |
|------|---------|
| Buckets | `POST /storage/v1/b?project=`, `GET /storage/v1/b/{bucket}`, `GET /storage/v1/b?project=`, `PATCH /storage/v1/b/{bucket}`, `DELETE /storage/v1/b/{bucket}`; JSON includes `projectNumber`, `locationType`, `etag`, absolute `selfLink`, `iamConfiguration`, and persisted `versioning.enabled` |
| Retention | Bucket `retentionPolicy` (`retentionPeriod`, `isLocked`, `effectiveTime`); delete/overwrite fail closed while object age < period |
| Bucket IAM | `GET` / `PUT /storage/v1/b/{bucket}/iam`, `GET .../iam/testPermissions`; `setIamPolicy` enforces policy etag concurrency |
| ACL subresources | Bucket/object `/acl` and `/acl/{entity}` list/get/insert/update/delete return GCS-shaped ACL entries (persisted in SQLite across restarts with project owner/editor/viewer defaults); `/acl` suffixes are not misrouted as object names |
| Project service account | `GET /storage/v1/projects/{project}/serviceAccount` returns the lab GCS service agent (`service-{number}@gs-project-accounts.iam.gserviceaccount.com`) |
| Notifications | `POST` / `GET` / `DELETE /storage/v1/b/{bucket}/notificationConfigs[/{id}]` (Pub/Sub `OBJECT_FINALIZE` / `OBJECT_DELETE`) |
| Objects | `GET` / `PATCH` / `DELETE /storage/v1/b/{bucket}/o/{object}`, `GET /storage/v1/b/{bucket}/o`; object JSON includes `etag`, absolute `selfLink`/`mediaLink`; missing objects return `No such object: {bucket}/{object}`; media GET honors `Range` (`206`/`416`), `If-Match` (`412`), and `If-None-Match` (`304`), returning `ETag` |
| List | `prefix`, `delimiter`, `maxResults` / `pageToken` pagination (`nextPageToken`), `startOffset`, `endOffset`, and `matchGlob`; common prefixes / directory theatre; strict `versions` boolean and non-negative `generation` validation |
| Version list order | JSON `versions=true` lists the live generation before noncurrent generations (generation descending per object name) |
| Preconditions | `ifGenerationMatch` on object GET and DELETE |
| Compose | `POST .../o/{dest}/compose` (max 32 sources) |
| Copy | `POST .../o/{src}/copyTo/b/{dstBucket}/o/{dstObject}` |
| Rewrite | `POST .../o/{src}/rewriteTo/b/{dstBucket}/o/{dstObject}` (single-shot `done=true`) |
| Upload | `POST /upload/storage/v1/b/{bucket}/o` (`uploadType=media`, `multipart`, `resumable`) |
| Resumable | Initiate returns `Location`; `PUT` that URI completes a lab single-chunk upload; `DELETE` cancels |
| Media PUT (lab) | `PUT /upload/storage/v1/b/{bucket}/o?uploadType=media&name=` (signed URL uploads) |
| Download | `GET .../o/{object}?alt=media`; object JSON includes `mediaLink` / `selfLink` (`GET /download/storage/v1/b/{bucket}/o/{object}?generation=&alt=media`) |
| V4 signed URL | `POST .../o/{object}:generateSignedUrl` + verify query signature on GET/PUT |
| HMAC keys | `POST` / `GET` / `DELETE /storage/v1/projects/{project}/hmacKeys[/{accessId}]` (`storage.hmacKeys.*`) |
| XML API | `GET` / `PUT /storage/xml/{bucket}[/{object}]` with `Authorization: GOOG4-HMAC-SHA256`; list supports `?versions=true` |
| Versioning | Bucket `versioning.enabled` persisted on create/patch and returned when enabled; each write creates a new generation; list/get default to latest; JSON `GET /storage/v1/b/{bucket}/o?versions=true` lists every generation (same as XML list) |
| Timestamps | JSON `timeCreated`, `updated`, retention `effectiveTime`, HMAC `timeCreated`, and notification payload timestamps use millisecond RFC 3339 |

Object bytes live under `$NOCTAXRIS_GCP_DATA_ROOT/gcs/{bucket}/...`. Bucket names
must be a single DNS-style label (3–63 lowercase chars; no path separators or
`..`). Paths are resolved with `JoinUnderRoot` so object I/O stays under the
data-root `gcs/` tree. Metadata is in SQLite (`buckets`, `objects`,
`gcs_notification_configs`).

### Pub/Sub notificationConfigs

Classic bucket notifications (JSON API snake_case resource fields) publish to a lab
Pub/Sub topic on object finalize and delete:

| Method | Path | Authz |
|--------|------|-------|
| insert | `POST .../b/{bucket}/notificationConfigs` | `storage.buckets.update` |
| list | `GET .../b/{bucket}/notificationConfigs` | `storage.buckets.get` |
| get | `GET .../b/{bucket}/notificationConfigs/{id}` | `storage.buckets.get` |
| delete | `DELETE .../b/{bucket}/notificationConfigs/{id}` | `storage.buckets.update` |

Request body (insert) uses Google JSON API fields: `topic` (required;
`//pubsub.googleapis.com/projects/{p}/topics/{t}` or `projects/{p}/topics/{t}`),
`payload_format` (`JSON_API_V1` or `NONE`), optional `event_types`,
`object_name_prefix`, `custom_attributes`. Empty `event_types` means all supported
events. Create/delete bumps bucket `metageneration`.

On `PutObjectBytes` finalize and `DeleteObject`, matching configs best-effort
`Publish` to the topic with standard attributes (`eventType`, `bucketId`,
`objectId`, `objectGeneration`, `notificationConfig`, …) and a `JSON_API_V1`
object metadata payload when configured. Missing topics are skipped.

**Publisher IAM theatre:** delivery does not evaluate `pubsub.topics.publish` as a
GCS service agent. Topic publish authz applies only on the Pub/Sub API path.
Eventarc finalize hooks remain separate and unchanged.

### Authz

`storage.*` is evaluated against the bucket IAM resource `buckets/{name}` **or** the
project resource `projects/{projectId}` when the bucket is known (OR). Bucket IAM
documents are stored under `buckets/{name}` via get/set IAM.

Unauthenticated callers are allowed only when `allUsers` is granted the needed
permission (for example `storage.objects.get` for anonymous media reads). Without
that binding, missing Bearer stays deny. `allAuthenticatedUsers` is not treated as
a blanket anonymous allow.

Compose (`POST .../o/{dest}/compose`) requires `storage.objects.create` on the
destination and `storage.objects.get` for each source object (fail closed if any
source get is denied).

When `NOCTAXRIS_GCP_VPCSC_ENFORCE` is on, JSON object upload also checks VPC Service
Controls for `storage.googleapis.com`. The caller project is the SA email project,
or the WIF pool project for `wif:{providerId}:{subject}`. A caller that cannot be
placed is outside the perimeter, not treated as the bucket project. Operator root
skips this caller check. Copy and rewrite compare source and destination bucket
projects. STS is not perimeter-restricted. See
[access-context-manager.md](access-context-manager.md).

### V4 signed URL theatre

`POST /storage/v1/b/{bucket}/o/{object}:generateSignedUrl` (Bearer required) body:

```json
{"method":"GET","expires":600,"alt":"media"}
```

`method` is `GET` or `PUT`. Minting requires `storage.objects.get` for GET URLs
and `storage.objects.create` for PUT URLs. Response includes `signedUrl`,
`algorithm=GOOG4-HMAC-SHA256`, and lab `accessId=noctaxris-gcp-lab`.

Signing uses a fixed lab HMAC secret (`noctaxris-gcp-lab-hmac-secret`) and the
official V4 HMAC key-derivation / string-to-sign shape. This is not a real Cloud
Storage HMAC key or RSA service-account signature.

Requests that carry `X-Goog-Algorithm` + `X-Goog-Signature` query parameters may
omit `Authorization` only for object GET media and PUT media upload under
`/storage/` and `/upload/storage/`. The GCS handler verifies the signature (host,
path, method, expiry) fail-closed before serving. Other `/storage/` control-plane
paths still need Bearer. Official Cloud Storage signed URLs target the XML API;
this lab verifies on the JSON/upload paths returned by `:generateSignedUrl`.

### XML HMAC (lab)

JSON HMAC key CRUD (`kind=storage#hmacKey` / `storage#hmacKeysMetadata`) returns
`accessId` and `secret` once on create. Get checks `storage.hmacKeys.get` and
delete checks `storage.hmacKeys.delete` on the URL project. When that check
allows the call, get and delete return HTTP 404 unless the stored project
equals the URL project. A mismatch does not delete the row. XML List/Get/Put under
`/storage/xml/` require header
`Authorization: GOOG4-HMAC-SHA256 Credential=...` plus `x-goog-date`.
Signature skew uses wall clock. After HMAC verifies, XML List/Get/Put evaluate
the same `storage.objects.list` / `get` / `create` IAM as JSON (bucket IAM
resource or project, fail closed) as the HMAC key's service account. HMAC
Authorization cannot mint OAuth tokens or call IAM.

Host `storage.googleapis.com` rewrites onto `/storage/xml/...` on the shared listener.
GOOG4 HMAC verify accepts the client wire path (`/{bucket}/{object}`) when Host is
`storage.googleapis.com`, even though the request path after rewrite is
`/storage/xml/{bucket}/{object}`.

## Emulator limits

- Soft delete and lifecycle are not enforced
- Bucket retention is lab-lite: `retentionPeriod` is a minimum object age before delete or overwrite of the same name; locked policies reject shortening or clearing; no event-based hold, temporary hold, or per-object retention
- Multipart upload supports metadata JSON + media parts only
- Resumable uploads are single-chunk lab complete (no multi-chunk / status resume)
- Max upload body size in this lab: 64 MiB per request
- Compose is same-bucket only; max 32 sources; requires create on dest and get on each source
- Rewrite always finishes in one request (no rewriteToken continuation)
- Signed URLs use lab HMAC only (no RSA / IAM signBlob path); PUT mint checks `objects.create`
- Anonymous JSON/media access requires an `allUsers` binding for the permission
- NotificationConfigs: `OBJECT_FINALIZE` + `OBJECT_DELETE` only (no ARCHIVE / METADATA_UPDATE / INITIALIZE); no GCS SA publisher IAM on deliver
- When Organization Policy constraint `storage.publicAccessPrevention` is enforced on the project (or ancestor), bucket `setIamPolicy` with `allUsers` / `allAuthenticatedUsers` returns `FAILED_PRECONDITION` (see [orgpolicy.md](orgpolicy.md))

## Pointing clients

```bash
export STORAGE_EMULATOR_HOST=127.0.0.1:4588
export GOOGLE_CLOUD_PROJECT=noctaxris-gcp-local
```

gcloud:

```bash
gcloud config set api_endpoint_overrides/storage http://127.0.0.1:4588/
```

Terraform (Google provider):

```hcl
provider "google" {
  storage_custom_endpoint = "http://127.0.0.1:4588/storage/v1/"
}
```

## Verification / CLI smoke

```bash
export TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
export EP=http://127.0.0.1:4588
export PROJECT=noctaxris-gcp-local

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"lab-bucket","location":"US"}' \
  "$EP/storage/v1/b?project=$PROJECT"

curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/plain" \
  --data-binary 'hello' \
  "$EP/upload/storage/v1/b/lab-bucket/o?uploadType=media&name=hello.txt"

# Object get JSON includes mediaLink (gcloud storage cat follows it):
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$EP/storage/v1/b/lab-bucket/o/hello.txt" | jq -r .mediaLink
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$EP/storage/v1/b/lab-bucket/o/hello.txt?alt=media"

SIGNED=$(curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"method":"GET","expires":600,"alt":"media"}' \
  "$EP/storage/v1/b/lab-bucket/o/hello.txt:generateSignedUrl" | jq -r .signedUrl)
curl -sS "$SIGNED"

TOPIC="//pubsub.googleapis.com/projects/$PROJECT/topics/gcs-events"
# Create the Pub/Sub topic first (gRPC or REST), then:
curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"topic\":\"$TOPIC\",\"payload_format\":\"JSON_API_V1\",\"event_types\":[\"OBJECT_FINALIZE\"]}" \
  "$EP/storage/v1/b/lab-bucket/notificationConfigs"
```

Also: `go test ./internal/services/gcs/ ./internal/store/ -run 'GCS|Signed|Retention|Notification|VPCSC' -count=1`

## Deferred depth

- RSA (GOOG4-RSA-SHA256) signed URLs via IAM signBlob
- Multi-chunk resumable resume / status queries
- Autoclass, soft delete, event-based / temporary hold, per-object retention
- Object-level IAM and uniform bucket-level access edge cases
- GCS service-agent `pubsub.topics.publish` fail-closed on notification deliver
- `OBJECT_ARCHIVE` / `OBJECT_METADATA_UPDATE` / `OBJECT_INITIALIZE` notification events
- XML HMAC and V4 signed URL PUT skip caller-project VPC-SC; copy/rewrite stay bucket-to-bucket
- STS stays unrestricted
