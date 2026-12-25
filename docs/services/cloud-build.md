# Cloud Build

Emulator Cloud Build REST v1 for builds and triggers. createBuild stores
`WORKING` and runs steps on the nested engine (same family as Cloud Run
`:invoke`). getBuild returns the stored status. It does not flip WORKING to
SUCCESS by itself.

## Nested engine vs missing engine

| Mode | When | Behavior |
|------|------|----------|
| Nested | `NOCTAXRIS_GCP_DOCKER_HOST` set (Compose default) and step images pass `AllowImagePull` | `compute.Client.RunBuildStep` on TLS DinD. Host `docker.sock` / `unix://` / `npipe://` refused. ExtraHosts `host.docker.internal:host-gateway` when `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY=1` (Compose default). |
| Missing engine | `NOCTAXRIS_GCP_DOCKER_HOST` empty and no test-injected runner | Status stays `WORKING` with `statusDetail` `nested engine not configured`. Never `SUCCESS`. Cancel still works. |
| Private pool `NO_PUBLIC_EGRESS` | `options.pool.name` set (default annotation `true` on pool create) | Step `args` / `env` / `script` http(s) URLs go through `httpegress.Validate`. Public WAN URLs fail the build. Loopback `:4588` and `host.docker.internal:4588` (in-emulator GCS / IAM Credentials) are allowed. Other ports on `host.docker.internal` are denied. |

Step images must be pinned lab bases (`alpine:3.23` and the other entries in
`AllowImagePull`) or listed in
`NOCTAXRIS_GCP_IMAGE_PULL_ALLOWLIST`. Unallowlisted images fail the step.

A step's `entrypoint` string sets the nested container entrypoint when the step
has no `script`; `args` are passed as the container command. Empty or
whitespace-only `entrypoint` is ignored. When `script` is present it runs via
`sh -c` and `entrypoint` is not applied.

## Build list and get (GCP-shaped)

`listBuilds` and `getBuild` follow real Cloud Build IAM: any principal with
`cloudbuild.builds.list` / `cloudbuild.builds.get` on the project sees every
build in that project. There is no per-creator ACL. Create still records
`creator_email` and a lab `seed_visible` flag (root create or tag
`noctaxris-seed-history`) for operators; those fields do not filter API list/get.

## Buffered logs

Each build stores a default `logUrl` of
`http://127.0.0.1:4588/v1/projects/{p}/builds/{id}/logs` (regional paths use
`.../locations/{loc}/builds/{id}/logs`). Real GCP `logUrl` points at Cloud
Logging / Console; the emulator serves buffered step stdout at that path instead
(`GET` with `cloudbuild.builds.get`, `text/plain`). The runner appends a short
per-step header and stdout; secret env values are never written into the buffer.

## Nested step identity

Each nested step runs as the build service account. The runner parses
`serviceAccount` from the build JSON (email or
`projects/PROJECT/serviceAccounts/EMAIL`). When that field is empty it uses
the project default Compute Engine SA
(`{project}-compute@developer.gserviceaccount.com`). The SA row is ensured,
then `labtoken.Mint` registers a Bearer in the same `access_tokens` table as
IAM `generateAccessToken`. That token is set as
`CLOUDSDK_AUTH_ACCESS_TOKEN` on the step env (overwriting a stale value so
in-step `iamcredentials` calls authenticate as the builder). Operator root
`NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` is never injected.

Build `availableSecrets.secretManager` entries (`versionName` + `env`) map
Secret Manager versions to env names, matching real Cloud Build. A step receives
a secret only when it lists that name in `secretEnv`. Resolution runs as the
build service account and requires `secretmanager.versions.access` on the secret
resource. Missing bindings, missing `secretEnv` names, or IAM deny fail the
build. `availableSecrets` alone does not inject into steps that omit `secretEnv`.

When host-gateway inject is on, the step also gets gcloud endpoint overrides
pointing at `http://host.docker.internal:4588/`
(`CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS`,
`CLOUDSDK_API_ENDPOINT_OVERRIDES_IAM`, `CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE`)
and `STORAGE_EMULATOR_HOST=host.docker.internal:4588`. IAM Credentials stays
on the existing mux: `POST /iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:generateAccessToken`
and `POST /v1/projects/-/serviceAccounts/{email}:generateAccessToken`. Go
leaves `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY` off so unit tests get nil ExtraHosts.
Default Compose sets `${NOCTAXRIS_GCP_INJECT_HOST_GATEWAY:-1}`. Overlay
`compose.lab-host-gateway.yaml` pins `1`. Cloud Run nested one-shot stays
`NetworkMode: none`.

## Status

**lab**: createBuild returns an unfinished Operation with `WORKING` build
metadata; getBuild echoes stored status; cancelBuild / retryBuild / project-scoped
trigger `:run`; triggers CRUD lite; worker pools with host-project
`cloudbuild.workerpools.use` and enforced `NO_PUBLIC_EGRESS`.

## Wire protocol

REST on the shared listener (`http://127.0.0.1:4588`).

| Method | Path |
|--------|------|
| `POST` | `/v1/projects/{p}/builds` |
| `GET` | `/v1/projects/{p}/builds` |
| `GET` | `/v1/projects/{p}/builds/{id}` |
| `GET` | `/v1/projects/{p}/builds/{id}/logs` |
| `POST` | `/v1/projects/{p}/builds/{id}:cancel` |
| `POST` | `/v1/projects/{p}/builds/{id}:retry` |
| `POST`/`GET` | `/v1/projects/{p}/locations/{loc}/builds` (+ `/{id}`, `/{id}/logs`, `/{id}:cancel`, `/{id}:retry`) |
| `POST`/`GET` | `/v1/projects/{p}/triggers` |
| `GET`/`DELETE` | `/v1/projects/{p}/triggers/{id}` |
| `POST` | `/v1/projects/{p}/triggers/{id}:run` |
| `POST`/`GET`/`DELETE` | `/v1/projects/{p}/locations/{loc}/triggers[/{id}]` (shared mux with Eventarc; body shape selects Cloud Build vs Eventarc on create) |
| `POST` | `/v1/projects/{p}/locations/{loc}/triggers/{id}:run` |
| `POST`/`GET` | `/v1/projects/{p}/locations/{loc}/workerPools[/{pool}]` |

Triggers use classic project-scoped paths and regional `.../locations/.../triggers`.
Regional create dispatches by body: Eventarc-shaped (`eventFilters` /
`destination` / `transport` / `channel`) goes to Eventarc; otherwise Cloud Build.
Colon methods use `splitColonAction`.

`create` / `retry` / `:run` request body yields an Operation:

```json
{"name":"operations/...","done":false,"metadata":{"@type":"...BuildOperationMetadata","build":{"status":"WORKING","steps":[{"status":"WORKING",...}],...}}}
```

The Operation is always `WORKING` when returned. After the runner finishes,
getBuild is `SUCCESS` or `FAILURE` (or still `WORKING` if the nested engine is
missing). `cancel` returns `status=CANCELLED` with step statuses marked
`CANCELLED` (get does not advance cancelled builds). Request `substitutions`,
`logs`, `logUrl`, and `availableSecrets` persist on the build JSON and echo on
get.

## Authz

Checked on `projects/{project}`:

- `cloudbuild.builds.create|get|list|update` (`update` for cancel)
- `cloudbuild.triggers.create|get|list|delete`

`:run` requires `cloudbuild.builds.create`.

`createBuild` and `retryBuild` require `iam.serviceAccounts.actAs` on the build
identity (or the parent project): a named `serviceAccount`, or the default
Compute Engine SA when `serviceAccount` is omitted.

Trigger `create` and `:run` also require `iam.serviceAccounts.actAs` on the
trigger's service account (or the default Compute Engine SA when the trigger
omits one). A principal with only `cloudbuild.builds.create` cannot start a
build as another SA without actAs.

Worker pools live in a host project that must exist as a CRM row
(`POST /v3/projects` or store create). Create stores `NO_PUBLIC_EGRESS=true` on
the pool. Missing host project on pool create or on pooled `createBuild` /
`retryBuild` is fail closed (`FailedPrecondition`). `createBuild` and
`retryBuild` with `options.pool.name` require `cloudbuild.workerpools.use` on
that host project (not the caller project).
`:retry` copies the original build request (`BuildJSON`); a pooled retry whose
pool is missing is fail closed (`FailedPrecondition`). Private-pool public
egress is denied unless `NO_PUBLIC_EGRESS` is explicitly `false`. Default
httpegress already allows loopback `:4588` and `host.docker.internal:4588`,
and denies the open internet unless
`NOCTAXRIS_GCP_HTTP_EGRESS=1` plus an exact allowlist.

## Emulator limits

- Missing nested engine never yields `SUCCESS`
- Nested step images are allowlisted only (no arbitrary `gcr.io/cloud-builders/*` pull unless listed)
- Host `docker.sock` is never mounted
- Nested steps get a minted build-SA `CLOUDSDK_AUTH_ACCESS_TOKEN`, not the operator root token
- `:run` does not check out SCM; it creates a WORKING build and runs the same step path
- Logs URL points at buffered `GET .../builds/{id}/logs`; there is no live stream
- Regional create shares the path with Eventarc (body-shape dispatch); list merges both inventories when authorized

## Deferred depth

- SCM webhooks, GitHub/GitLab triggers, and source fetch
- Build attestations and SLSA/provenance
- Build approvals
- Live log streaming beyond the buffered stdout text

## Verification / CLI smoke

```bash
go test ./internal/services/cloudbuild/ ./internal/compute/ ./internal/kernel/httpegress/ ./internal/store/ -count=1
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
OP=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/builds" \
  -d '{"steps":[{"name":"alpine:3.23","args":["true"]}]}')
echo "$OP"
# Extract build id from metadata.build.id. Without NOCTAXRIS_GCP_DOCKER_HOST, get stays WORKING:
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/builds/$BUILD_ID"
curl -s -H "Authorization: Bearer $TOKEN" -X POST \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/builds/$BUILD_ID:cancel" -d '{}'
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/triggers" \
  -d '{"name":"demo-trigger","filename":"cloudbuild.yaml"}'
curl -s -H "Authorization: Bearer $TOKEN" -X POST \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/triggers/demo-trigger:run" \
  -d '{"branchName":"main"}'
```
