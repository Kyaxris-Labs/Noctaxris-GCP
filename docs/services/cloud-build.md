# Cloud Build

Emulator Cloud Build REST v1 for builds and triggers. createBuild stores
`WORKING` and runs steps on the nested engine (same family as Cloud Run
`:invoke`). getBuild returns the stored status. It does not flip WORKING to
SUCCESS by itself.

## Nested engine vs missing engine

| Mode | When | Behavior |
|------|------|----------|
| Nested | `NOCTAXRIS_GCP_DOCKER_HOST` set (Compose default) and step images pass `AllowImagePull` | `compute.Client.RunBuildStep` on TLS DinD. Host `docker.sock` / `unix://` / `npipe://` refused. Steps join a private per-build Docker network with a metadata credential shim; ExtraHosts `host.docker.internal:host-gateway` when `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY=1` (Compose default). |
| Missing engine | `NOCTAXRIS_GCP_DOCKER_HOST` empty and no test-injected runner | Status stays `WORKING` with `statusDetail` `nested engine not configured`. Never `SUCCESS`. Cancel still works. |
| Private pool `NO_PUBLIC_EGRESS` | `options.pool.name` set (default annotation `true` on pool create) | Step `args` / `env` / `script` http(s) URLs go through `httpegress.Validate`. Public WAN URLs fail the build. Loopback `:4588` and `host.docker.internal:4588` (in-emulator GCS / IAM Credentials) are allowed. Other ports on `host.docker.internal` are denied except lab-internal app port `8080`. Worker metadata URLs and OAuth scope identifiers such as `https://www.googleapis.com/auth/cloudkms` are not treated as public egress; the per-build metadata shim is reachable at `metadata.google.internal` and `metadata`. |

When `NOCTAXRIS_GCP_CLOUDBUILD_REQUIRE_POOL=1`, build create/retry rejects a
request without `options.pool.name` with `FAILED_PRECONDITION` ("a worker pool
is required for builds"), and nested execution also fails closed with
`NO_PUBLIC_EGRESS denied build without a worker pool`. Default off preserves
the standard default-worker-pool behaviour for other labs.

Step images must be pinned lab bases (`alpine:3.23` and the other entries in
`AllowImagePull`) or listed in
`NOCTAXRIS_GCP_IMAGE_PULL_ALLOWLIST`. Unallowlisted images fail the step. An
image already present in the engine is reused without a registry pull; only a
missing image is pulled.

A step's `entrypoint` string sets the nested container entrypoint when the step
has no `script`; `args` are passed as the container command. Empty or
whitespace-only `entrypoint` is ignored. When `script` is present it runs via
`sh -c` and `entrypoint` is not applied.

## Build list and get (GCP-shaped)

`listBuilds` and `getBuild` follow real Cloud Build IAM: any principal with
`cloudbuild.builds.list` / `cloudbuild.builds.get` on the project sees every
build in that project. List accepts `pageSize` / `pageToken` and returns
`nextPageToken`. There is no per-creator ACL. Create still records
`creator_email` and a lab `seed_visible` flag (root create or tag
`noctaxris-seed-history`) for operators; those fields do not filter API list/get.

## Build source, workspace, and logs bucket

`createBuild` and `retryBuild` validate `source` and `logsBucket` syntax.
Execution materializes supported source into a per-build workspace under
`$NOCTAXRIS_GCP_DATA_ROOT/cloudbuild/workspaces/<build-id>` before step 1:

| Source shape | Behavior |
|---|---|
| `source.storageSource` | Reads `bucket`/`object` (optional `generation`; latest when omitted) from the emulator Cloud Storage store and extracts `.zip`, `.tar`, or `.tar.gz` into the workspace. Missing bucket/object/generation fails the build with `FAILED_PRECONDITION`. |
| `source.inline` | Base64-decodes the request value; archives are extracted safely, non-archive bytes are written to `source.txt`. |
| Other shapes | `repoSource`, `gitSource`, `storageSourceManifest`, `connectedRepository`, and `developerConnectConfig` are preserved in build metadata and fail closed during execution with `FAILED_PRECONDITION` instead of being silently ignored. |

Archive extraction rejects absolute paths, `..` traversal, drive/colon paths,
NUL bytes, symlinks, hardlinks, unsupported entry types, oversized archives,
and excessive entry counts. Steps share the workspace: before each nested step
starts, the emulator-side workspace is copied into the step container at
`/workspace` through the Docker API (no shared host mount), and after the step
exits the container's `/workspace` is validated and synced back so later steps
see created, modified, and deleted files. Workspace tar validation rejects
traversal and never extracts through a symlink parent.

When `logsBucket` is set (plain bucket name or `gs://bucket`, optional trailing
slash), each terminal build writes its buffered log to `log-<build-id>.txt` in
that bucket. A missing or unwritable bucket fails the build closed (`FAILURE`
with a `logsBucket` detail); buffered logs remain available through the usual
`/v1/.../builds/{id}/logs` endpoint. Retries use a new build id and therefore a
new log object without overwriting the original.

## Buffered logs

Each build stores a default `logUrl` pointing at the emulator buffered logs
endpoint using the request `Host`: `http://<request-host>/v1/projects/{p}/builds/{id}/logs`
(regional paths use `.../locations/{loc}/builds/{id}/logs`; an empty Host falls
back to `127.0.0.1:4588`). Real Cloud Build returns a Google Cloud
Console/Cloud Logging URL; the emulator substitutes its buffered logs endpoint
instead (`GET` with `cloudbuild.builds.get`, `text/plain`). The runner appends a
short per-step header and stdout; secret env values are never written into the
buffer. Docker multiplex stream frame headers are stripped from every buffered
frame, so the log body contains no stray framing bytes between writes.

## Nested step identity

Each nested step runs as the build service account. The runner parses
`serviceAccount` from the build JSON (email or
`projects/PROJECT/serviceAccounts/EMAIL`). When that field is empty it uses
the project default Compute Engine SA
(`{project}-compute@developer.gserviceaccount.com`). The SA row is ensured,
then `labtoken.Mint` registers a Bearer in the same `access_tokens` table as
IAM `generateAccessToken`. Operator root
`NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` is never injected.

Real Cloud Build attaches step containers to a `cloudbuild` network with an ADC
metadata endpoint. The emulator mirrors that with an isolated per-build Docker
network and a metadata shim reachable at `metadata.google.internal` and
`metadata` on port 80. Requests require `Metadata-Flavor: Google`; the shim
serves `/computeMetadata/v1/project/project-id`,
`/project/numeric-project-id`, `/instance/service-accounts/default/token` as
`{"access_token":"...","expires_in":3600,"token_type":"Bearer"}`,
`/instance/service-accounts/default/{email,scopes}`,
service-account listing/profile paths, and
`/instance/service-accounts/default/identity?audience=...&format=standard|full`
(optionally `licenses=TRUE` with `format=full`). Missing `Metadata-Flavor` or a
request carrying `X-Forwarded-For` returns HTTP 403. The token is the same
build-SA token, scoped to that build network; the shim has no host port and is
removed with the network after the build.

The per-build identity endpoint returns a lab-signed RS256 OIDC ID token
(`iss=https://accounts.google.com`, `sub`/`azp` service-account unique ID,
requested audience, one-hour lifetime; standard format includes `email` and
`email_verified`, full format adds `google.compute_engine` project/instance
claims). It follows Cloud Build's documented ID token requirements: the build
must name an explicit `serviceAccount` (the default service account is
unsupported) and that service account must hold
`iam.serviceAccounts.getOpenIdToken` (for example via
`roles/iam.serviceAccountOpenIdTokenCreator`); otherwise the shim returns HTTP
403. The token verifies with the lab OIDC JWKS, not Google's production
certificate endpoint. See [IAM](iam.md) for IAM Credentials `generateIdToken`.

For emulator compatibility, the runner also sets `CLOUDSDK_AUTH_ACCESS_TOKEN`
on the step env (overwriting a stale value so in-code `gcloud` calls authenticate
as the builder without metadata discovery). That env var is an emulator shim,
not real Cloud Build behavior; real Cloud Build relies on ADC/metadata.

Build `availableSecrets.secretManager` entries (`versionName` + `env`) map
Secret Manager versions to env names, matching real Cloud Build. A step receives
a secret only when it lists that name in `secretEnv`. Resolution runs as the
build service account and requires `secretmanager.versions.access` on the secret
resource. Missing bindings, missing `secretEnv` names, or IAM deny fail the
build. `availableSecrets` alone does not inject into steps that omit `secretEnv`.
`availableSecrets.inline` entries (`kmsKeyName` + `envMap`) decrypt their
KMS-wrapped values through the stored symmetric key; decryption failures fail
the build. Steps execute with working directory `/workspace`.

When host-gateway inject is on, the step also gets gcloud endpoint overrides
pointing at `http://host.docker.internal:4588/`
(`CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS`,
`CLOUDSDK_API_ENDPOINT_OVERRIDES_IAM`, `CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE`)
and `STORAGE_EMULATOR_HOST=host.docker.internal:4588`. These overrides are also
emulator compatibility wiring; real Cloud Build steps use normal Google API
endpoints and ADC. IAM Credentials stays on the existing mux:
`POST /iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:generateAccessToken`
(or `:generateIdToken`) and
`POST /v1/projects/-/serviceAccounts/{email}:generateAccessToken`
(or `:generateIdToken`). Go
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
- Nested steps get a minted build-SA `CLOUDSDK_AUTH_ACCESS_TOKEN`, not the operator root token; that env token and the endpoint overrides are emulator shims alongside the metadata credential path
- The per-build metadata shim serves access tokens, metadata, and lab-key-signed OIDC ID tokens (`/identity`), but identity requires an explicit build service account with `iam.serviceAccounts.getOpenIdToken`; tokens are not signed by Google production keys
- `:run` does not check out SCM; it creates a WORKING build and runs the same step path
- Logs URL points at buffered `GET .../builds/{id}/logs` using the request Host instead of a Cloud Console URL; there is no live stream
- Regional create shares the path with Eventarc (body-shape dispatch); list merges both inventories when authorized
- `logsBucket` accepts bucket names and `gs://bucket`; buffered logs are written to `log-<build-id>.txt`, and a missing or unwritable bucket fails the build closed
- `source.storageSource` and `source.inline` are supported offline; `repoSource`, `gitSource`, `storageSourceManifest`, `connectedRepository`, and `developerConnectConfig` fail closed during execution
- Nested steps receive `/workspace` through Docker API copy and sync rather than a shared host mount; abandoned workspaces stay under the data root
- `availableSecrets.inline` decrypts KMS-wrapped values through the stored symmetric key; missing `projectNumber` in build JSON falls back to the lab project number; steps run with working directory `/workspace`

## Deferred depth

- SCM webhooks and GitHub/GitLab triggers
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
