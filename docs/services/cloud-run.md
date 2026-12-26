# Cloud Run

Lab Cloud Run Admin API v2 REST for services, revisions, and jobs, plus a
Knative Serving v1 facade over the same store (for `gcloud run`). Service
create/update on v2 returns a completed Operation (`done: true` + `response`);
GET returns the service. Terraform:
`cloud_run_v2_custom_endpoint = "http://127.0.0.1:4588/v2/"` (see
`tests/terraform/stacks/lab-run`).

## Mock vs nested `:invoke`

| Mode | When | Behavior |
|------|------|----------|
| Mock (default) | `NOCTAXRIS_GCP_DOCKER_HOST` empty | In-process theatre only; no container start; no host `docker.sock` |
| Mock (forced) | `template.labResponseBody` set (or `RESPONSE_BODY` env) | Nested path skipped even if Docker host is configured |
| Nested (opt-in) | `NOCTAXRIS_GCP_DOCKER_HOST` + `NOCTAXRIS_GCP_DOCKER_CERT_PATH` set; no `labResponseBody` | `DockerInvoker` one-shot via TLS DinD; host `docker.sock` / `unix://` / `npipe://` refused |
| Nested soft-fail | Nested dial/run fails; `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED` unset | Falls back to mock; response may include `engine` detail |
| Nested fail-closed | Nested dial/run fails; `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED=1` or `true` | Hard error; no mock fallback |

## Nested long-lived HTTP

A service with a container image and none of `template.labResponseBody` or
`RESPONSE_BODY` runs as a long-lived nested container when the engine is
configured (`NOCTAXRIS_GCP_DOCKER_HOST` and `NOCTAXRIS_GCP_DOCKER_CERT_PATH`) and the
first container declares a port, `command`, or `args`. An image with none of
those keeps the one-shot nested `:invoke` path above.

| Step | Behavior |
|------|----------|
| Admission | Binary Authorization is consulted on create and patch first. Denied images never reach the engine. |
| Image | Must pass the pull allowlist (`python:3.13-slim-bookworm` is pinned by default, extend with `NOCTAXRIS_GCP_IMAGE_PULL_ALLOWLIST`). An image already present in the engine is used without a registry pull, so a digest-pinned or exact-ref allowlisted image can be loaded into the engine ahead of time. |
| Start | Container joins the lab bridge with the container port published on the engine (ephemeral host port, or `NOCTAXRIS_GCP_RUN_PUBLISH_PORT` when set). Container port comes from `ports[0].containerPort` (default 8080) and is passed as `PORT`. `command` maps to the entrypoint and `args` to the command. Template env is passed through. When `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY` is `1`/`true` the container gets `host.docker.internal:host-gateway` so it can reach the lab API on `:4588`. |
| URI | `service.uri` is `http://127.0.0.1:4588/run/{project}/{location}/{service}/`. When `NOCTAXRIS_GCP_RUN_PUBLIC_URI_BASE` is a valid `http(s)` URL (for example `http://127.0.0.1:8091` when the engine port is host-published), `service.uri` is that base followed by `/`. Admin API v2 GET and list responses rewrite a stored `uri` to `http://<request Host>` plus the stored path; create/update Operation responses and Knative responses keep the stored URI. |
| Patch | Template patch removes the prior container and starts a new one. Traffic-only patch leaves it running. |
| Delete | Service delete force-removes the container. |
| Failure | Start failure keeps the mock `:invoke` URI unless `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED` is `1`/`true`. Then create returns `FAILED_PRECONDITION` and the new service is rolled back. A failed patch returns the same error and the service reverts to mock URI. |

`:invoke` on a nested service keeps IAM (`run.routes.invoke`) and proxies the
method, query, and body to `/` on the container. The browser route
`ANY /run/{project}/{location}/{service}/{path...}` skips required Bearer in
middleware (same public-path shape as `/lb/` and `/cdn/`), but Invoker is still
enforced before proxy: a Bearer with `run.routes.invoke` on the service or
project, or an `allUsers` Invoker binding. Anonymous callers without `allUsers`
Invoker get 403. The route is served only while a nested container is recorded
for the service, otherwise 404. Keep the listener on loopback on shared hosts.
`Authorization` and `Proxy-Authorization` are stripped only after Invoker allow,
and client `X-Forwarded-*` headers are replaced.

The recorded engine port is stable only while the engine keeps its bindings.
Set `NOCTAXRIS_GCP_RUN_PUBLISH_PORT` to pin it. A pinned port supports one
nested Run service per engine.

## Status

**lab** — services CRUD with traffic metadata, jobs CRUD theatre, revision list,
service IAM get/set, Knative Serving v1 list/get/create/replace/delete, Admin v2
GET/list URI host rewrite, response fixture-field stripping, `:invoke` mock with
status/delay theatre and opt-in nested DinD one-shot
(`NOCTAXRIS_GCP_DOCKER_HOST`).

## Wire protocol

REST on the shared listener (`http://127.0.0.1:4588`).

### Admin API v2

| Method | Path |
|--------|------|
| `POST` | `/v2/projects/{p}/locations/{loc}/services?serviceId=` |
| `GET` | `/v2/projects/{p}/locations/{loc}/services` |
| `GET` | `/v2/projects/{p}/locations/{loc}/services/{svc}` |
| `PATCH` | `/v2/projects/{p}/locations/{loc}/services/{svc}` |
| `DELETE` | `/v2/projects/{p}/locations/{loc}/services/{svc}` |
| `GET` | `/v2/projects/{p}/locations/{loc}/services/{svc}/revisions` |
| `GET` | `/v2/projects/{p}/locations/{loc}/services/{svc}/revisions/{revision}` |
| `GET` | `/v2/projects/{p}/locations/{loc}/operations` and `.../operations/{operation}` (completed service operations) |
| `GET` | `/v2/projects/{p}/locations` and `/v2/projects/{p}/locations/{location}` |
| `POST`/`GET` | `/v2/projects/{p}/locations/{loc}/services/{svc}:invoke` |
| `GET`/`POST` | `.../services/{svc}:getIamPolicy` / `:setIamPolicy` / `:testIamPermissions` |
| `POST` | `/v2/projects/{p}/locations/{loc}/jobs?jobId=` |
| `GET` | `/v2/projects/{p}/locations/{loc}/jobs` |
| `GET`/`PATCH`/`DELETE` | `/v2/projects/{p}/locations/{loc}/jobs/{job}` |
| `GET` | `/computeMetadata/v1` and `/computeMetadata/v1/...` (`Metadata-Flavor: Google`) |

Admin API v2 service GET and list requests rewrite the returned `uri` scheme/host
to `http://<request Host>` when the stored `uri` has a host (the path is kept).
Create/update Operation `response` objects and Knative responses return the
stored URI unchanged. Revision list/get responses use sanitized template fields
and allocate a stable revision UID derived from the revision resource name; lab
template fields (`labResponseBody`, `labStatusCode`, `labDelayMs`) never appear
in revision JSON. Service `:invoke` is IAM-gated like the browser `/run/` route:
anonymous callers succeed when the service has `invokerIamDisabled` or an
`allUsers` `roles/run.invoker` binding, and otherwise receive 403.

### Knative Serving v1

Namespace is the project id. Location comes from the request `Host`: a leading
`{region}-` prefix when present (for example `us-central1-run.googleapis.com` or
`us-central1-127.0.0.1`), otherwise `us-central1`. Responses use Knative
envelopes (`apiVersion` / `kind` `Service` / `ServiceList` / `Revision` /
`RevisionList`). Conditions use status `True` / `False`. Revision names are the
short form (`{service}-{generation}`). `template.serviceAccount` maps to
`spec.template.spec.serviceAccountName`.

| Method | Path |
|--------|------|
| `GET` / `POST` | `/apis/serving.knative.dev/v1/namespaces/{project}/services` |
| `GET` / `PUT` / `DELETE` | `/apis/serving.knative.dev/v1/namespaces/{project}/services/{name}` |
| `GET` | `/apis/serving.knative.dev/v1/namespaces/{project}/revisions` (`labelSelector=serving.knative.dev/service=ID`) |
| `GET` / `DELETE` | `/apis/serving.knative.dev/v1/namespaces/{project}/revisions/{name}` |
| `GET` | `/apis/serving.knative.dev/v1/namespaces/{project}/configurations` and `.../configurations/{name}` (read-only Service mirrors) |
| `GET` | `/apis/serving.knative.dev/v1/namespaces/{project}/routes` and `.../routes/{name}` (read-only Service mirrors) |

When using `gcloud config set api_endpoint_overrides/run http://127.0.0.1:4588/`,
gcloud may send `Host: us-central1-127.0.0.1`. Point that host at loopback
(hosts file or cloud-hosts TLS) so the region prefix resolves.

Create/patch may include `traffic` (percent allocation to latest/revision). Optional lab fields:

| Field | Effect on `:invoke` |
|-------|---------------------|
| `template.labResponseBody` | Static JSON body |
| env `RESPONSE_BODY` | Same, if `labResponseBody` unset |
| `template.labStatusCode` | HTTP status (default 200) |
| env `RESPONSE_STATUS` | Same as `labStatusCode` |
| `template.labDelayMs` | Sleep theatre before respond (capped at 5000) |
| env `RESPONSE_DELAY_MS` | Same as `labDelayMs` |

Admin API v2 service responses (including create/update Operation `response`
objects) strip `labResponseBody`, `labStatusCode`, and `labDelayMs` from
`template` and `template.metadata.annotations`. Knative Service, Configuration,
Revision, and Route responses omit the same annotation keys. Stored template
values still drive mock `:invoke` and the mock-vs-nested choice.

Otherwise invoke returns `{"ok":true,"service":"..."}` without template env. Nested engine detail also omits env. Last invoke stores method, path, query, headers (Authorization omitted), and body.

Jobs are control-plane theatre only (template stored; no execution).

Create and patch on services and jobs consult Binary Authorization for every
non-empty container image in the template, including job
`template.template.containers` (Google Cloud applies an `ENFORCED` policy to
both). Under `ENFORCED`, admit requires a Container Analysis occurrence with
exact `resourceUri` match, `kind=ATTESTATION`, and a non-empty `noteName`
(optional attestor note match when configured). Non-attestation kinds and empty
`noteName` deny. Empty container list (or no image) under `ENFORCED` is also
deny. The lab does not verify attestation signatures. Default (no policy, or a
mode without `ENFORCED`) admits. Occurrence `POST` still requires a Bearer
principal with `containeranalysis.occurrences.create` (not a public path);
create rejects empty `noteName` for attach.

Metadata IMDS accepts `Metadata-Flavor: Google`; missing the header or sending
`X-Forwarded-For` returns HTTP 403. Standard keys include project id/numeric
project id, instance id/name/hostname/zone/machine type, network interfaces,
service-account listing/scopes, and recursive JSON (`?recursive=true`). With
`NOCTAXRIS_GCP_STRIP_PRODUCT=1`, instance name/hostname use `compute-runtime`
and `compute-runtime.c.<project>.internal`.
Identity is `runtime@{project}.iam.gserviceaccount.com`. Email, scopes, and
account listing are available on the shared listener. `.../token` mints a
Bearer for that SA and `.../identity?audience=...&format=standard|full` mints a
lab-key-signed RS256 OIDC ID token (standard includes email/email_verified; full
adds `google.compute_engine` project/instance claims and optional `licenses`),
both only when the TCP peer is link-local (GCE IMDS shape). Host alone on the
shared listener is not enough (wall-clock expiry; token value is random).
Nested step identity uses `labtoken.Mint` / `CLOUDSDK_AUTH_ACCESS_TOKEN`, not
this route.

Related REST (same listener):

| Method | Path |
|--------|------|
| `GET` / `POST` | `/v1/projects/{p}/occurrences` (Container Analysis; see [container-analysis.md](container-analysis.md)) |
| `GET` | `/v1/projects/{p}/occurrences/{id}` |
| `GET` | `/v1/projects/{p}/occurrences:vulnerabilitySummary` |
| `GET` / `PUT` | `/v1/projects/{p}/policy` (Binary Authorization) |

Point gcloud Artifact Analysis clients at the lab with
`api_endpoint_overrides/containeranalysis` (or
`CLOUDSDK_API_ENDPOINT_OVERRIDES_CONTAINERANALYSIS`). List filters may match
bare and `https://` `resourceUrl` forms; Binary Authorization admit still
requires an exact stored `resourceUri`.

## Authz

Checked on `projects/{project}` for control-plane actions:

- `run.services.create|get|list|update|delete|getIamPolicy|setIamPolicy` (locations list/get use `run.services.list` / `run.services.get`)
- `run.revisions.get|list|delete` (Knative revision paths; viewer gets get/list)
- `run.jobs.create|get|list|update|delete`

### Cloud Run v2 locations and routing

`GET /v2/projects/{project}/locations` lists the lab locations
(`us-central1`, `us-east1`, `us-west1`, `europe-west1`, `asia-east1`,
`asia-northeast1`) as Location resources, and `GET
/v2/projects/{project}/locations/{location}` returns one location or 404.
Unrecognized `/v2/projects`, `/v2/projects/{project}`, and
`/v2/projects/{project}/...` paths return the Cloud Run JSON 404 envelope
instead of falling through to the Docker Registry V2 handler.

REST `:setIamPolicy` requires a top-level `policy` object; a body without
`policy` returns HTTP 400 and leaves the stored policy unchanged. Service JSON
exposes top-level `annotations` and `ingress` derived from template metadata
annotations, and creating a service with an empty template ensures the default
compute service account row. Service `:testIamPermissions` rejects wildcards
and returns an empty list for a missing service. Unrecognized Admin v2
`/v2/projects/{p}/locations/{loc}/...` methods return Cloud Run JSON 404s
(`Requested entity was not found.`) rather than Docker Registry errors.

`:invoke` and the `/run/` nested browser proxy both use Invoker
(`run.routes.invoke`) on the **service resource** and the project unless the service has `invokerIamDisabled: true` (from create/patch body or template annotation `run.googleapis.com/invoker-iam-disabled: "true"`), in which case `:invoke` and `/run/` still require the service to exist but skip Invoker IAM. An
authenticated caller is allowed when that caller holds the permission or
when `allUsers` does. Anonymous `/run/` callers need an `allUsers` Invoker
binding unless `invokerIamDisabled` is true. `run.services.get` and
`run.services.getIamPolicy` do not grant
`run.services.list`. Without a project or service Invoker binding, invoke
and `/run/` are denied. Root skips IAM evaluation.

Knative create/replace runs the same Binary Authorization `admitTemplate` check
as Admin API v2.

## Emulator limits

- Default invoke never starts a container (`NOCTAXRIS_GCP_DOCKER_HOST` empty)
- Nested DinD is opt-in via allowlisted `tcp://` host + TLS cert dir only; host
  `docker.sock` / `unix://` / `npipe://` are rejected
- Nested dial/run failures soft-fail to mock (`engine.detail`) unless
  `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED` is `1`/`true` (hard error, no mock)
- `template.labResponseBody` forces mock even when the engine is configured
- Nested long-lived HTTP has no readiness probe, scale-to-zero, revision traffic
  split, or request timeout beyond the proxy defaults. Requests sent before the
  app listens return 502
- The `/run/` browser route skips middleware Bearer but still requires Invoker
  (principal or `allUsers`) before proxy (see Nested long-lived HTTP)
- Domain mappings and worker pools are not implemented
- Service IAM get/set is stored; Invoker is evaluated on `:invoke` and on `/run/`
  (no unauthenticated invoke without an Invoker binding)

## Deferred depth

- Traffic percent enforcement beyond stored metadata
- Official gRPC `run.googleapis.com` surface
- Knative Domains and Jobs v1

## Verification / CLI smoke

```bash
go test ./internal/services/cloudrun/ ./internal/compute/ ./internal/kernel/authz/ ./internal/server/ -run 'CloudRun|Knative|MockInvoker|RunAndFunctionsInvoker|BinaryAuthorization' -count=1
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
# Mock path (labResponseBody skips nested even if DOCKER_HOST is set):
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v2/projects/noctaxris-gcp-local/locations/us-central1/services?serviceId=demo" \
  -d '{"template":{"containers":[{"image":"demo"}],"labResponseBody":"{\"ok\":true}","labStatusCode":200},"traffic":[{"type":"TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST","percent":100}]}'
curl -s -H "Authorization: Bearer $TOKEN" -H "Host: us-central1-127.0.0.1" \
  "http://127.0.0.1:4588/apis/serving.knative.dev/v1/namespaces/noctaxris-gcp-local/services"
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v2/projects/noctaxris-gcp-local/locations/us-central1/services/demo:setIamPolicy" \
  -d '{"policy":{"bindings":[{"role":"roles/run.invoker","members":["serviceAccount:invoker@example.com"]}],"etag":"ACAB"}}'
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v2/projects/noctaxris-gcp-local/locations/us-central1/services/demo:invoke" \
  -d '{}'
# gcloud (after api_endpoint_overrides/run + Host quirk hosts/cloud-hosts):
# gcloud run services list --project=noctaxris-gcp-local --region=us-central1
# Nested path: default compose.yaml engine + service without labResponseBody; see docs/configuration.md
```
