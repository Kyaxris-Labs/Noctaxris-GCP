# Configuration

All settings use the `NOCTAXRIS_GCP_*` prefix.

| Variable | Default | Description |
|----------|---------|-------------|
| `NOCTAXRIS_GCP_LISTEN` | `127.0.0.1:4588` | Bind address |
| `NOCTAXRIS_GCP_DATA_ROOT` | `/var/lib/noctaxris-gcp` | SQLite + object blobs + audit + per-instance signing key PEMs (`oidc-lab-key.pem`, `sa-signing-key.pem`, mode 0600) |
| `NOCTAXRIS_GCP_MASTER_KEY_FILE` | sibling `…-secrets/master.key` | 32-byte ChaCha20-Poly1305 key path (outside data root) |
| `NOCTAXRIS_GCP_TLS_CERT` | empty | Optional TLS certificate PEM |
| `NOCTAXRIS_GCP_TLS_KEY` | empty | Optional TLS private key PEM |
| `NOCTAXRIS_GCP_ROOT_SERVICE_ACCOUNT` | required at startup | Root principal email |
| `NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` | required at startup | Root Bearer token (held in memory) |
| `NOCTAXRIS_GCP_PROJECT` | `noctaxris-gcp-local` | Default project seeded by EnsureRoot |
| `NOCTAXRIS_GCP_ALLOW_NONLOOPBACK_LISTEN` | unset / false | Permit non-loopback listen without TLS (Compose) |
| `NOCTAXRIS_GCP_ALLOW_MASTER_KEY_IN_DATA_ROOT` | unset / false | Permit master key under data root |
| `NOCTAXRIS_GCP_DOCKER_HOST` | empty | Nested DinD engine URL. Empty disables nested compute (default; unit tests need no Docker). Rejects `unix://`, `npipe://`, and `docker.sock`. Must be `tcp://noctaxris-gcp-engine:2376` or an entry in `NOCTAXRIS_GCP_DOCKER_HOST_ALLOWLIST`. |
| `NOCTAXRIS_GCP_DOCKER_CERT_PATH` | empty | Directory with `ca.pem`, `cert.pem`, and `key.pem` for engine TLS. Required whenever `NOCTAXRIS_GCP_DOCKER_HOST` is set. |
| `NOCTAXRIS_GCP_DOCKER_HOST_ALLOWLIST` | empty | Comma-separated exact `tcp://` URLs allowed in addition to `tcp://noctaxris-gcp-engine:2376`. |
| `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED` | unset / false | Set to `1` or `true` so Cloud Run nested `:invoke` returns an error when the engine dial/run fails instead of soft-failing to mock with `engine.mode: mock` in the body. Default unset keeps soft-fail (unit tests without DinD stay green). |
| `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED` | unset / false | Set to `1` or `true` so Cloud SQL, Managed Kafka, Memorystore Redis, and Cloud Run nested HTTP create returns `FAILED_PRECONDITION` when the nested engine is enabled but dial/start fails (resource is rolled back). Default unset keeps soft-fail to theatre host/READY/ACTIVE (unit tests without DinD stay green). Distinct from `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED`. |
| `NOCTAXRIS_GCP_RUN_PUBLISH_PORT` | empty (ephemeral) | Engine host port (1-65535) published for Cloud Run nested long-lived HTTP. Unset uses an ephemeral port. A fixed port supports one nested Run service per engine. See [Cloud Run](services/cloud-run.md). |
| `NOCTAXRIS_GCP_RUN_PUBLIC_URI_BASE` | empty | `http(s)` base URL used as `service.uri` (plus `/`) for nested Cloud Run HTTP when the engine port is host-published, for example `http://127.0.0.1:8091`. Unset or invalid uses `http://127.0.0.1:4588/run/{project}/{location}/{service}/`. |
| `NOCTAXRIS_GCP_IMAGE_PULL_ALLOWLIST` | empty | Comma-separated exact image refs, or registry prefixes ending in `/` (digest `@sha256:` required for registry hosts). Bare substring prefixes without a trailing `/` are rejected. |
| `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY` | unset / false in Go; Compose `${NOCTAXRIS_GCP_INJECT_HOST_GATEWAY:-1}` | Set to `1` or `true` so nested Cloud Build steps get ExtraHosts `host.docker.internal:host-gateway` and gcloud/storage endpoint env pointing at `http://host.docker.internal:4588`. Cloud Run long-lived nested HTTP containers get the same ExtraHosts entry so the app can reach the API. Code default is off (nil ExtraHosts in unit tests). Cloud Run nested one-shot stays `NetworkMode: none`. Nested Cloud Build steps also get a per-build network with the `metadata.google.internal`/`metadata` credential shim independently of this env. Overlay `compose.lab-host-gateway.yaml` pins `1`. |
| `NOCTAXRIS_GCP_HTTP_EGRESS` | empty (off) | Set to `1` to honor `NOCTAXRIS_GCP_HTTP_ALLOWLIST` for Pub/Sub push, Eventarc HTTP, Cloud Tasks, Scheduler, STS OIDC JWKS/discovery fetches, and Cloud Build private-pool step http(s) URLs beyond lab-local URLs. Unset/off: lab catcher paths (`/_noctaxris-gcp/http-catcher...`, `/_lab/http-catcher...`, `/deliveries...` on any host/port), loopback `:4588` `/_noctaxris-gcp/oidc-lab/.well-known/...` and `/_lab/oidc-lab/.well-known/...`, other loopback `:4588` lab-local URLs, and `http(s)://host.docker.internal:4588/...` (allowlist ignored). Port must be `4588`; other ports on `host.docker.internal` are denied. |
| `NOCTAXRIS_GCP_HTTP_ALLOWLIST` | empty | Comma-separated exact HTTP(S) URLs allowed when egress is on. Listed URLs still reject private, loopback, link-local, and metadata hosts; delivery does not follow redirects. Ignored when egress is off. For STS verify, allowlist both the OIDC discovery URL and `jwks_uri` (exact match). |
| `NOCTAXRIS_GCP_STS_VERIFY` | empty (off) | Set to `1` or `true` to fail-closed verify WIF STS `subject_token` as RS256 JWT when the provider has `issuerUri` (JWKS/discovery via `httpegress`). Default off keeps any non-empty token theatre so unit tests and smoke stay green. Empty `issuerUri` stays theatre even when verify is on. Built-in issuer `http://127.0.0.1:4588/_noctaxris-gcp/oidc-lab` (or `/_lab/oidc-lab`; discovery + JWKS on the lab listener) needs no egress allowlist on loopback. |
| `NOCTAXRIS_GCP_AUDIT_INJECT` | empty (off) | Set to `1` or `true` to enable lab `POST /_noctaxris-gcp/lab/auditLogs:inject` (still requires Bearer root). Default off returns `PERMISSION_DENIED`. See [services/cloud-audit-logs.md](services/cloud-audit-logs.md). |
| `NOCTAXRIS_GCP_LAB_FORENSICS` | empty (off) | Set to `1` or `true` to enable `POST /_noctaxris-gcp/lab/clock:freeze`, `:unfreeze`, `:set`, and `POST /_noctaxris-gcp/lab/bulkSeed` (Bearer root). Audit and log timestamps use the lab clock. Bearer token expiry and HMAC or signature skew stay wall clock. See [services/cloud-audit-logs.md](services/cloud-audit-logs.md). |
| `NOCTAXRIS_GCP_LAB_STANDALONE` | empty (off) | Set to `1` or `true` to register `POST /_noctaxris-gcp/lab/projects:seedStandalone` and `POST /_noctaxris-gcp/lab/iamBindingAllowlist`. The paths are not public. Only the exact root Bearer token may call them. The seed creates a standalone project with no parent and a service account that is `roles/owner` on that project only. The allowlist limits new members on one secret or Cloud KMS crypto key. See [services/resourcemanager.md](services/resourcemanager.md). |
| `NOCTAXRIS_GCP_LOGS_INJECT` | empty (off) | Set to `1` or `true` to enable lab `POST /_noctaxris-gcp/lab/logs:inject` for non-CAL log planes (Bearer root). Default off returns `PERMISSION_DENIED`. See [services/logging.md](services/logging.md). |
| `NOCTAXRIS_GCP_CLOUD_HOSTS` | unset / false | Second TLS listener with googleapis SANs (`cloudresourcemanager.googleapis.com`, `iam.googleapis.com`, `serviceusage.googleapis.com`, `storage.googleapis.com`, `compute.googleapis.com`, `logging.googleapis.com`, `iamcredentials.googleapis.com`, plus `oauth2.googleapis.com` / `www.googleapis.com`) |
| `NOCTAXRIS_GCP_CLOUD_HOSTS_LISTEN` | `127.0.0.1:8443` when cloud hosts is on | Cloud-hosts TLS bind. Keep loopback unless `NOCTAXRIS_GCP_ALLOW_NONLOOPBACK_LISTEN=1` |
| `NOCTAXRIS_GCP_STRIP_PRODUCT` | unset / false | Set to `1` or `true` to hide product branding on ops probes, public lab routes, lab TLS CA, seeded organization, lab OIDC key id, and Compute metadata instance name/hostname. Serves only `GET /_lab/health`, `/_lab/ready`, `/_lab/version` (same bodies as the product paths). Product `/_noctaxris-gcp/health|ready|version` are not registered. Product `/_noctaxris-gcp/http-catcher` and `/_noctaxris-gcp/oidc-lab/.well-known/...` are not registered (404); neutral `/_lab/http-catcher`, `/_lab/oidc-lab/.well-known/...`, and `/deliveries` remain public. Compute metadata instance name/hostname become `compute-runtime` and `compute-runtime.c.<project>.internal` (full identity claim `instance_name` uses the same); default stays `noctaxris-gcp-runtime` / `noctaxris-gcp-runtime.c.<project>.internal`. Root SA `displayName` becomes `Root` (default `Noctaxris-GCP root`). Lab CA subject becomes CN `Lab CA`, O `Lab` (default `Noctaxris-GCP Lab CA` / `Noctaxris-GCP`). The seeded CRM organization becomes `organizations/lab-org` (id `lab-org`, display name `Lab Org`) and the default project parent follows it (default `organizations/noctaxris-gcp-org`). Lab OIDC JWTs and JWKS use `kid` `lab-oidc-key` (default `noctaxris-gcp-oidc-lab`). Binary `healthcheck` probes `/_lab/ready` when set. Other non-public `/_noctaxris-gcp/...` lab routes (inject, seed) are unchanged. |
| `NOCTAXRIS_GCP_SCC_INJECT` | empty (off) | Set to `1` or `true` to enable lab `POST /_noctaxris-gcp/lab/securitycenter:injectFindings`. Default off returns PermissionDenied. |
| `NOCTAXRIS_GCP_VPCSC_ENFORCE` | empty (off) | Set to `1` or `true` to deny cross-perimeter calls when a service perimeter restricts the API (dry-run `spec` included). Applies to GCS upload/copy, Pub/Sub publish, Cloud KMS decrypt, IAM Credentials mint/sign, and marketed create paths that call `RequireProjectAPIGates`. STS is not perimeter-restricted. Default off keeps Access Context Manager CRUD theatre only. See [services/access-context-manager.md](services/access-context-manager.md). |
| `NOCTAXRIS_GCP_VPCSC_LOCK_PERIMETER_FIELDS` | empty (off) | Set to `1` or `true` so service perimeter PATCH calls may add resources or restricted services but cannot remove the resources/restrictedServices recorded when the perimeter was created. Refused writes return `FAILED_PRECONDITION` and leave the perimeter unchanged. |
| `NOCTAXRIS_GCP_KMS_PRESERVE_BINDINGS` | empty (off) | Set to `1` or `true` so Cloud KMS `setIamPolicy` records the first written policy baseline and non-root callers cannot remove any baseline role/member pair (additions are allowed). Refused writes return `FAILED_PRECONDITION`; root remains able to rewrite the baseline. |
| `NOCTAXRIS_GCP_CLOUDBUILD_REQUIRE_POOL` | empty (off) | Set to `1` or `true` so Cloud Build create/retry requires `options.pool.name`. Unpooled builds return `FAILED_PRECONDITION` and nested execution fails closed with `NO_PUBLIC_EGRESS denied build without a worker pool`. |

EnsureRoot also seeds lab organization `organizations/noctaxris-gcp-org` and sets
the default project's parent to that organization. With
`NOCTAXRIS_GCP_STRIP_PRODUCT=1` the seeded organization is
`organizations/lab-org` (id `lab-org`, display name `Lab Org`) and the default
project parent follows it. Folders CRUD lite attaches under that parent. A
standalone project (`NOCTAXRIS_GCP_LAB_STANDALONE`) stores an empty parent, so
organization IAM does not apply to it. See
[services/resourcemanager.md](services/resourcemanager.md).

## Compose

`docker/compose.yaml` sets:

- `NOCTAXRIS_GCP_LISTEN=0.0.0.0:4588`
- `NOCTAXRIS_GCP_ALLOW_NONLOOPBACK_LISTEN=1`
- `NOCTAXRIS_GCP_DATA_ROOT=/var/lib/noctaxris-gcp`
- `NOCTAXRIS_GCP_MASTER_KEY_FILE=/var/lib/noctaxris-gcp-secrets/master.key`
- Host publish `${NOCTAXRIS_GCP_PUBLISH_ADDR:-127.0.0.1}:4588:4588`
- Volumes: data + secrets + engine certs
- `read_only: true` and `tmpfs: /tmp`
- No `docker.sock`
- Nested engine on by default (`NOCTAXRIS_GCP_DOCKER_HOST=tcp://noctaxris-gcp-engine:2376`)
- Compose fail-closed: `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED=1`, `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED=1`
- Cloud Build ExtraHosts inject on by default (`NOCTAXRIS_GCP_INJECT_HOST_GATEWAY` `${...:-1}`). Go still defaults off.

### Nested engine

From `docker/`:

```bash
docker compose -f compose.yaml --env-file .env up --build
```

Default Compose starts restricted DinD (`noctaxris-gcp-engine`, `privileged: false`)
and sets `NOCTAXRIS_GCP_DOCKER_HOST` / `NOCTAXRIS_GCP_DOCKER_CERT_PATH`. The engine
API stays on the Compose network (no host publish of 2375/2376). Bare binary /
unit tests leave `NOCTAXRIS_GCP_DOCKER_HOST` empty (mock/theatre). If nested
containers fail on your host:

```bash
docker compose -f compose.yaml -f compose.engine-privileged.yaml --env-file .env up --build
```

`compose.engine.yaml` is a thin compatibility overlay (API env + depends_on only;
engine already in base). Prefer plain `compose.yaml`. See [security-defaults.md](security-defaults.md).

Copy `docker/.env.example` to `docker/.env` and replace the example root pair
before starting. Startup refuses that pair on the non-loopback container bind.

## Client endpoints

| Client | How to point at the lab |
|--------|-------------------------|
| curl / raw HTTP | `http://127.0.0.1:4588` + `Authorization: Bearer <token>` |
| Cloud Storage SDK | `STORAGE_EMULATOR_HOST=127.0.0.1:4588` |
| Pub/Sub SDK | `PUBSUB_EMULATOR_HOST=127.0.0.1:4588` |
| Firestore SDK | `FIRESTORE_EMULATOR_HOST=127.0.0.1:4588` (when the client honors it) |
| Datastore SDK | `DATASTORE_EMULATOR_HOST=127.0.0.1:4588` |
| Firebase Auth | `FIREBASE_AUTH_EMULATOR_HOST=127.0.0.1:4588` |
| Secret Manager / KMS / Logging | `option.WithEndpoint("127.0.0.1:4588")` + Bearer |
| Cloud Run / Functions / Scheduler / Tasks | `option.WithEndpoint("127.0.0.1:4588")` + Bearer |
| BigQuery / Monitoring / Eventarc | `option.WithEndpoint("127.0.0.1:4588")` + Bearer |
| Artifact Registry / Cloud Build / Workflows / Spanner / App Engine | `option.WithEndpoint("127.0.0.1:4588")` + Bearer |
| Compute Engine | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/compute/v1/...`; no nested VMs) |
| Cloud DNS | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/dns/v1/...`) |
| Dataflow | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/v1b3/...`; job theatre only) |
| Cloud Bigtable Admin | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST Admin API v2; no data plane) |
| Memorystore Redis | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/v1/.../locations/.../instances`; theatre host by default; optional nested Redis via DinD) |
| Cloud SQL | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/sql/v1/...`; optional nested Postgres/MySQL via DinD) |
| Managed Kafka | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/v1/.../locations/.../clusters`; optional nested Redpanda via DinD) |
| GKE | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/container/v1/.../clusters`; optional k3s one-shot via DinD) |
| HTTP(S) LB / Cloud CDN | Bearer on control plane; public loopback dataplane `/lb/...` and `/cdn/...` on `:4588` |
| Filestore | Base URL must include `/file/v1/` (e.g. `http://127.0.0.1:4588/file/v1/`); bare host misses the lab path prefix (no NFS) |
| Vertex AI | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/v1/projects/.../publishers/google/models/{id}:predict` / `:generateContent`; allowlisted model ids only) |
| Cloud Armor | Same Compute Engine endpoint (`/compute/v1/.../global/securityPolicies`); ByteMatchSet `:validate` is lab preview only (no edge enforce) |
| Certificate Manager | `option.WithEndpoint("127.0.0.1:4588")` + Bearer (REST `/v1/projects/.../locations/...`; create returns completed Operation) |
| Other Google clients | `option.WithEndpoint("127.0.0.1:4588")` (or language equivalent) + Bearer |
| Prowler GCP | `CLOUDSDK_AUTH_ACCESS_TOKEN` and `GOOGLE_CLOUD_PROJECT`, plus Host/SNI. gcloud `api_endpoint_overrides` do not move Prowler's `googleapiclient.discovery` clients |
| Terraform Google provider | Custom endpoints with versioned path suffixes (see below) |

Artifact Registry Docker Registry V2 routes (`/v2`, `/v2/...`) also accept
Docker-style HTTP Basic credentials: username `oauth2accesstoken`, `oauth2`, or
`_token`, with the lab token as the password. See
[services/artifact-registry.md](services/artifact-registry.md).

Cloud Build and Eventarc share regional
`.../locations/{loc}/triggers` on the mux: create selects by body shape
(Eventarc keys vs Cloud Build). Project-scoped `/v1/projects/{p}/triggers` remains
Cloud Build only. See [services/cloud-build.md](services/cloud-build.md) and
[services/eventarc.md](services/eventarc.md).

### Terraform custom endpoints

Point hashicorp/google at the lab (Bearer via `GOOGLE_OAUTH_ACCESS_TOKEN`).
Suffixes match provider product BaseUrl defaults:

```hcl
provider "google" {
  project = "noctaxris-gcp-local"
  region  = "us-central1"

  storage_custom_endpoint        = "http://127.0.0.1:4588/storage/v1/"
  pubsub_custom_endpoint         = "http://127.0.0.1:4588/v1/"
  secret_manager_custom_endpoint = "http://127.0.0.1:4588/v1/"
  cloud_run_v2_custom_endpoint   = "http://127.0.0.1:4588/v2/"
  dns_custom_endpoint            = "http://127.0.0.1:4588/dns/v1/"
  compute_custom_endpoint        = "http://127.0.0.1:4588/compute/v1/"
  # Filestore: provider field is filestore_custom_endpoint (BaseUrl …/v1/).
  # Lab mounts under /file/v1/ (Spanner owns bare /v1/.../instances; Memorystore
  # is location-scoped), so the override must be http://127.0.0.1:4588/file/v1/.
  # Create returns completed Operation theatre; remaining stack gap is the
  # /file/v1/ BaseUrl prefix. See tests/terraform/README.md honest skips.
}
```

| Stack | Resources | Endpoints |
|-------|-----------|-----------|
| `tests/terraform/stacks/lab-storage` | GCS bucket, Secret Manager secret, Pub/Sub topic | `storage` / `pubsub` / `secret_manager` |
| `tests/terraform/stacks/lab-run` | `google_cloud_run_v2_service` (metadata theatre; no containers) | `cloud_run_v2` |
| `tests/terraform/stacks/lab-dns` | `google_dns_managed_zone`, `google_dns_record_set` | `dns` (`…/dns/v1/`) |
| `tests/terraform/stacks/lab-compute` | `google_compute_network` (no VMs) | `compute` (`…/compute/v1/`) |
| `tests/terraform/stacks/lab-armor` | `google_compute_security_policy` (Cloud Armor; `SRC_IPS_V1` rules) | `compute` (`…/compute/v1/`); attribution label off |
| `tests/terraform/stacks/lab-kms` | KMS key ring + crypto key | `kms` |
| `tests/terraform/stacks/lab-bigquery` | BigQuery dataset + table | `big_query` (`…/bigquery/v2/`) |
| `tests/terraform/stacks/lab-iam` | Service account | `iam` (listener root) |
| `tests/terraform/stacks/lab-sql` | Cloud SQL Postgres | `sql` (`…/sql/v1beta4/`) |
| `tests/terraform/stacks/lab-redis` | Memorystore Redis | `redis` |
| `tests/terraform/stacks/lab-kafka` | Managed Kafka cluster (parity; not default `STACKS`) | `managed_kafka` (`…/v1/`) |
| `tests/terraform/stacks/lab-compute-instance` | VPC + VM + boot disk (parity) | `compute` |
| `tests/terraform/stacks/lab-lb-armor` | Armor policy + backend `security_policy` (parity) | `compute` |
| `tests/terraform/stacks/lab-standalone` | One GCS bucket in the seeded standalone project. Opt-in (`STACK=lab-standalone`). Not in the default `STACKS` list or `TF_GCP_PARITY`. Provider `access_token` is the seed token. `project` is the seeded project id. | `storage` (`…/storage/v1/`) |

Cloud Armor is Compute-shaped (`securityPolicies` under `compute_custom_endpoint`).
Lab `byteMatchSet` + `:validate` preview allow/deny; backend attach is metadata via
`securityPolicy` / `setSecurityPolicy` (parity stack `lab-lb-armor`). Filestore Terraform must use
`filestore_custom_endpoint = "http://127.0.0.1:4588/file/v1/"` (not bare `:4588/`
and not Spanner `/v1/.../instances` or Memorystore location-scoped paths). Vertex AI
has no Terraform stack; call REST `:predict` / `:generateContent` with
`api_endpoint_overrides/aiplatform`.

Default `run.sh` stacks omit `lab-kafka`, `lab-compute-instance`, `lab-lb-armor`,
and `lab-standalone`. `lab-kafka`, `lab-compute-instance`, and `lab-lb-armor`
use `STACK=` or `TF_GCP_PARITY=1`. `lab-standalone` is `STACK=lab-standalone`
only. The provider `access_token` is the seed access token, and `project` is
the seeded project id. Not stacked: Bigtable (provider
gRPC admin client vs lab REST `/v2/` + Instance Admin gRPC lite), Filestore (lab
`/file/v1/` path prefix vs provider BaseUrl `…/v1/`). Certificate Manager create
returns completed Operation theatre. See `tests/terraform/README.md`.

### gcloud `api_endpoint_overrides`

```bash
export CLOUDSDK_AUTH_ACCESS_TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
gcloud config set api_endpoint_overrides/cloudresourcemanager http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/iam http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/serviceusage http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/storage http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/pubsub http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/secretmanager http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/firestore http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/cloudkms http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/logging http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/run http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/cloudfunctions http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/cloudscheduler http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/cloudtasks http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/bigquery http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/monitoring http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/eventarc http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/artifactregistry http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/cloudbuild http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/workflows http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/workflowexecutions http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/spanner http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/appengine http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/compute http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/dns http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/dataflow http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/bigtableadmin http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/redis http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/sqladmin http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/container http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/certificatemanager http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/aiplatform http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/containeranalysis http://127.0.0.1:4588/
# Filestore: filestore_custom_endpoint = "http://127.0.0.1:4588/file/v1/" (lab /file/v1/ path prefix)
# Managed Kafka / LB / CDN: REST on :4588 (see docs/services/)
gcloud projects describe noctaxris-gcp-local --format=json
```

gcloud honors `api_endpoint_overrides` (and `CLOUDSDK_AUTH_ACCESS_TOKEN`). Prowler GCP does not. Its provider builds `googleapiclient.discovery` clients with no `api_endpoint`, so those calls still go to `*.googleapis.com` on 443. Path rewrite on the HTTP listener (`iamcredentials.googleapis.com` -> `/iamcredentials.googleapis.com/...`, `storage.googleapis.com` XML -> `/storage/xml/...`) only applies after the TCP connection already reached `:4588`. For Prowler enumerate, use cloud-hosts TLS below.

### Prowler GCP

Enumerate bar: the process starts and lists lab projects / services. Check PASS/FAIL is not a lab goal. Soft-skip live smoke when `prowler` is not on `PATH` or `NOCTAXRIS_GCP_ENDPOINT` is unset. Live `prowler gcp` against Host/SNI TLS was not executed in this cut.

```bash
export CLOUDSDK_AUTH_ACCESS_TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
export GOOGLE_CLOUD_PROJECT=noctaxris-gcp-local
unset GOOGLE_APPLICATION_CREDENTIALS
prowler gcp --project-ids noctaxris-gcp-local --list-project-ids
```

Prowler's access-token path also requires `GOOGLE_CLOUD_PROJECT`. ADC (`gcloud auth application-default login`) works only if the planted token is the lab Bearer. Prefer `CLOUDSDK_AUTH_ACCESS_TOKEN` so Prowler does not refresh against real OAuth.

Point gcloud at the lab too if you mix CLI and Prowler in the same shell:

```bash
export CLOUDSDK_AUTH_ACCESS_TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
gcloud config set api_endpoint_overrides/cloudresourcemanager http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/iam http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/serviceusage http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/storage http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/compute http://127.0.0.1:4588/
gcloud config set api_endpoint_overrides/logging http://127.0.0.1:4588/
```

Those overrides do not redirect Prowler. Keep Host/SNI if you want Prowler itself on the lab.

## Cloud hosts TLS

HTTP `:4588` remains the default. Set `NOCTAXRIS_GCP_CLOUD_HOSTS=1` to start a second listener on `127.0.0.1:8443` (override with `NOCTAXRIS_GCP_CLOUD_HOSTS_LISTEN`). The process writes a lab CA and server cert into the secrets directory next to `master.key`:

| File | Role |
|------|------|
| `lab-ca.crt` | Lab CA (install this if a client verifies TLS) |
| `cloud-hosts.crt` | Server cert with googleapis DNS SANs plus `127.0.0.1` / `::1` |
| `cloud-hosts.key` | Server private key (mode `0600`; do not commit) |

Generate the same PEMs without starting the API:

```bash
go run ./scripts/generatelabca ./lab-ca
```

Wrappers: `scripts/generate-lab-ca.sh` and `scripts/generate-lab-ca.ps1`. Output belongs in a local directory (`./lab-ca` is gitignored). Never commit private keys.

### Redirect 443 to 8443

Windows (loopback only):

```bat
netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=443 connectaddress=127.0.0.1 connectport=8443
```

Linux (loopback example):

```bash
sudo iptables -t nat -A OUTPUT -p tcp -d 127.0.0.1 --dport 443 -j REDIRECT --to-ports 8443
```

### Hosts file

Mapping `cloudresourcemanager.googleapis.com`, `iam.googleapis.com`, `compute.googleapis.com`, or other googleapis names to `127.0.0.1` hijacks those names for every process on the machine, including real `gcloud` against production. Use a dedicated lab VM or a tool-specific hosts override. Remove the entries when the lab is done.

Minimum names for Prowler enumerate:

```
127.0.0.1 cloudresourcemanager.googleapis.com iam.googleapis.com serviceusage.googleapis.com storage.googleapis.com compute.googleapis.com logging.googleapis.com iamcredentials.googleapis.com oauth2.googleapis.com www.googleapis.com
```

### Install the lab CA

Windows: import `lab-ca.crt` into "Trusted Root Certification Authorities" for the lab user or local machine. Python clients (Prowler) often ignore the OS store and use certifi; set `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE` to `lab-ca.crt` for that process. Linux: copy it into `/usr/local/share/ca-certificates/` and run `update-ca-certificates` (Debian/Ubuntu) or the distro equivalent. Trust this CA only on lab hosts.

Full service list (including Firebase Auth and Datastore emulator hosts):
[services/index.md](services/index.md).

### Soft-skip integration smoke

SDK tests under `tests/sdk/` skip when `NOCTAXRIS_GCP_ENDPOINT` is unset or the
API is down (the ready probe errors or is not HTTP 200). Standalone project
SDK tests also skip when `POST /_noctaxris-gcp/lab/projects:seedStandalone`
returns 404. Terraform under `tests/terraform/` skips when the endpoint is
unset, terraform is missing, the root token is unset, or the ready probe
fails. Authenticated SDK cases also soft-skip when
`NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` is unset. Unit tests
(`go test ./...`) stay green without a running container.

| Variable | Role |
|----------|------|
| `NOCTAXRIS_GCP_ENDPOINT` | Lab base URL (e.g. `http://127.0.0.1:4588`); required for live smoke |
| `NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` | Bearer for authenticated SDK/Terraform cases |
| `NOCTAXRIS_GCP_PROJECT` | Optional; defaults to `noctaxris-gcp-local` |
| `NOCTAXRIS_GCP_NESTED` | Optional; set to `1` when running `tests/run-all.sh` so nested/DinD-oriented SDK rows stay enabled (still soft-skip without a healthy engine) |
| `NOCTAXRIS_GCP_LAB_FORENSICS` | Optional live smoke for clock/BulkSeed; unset skips those rows |
| `NOCTAXRIS_GCP_LOGS_INJECT` | Optional live smoke for Logging inject; unset skips those rows |
| `prowler` on `PATH` | Required for `TestProwlerGCPEnumerateSmoke`; missing binary skips that test |

```bash
export NOCTAXRIS_GCP_ENDPOINT=http://127.0.0.1:4588
export NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN="$ROOT_TOKEN"
# optional: export NOCTAXRIS_GCP_PROJECT=noctaxris-gcp-local
go test ./tests/sdk/go/ -count=1
# node --test tests/sdk/nodejs/*.test.mjs
# pytest tests/sdk/python/
# bash tests/terraform/run.sh
```
