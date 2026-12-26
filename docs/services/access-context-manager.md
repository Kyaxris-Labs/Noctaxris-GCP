# Access Context Manager (VPC Service Controls lite)

Lab Access Context Manager REST for access policies and service perimeters.
Optional enforce (`NOCTAXRIS_GCP_VPCSC_ENFORCE=1`) denies calls when a
perimeter restricts the API and the caller is not a perimeter member. Marketed
create/mutate paths that use `restlab.RequireProjectAPIGates` (or gRPC
`CheckProjectAPIGates`) run Service Usage then the same VPC-SC membership check
used on GCS object upload, Pub/Sub publish, Cloud KMS `:decrypt`, and IAM
Credentials `generateAccessToken` / `signBlob` / `signJwt`. Covered create
surfaces include Cloud Build, Cloud Run, Functions, Artifact Registry,
BigQuery, Spanner/Bigtable/Filestore/Memorystore/SQL, GKE, Managed Kafka,
Pub/Sub, KMS, Secret Manager, DNS, Certificate Manager, Workflows, Cloud Tasks,
Eventarc, Scheduler, Dataflow, Monitoring, Logging sinks, Cloud Asset, Container
Analysis, App Engine, Cloud Armor, SCC, Vertex AI, Datastore/Firestore (gRPC),
and Binary Authorization policy update. Same-project is not a skip: unresolved
WIF, host/user tokens, and other callers whose project is not listed in
`resources` are outside even when the resource project matches. Perimeter
members in that project still allow (IAM and Token Creator `request.time` CEL
still apply). STS is not perimeter-restricted. Official IAM Credentials is often
not VPC-SC restricted; this emulator still enforces it.

## Status

**lab** — accessPolicies + servicePerimeters CRUD theatre; optional dry-run
enforce via env. Not a full VPC-SC dataplane.

## Wire protocol

REST on the shared listener (`http://127.0.0.1:4588`):

| Method | Path |
|--------|------|
| `POST` | `/v1/accessPolicies` (`?policyId=` optional; body `parent`, `title`, `scopes`) |
| `GET` | `/v1/accessPolicies` (`?parent=organizations/...`) |
| `GET` | `/v1/accessPolicies/{policy}` |
| `PATCH` | `/v1/accessPolicies/{policy}?updateMask=` |
| `DELETE` | `/v1/accessPolicies/{policy}` |
| `POST` | `/v1/accessPolicies/{policy}/servicePerimeters?servicePerimeterId=` |
| `GET` | `/v1/accessPolicies/{policy}/servicePerimeters` (paginated) |
| `GET` | `/v1/accessPolicies/{policy}/servicePerimeters/{perimeter}` |
| `PATCH` | `/v1/accessPolicies/{policy}/servicePerimeters/{perimeter}?updateMask=` |
| `DELETE` | `/v1/accessPolicies/{policy}/servicePerimeters/{perimeter}` |
| `GET`/`POST` | `/v1/accessPolicies/{policy}/accessLevels` |
| `GET`/`PATCH`/`DELETE` | `/v1/accessPolicies/{policy}/accessLevels/{level}` |

Mutating calls return a completed Operation (`done: true` + `response`).

Perimeter body fields used by the lab:

| Field | Role |
|-------|------|
| `status` | Enforced config (`resources`, `restrictedServices`) |
| `spec` | Dry-run config |
| `useExplicitDryRunSpec` | When true and `status` empty, `spec` is the dry-run config |

Lab `resources` accept `projects/{projectId}` and CRM v1 `projects/{number}`
(the `projectNumber` from `GET /v1/projects`). Access levels are stored in
memory for the life of the process (CRUD and listing; not evaluated by enforce).

When `NOCTAXRIS_GCP_VPCSC_LOCK_PERIMETER_FIELDS=1`, create records the initial
`resources` and `restrictedServices` for a perimeter as its baseline. PATCH may
add entries or remove entries added after creation, but removing any baseline
entry returns `FAILED_PRECONDITION` and leaves the perimeter unchanged. The
baseline is stored in `acm_perimeter_baselines`.

## Optional enforce

Set `NOCTAXRIS_GCP_VPCSC_ENFORCE=1` (or `true`). Then:

- Perimeter membership is project-in-`resources` lite. An empty caller project
  (unresolved WIF, host/user email) is outside. Matching resource and caller
  project ids do not skip the check. Members whose project is listed still allow.
- Cross-project GCS copy and rewrite compare bucket project ids when a
  perimeter covers one side only and lists `storage.googleapis.com`
- GCS object upload denies when the caller project and bucket project sit across
  such a perimeter. Service account callers use the SA email project. WIF
  callers use the pool project. Unresolved callers are outside the perimeter
  (not the bucket project). Operator root skips this caller check.
- Pub/Sub publish denies when the caller project and topic project sit across
  such a perimeter for `pubsub.googleapis.com` (same SA / WIF / unresolved
  placement as GCS upload). Operator root skips publish perimeter checks.
- Cloud KMS `:decrypt` denies when the caller project and key project sit
  across a perimeter that lists `cloudkms.googleapis.com`. Service account
  callers use the SA email project. WIF callers use the pool project.
  Unresolved callers are outside the perimeter (not the key project).
  Operator root does not skip decrypt.
- IAM Credentials `generateAccessToken`, `signBlob`, and `signJwt` deny when
  the caller project and target SA project sit across a perimeter that lists
  `iamcredentials.googleapis.com` (same SA / WIF / unresolved placement as GCS
  upload). Operator root skips this caller check. Deny message is
  `Request is denied because of VPC Service Controls`.
- GCS `notificationConfigs` fanout skips publish when bucket and topic projects
  cross a restricting perimeter
- Dry-run-only perimeters (`spec` + `useExplicitDryRunSpec`, empty `status`)
  participate only when enforce is on (optional dry-run enforce)
- Invalid perimeter `status` or `spec` JSON denies the call when enforce is on
  (empty `{}` status is still skipped unless dry-run spec is active)

Default (env unset): CRUD theatre only; no deny.

## Authz

Checked on the policy `parent` (default `organizations/noctaxris-gcp-org`):

- `accesscontextmanager.policies.create|get|list|update|delete`
- `accesscontextmanager.servicePerimeters.create|get|list|update|delete`

`roles/owner` / `roles/editor` grant these. Predefined ACM roles use explicit
maps: `roles/accesscontextmanager.policyAdmin` (and admin aliases) for full
mutate; `policyEditor` for perimeter/policy write; `policyReader` / `viewer`
for get/list only.

Enable API via Service Usage: `accesscontextmanager.googleapis.com` (not
auto-seeded; enable when gating creates).

## Emulator limits

- Access levels are CRUD theatre in memory (create/get/list/patch/delete), not
  enforced as ingress/egress conditions; bridge perimeters and commit RPCs are
  not modeled
- No network / VPC context; enforce is project-membership lite (not identity
  access levels). Same-project callers still need to be members.
- Create/patch/delete return immediate done Operations (no long-running worker)
- No `servicePerimeters:commit` dry-run commit RPC

## Deferred depth

- Access level member/device condition evaluation (CRUD storage is available)
- Ingress / egress policy evaluation
- Bridge perimeters and perimeter dry-run commit
- Seed `accesscontextmanager.googleapis.com` in EnsureRoot
- STS token exchange stays unrestricted

## Verification / CLI smoke

```bash
go test ./internal/services/accesscontextmanager/ ./internal/store/ -run 'AccessPolicy|ACM|VPCSC|Perimeter|LabProjectNumber|ProjectIDFrom' -count=1
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/accessPolicies?policyId=lab" \
  -d '{"parent":"organizations/noctaxris-gcp-org","title":"Lab"}'
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/accessPolicies/lab/servicePerimeters?servicePerimeterId=p1" \
  -d '{"title":"p1","status":{"resources":["projects/noctaxris-gcp-local"],"restrictedServices":["storage.googleapis.com","pubsub.googleapis.com","cloudkms.googleapis.com","iamcredentials.googleapis.com"]}}'
```
