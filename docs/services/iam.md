# IAM

Lab-complete IAM Admin REST for service accounts and user-managed keys, plus
Workload Identity Federation pool/provider CRUD, STS token exchange (theatre by
default; optional OIDC JWKS verify), service account `generateAccessToken`
impersonation theatre, and `generateIdToken` OIDC ID tokens. Project IAM policies
live on Cloud Resource Manager; per-service-account IAM policies are stored on
the SA resource name.

## Lab actions

| Action | Method | Path |
|--------|--------|------|
| Create service account | `POST` | `/v1/projects/{project}/serviceAccounts` |
| List service accounts | `GET` | `/v1/projects/{project}/serviceAccounts` |
| Get service account | `GET` | `/v1/projects/{project}/serviceAccounts/{email}` |
| Patch service account | `PATCH` | `/v1/projects/{project}/serviceAccounts/{email}` |
| Delete service account | `DELETE` | `/v1/projects/{project}/serviceAccounts/{email}` |
| Undelete service account | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:undelete` |
| Enable service account | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:enable` |
| Disable service account | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:disable` |
| Sign blob (lab) | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:signBlob` |
| Sign JWT (lab) | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:signJwt` |
| Generate access token (lab) | `POST` | `/v1/projects/{project\|-}/serviceAccounts/{email}:generateAccessToken` |
| Generate OIDC ID token | `POST` | `/v1/projects/{project\|-}/serviceAccounts/{email}:generateIdToken` |
| Get SA IAM policy | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:getIamPolicy` |
| Set SA IAM policy | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:setIamPolicy` |
| Test SA IAM permissions | `POST` | `/v1/projects/{project}/serviceAccounts/{email}:testIamPermissions` |
| Create key | `POST` | `/v1/projects/{project}/serviceAccounts/{email}/keys` |
| List keys | `GET` | `/v1/projects/{project}/serviceAccounts/{email}/keys` |
| Get key | `GET` | `/v1/projects/{project}/serviceAccounts/{email}/keys/{key}` |
| Delete key | `DELETE` | `/v1/projects/{project}/serviceAccounts/{email}/keys/{key}` |
| Create WIF pool | `POST` | `/v1/projects/{project}/locations/{location}/workloadIdentityPools?workloadIdentityPoolId=` |
| List WIF pools | `GET` | `/v1/projects/{project}/locations/{location}/workloadIdentityPools` |
| Get WIF pool | `GET` | `/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}` |
| Delete WIF pool | `DELETE` | `/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}` |
| Create WIF provider | `POST` | `.../workloadIdentityPools/{pool}/providers?workloadIdentityPoolProviderId=` |
| List WIF providers | `GET` | `.../workloadIdentityPools/{pool}/providers` |
| Get WIF provider | `GET` | `.../workloadIdentityPools/{pool}/providers/{provider}` |
| Patch WIF provider | `PATCH` | `.../workloadIdentityPools/{pool}/providers/{provider}` |
| Delete WIF provider | `DELETE` | `.../workloadIdentityPools/{pool}/providers/{provider}` |
| Create predefined role list | `GET` | `/v1/roles` (`pageSize` / `pageToken`) |
| Get predefined role | `GET` | `/v1/roles/{roleId}` (`roles/{roleId}` spelling accepted) |
| Create custom role | `POST` | `/v1/projects/{project}/roles` |
| List custom roles | `GET` | `/v1/projects/{project}/roles` |
| Get custom role | `GET` | `/v1/projects/{project}/roles/{roleId}` |
| Patch custom role | `PATCH` | `/v1/projects/{project}/roles/{roleId}` |
| Delete custom role | `DELETE` | `/v1/projects/{project}/roles/{roleId}` |
| Undelete custom role | `POST` | `/v1/projects/{project}/roles/{roleId}:undelete` |
| STS token exchange (lab) | `POST` | `/v1/token` |
| SA OAuth JWT bearer grant (lab) | `POST` | `/token` and `/oauth2/token` (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) |

Permissions: `iam.serviceAccounts.*`, `iam.serviceAccountKeys.*`,
`iam.roles.*`, `iam.workloadIdentityPools.*`, `iam.workloadIdentityPoolProviders.*` on
`projects/{project}` (custom methods use the same project resource for authz).
Predefined roles are available through authenticated `GET /v1/roles` and
`GET /v1/roles/{roleId}` (pagination supported) for discovery, while custom
roles stay under `/v1/projects/{project}/roles`. Service account JSON includes
`etag`; newly created service-account credentials JSON includes
`client_x509_cert_url` alongside `auth_provider_x509_cert_url` and
`universe_domain`.
List service accounts accepts `pageSize` / `pageToken` and returns
`nextPageToken`. REST `:setIamPolicy` requires a top-level `policy` object; a
body without `policy` returns HTTP 400 and leaves the stored policy unchanged.
IAM read methods validate optional JSON bodies and policy writes enforce etag
concurrency (see [security-defaults.md](../security-defaults.md)).
SA IAM policy documents are keyed by
`projects/{project}/serviceAccounts/{email}`. Nested SA resources also inherit
project-level bindings in the lab evaluator. When CRM ancestry is wired
(`Parents` on the evaluator), project and folder Evaluate also unions folder
and organization allow policies (same inheritance model as GCP resource
hierarchy). Org/folder bindings use the existing CRM getIamPolicy/setIamPolicy
documents.

### Predefined IAM admin roles

| Role | Grants | Does not grant |
|------|--------|----------------|
| `roles/iam.serviceAccountTokenCreator` | `getAccessToken`, `getOpenIdToken`, `actAs`, `signBlob`, `signJwt`, related mint methods | SA/key CRUD admin |
| `roles/iam.serviceAccountOpenIdTokenCreator` | `getOpenIdToken` | access token, sign, actAs, SA/key CRUD |
| `roles/iam.serviceAccountAdmin` | SA create/update/delete/enable/disable/undelete, get/setIamPolicy, key CRUD | TokenCreator / actAs / mint / sign |
| `roles/iam.securityAdmin` | Custom roles CRUD, SA get/list and get/setIamPolicy, key get/list, WIF pool/provider CRUD, Resource Manager get/setIamPolicy, plus any `*.getIamPolicy` / `*.setIamPolicy` | TokenCreator / actAs / mint / sign |

Bind TokenCreator on the target service account (or grant impersonation via
`roles/owner` / an explicit permission) when a principal must mint or actAs.
Admin or securityAdmin alone is not enough.

`iam.serviceAccounts.actAs` is evaluated on the service account home project
(`projects/{home}/serviceAccounts/{email}`), not the caller project. Home is
the service account row's project. A missing account is denied.

### Custom roles

Project custom roles use Google IAM Admin shapes under
`/v1/projects/{project}/roles`. Create body is
`{"roleId":"...","role":{"title","description","includedPermissions","stage"}}`.
Role resource names are `projects/{project}/roles/{roleId}` and may be bound in
CRM/IAM policies. Authz evaluates only the listed `includedPermissions` (no
`{svc}.*` catch-all for unknown predefined roles such as `roles/xyz.admin`).
A role with `stage=DISABLED` returns no permissions at Evaluate (`ok=false`),
so bindings to that role grant nothing until the stage is changed.
Delete is soft-delete (`deleted: true`); list omits deleted rows unless
`showDeleted=true`. Get on a soft-deleted role returns HTTP 200 with
`deleted: true` (not 404). Soft-deleted roles stop granting immediately.
`:undelete` restores the role; creating the same `roleId` fails until undelete
(`iam.roles.undelete` on the project).

With `NOCTAXRIS_GCP_LAB_STANDALONE=1`, the root-only lab route
`POST /_noctaxris-gcp/lab/iamBindingAllowlist` can restrict a secret or crypto
key so `setIamPolicy` accepts new members only from the configured allowlist.
See [security-defaults.md](../security-defaults.md) and
[configuration.md](../configuration.md).

Creating a key seals Google-shaped credentials JSON at rest and returns
`privateKeyData` (base64) once. The credentials JSON `private_key` field is an
RSA PKCS#8 PEM (`BEGIN PRIVATE KEY`), not an access token. Clients mint a
Bearer with a JWT bearer grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`)
at `POST /token` and `POST /oauth2/token` (also via host aliases
`oauth2.googleapis.com` and `accounts.google.com/o/oauth2/token` on the shared
listener) accept `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with
an RS256 service-account assertion. Responses use RFC 6749 OAuth token-endpoint
errors (`400 {"error":"invalid_grant","error_description":"..."}` or
`"unsupported_grant_type"` / `"invalid_request"`) with `Cache-Control: no-store`.
The assertion must carry an `iat` claim (and `exp` within the 12-hour lifetime
limit); an optional `scope` must contain only Google OAuth scope strings
(`openid`, `email`, `profile`, or `https://www.googleapis.com/auth/...`).
The assertion audience may be the standard Google OAuth token endpoints, a
relative `/token` path, a loopback/engine host (`127.0.0.1`, `localhost`, `::1`,
`host.docker.internal`), or a `/token` URL whose host matches the request Host
or `X-Forwarded-Host`. The request-Host match lets a key whose `token_uri` is
rewritten to a published non-loopback API host use that host in `aud`.
Request form/JSON `scope` takes precedence over a JWT `scope` claim; explicit
scopes are persisted and enforced on API calls, while an unscoped token retains
full lab access. On success a hashed access token is registered for
`Authorization: Bearer <token>` as that service account. PEM alone does not
authenticate.

When Organization Policy constraint `iam.disableServiceAccountKeyCreation` is
enforced on the project (or an ancestor), create key returns
`FAILED_PRECONDITION` (teach path; see [orgpolicy.md](orgpolicy.md)).

Patch accepts `displayName` via body `serviceAccount.displayName` (or top-level
`displayName`) with optional `updateMask=displayName`.

Delete is soft-delete (`deleted_at`); `:undelete` restores the account and its
keys. List/get skip soft-deleted rows.

`signBlob` accepts `bytesToSign` or `payload` (base64). It signs the bytes
with a per-instance RSA service-account signing key (PKCS#1 v1.5, SHA-256),
returning `keyId` `lab-sa-signing-key` and `signedBlob` as base64. The
signature is verifiable with the public half of that key, not with the lab
OIDC JWKS from `GET /_noctaxris-gcp/oidc-lab/.well-known/jwks.json`. Google's
production key id and certificate chain are not modeled.

`signJwt` accepts IAM Credentials-shaped body `{"payload":"<json claims>"}`.
It signs the payload with the same separate service-account signing key as an
RS256 compact JWT and returns `keyId` `lab-sa-signing-key` plus `signedJwt`.
The token is not verifiable against the lab OIDC issuer JWKS. If `exp` is
present it must be an integer unix timestamp not in the past and within 12
hours (same bound as the official Credentials API).

`generateAccessToken` matches IAM Credentials shape: required `scope[]` (a
JSON array or single string), optional `lifetime` (Duration ending in `s`,
max 12h, default 1h), optional `delegates` (accepted, not enforced). Invalid
scope syntax returns HTTP 400. Returns `accessToken` + `expireTime` and
registers the token so Bearer auth becomes the target SA, with explicit scopes
persisted and enforced on API calls (see
[security-defaults.md](../security-defaults.md)). Project may be `-`
(Credentials-style) or a concrete project id.

`generateIdToken` matches IAM Credentials shape: required `audience`; optional
`includeEmail` (adds `email` and `email_verified`), optional
`organizationNumberIncluded` (adds numeric `google.organization_number`, or
`null` when the SA's project has no organization ancestor; emulator org slugs
use a deterministic numeric value), and optional `delegates` (accepted, not
enforced). It returns `{"token":"<RS256 JWT>"}` signed with the per-instance
lab OIDC key: `iss=https://accounts.google.com`, `iat`/`exp` one hour apart, `aud` as
requested, and `sub`/`azp` set to the service account unique ID. Verify it with
`GET /_noctaxris-gcp/oidc-lab/.well-known/jwks.json`. Project may be `-`
(Credentials-style) or a concrete project id for emulator compatibility.
Requires `iam.serviceAccounts.getOpenIdToken` on the SA resource or parent
project; disabled SAs return HTTP 400 `FAILED_PRECONDITION`.

The same handler is also registered at
`POST /iamcredentials.googleapis.com/v1/projects/{project}/serviceAccounts/{email}`
(colon methods such as `:generateAccessToken` / `:generateIdToken`). Host
`iamcredentials.googleapis.com` rewrites onto that path prefix on the shared
listener.

Authz uses `EvaluateAny` for `iam.serviceAccounts.getAccessToken` on the SA
resource **or** the parent project. Bind
`roles/iam.serviceAccountTokenCreator` on the target SA (or grant
`getAccessToken` via `roles/owner` / an explicit project binding). Basic
`roles/viewer`, `roles/editor`, and `roles/iam.serviceAccountUser` (`iam.serviceAccounts.actAs`) do **not** grant token impersonation. `generateAccessToken` still requires `iam.serviceAccounts.getAccessToken`. `generateIdToken` uses `EvaluateAny` for `iam.serviceAccounts.getOpenIdToken` on the SA resource **or** the parent project; bind `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountOpenIdTokenCreator`, or `roles/iam.workloadIdentityUser`. Root still bypasses.

When `NOCTAXRIS_GCP_VPCSC_ENFORCE` is on, `generateAccessToken`,
`generateIdToken`, `signBlob`, and `signJwt` also check VPC Service Controls for
`iamcredentials.googleapis.com` after TokenCreator/OpenId token allow and before minting.
Caller project is the SA email project, or the WIF pool project for
`wif:{providerId}:{subject}`. A caller that cannot be placed sits outside the
perimeter, not the target SA project. Same-project does not skip membership:
host/user tokens and unresolved WIF are denied even when the target SA is in
the default project. Perimeter members still allow; Token Creator
`request.time` CEL still applies to those callers. Operator root skips the
check. Deny message is `Request is denied because of VPC Service Controls`.
Official IAM Credentials is often not VPC-SC restricted; this emulator still
enforces it. STS `POST /v1/token` is not perimeter-restricted. See
[access-context-manager.md](access-context-manager.md).

IAM Conditions on Token Creator bindings evaluate `request.time` against the
lab clock (`NOCTAXRIS_GCP_LAB_FORENSICS` freeze/set). Denies stay generic
(no condition dump). Bearer token expiry stays wall clock.

### Workload Identity Federation + STS

Pool/provider CRUD stores display name, description, disabled flag, OIDC
`issuerUri`, `allowedAudiences`, `attributeMapping` JSON, and optional
`attributeCondition` CEL. Provider PATCH supports `updateMask` for
`displayName`, `description`, `disabled`, `attributeMapping`,
`attributeCondition`, `oidc.issuerUri`, and `oidc.allowedAudiences` (mask without
a body field is `InvalidArgument`; empty `allowedAudiences` in the body clears
stored extras when the mask includes `oidc.allowedAudiences`). Soft-delete sets
`state=DELETED`.

`POST /v1/token` is a public STS endpoint (no Bearer required; the
`subject_token` authenticates the external identity). Required fields:

| Field | Notes |
|-------|--------|
| `grant_type` | Must be `urn:ietf:params:oauth:grant-type:token-exchange` |
| `audience` | WIF provider resource name; optional `//iam.googleapis.com/` prefix |
| `subject_token` | Default theatre: any non-empty string. With verify on: compact RS256 JWT |

Optional: `subject_token_type` (accepted, not validated) and `scope` (string
or array of valid Google OAuth scopes; when supplied, persisted and enforced on
issued tokens; omitted keeps full lab access). JSON camelCase and form
`snake_case` field names are both accepted.

**Theatre (default):** When `NOCTAXRIS_GCP_STS_VERIFY` is unset/off, or the
provider `issuerUri` is empty, the lab accepts any non-empty `subject_token`
(unit tests and smoke stay on this path).

**OIDC verify (opt-in):** Set `NOCTAXRIS_GCP_STS_VERIFY=1` (or `true`). When the
provider has a non-empty `issuerUri`, STS fail-closes unless the subject JWT
verifies:

1. Fetch OIDC discovery (`{issuer}/.well-known/openid-configuration`) and/or
   `{issuer}/.well-known/jwks.json` **only** through shared `httpegress`
   (lab-local loopback `:4588`, or `NOCTAXRIS_GCP_HTTP_EGRESS=1` plus exact
   allowlist entries for discovery and `jwks_uri`). No open SSRF to arbitrary
   issuer hosts.
2. Verify RS256 signature against JWKS; check `iss` (matches `issuerUri`),
   `aud` (provider resource name, `//iam.googleapis.com/{provider}`, and any
   stored `oidc.allowedAudiences`; JWT `aud` may be a string or array), `exp`
   (required; must be future), optional `nbf`, and non-empty `sub`.
   Discovery `jwks_uri` is followed only when it equals
   `{issuerUri}/.well-known/jwks.json` (scheme, host, and path). Other
   same-origin paths are ignored; the lab then fetches that canonical JWKS URL.
   Failed verify returns generic `invalid subject_token` (not raw verifier errors).

On success the lab returns `access_token`, `token_type=Bearer`, `expires_in=3600`,
and registers the token as principal `wif:{providerId}:{subject}` where
`subject` comes from WIF CEL attribute mapping:

1. Decode JWT payload claims as `assertion.*` (theatre: unverified compact JWT
   payload when present; verify path uses signature-checked claims).
2. Evaluate optional `attributeCondition` (empty allows; false or eval error
   fails closed as `invalid subject_token`).
3. Evaluate `attributeMapping` with cel-go. Non-empty mapping must produce
   `google.subject`. Empty mapping falls back to `assertion.sub` when present,
   else the theatre-sanitized `subject_token`.
4. Sanitize the subject (alnum/`-`/`_`/`.`; others become `-`; max 64 chars).

Unknown, deleted, or disabled pools/providers fail closed (`UNAUTHENTICATED`).
Bind that principal on CRM/IAM policies using the literal member string
`wif:{providerId}:{subject}` (the evaluator does not rewrite it to
`serviceAccount:`).

**Lab OIDC issuer (`oidc-lab`):** The API listener exposes discovery and JWKS at
`/_noctaxris-gcp/oidc-lab/.well-known/openid-configuration` and
`/_noctaxris-gcp/oidc-lab/.well-known/jwks.json` (public; no Bearer). Issuer
is `http://{host}/_noctaxris-gcp/oidc-lab` from the request host (Compose uses
the container bind). There is no token-mint route. The lab OIDC issuer key is a
random RSA 2048 key generated per instance and persisted under the data root
as `oidc-lab-key.pem` (mode 0600) so tokens survive process restart. Point a
WIF provider `issuerUri` at that issuer (loopback `:4588` or your publish
address) and set `NOCTAXRIS_GCP_STS_VERIFY=1` for end-to-end exchange without
an external IdP.

List keys accepts `pageSize` (default 100, max 100) and `pageToken` (integer
offset); responses may include `nextPageToken`.

Create service account fails with `FAILED_PRECONDITION` when
`iam.googleapis.com` is DISABLED for the project (Service Usage gate).

## Emulator limits

- STS OIDC verify is opt-in (`NOCTAXRIS_GCP_STS_VERIFY=1`); default theatre accepts any non-empty `subject_token`.
- Verify fetches JWKS/discovery only via `httpegress` (lab-local `:4588` or egress + exact allowlist); no arbitrary issuer SSRF. Discovery `jwks_uri` is honored only at `{issuerUri}/.well-known/jwks.json`.
- Verify accepts RS256 only; `aud` must match the provider resource name (with or without `//iam.googleapis.com/` prefix) plus stored `oidc.allowedAudiences`.
- `oidc-lab` is discovery/JWKS only (no mint). The OIDC issuer key is generated per instance and persisted under the data root, so it is not embedded in the image and cannot be recovered from the public JWKS. External issuers still need egress + exact allowlist when not on loopback oidc-lab.
- `generateAccessToken` mints a lab Bearer token for the target SA; explicit scopes are persisted and enforced on HTTP and mapped gRPC APIs. Unscoped legacy tokens remain full-access.
- `generateIdToken` signs with the per-instance lab OIDC RSA key (not Google's production certs); `delegates` are accepted but not enforced, and the organization number for slug-named lab orgs is deterministic rather than a real numeric org id.
- `signBlob` and `signJwt` sign with a separate per-instance RSA service-account signing key (`keyId` `lab-sa-signing-key`, PKCS#1 v1.5 / RS256), persisted under the data root as `sa-signing-key.pem` (mode 0600). That key is not published in the lab OIDC JWKS and its tokens do not verify against the OIDC issuer JWKS. Neither key is Google's production signing key or certificate chain.
- Credentials-bearing calls accept `access_token` as a query parameter in addition to `Authorization: Bearer`, and the Bearer scheme is matched case-insensitively.
- Soft-delete has no 30-day purge timer; rows remain until process data is wiped.
- CreateKey emits real RSA PKCS#8 PEM in credentials JSON; access tokens come from the JWT bearer grant (or `generateAccessToken`), not from using the PEM as a Bearer.
- Custom roles are project-scoped only (no organization custom roles CRUD).
- `stage=DISABLED` custom roles grant nothing; soft-deleted roles also grant nothing.
- Marketed predefined roles (IAM, Resource Manager, Pub/Sub, BigQuery, Logging, Monitoring, Run, Functions, Service Usage, ACM, Binary Authorization, Cloud Asset, Container Analysis, Cloud Tasks, Org Policy, Secret Manager, Cloud KMS, Cloud Storage, Artifact Registry, Datastore/Firestore, Spanner, Cloud Scheduler, Eventarc, Cloud Build, Firebase Auth, Identity Toolkit) use explicit permission sets. Unknown `roles/{svc}.*` fail closed (no residual `{svc}.*` shortcut).
- `roles/iam.serviceAccountAdmin` and `roles/iam.securityAdmin` do not grant TokenCreator impersonation.
- Basic `roles/editor` does not grant Secret Manager payload access, Cloud KMS cryptographic ops, Organization Policy mutate, `setIamPolicy`, or service-account impersonation.
- gRPC `IAM` admin service is not registered yet; use REST.

## Deferred depth

- Organization-level custom roles CRUD
- gRPC IAM Admin service registration
- STS stays unrestricted under VPC-SC

## Verification / CLI smoke

```bash
go test ./internal/kernel/authz/ ./internal/services/iam/ ./internal/store/ ./internal/kernel/authn/ ./internal/server/ -count=1 -run 'CustomRole|UnknownRole|TokenCreator|STS|WIF|GenerateAccess|IAM|Token|OrgIAM|FolderIAM|VPCSC|JWTBearer|OAuthJWT|CreateKey'
gcloud config set api_endpoint_overrides/iam http://127.0.0.1:4588/
gcloud iam service-accounts create lab-runner \
  --display-name="Lab Runner" --project=noctaxris-gcp-local
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"roleId":"bucketLister","role":{"title":"Bucket Lister","includedPermissions":["storage.buckets.list"]}}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/roles"
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"displayName":"Lab Pool"}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/workloadIdentityPools?workloadIdentityPoolId=lab-pool"
curl -s "http://127.0.0.1:4588/_noctaxris-gcp/oidc-lab/.well-known/openid-configuration"
curl -s "http://127.0.0.1:4588/_noctaxris-gcp/oidc-lab/.well-known/jwks.json"
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"displayName":"OIDC","oidc":{"issuerUri":"http://127.0.0.1:4588/_noctaxris-gcp/oidc-lab","allowedAudiences":["https://custom-aud"]}}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/workloadIdentityPools/lab-pool/providers?workloadIdentityPoolProviderId=oidc"
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"oidc":{"allowedAudiences":["https://new-aud"]},"updateMask":"oidc.allowedAudiences"}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/workloadIdentityPools/lab-pool/providers/oidc"
curl -s -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "audience=//iam.googleapis.com/projects/noctaxris-gcp-local/locations/global/workloadIdentityPools/lab-pool/providers/oidc" \
  --data-urlencode "subject_token=lab-sub" \
  "http://127.0.0.1:4588/v1/token"
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"scope":["https://www.googleapis.com/auth/cloud-platform"],"lifetime":"600s"}' \
  "http://127.0.0.1:4588/v1/projects/-/serviceAccounts/lab-runner@noctaxris-gcp-local.iam.gserviceaccount.com:generateAccessToken"
# After CreateKey: sign an RS256 JWT assertion with the PEM and exchange:
# curl -s -H "Content-Type: application/x-www-form-urlencoded" \
#   --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
#   --data-urlencode "assertion=<RS256 JWT>" \
#   "http://127.0.0.1:4588/token"
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/roles/bucketLister:undelete"
# STS verify (NOCTAXRIS_GCP_STS_VERIFY=1): sign a JWT with oidc-lab JWKS (see internal/server tests) and exchange:
# curl -s -H "Content-Type: application/x-www-form-urlencoded" \
#   --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
#   --data-urlencode "audience=//iam.googleapis.com/projects/noctaxris-gcp-local/locations/global/workloadIdentityPools/lab-pool/providers/oidc" \
#   --data-urlencode "subject_token=<RS256 JWT>" \
#   "http://127.0.0.1:4588/v1/token"
```

## SDK note

Go client `cloud.google.com/go/iam/admin/apiv1` has no official emulator host
env var. Use `option.WithEndpoint("127.0.0.1:4588")` against the lab listener.
