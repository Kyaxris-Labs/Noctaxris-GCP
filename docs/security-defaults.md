# Security defaults

Noctaxris-GCP fails closed. Defaults favor a loopback lab on a single laptop.

## Network

| Setting | Default | Notes |
|---------|---------|-------|
| Listen | `127.0.0.1:4588` | Non-loopback without TLS requires `NOCTAXRIS_GCP_ALLOW_NONLOOPBACK_LISTEN=1` |
| Cloud hosts TLS | off | `NOCTAXRIS_GCP_CLOUD_HOSTS=1` binds `127.0.0.1:8443`. Non-loopback listen still requires the allow env. Mapping googleapis names in the hosts file hijacks them machine-wide. |
| Compose publish | `127.0.0.1:4588` | Container bind is `0.0.0.0:4588` with the opt-in above |
| Host Docker socket | never mounted | Nested DinD is on in default Compose (`noctaxris-gcp-engine`); never mount host `docker.sock` |

## Nested engine

- Empty `NOCTAXRIS_GCP_DOCKER_HOST` disables nested compute. Unit tests and bare
  `docker run` / local binaries stay green without Docker / DinD.
- Default Compose starts `noctaxris-gcp-engine` and sets Docker host + TLS certs
  plus `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED=1` and
  `NOCTAXRIS_GCP_NESTED_INVOKE_FAIL_CLOSED=1`.
- Cloud Build steps run on a private per-build nested Docker network with a
  metadata shim reachable at `metadata.google.internal` and `metadata` (port 80,
  `Metadata-Flavor: Google`) serving the build service-account access token,
  email, scopes, project-id endpoints, and OIDC `/identity` (only for an
  explicit build service account holding `iam.serviceAccounts.getOpenIdToken`;
  default service accounts are denied). Missing `Metadata-Flavor` or a request
  with `X-Forwarded-For` returns HTTP 403. The shim has no host port and is
  removed with the network.
  `CLOUDSDK_AUTH_ACCESS_TOKEN`, endpoint overrides, and `STORAGE_EMULATOR_HOST`
  on step containers are documented emulator compatibility shims, not GCP
  behavior.
- Cloud Build step workspaces are materialized from `source.storageSource`
  (emulator GCS archive, optional generation) or `source.inline` under the data
  root with archive traversal, absolute/drive path, symlink, hardlink, entry
  count, and size rejection. Unsupported offline source shapes fail closed
  during execution. The workspace is copied into each nested step container at
  `/workspace` over the Docker API (no shared host mounts) and synced back after
  the step exits. `logsBucket` writes buffered logs to `log-<build-id>.txt`;
  missing or unwritable buckets fail the build closed.
- Never mount host `/var/run/docker.sock` on the API service. Runtime rejects
  `unix://`, `npipe://`, and any host string containing `docker.sock`.
- Engine is digest-pinned `docker:29-dind` as restricted DinD (`privileged: false` +
  caps / devices / `cgroup: host` / writable `/sys/fs/cgroup`, dockerd
  `--ipv6=false --ip6tables=false`). Nested bridge creates also set
  `net.ipv6.conf.all/default.disable_ipv6=1` so Engine 29 DinD on Desktop can
  start containers. The engine API is not published to the host. Compatibility
  overlay `compose.engine.yaml` only reasserts API Docker env + depends_on
  (do not redeclare the engine service).
- Non-default engine URLs require `NOCTAXRIS_GCP_DOCKER_HOST_ALLOWLIST`. TLS
  client PEMs are required whenever Docker host is set.
- Image pulls fail closed: pinned lab bases (`alpine:3.23`, …) only, unless
  extended with `NOCTAXRIS_GCP_IMAGE_PULL_ALLOWLIST` (exact refs, or prefixes
  ending in `/` with digest required for registry hosts).
- With Compose fail-closed envs, nested dial/run/create failures return errors
  (not soft theatre). Bare process without those envs still soft-fails to theatre/mock.
- If nested containers fail on Desktop/WSL2, add `compose.engine-privileged.yaml`
  (`privileged: true`). Keep host publish on `127.0.0.1:4588`.
- Nested data engines (Cloud SQL, Memorystore Redis, Managed Kafka / Redpanda)
  run on the shared DinD bridge `noctaxris-gcp-lab`. Default Compose does **not**
  publish SQL, Redis, or Kafka ports on the host.
- Nested Managed Kafka wire auth (Internal `noctaxris-gcp-lab` only; no host
  publish):

| Surface | Default wire auth | Notes |
|---------|-------------------|-------|
| Managed Kafka / Redpanda | PLAINTEXT Kafka API; no SASL / TLS client auth | Cluster `securityConfig` reports `securityProtocol=PLAINTEXT` and `aclEnforcement=CONTROL_PLANE_ONLY`. ACL CRUD is control-plane theatre only (not applied to the broker). Nested-network peers can produce/consume without broker ACLs. |

  Keep nested Kafka ports unpublished on shared or multi-tenant lab hosts.

## Authentication

- API requests require `Authorization: Bearer <token>`. Artifact Registry Docker
  Registry V2 routes (`/v2`, `/v2/...`) also accept HTTP Basic credentials with
  username `oauth2accesstoken`, `oauth2`, or `_token` and the lab token as the
  password; the password resolves to the same principal as Bearer. See
  [services/artifact-registry.md](services/artifact-registry.md).
- Root token comes from `NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` and maps to `NOCTAXRIS_GCP_ROOT_SERVICE_ACCOUNT`.
- Other tokens are SHA-256 hashed and looked up in `access_tokens` (minted by
  SA JWT bearer grant at `POST /token` / `POST /oauth2/token`, IAM Credentials
  `generateAccessToken`, STS exchange, metadata token mint, Cloud Build nested
  step identity, or interservice dispatch via `labtoken.Mint` for
  Scheduler/Tasks/Eventarc). IAM Credentials `generateIdToken` and metadata
  `/identity` mint RS256 OIDC ID tokens signed with the per-instance lab OIDC
  key; they are not stored in `access_tokens`. CreateKey returns RSA PEM
  credentials and does not register the PEM as a Bearer. IAM Credentials
  `signBlob` and `signJwt` use a separate per-instance service-account signing
  key (`keyId` `lab-sa-signing-key`) that is not published in the lab OIDC JWKS.
- Tokens minted with explicit OAuth scopes (`generateAccessToken`, OAuth JWT
  bearer request `scope` or JWT `scope` claim, STS `scope`) persist their
  normalized scope list in SQLite and are enforced centrally after bearer
  verification on protected HTTP and mapped gRPC routes. Read-only scopes allow
  GET/HEAD/OPTIONS and known read-only POST query actions, write-only scopes
  deny reads, provider-specific scopes do not cross services, and unknown or
  unmapped scopes fail closed. Insufficient scope returns HTTP 403
  `PERMISSION_DENIED` with `Request had insufficient authentication scopes.`.
  Unscoped legacy/lab tokens, root tokens, and tokens minted without explicit
  scopes retain full access.
- Verified Identity Toolkit id tokens (process HS256) are accepted as
  `Authorization: Bearer` when the string is not the root token and is not in
  `access_tokens`. Principal email is `user:{uid}` for every Toolkit localId
  (not only email-shaped) so values cannot match `serviceAccount:` or `wif:` IAM
  bindings. Disabled users' id tokens are rejected. Toolkit Bearers are not
  treated as `allUsers` / `allAuthenticatedUsers`. Custom tokens are not
  control-plane Bearers. Unsigned (`alg: none`) id tokens are rejected. Secure
  Token refresh returns a distinct `access_token` (registered as `user:{uid}`)
  and `id_token` instead of reusing the ID token for both.
- Missing or invalid credentials return Google JSON `UNAUTHENTICATED` (HTTP 401)
  with `WWW-Authenticate: Bearer realm="https://accounts.google.com/"`. REST
  error envelopes include legacy `error.errors[]` entries and a
  `google.rpc.ErrorInfo` entry in `error.details[]`.
- Browser CORS preflight requests (`OPTIONS` with `Origin` or
  `Access-Control-Request-Method`) are answered with `204`, echoing origin,
  requested method, and requested headers before the Bearer gate. Browser
  requests still need credentials for protected APIs.
- WIF allowed-audience matching treats project-number and project-id forms of
  `projects/{project}` (with or without `//iam.googleapis.com/`) as equivalent.
  OAuth JWT bearer error descriptions no longer include internal `oauth jwt`
  prefixes.
- GCS XML HMAC (`Authorization: GOOG4-HMAC-SHA256`) is separate from Bearer. When Host
  is `storage.googleapis.com` and the path has been rewritten to `/storage/xml/...`,
  signature verify still accepts the wire path `/{bucket}/{object}` (see
  [services/gcs.md](services/gcs.md)).
- GCS V4 signed URL query auth: when `Authorization` is empty and the query has
  `X-Goog-Algorithm` + `X-Goog-Signature`, middleware skips Bearer only for
  object GET media and PUT media upload under `/storage/` and
  `/upload/storage/`. The GCS handler still verifies the signature fail-closed.
  Minting a PUT signed URL requires `storage.objects.create` (GET requires
  `storage.objects.get`). Other APIs cannot be opened via `X-Goog-*` alone
  (see [services/gcs.md](services/gcs.md)).
- Anonymous Cloud Storage JSON `GET`/`HEAD` requests on `/storage/v1/b/...` and
  `/download/storage/v1/b/...` skip Bearer authentication but reach the GCS
  handler, which evaluates bucket `allUsers` IAM and returns `401` unless the
  public binding grants the requested permission. Writes and IAM edits still
  require Bearer.
- Pub/Sub push OIDC mints RS256 lab JWTs with the per-instance oidc-lab key
  (`alg=none` rejected; `kid` is `noctaxris-gcp-oidc-lab`, or `lab-oidc-key` with
  `NOCTAXRIS_GCP_STRIP_PRODUCT=1`). The key is generated per instance and
  persisted under the data root; see [services/pubsub.md](services/pubsub.md).
- Public paths (Bearer skipped):
  - Ops probes: `/_noctaxris-gcp/health`, `/_noctaxris-gcp/ready`, `/_noctaxris-gcp/version` by default. With `NOCTAXRIS_GCP_STRIP_PRODUCT=1`, only `/_lab/health`, `/_lab/ready`, `/_lab/version` are public and registered; the product trio is absent (404)
  - Lab HTTP catcher `POST`/`GET` `/_noctaxris-gcp/http-catcher`, its
    `/_lab/http-catcher` alias, and the neutral `/deliveries` alias (`GET /deliveries`
    exact; `POST /deliveries` or `/deliveries/{rest...}`). With
    `NOCTAXRIS_GCP_STRIP_PRODUCT=1`, the product-prefixed paths are not registered
    (404) and only `/_lab/http-catcher` and `/deliveries` work; the catcher paths
    share one in-process log and are accepted as delivery destinations on any
    host/port because deliveries are never dialed. Dump returns
    `{"deliveries":[{"body":"…","authorization":"Bearer …"}]}`. Manual `POST`
    deliveries record the request's `Authorization` header; `authorization` is
    omitted when none is supplied
  - STS `POST /v1/token` (WIF subject_token exchange)
  - SA OAuth JWT bearer grant `POST /token` and `POST /oauth2/token`
  - Docker Registry token endpoint `GET /v2/token` (middleware Bearer skipped;
    the handler still requires a valid Basic or Bearer credential)
  - Secure Token refresh `POST /securetoken.googleapis.com/v1/token`
    (`grant_type=refresh_token` with a lab refresh token)
  - OIDC lab discovery/JWKS `GET /_noctaxris-gcp/oidc-lab/.well-known/...` by
    default and the neutral `/_lab/oidc-lab/.well-known/...` alias (no mint route).
    With `NOCTAXRIS_GCP_STRIP_PRODUCT=1`, the product-prefixed discovery/JWKS
    paths are not registered (404); only the neutral alias works
  - Identity Toolkit client routes `/identitytoolkit.googleapis.com/v1/accounts*`
    and tenant client routes `/identitytoolkit.googleapis.com/v1/projects/{project}/tenants/{tenant}/accounts:signUp|:signInWithPassword`
    skip middleware Bearer (`idToken` self-lookup stays public). `accounts:lookup` with
    `email[]` / `localId[]` / phone / federated is denied without admin Bearer; see
    [firebase-auth.md](services/firebase-auth.md). Admin paths under
    `/v1/projects/{project}/accounts` and v2 tenant/config routes still require
    Bearer
  - Lab edge dataplane `GET`/`HEAD` `/lb/{project}/{rule}/…` and `/cdn/{project}/{id}/…`
    (Bearer optional; GCS origin requires `storage.objects.get` via principal or
    `allUsers`. Control-plane CRUD stays Bearer-required)
  - Cloud Run nested browser proxy `ANY /run/{project}/{location}/{service}/…`
    (Bearer optional; Invoker required via principal or `allUsers` before proxy
    unless the service has `invokerIamDisabled`, served only while a nested
    container is recorded; `:invoke` stays Bearer + IAM).
    `Authorization` / `Proxy-Authorization` are stripped before proxy;
    see [services/cloud-run.md](services/cloud-run.md)
  - GCE metadata theatre `GET /computeMetadata/v1…` (`Metadata-Flavor: Google`
    required; missing header or `X-Forwarded-For` returns HTTP 403).
    Project id/numeric endpoint, service-account listing/email/scopes, and
    service-account profiles are public on the shared listener. With
    `NOCTAXRIS_GCP_STRIP_PRODUCT=1`, `instance/name`, `instance/hostname`, and the
    full identity claim `instance_name` use `compute-runtime` (hostname
    `compute-runtime.c.<project>.internal` instead of `noctaxris-gcp-runtime...`).
    `.../token` mints a lab Bearer and `.../identity?audience=...&format=standard|full`
    mints a lab-key-signed RS256 OIDC ID token for
    `runtime@{project}.iam.gserviceaccount.com`; both require the TCP peer to be
    link-local (Host alone is not enough). Compute Engine identity needs no IAM
    permission; the Cloud Build per-build shim gates `/identity` on the build
    service account's `iam.serviceAccounts.getOpenIdToken` permission.
- Lab HTTP catcher deliveries are recorded in-process (Pub/Sub push, Eventarc,
  Scheduler, Cloud Tasks short-circuit, or public POST accept). The catcher GET
  stays unauthenticated and can contain a minted bearer or a manual POST
  caller's `Authorization` header; do not send production credentials to the
  catcher. Manual `POST` accept records the request's `Authorization` header on
  the delivery. Scheduler stores the minted `Authorization` value on that
  delivery when the job names `oidcToken` or `oauthToken`. Create, update, and
  run reject a job that sets both.
  Resume requires `iam.serviceAccounts.actAs` before it enables a job that names
  a service account.
  A Scheduler Pub/Sub target must be `projects/{project}/topics/{topic}`.
  Pub/Sub publish and consume use that same four-segment shape. Any other name
  is rejected before IAM. A project binding still allows a well-formed topic
  or subscription.
  See [services/iam.md](services/iam.md) for TokenCreator and STS (theatre default; opt-in OIDC verify).

## Lab edge dataplane risk

`/lb/…`, `/cdn/…`, and `/run/…` skip required Bearer so curl/CLI smoke can look
like a public edge. GCS-backed LB/CDN still require `storage.objects.get`
(principal or `allUsers`). `/run/` requires Cloud Run Invoker (`allUsers` or a
Bearer with Invoker) before proxying, and strips lab Authorization only after
allow. Default listen and Compose host publish stay loopback (`127.0.0.1:4588`).
Keep host publish on loopback for shared or LAN hosts.

`/computeMetadata/v1` likewise skips Bearer. Listing and email are available to
any client that sends `Metadata-Flavor: Google`. Token mint stays fail-closed to
link-local peers so a remote caller on the shared listener cannot mint
`runtime@…` Bearers by setting Host alone.

## Example root refusal

The pair shipped in `docker/.env.example` is refused when listen is non-loopback
(Compose container bind). Generate unique roots before `compose up`.

## Authorization

- IAM allow policies are stored per resource in SQLite.
- Deny by default.
- Secret Manager, Artifact Registry, Cloud Run, Cloud Functions, Cloud KMS, IAM,
  and Resource Manager REST `setIamPolicy` handlers require a top-level `policy`
  object; a body without `policy` returns HTTP 400 and leaves the stored policy
  unchanged.
- The authenticated root principal bypasses IAM evaluation. This matches lab
  operator convenience in the AWS-shaped sibling product and is intentional.
  Documented here so operators do not treat root as a normal service account.
  `NOCTAXRIS_GCP_LAB_STANDALONE` (default off) registers
  `POST /_noctaxris-gcp/lab/projects:seedStandalone`. That path is not public.
  Only the exact root access token may call it. A `roles/owner` token is not
  enough. The standalone project has no CRM parent, so organization IAM does
  not grant on it. Its service account is `roles/owner` on that project only.
  It cannot get the default project or call `setIamPolicy` on
  `organizations/noctaxris-gcp-org` (or `organizations/lab-org` when
  `NOCTAXRIS_GCP_STRIP_PRODUCT=1`). Projects whose parent is the lab
  organization still inherit organization IAM. The same flag registers
  `POST /_noctaxris-gcp/lab/iamBindingAllowlist` (root only, not public).
  A registered secret or crypto key accepts a new IAM member only from that
  list. Members already on the policy can be written again. Cloud Run
  `:invoke` allows `run.routes.invoke` from the caller or from `allUsers`
  on the service or the project. A lab OIDC bearer authenticates as its
  email, and Secret Manager still enforces IAM after that. `actAs` does
  not mint an access token.
- Non-root evaluation uses role bindings. `roles/owner` grants all permissions.
  `roles/editor` grants mutators except `*.setIamPolicy`, service-account
  token/signing impersonation (`getAccessToken`, `getOpenIdToken`, `actAs`, `signBlob`, …),
  `secretmanager.versions.access`, and KMS crypto ops (`useToEncrypt` /
  `useToDecrypt` / `useToSign` / `viewPublicKey`).
  `roles/viewer` is read-only metadata (suffix `.get` / `.list` / `.getIamPolicy`
  / `.search` only, never substring `.get`, so `getAccessToken` is denied).
  Viewer and editor do **not** grant `secretmanager.versions.access` (needs
  `roles/secretmanager.secretAccessor` or owner).
- Impersonation is TokenCreator-only among the marketed IAM admin roles:
  `roles/iam.serviceAccountTokenCreator` grants `getAccessToken` /
  `getOpenIdToken` / `actAs` / `signBlob` / `signJwt` / related mint methods.
  `roles/iam.serviceAccountOpenIdTokenCreator` grants only `getOpenIdToken`;
  `roles/iam.workloadIdentityUser` grants `getAccessToken` and
  `getOpenIdToken`.
  `roles/iam.serviceAccountAdmin` manages service accounts and keys only (no
  TokenCreator permissions).
  `roles/iam.securityAdmin` covers IAM policy and custom-role admin plus
  `*.getIamPolicy` / `*.setIamPolicy` across services, without TokenCreator /
  actAs / mint / sign.
- Project custom roles grant only listed `includedPermissions`. A role with
  `stage=DISABLED` grants nothing at Evaluate (same as missing). Soft-deleted
  roles also stop granting immediately.
- Binary Authorization `ENFORCED` admits only Container Analysis occurrences
  with `kind=ATTESTATION` and a non-empty `noteName` matching the image
  `resourceUri` (see [cloud-run.md](services/cloud-run.md)).
- Service Usage DISABLED and optional VPC-SC
  (`NOCTAXRIS_GCP_VPCSC_ENFORCE=1`) share `RequireProjectAPIGates` /
  `CheckProjectAPIGates` on marketed create/mutate paths (Run, Build,
  Functions, AR, BigQuery, SQL, GKE, Kafka, Pub/Sub, KMS, Secret Manager,
  Datastore/Firestore, App Engine, Armor, Asset, SCC, Vertex, BinAuth policy
  update, and related). See [serviceusage.md](services/serviceusage.md) and
  [access-context-manager.md](services/access-context-manager.md).
- `testIamPermissions` returns only granted permissions on the queried
  resource's hierarchy: CRM project/folder/organization ancestry, or the
  resource itself plus parent project (and KMS parent key ring). Project-level
  `testIamPermissions` does not reveal grants bound only on a secret, KMS key,
  key ring, or service account; query that resource. Cloud KMS
  `testIamPermissions` returns an empty set for a missing resource.
- Authn returns distinct 401 envelopes for missing credentials (empty message)
  and invalid/expired/malformed tokens (Google invalid authentication
  credentials message); gRPC maps both to `UNAUTHENTICATED`. Unknown JSON REST
  paths return JSON `NOT_FOUND`/`INVALID_ARGUMENT` envelopes instead of text
  404/405 pages. Docker Registry V2 401s carry a Bearer challenge with request
  host realm `/v2/token`, service, and repository scope.
- Credentials-bearing calls accept `access_token` as a query parameter when no
  `Authorization` header is sent; the `Bearer` scheme is matched
  case-insensitively. `Authorization: Bearer` remains preferred.
- IAM policy writes across services enforce optimistic concurrency: a
  non-empty `etag` on `setIamPolicy` must match the stored policy or the write
  returns HTTP 409 `ABORTED` (`There were concurrent policy changes...`), and
  successful writes rotate the etag and return the stored policy. Empty
  bindings serialize as `[]`; IAM read methods reject malformed optional JSON
  bodies.
- Cloud KMS authorization inherits bindings from parent key ring and project;
  key/version operations and `getIamPolicy`/`setIamPolicy`/`testIamPermissions`
  evaluate the resource hierarchy. Predefined crypto roles grant only their
  documented permissions (`cryptoKeyDecrypter` does not grant
  `cloudkms.cryptoKeys.get`).

## Outbound HTTP (SSRF fail-closed)

- Pub/Sub push, Eventarc `httpEndpoint`, Cloud Tasks `httpRequest`,
  Scheduler `httpTarget`, STS OIDC JWKS/discovery fetches, and Cloud Build
  private-pool step http(s) URLs are deny-by-default.
- Allowed without opt-in: lab HTTP catcher paths
  `/_noctaxris-gcp/http-catcher...`, `/_lab/http-catcher...`, and `/deliveries...`
  on any host/port, loopback `/_noctaxris-gcp/oidc-lab/.well-known/...` and
  `/_lab/oidc-lab/.well-known/...`, and other loopback `:4588` lab-local URLs
  (self-invoke theatre).
- Open-internet delivery requires `NOCTAXRIS_GCP_HTTP_EGRESS=1` plus an exact
  URL in `NOCTAXRIS_GCP_HTTP_ALLOWLIST`. Allowlisted destinations still reject
  private/metadata/loopback hosts; clients do not follow redirects.
- STS JWT verify is off by default (`NOCTAXRIS_GCP_STS_VERIFY`); when on, issuer
  hosts are reached only through the same egress gate (see [services/iam.md](services/iam.md)).
- See [configuration.md](configuration.md).

## Secrets at rest

- Master key file defaults to a sibling path outside the data root
  (`…/noctaxris-gcp-secrets/master.key`).
- The lab OIDC issuer RSA 2048 key (`oidc-lab-key.pem`) and IAM Credentials
  service-account signing RSA 2048 key (`sa-signing-key.pem`) are generated per
  instance with `crypto/rand`, stored under the data root with mode `0600`, and
  persisted across restart. No signing key is embedded in the image. The
  service-account signing key id `lab-sa-signing-key` is never published in the
  lab OIDC JWKS.
- ChaCha20-Poly1305 seals SA private keys, secret payloads, and KMS key material.
- Compose mounts a dedicated secrets volume and runs the API with `read_only: true`.

## Container

- Distroless `nonroot` (UID 65532).
- No `EXPOSE` of anything except the documented API port in the image metadata.
- Healthcheck uses the binary (`noctaxris-gcp healthcheck`), not curl.

## Vulnerability scan (govulncheck)

- CI installs `govulncheck` at a pinned module version (not `@latest`) and runs
  `go run ./scripts/govulncheck-ci`, which fails on any symbol-reachable finding
  whose OSV ID is not listed in `scripts/govulncheck-allowlist.txt`.
- Prefer toolchain and dependency upgrades over allowlisting. The allowlist is
  only for residuals with no module-path fix (documented when an ID is added).
- Nested compute uses `github.com/moby/moby/client` + `github.com/moby/moby/api`
  (not the legacy `github.com/docker/docker` module). That cut removes the
  Fixed-N/A Engine CVE attributions that Scout / Hub Security Insights pinned
  on the old client SDK path inside the API binary. `scripts/govulncheck-allowlist.txt`
  is empty for those IDs; new app vulns still fail the job. Distroless OS
  (`gcr.io/distroless/static-debian12:nonroot`) remains a separate scan surface
  from nested `docker:*-dind`. Noctaxris-GCP does not call `CopyToContainer` /
  `CopyFromContainer`; nested one-shots use create/start/wait/logs only.
  AuthZ-plugin bypass findings do not apply to the packaged engine path (no
  AuthZ plugins). Residual is still the nested engine binary version and who
  can talk to it over TLS on the Compose network. Re-run
  `go run ./scripts/govulncheck-ci` after bumps; allowlist only residuals with
  no module-path fix.
- Go toolchain tracks a current patch (see `go.mod`); API image build stage uses
  a digest-pinned `golang` bookworm base matching that version.
