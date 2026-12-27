# Changelog

## Unreleased

## 1.10.1

Patch after 1.10.0: IAM policy etags use padded URL-safe base64 so `gcloud` `set-iam-policy` does not hit spurious `409 ABORTED` conflicts. Docker Hub: `kyaxris/noctaxris-gcp` (`1.10.1`, `1.10`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- IAM policy `etag` values use padded URL-safe base64 so `gcloud ... set-iam-policy` preserves the etag byte-for-byte across reads and writes instead of re-encoding it into a URL-safe string that causes spurious `409 ABORTED` conflicts.

## 1.10.0

Minor after 1.9.2: per-instance OIDC and IAM Credentials signing keys, OAuth access-token scope enforcement, Firestore named databases, Cloud Build source workspaces and nested metadata, GCS ACL subresources, public `/deliveries` catcher alias, and related API fidelity. Docker Hub: `kyaxris/noctaxris-gcp` (`1.10.0`, `1.10`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Per-instance signing keys: the lab OIDC issuer RSA key is generated with `crypto/rand` (RSA 2048) instead of an embedded PEM, persisted under the data root as `oidc-lab-key.pem` (mode 0600) so tokens survive restart, and generated lazily in memory only when unconfigured (tests/library use). IAM Credentials `signBlob` and `signJwt` use a separate per-instance RSA signing key (`sa-signing-key.pem`, `keyId` `lab-sa-signing-key`) that is not published in the lab OIDC JWKS, so signing arbitrary claims cannot mint tokens accepted by products trusting the lab OIDC issuer. `generateIdToken`, metadata identity, Scheduler/Tasks/Pub/Sub OIDC, and the OIDC JWKS continue using the OIDC issuer key. Invalid existing key files fail closed instead of being regenerated.
- OAuth JWT bearer `/token` and `/oauth2/token` now accept an assertion `aud` on `/token` or `/oauth2/token` whose host matches the request Host or `X-Forwarded-Host` (in addition to loopback/engine hosts and standard Google audiences), so a service-account key rewritten to a published non-loopback API `token_uri` refreshes correctly. Service account JSON `etag` values are padded URL-safe base64 so gcloud 566 apitools decodes `iam service-accounts list/get` responses without an `Incorrect padding` crash. Optional lab guards: `NOCTAXRIS_GCP_VPCSC_LOCK_PERIMETER_FIELDS=1` prevents perimeter PATCH from removing baseline resources/restrictedServices; `NOCTAXRIS_GCP_KMS_PRESERVE_BINDINGS=1` records the first written key policy baseline and rejects non-root writes that drop its role/member pairs; `NOCTAXRIS_GCP_CLOUDBUILD_REQUIRE_POOL=1` rejects build create/retry without `options.pool.name` and fails nested execution closed.
- Public HTTP catcher alias `/deliveries`: `GET /deliveries` returns the same `{"deliveries":[…]}` dump as `GET /_lab/http-catcher`, and `POST /deliveries` or `POST /deliveries/{rest...}` records deliveries with the same body limit and `Authorization` capture. It shares the in-process delivery log, is public in the auth middleware, and `httpegress` accepts `/deliveries`/subpaths as an in-process catcher URI on any host/port. `NOCTAXRIS_GCP_STRIP_PRODUCT=1` now leaves product-prefixed public `/_noctaxris-gcp/http-catcher` and `/_noctaxris-gcp/oidc-lab/.well-known/...` routes unregistered (404), serving only the neutral `/_lab` and `/deliveries` aliases, and makes Compute metadata `instance/name`, `instance/hostname`, and full identity `instance_name` use `compute-runtime` / `compute-runtime.c.<project>.internal` instead of `noctaxris-gcp-runtime`. Non-public lab routes and default unset behavior are unchanged.
- Scope and fidelity pass: OAuth access tokens minted with explicit `scope` values (`generateAccessToken`, OAuth JWT bearer `/token` + `/oauth2/token`, STS exchange) persist normalized scopes in SQLite and enforce them centrally on HTTP and mapped gRPC routes; insufficient scope returns HTTP 403 `PERMISSION_DENIED` with `Request had insufficient authentication scopes.`, unscoped/root/internal tokens stay full-access, and unknown/unmapped scopes fail closed. Cloud Storage bucket/object ACL subresources persist in SQLite across restarts and clean up with bucket/object deletion. Firestore supports named databases across gRPC/REST, persists database metadata, adds REST `POST /v1/projects/{p}/databases?databaseId=`, and scopes query/batch/commit/listCollectionIds to the requested database while keeping Identity Toolkit owner access on `(default)` `users/{uid}`. Cloud Build materializes `source.storageSource` (GCS archive with optional generation) and `source.inline` into per-build workspaces, rejects unsafe archive paths/symlinks/oversized inputs, fails closed for unsupported offline source shapes, copies `/workspace` into each nested step and syncs changes back, and writes buffered logs to `logsBucket` at `log-<build-id>.txt` with missing/unwritable buckets failing the build closed.
- Realism pass: REST error envelopes now include `error.errors[]` and `google.rpc.ErrorInfo` details, 401 responses carry a Bearer `WWW-Authenticate` challenge, and browser CORS preflights are answered before the Bearer gate. Cloud Storage adds bucket/object ACL subresource routes (SQLite-persisted ACL state), `GET /storage/v1/projects/{project}/serviceAccount`, empty-map omission, and keeps ACL paths out of object name routing. Cloud Run adds v2 operations get/list, revision get with sanitized per-revision JSON/UID, SAML-style response `@type` on completed operations, and anonymous IAM-gated service `:invoke` for `allUsers`/`invokerIamDisabled`. Cloud Scheduler persists and returns `description`, `retryConfig`, and `attemptDeadline`, validates job names/state/deadlines/retry configs, and rejects invalid update masks. Pub/Sub subscription JSON adds `state`, `messageRetentionDuration`, and `expirationPolicy`, and rejects unknown update-mask fields. Secret Manager lists include `totalSize`, version JSON includes `replicationStatus`, invalid list/version filters return 400, IAM exposes predefined `GET /v1/roles[/{role}]`, and service-account credentials add `client_x509_cert_url` and `etag`. Cloud KMS lists page with `nextPageToken` and reject empty/wildcard `testIamPermissions`; Access Context Manager adds access level CRUD and pagination; Firestore REST adds database list/get plus document listing, commit, batchGet, runQuery, and listCollectionIds. Artifact Registry mints separate `/v2/token` tokens for non-root callers, scopes Bearer challenges by resource, and paginates REST lists. WIF allowed-audience checks accept project-number/project-id equivalences, OAuth JWT errors drop internal `oauth jwt` prefixes, and Secure Token refresh mints a distinct registered access token.
- API fidelity pass: REST topic/subscription `:getIamPolicy` accepts `POST`; Docker tag list `Link` uses the last returned tag; Cloud Run v2 locations list/get endpoints and `/v2/projects/...` JSON 404 catch-alls prevent Docker Registry routing collisions; Cloud Build list pagination and `projectNumber` fallback on create responses; Cloud KMS `decrypt` drops encrypt-only verification fields and `cryptoKeys.list` includes `primary`; `roles/secretmanager.secretAccessor` grants only `secretmanager.versions.access`; Resource Manager project list supports `filter` terms; Cloud Scheduler validates cron, timeZone, httpTarget/pubsubTarget fields, update masks, malformed JSON, and wrong-method custom actions; Cloud Storage media supports `Range` (`206`/`416`), `ETag`, `If-Match`/`If-None-Match`, list `startOffset`/`endOffset`/`matchGlob` filters, strict `versions`/`generation`/`alt` validation, and live-first version listing; auth accepts `access_token` query parameters and case-insensitive `Bearer` schemes.
- IAM policy writes across services enforce etag concurrency: a non-empty `etag` on `setIamPolicy` must match the stored policy or the write returns HTTP 409 `ABORTED`; successful writes rotate and return the stored etag, and empty `bindings` serialize as `[]`. IAM read methods reject malformed optional JSON bodies. Missing vs invalid Bearer credentials return distinct 401 messages; unknown JSON REST paths return JSON `NOT_FOUND`/`INVALID_ARGUMENT` envelopes. OAuth JWT bearer grant errors use RFC 6749 `invalid_grant`/`unsupported_grant_type`/`invalid_request` responses with `Cache-Control: no-store`, require `iat`, and validate optional scope syntax. IAM Credentials `signBlob` and `signJwt` sign with a separate per-instance RSA service-account signing key (PKCS#1 v1.5 / RS256, `keyId` `lab-sa-signing-key`) that is not published in the lab OIDC JWKS; `roles/iam.serviceAccountOpenIdTokenCreator` is modeled and Workload Identity User grants access/ID token permissions. Cloud Scheduler, Tasks, and Pub/Sub OIDC tokens carry standard `iss`, `iat`, `exp`, `email`, and `email_verified` claims.
- Cloud Storage stores bucket `versioning.enabled` (create/patch and response) and returns `projectNumber`, `locationType`, `etag`, absolute `selfLink`, and `iamConfiguration` on bucket JSON, `etag` and absolute links on object JSON, object list `maxResults`/`pageToken` pagination, and `No such object: {bucket}/{object}` for missing object reads.
- Pub/Sub adds REST topic/subscription `:getIamPolicy`, `:setIamPolicy`, and `:testIamPermissions` (wildcard rejection, stored policy with etag, empty result for missing resources), list pagination, `updateMask` merging on subscription PATCH, and publish data/message validation. `roles/pubsub.publisher` grants only `pubsub.topics.publish`; `roles/pubsub.subscriber` grants `pubsub.subscriptions.consume`, `pubsub.snapshots.seek`, and `pubsub.topics.attachSubscription`.
- Secret Manager access returns `payload.dataCrc32c`, secrets and versions expose `etag`, destroyed versions report `destroyTime`, secret/version lists support pagination and filters, and version lists reject a missing parent secret. Cloud Scheduler merges nested `httpTarget.*` update masks, omits empty `lastAttemptTime`, accepts `pageSize`/`pageToken`, removes the nonstandard `oidcTokenAudience` field, and `:run` no longer rewrites `userUpdateTime`.
- Artifact Registry adds `GET /v2/token`, authenticated `/v2/` ping (200 for any valid credential), Docker Bearer 401 challenges with realm/service/scope, tag pagination (`n` / `last` with `Link`), 404 for unknown images, `GET /v1/projects/{p}/locations`, `dockerImages` list, repository `testIamPermissions`, and missing-parent 404s for package/version lists. Cloud Run ensures the default compute service account for empty templates, adds service `testIamPermissions`, exposes top-level `annotations`/`ingress`, and returns JSON 404 for unknown v2 paths; Cloud Build decrypts `availableSecrets.inline` KMS values, falls back to the lab project number, and runs steps in `/workspace`.
- Resource Manager v3/v1 project list and search filter to projects visible to the caller and paginate; `GET /v3/projects:search` is supported. Identity Platform sign-up validates email/password and `accounts:sendOobCode` returns `oobCode` only with `returnOobLink: true`; `POST /securetoken.googleapis.com/v1/token` exchanges refresh tokens, and user lookups carry `tenant_id`. Compute metadata adds project/instance keys, directory listings, recursive JSON, service-account scopes, and gated service-account `/identity` tokens.
- Nested Cloud Build steps run on a private per-build Docker network with a metadata credential shim at `metadata.google.internal` and `metadata` (port 80, `Metadata-Flavor: Google`) serving `/computeMetadata/v1/project/project-id`, `/project/numeric-project-id`, `/instance/service-accounts/default/{token,email,scopes}` and `/identity` (`standard`/`full` RS256 OIDC tokens for explicit build service accounts holding `iam.serviceAccounts.getOpenIdToken`). The shim rejects missing `Metadata-Flavor` and `X-Forwarded-For` with HTTP 403, has no host port, and is removed with the network after the build. Private-pool `NO_PUBLIC_EGRESS` URL scanning does not reject worker metadata URLs, OAuth scope identifiers (`https://www.googleapis.com/auth/...`), or lab-internal app port `8080` on `host.docker.internal`. Existing `CLOUDSDK_AUTH_ACCESS_TOKEN` and endpoint override env vars remain documented emulator compatibility shims.
- Cloud Build step containers reuse a locally cached engine image before pulling, and buffered build logs strip every Docker multiplex stream frame header instead of leaving control bytes between writes. Default build `logUrl` uses the request Host (falling back to `127.0.0.1:4588`) so the emulator buffered-log endpoint is reachable through a published API address; real Cloud Build returns a Cloud Console URL.
- Cloud Resource Manager serves `GET /v1/projects/{project}` with v1 Project JSON for `gcloud projects describe`; Cloud Asset project colon methods share the route through CRM dispatch.
- IAM Credentials `generateIdToken` mints RS256 OIDC ID tokens with `iss=https://accounts.google.com`, `sub`/`azp` service-account unique ID, requested audience, one-hour lifetime, optional `includeEmail`/`email_verified`, and optional numeric `google.organization_number` (`null` for a standalone project). Authorization requires `iam.serviceAccounts.getOpenIdToken`; `roles/iam.serviceAccountOpenIdTokenCreator` is modeled and both TokenCreator and Workload Identity User grant `getOpenIdToken`.
- GCE metadata theatre on the shared listener now serves `project/project-id`, `project/numeric-project-id`, service-account scopes, and `/instance/service-accounts/{default|email}/identity?audience=...&format=standard|full` signed with the lab OIDC key (link-local peer gated, no IAM permission required like Compute Engine). Missing `Metadata-Flavor` and requests with `X-Forwarded-For` return HTTP 403.
- Cloud KMS adds keyRing and cryptoKey `:testIamPermissions` (missing resource returns an empty permission set) and keyRing IAM get/set policy; cryptoKey and version authorization inherits bindings from the parent keyRing and project. Predefined crypto roles match documented permission sets (for example `cryptoKeyDecrypter` no longer grants `cryptoKeys.get`).

## 1.9.2

Patch after 1.9.1: `setIamPolicy` rejects a missing `policy` object, Pub/Sub REST get IAM and `:testIamPermissions`, Registry V2 Basic token auth, Cloud Build step `entrypoint`, and related Cloud Run, catcher, and Identity Toolkit tenant checks. Docker Hub: `kyaxris/noctaxris-gcp` (`1.9.2`, `1.9`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Secret Manager, Artifact Registry, Cloud Run, Cloud Functions, Cloud KMS, IAM, and Resource Manager `setIamPolicy` REST handlers reject a body without a top-level `policy` object with HTTP 400 instead of treating it as an empty policy and clearing the resource policy.
- Manual `POST` deliveries to the lab HTTP catcher record a caller-supplied `Authorization` header in the catcher dump, not only sender-minted Scheduler tokens; `authorization` stays omitted when none is sent.
- Pub/Sub REST publish accepts JSON object/array `data` as compact UTF-8 JSON bytes; REST topic/subscription GET evaluates `pubsub.topics.get` / `pubsub.subscriptions.get` on the resource (project bindings still inherit), and topics/subscriptions expose `:testIamPermissions` against the resource or project.
- Cloud Run v2 and Knative service responses omit internal `labResponseBody`, `labStatusCode`, and `labDelayMs` fixture fields from templates and template annotations; Admin API v2 GET/list responses rewrite `uri` scheme/host from the request `Host`.
- Cloud Build steps pass `entrypoint` to the nested container entrypoint instead of ignoring it; Artifact Registry Registry V2 accepts HTTP Basic credentials on `/v2` routes using `oauth2accesstoken`, `oauth2`, or `_token` as the username and the lab token as the password.
- Identity Toolkit `accounts:signInWithPassword` validates tenant existence and requires the user's tenant to match the supplied `tenantId` (including public tenant path routes), returning `tenant not found` for unknown tenants.

## 1.9.1

Patch after 1.9.0: Cloud Storage JSON timestamps use millisecond RFC 3339. Docker Hub: `kyaxris/noctaxris-gcp` (`1.9.1`, `1.9`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Cloud Storage JSON `timeCreated`, `updated`, retention `effectiveTime`, HMAC `timeCreated`, and object notification timestamps now use millisecond RFC 3339, matching the public API and avoiding `gcloud storage` datetime truncation warnings.

## 1.9.0

Minor after 1.8.2: Scheduler HTTP catcher authorization, Pub/Sub resource IAM for publish, consume, and subscription update with push backlog redelivery on repoint, per-role IAM member allowlists, JSON object version listing, Cloud Run Invoker IAM disable and nested proxy bypass, Identity Platform project config and tenant sign-up controls, Artifact Registry Docker V2 tags list, clean `/_lab/` catcher/OIDC aliases, and Go 1.27.5 for stdlib govulncheck clear. Docker Hub: `kyaxris/noctaxris-gcp` (`1.9.0`, `1.9`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.5. Digest-pinned `golang:1.27.5-bookworm` (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052). `golang.org/x/crypto` v0.61.0, `golang.org/x/net` v0.65.0, and related `x/sys` / `x/text` indirects.
- Cloud Scheduler records the minted `Authorization` header on lab HTTP catcher deliveries. `GET /_noctaxris-gcp/http-catcher` (and its `/_lab/http-catcher` alias) returns `{"deliveries":[{"body":"…","authorization":"Bearer …"}]}`. `authorization` is omitted when the job names no token. An `oidcToken` job stores an RS256 lab OIDC token. An `oauthToken` job stores a lab access token. Create, update, and run reject a job that sets both token types, and a stored job that has both does not mint. Resume requires `iam.serviceAccounts.actAs` before it enables a job that names a service account.
- `pubsub.topics.publish` is checked on `projects/{project}/topics/{topic}`. `pubsub.subscriptions.consume` and `pubsub.subscriptions.update` are checked on `projects/{project}/subscriptions/{subscription}` for REST `PATCH`, `:modifyPushConfig`, and gRPC `UpdateSubscription` / `ModifyPushConfig`. REST and gRPC reject any other name before IAM, so a project binding cannot authorize it. A well-formed name still inherits project bindings, and permission is checked before existence. A Cloud Scheduler Pub/Sub target must use that same topic resource. After `modifyPushConfig` or a subscription `PATCH` that sets a reachable push endpoint, pending queued copies on that subscription are pushed immediately (lab catcher redelivery on repoint).
- `POST /_noctaxris-gcp/lab/iamBindingAllowlist` is registered only when `NOCTAXRIS_GCP_LAB_STANDALONE=1`. It is not a public path, and only the root token may call it. The body names a resource (`projects/{project}/secrets/{secret}` or `projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys/{key}`) and `members`. After that, `setIamPolicy` on that secret or crypto key accepts a new member only when the member is in the list. Members already on the policy can be written again in the same role binding; a principal already named on one binding cannot join another binding unless the allowlist admits them. An empty list allows no new member. `clear: true` removes the limit. A resource with no registration, and the root principal, stay unchanged. Cloud KMS `setIamPolicy` remains authorized on the project.
- JSON object list `GET /storage/v1/b/{bucket}/o?versions=true` returns every stored generation via `ListObjectGenerations`, matching the XML list behavior. Bearerless GET/HEAD on the Cloud Storage JSON planes reaches the GCS handler so bucket `allUsers` bindings govern anonymous list/get reads; private buckets still return 401.
- Cloud Run v2 services persist `invokerIamDisabled` from create/patch (`invokerIamDisabled: true` or template annotation `run.googleapis.com/invoker-iam-disabled: "true"`), expose it on service GET JSON when set, preserve template metadata annotations (including the Invoker IAM disable annotation) on Knative Service/Configuration responses for gcloud YAML export, and allow `:invoke` and the `/run/` nested proxy without `run.routes.invoke` when enabled (service must still exist). `run.services.get` and `run.services.getIamPolicy` stay separate from `run.services.list`; an `allUsers` Invoker binding still authorizes `:invoke` for projects/services that use it.
- Identity Platform project config `GET` / `PATCH /identitytoolkit.googleapis.com/v2/projects/{project}/config` stores `client.permissions.disabledUserSignup`. Default-project `accounts:signUp` with no `tenantId` returns `OPERATION_NOT_ALLOWED` when that flag is true. v2 tenants store `allowPasswordSignup` and `client.permissions.disabled_user_signup`: a tenant with `disabled_user_signup: true` returns `ADMIN_ONLY_OPERATION` on sign-up, while legacy `allowPasswordSignup=false` returns `admin-restricted-operation`. `POST /identitytoolkit.googleapis.com/v1/projects/{project}/tenants/{tenant}/accounts:signUp` is public. An unknown tenant is not found. A successful sign-up stores `firebase.tenant` on the id token when `returnSecureToken` is true.
- Artifact Registry Docker Registry V2 serves `GET /v2/{name...}/tags/list` for the repository/image path, authorized by the same repository-scoped pull permissions (`downloadArtifacts` / `dockerimages.get`) as manifests and blobs. The `/v2/_catalog` route stays unregistered.
- Public lab sink aliases `/_lab/http-catcher` (dump/accept) and `/_lab/oidc-lab/.well-known/{openid-configuration,jwks.json}` work alongside the branded paths, and STS egress accepts the aliased discovery/JWKS URLs. The in-process HTTP catcher path (`/.../http-catcher` under either prefix) is accepted as a delivery URI on any host and port, so lab jobs and push endpoints can target the workload's dynamic public API address without loopback rewrites.
- A lab OIDC bearer is accepted as the `email` or `sub` principal. Secret Manager then applies the secret IAM check, so `roles/secretmanager.viewer` still cannot call `versions.access`.
- `roles/iam.serviceAccountUser` (`iam.serviceAccounts.actAs`) does not mint. `generateAccessToken` still requires `iam.serviceAccounts.getAccessToken`.
- `NOCTAXRIS_GCP_STRIP_PRODUCT=1` also replaces product branding in the seeded CRM organization (`organizations/lab-org`, id `lab-org`, display name `Lab Org`; default project parent and CRM fallback follow it) and the lab OIDC key id (`lab-oidc-key` in JWT headers and JWKS). Default unset keeps `organizations/noctaxris-gcp-org` / `Noctaxris-GCP Lab Org` and `noctaxris-gcp-oidc-lab`.
- `gcloud` compatibility: Cloud Storage JSON object list honors `versions` together with `delimiter` (so `gcloud storage ls --all-versions` returns every generation), Resource Manager v1 project `:getIamPolicy`, Secret Manager REST `GET .../secrets/{id}:getIamPolicy` and multi-segment secret ids (namespaced ids work with `gcloud secrets`), Cloud KMS GET key `:getIamPolicy`, URL-safe base64 request fields and CRC32C response fields (`ciphertextCrc32c`, `plaintextCrc32c`, verified flags) for `gcloud kms encrypt/decrypt`, Cloud Run v1 service `:getIamPolicy` paths used by `gcloud run services get-iam-policy`, and Access Context Manager dotted `updateMask` fields plus a global `GET /v1/operations/{operation}` poll route for `gcloud access-context-manager perimeters update`.

## 1.8.2

Patch after 1.8.1: Go module refresh. Docker Hub: `kyaxris/noctaxris-gcp` (`1.8.2`, `1.8`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Dependencies: `cel-go` v0.33.4, Google Cloud client libs (bigtable v1.58.2, datastore v1.28.1, firestore v1.29.2, iam v1.15.1, longrunning v1.5.0, pubsub v2.9.0, secretmanager v1.24.0), `go-jose/v4` v4.1.9, `golang.org/x/crypto` v0.59.0, `golang.org/x/net` v0.63.0, `moby/moby` client v0.6.3 / api v1.57.0, `modernc.org/sqlite` v1.64.0, and related indirects.

## 1.8.1

Patch after 1.8.0: Go 1.27.4 for stdlib net/http govulncheck clear. Docker Hub: `kyaxris/noctaxris-gcp` (`1.8.1`, `1.8`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.4. Digest-pinned `golang:1.27.4-bookworm` (GO-2026-6859).

## 1.8.0

Minor after 1.7.6: opt-in standalone project. Docker Hub: `kyaxris/noctaxris-gcp` (`1.8.0`, `1.8`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- `NOCTAXRIS_GCP_LAB_STANDALONE` defaults off. `POST /_noctaxris-gcp/lab/projects:seedStandalone` is not registered when the flag is off, and it is not a public path. When it is on, only the process root access token can seed. The response is a service account in a new project, `roles/owner` on that project only, and an access token that is not the root token. The same name returns the stored token.
- The new project parent is empty. Organization IAM does not apply. Project JSON omits `parent`. `getAncestry` returns only the project. Existing projects keep `organizations/noctaxris-gcp-org`.
- `GET /v3/projects` and `GET /v1/projects` with a parent query return only projects whose stored parent is that value, or the project named by `projects/{id}`. An empty-parent project is not listed under the lab organization.
- `iam.serviceAccounts.actAs` is evaluated on the service account home project.
- HMAC key get and delete return HTTP 404 unless the stored project equals the URL project. A mismatch does not delete the row.
- SDK tests skip when the endpoint is unset, the API is down, or the seed route returns 404. `STACK=lab-standalone` is opt-in and uses the seeded project id and that project's access token.

## 1.7.6

Patch after 1.7.5: Logging `entries:list` pages by timestamp and insert id, including `timestamp desc`. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.6`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Logging `entries:list` reads the next page with a timestamp and insert id cursor, in `timestamp asc` (default) or `timestamp desc`. `log_entries` is indexed on project, log name, timestamp, and insert id. A numeric page token is still an offset.

## 1.7.5

Patch after 1.7.4: Go 1.27.3 for stdlib crypto/x509 govulncheck clear, plus Go module refreshes. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.5`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Dependencies: `cel-go` v0.33.1, Google Cloud client libs (bigtable/datastore/firestore/iam/longrunning/pubsub/secretmanager), `go-jose/v4` v4.1.6, `golang.org/x/crypto` v0.58.0, `golang.org/x/net` v0.62.0, `google.golang.org/grpc` v1.85.0, `moby/moby` client v0.6.2 / api v1.56.1, `modernc.org/sqlite` v1.61.0, and related indirects.
- Toolchain: Go 1.27.3. Digest-pinned `golang:1.27.3-bookworm` (GO-2026-6809).

## 1.7.4

Patch after 1.7.3: bump `golang.org/x/net` to v0.60.0 for govulncheck clear (HTTP/2 findings). Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.4`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Dependencies: `golang.org/x/net` v0.60.0 (GO-2026-6603 / 6610 / 6611 / 6612 / 6617).

## 1.7.3

Patch after 1.7.2: Go 1.27.2 for stdlib net/http govulncheck clear. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.3`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.2. Digest-pinned `golang:1.27.2-bookworm` (GO-2026-6603 through GO-2026-6613 / GO-2026-6617 and related net/http findings fixed in the patch toolchain).

## 1.7.2

Patch after 1.7.1: opt-in product strip for lab images. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.2`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Ops: `NOCTAXRIS_GCP_STRIP_PRODUCT=1` (or `true`) serves readiness/liveness/version only at `/_lab/health|ready|version`, uses root SA display name `Root`, and labels the lab CA `Lab CA` / Org `Lab`. Default unset keeps `/_noctaxris-gcp/...`, root display name `Noctaxris-GCP root`, and product CA subject. Compose `healthcheck` follows the active ready path.

## 1.7.1

Patch after 1.7.0: OAuth JWT bearer accepts google-auth / gcloud assertions that omit `sub`, plus CI gate alignment. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.1`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- IAM OAuth: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` treats a missing assertion `sub` as the `iss` service-account email (matches google-auth and `gcloud auth activate-service-account`)
- CI: PR `smoke-core` matches `ci-required` (object upload + Secret Manager version + audit JSONL hygiene); `docker-nightly` runs `ci-required` before Hub push

## 1.7.0

Minor after 1.6.1: IAM and Service Usage gate tightening, JWT verify via go-jose, CEL helpers for condition eval, plus more tests and service docs. Docker Hub: `kyaxris/noctaxris-gcp` (`1.7.0`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Service Usage / VPC-SC: shared `RequireProjectAPIGates` / `CheckProjectAPIGates` on more marketed create paths (App Engine, Pub/Sub, Cloud SQL, GKE, Managed Kafka, Container Analysis, Binary Authorization, Cloud Armor, Cloud Asset, Security Command Center, Vertex AI predict, Datastore/Firestore). EnsureRoot seeds the matching security APIs as ENABLED
- IAM: custom roles with `stage=DISABLED` still do not grant at Evaluate; actAs and predefined-role maps stay fail-closed; Container Analysis bare `noteName` ids rewrite under the occurrence project for attach
- Authn: Bearer JWT verify uses go-jose; CEL condition helpers for IAM conditions
- Tests and docs: expanded authz coverage and security-defaults / service pages aligned with the gates

## 1.6.1

Patch after 1.6.0: Cloud Build buffered logs and `availableSecrets` / `secretEnv` inject, GCS XML GOOG4 path after host rewrite, CRM `testIamPermissions` custom-role coverage. Docker Hub: `kyaxris/noctaxris-gcp` (`1.6.1`, `1.6`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Cloud Build: buffered `GET .../builds/{id}/logs` (`text/plain`, `cloudbuild.builds.get`). `availableSecrets.secretManager` plus step `secretEnv` inject matches real Cloud Build (`secretEnv` required; access as the build SA with `secretmanager.versions.access`). `listBuilds` / `getBuild` stay IAM project-scoped like real GCP (`creator_email` / `seed_visible` stored for operators only; they do not filter API list/get).
- GCS XML: GOOG4 HMAC verify accepts the wire path (`/{bucket}/{object}`) when Host is `storage.googleapis.com` after the shared-listener rewrite onto `/storage/xml/...`.
- Resource Manager: CRM harness wires IAM custom `Roles` into `testIamPermissions`; coverage for custom-role permission intersection across project, service-account, and worker-pool host scopes.

## 1.6.0

Minor after 1.5.1: RSA PKCS#8 service-account keys and OAuth JWT bearer grant for access tokens. Docker Hub: `kyaxris/noctaxris-gcp` (`1.6.0`, `1.6`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- IAM CreateKey: credentials JSON `private_key` is RSA-2048 PKCS#8 PEM (`BEGIN PRIVATE KEY`). PEM is not registered as a Bearer.
- OAuth: `POST /token` and `POST /oauth2/token` accept `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, verify RS256 assertion against sealed key material, and mint a hashed access token for that SA. Host aliases `oauth2.googleapis.com` and `accounts.google.com/o/oauth2/token` rewrite onto those paths. GOOG4 HMAC outside `/storage/xml/` is rejected before public-path short-circuit.

## 1.5.1

Patch after 1.5.0: Firestore REST GET and Identity Toolkit owner read for `users/{uid}`, nested DinD IPv6 sysctls for Docker Engine 29 Desktop, and Identity Platform tenant claims on id tokens. Docker Hub: `kyaxris/noctaxris-gcp` (`1.5.1`, `1.5`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Firestore: REST `GET .../documents/{document}` returns the same document JSON as PATCH (404 when missing). Identity Toolkit users can read their own `users/{uid}` over REST and gRPC `GetDocument` without project IAM. Other users' documents stay denied for toolkit principals, and other callers still need `datastore.entities.get`.
- Nested engine: Cloud Build steps, Cloud Run long-lived HTTP, lab daemons (SQL/Kafka-shaped), Managed Kafka Redpanda, and Memorystore Redis container creates set `net.ipv6.conf.all.disable_ipv6=1` and `net.ipv6.conf.default.disable_ipv6=1`. Fixes Engine 29 DinD start errors of the form `failed to disable IPv6 on container's interface eth0` when dockerd `--ipv6=false` alone is not enough.
- Identity Toolkit: id tokens for tenant users include `firebase.tenant`, and `accounts:lookup` / sign-up / sign-in responses include `tenantId` when the user belongs to a tenant.

## 1.5.0

Minor after 1.4.4: Cloud Run nested long-lived HTTP containers with `/run/` proxy, publish-port and public URI env knobs, and image allowlist reuse of engine-local images. Docker Hub: `kyaxris/noctaxris-gcp` (`1.5.0`, `1.5`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Cloud Run: when the nested engine is configured and a service template has an image plus `ports` / `command` / `args` (and no `labResponseBody` / `RESPONSE_BODY`), create and template patch start a long-lived container on the lab bridge, publish the container port (ephemeral or `NOCTAXRIS_GCP_RUN_PUBLISH_PORT`), and set `service.uri` to `/run/{project}/{location}/{service}/` (or `NOCTAXRIS_GCP_RUN_PUBLIC_URI_BASE` when set). `:invoke` proxies with IAM; `ANY /run/...` is the public browser path (Authorization stripped). Delete and template patch replace the prior container. Start failure soft-fails to mock URI unless `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED` is set.
- Nested Cloud Run HTTP containers receive `host.docker.internal:host-gateway` when `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY` is on (same as Cloud Build steps).
- Image pull allowlist: an image already present in the engine can be used without a registry pull when the ref is allowlisted (exact ref or digest).

## 1.4.4

Patch after 1.4.3: predefined IAM role maps, Cloud KMS AAD, Managed Kafka container scoping, BigQuery jobs.query table authz, Certificate Manager selfManaged sanitize, Cloud Asset ancestry, Container Analysis note attach, Organization Policy enforce parse, Security Command Center inject gates, Cloud Run invoke body, Logging inject redaction, Identity Toolkit and Firestore owner path, compute metadata link-local mint, Pub/Sub actAs and topic attach, Cloud Build / Eventarc default-SA actAs, Cloud Scheduler topics.publish. Docker Hub: `kyaxris/noctaxris-gcp` (`1.4.4`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- IAM: predefined roles for IAM, Resource Manager, Pub/Sub, BigQuery, Logging, Monitoring, Cloud Run, Cloud Functions, Service Usage, Access Context Manager, Binary Authorization, Cloud Asset, Container Analysis, Cloud Tasks, Organization Policy, Cloud Storage, Artifact Registry, Datastore/Firestore, Spanner, Cloud Scheduler, Eventarc, Cloud Build, Firebase Auth, and Identity Toolkit map to documented permission sets instead of `{service}.*`. Unknown `roles/xyz.*` do not grant permissions. Basic `roles/editor` no longer grants Secret Manager payload access, Cloud KMS cryptographic ops, or Organization Policy create/update/delete.
- Cloud KMS: encrypt/decrypt honor `additionalAuthenticatedData` (AES-GCM AAD); mismatched or omitted AAD fails decrypt.
- Managed Kafka: nested Redpanda container names are scoped by project/location/cluster id; reuse checks ownership labels; delete prefers the stored container id.
- BigQuery: `jobs.query` also requires `bigquery.tables.getData` for reads, `bigquery.tables.list` for INFORMATION_SCHEMA, and `bigquery.tables.create` / `bigquery.datasets.create` for CREATE TABLE.
- Certificate Manager: non-object `selfManaged` is rejected; top-level and nested PEM private key fields are stripped before persist.
- Cloud Asset: folder/org inventory walks CRM ancestry instead of unioning every project.
- Container Analysis: occurrence create requires `containeranalysis.notes.attachOccurrence` on `noteName`.
- Organization Policy: non-bool `enforce` is rejected; v1 `booleanPolicy.enforced` normalizes to `rules[].enforce`.
- Security Command Center: lab `InjectFindings` requires Bearer root; auto-create source needs `sources.create`; replace needs `findings.delete`.
- Cloud Run: default `:invoke` body (and nested engine detail) omit template env.
- Logging: lab inject redaction covers snake_case `private_key` / `api_key`, `resource` maps, and PEM-shaped `textPayload`.
- Identity Toolkit: custom tokens are HS256-signed; `signInWithCustomToken` rejects unsigned or invalid tokens. Reserved id-token claims (`user_id`/`sub`/`exp`/…) cannot be overwritten by `customAttributes`. Public `accounts:lookup` and admin `verifyIdToken` accept only verified id tokens. Email-shaped Toolkit localIds authenticate as `user:{uid}` so they do not match `serviceAccount:` IAM bindings.
- Firestore: Identity Toolkit owner-write allows only `.../documents/users/{uid}` (exact relative path under `/documents/`), not suffix matches.
- Compute metadata: `.../token` mints only for link-local peers (Host alone on the shared listener is not enough).
- Pub/Sub: `pushConfig.oidcToken.serviceAccountEmail` requires `iam.serviceAccounts.actAs`; CreateSubscription also requires `pubsub.topics.attachSubscription` on the topic project.
- Cloud Build / Eventarc: omitted dispatch `serviceAccount` still requires `iam.serviceAccounts.actAs` on the default Compute Engine SA.
- Cloud Scheduler: `pubsubTarget` create/patch/`run` requires `pubsub.topics.publish` on the topic project.

## 1.4.3

Patch after 1.4.2: GCS path labels, Identity Toolkit HS256 id tokens, actAs on dispatch SA mint, Secret Manager and KMS role maps, compute metadata Host gate. Docker Hub: `kyaxris/noctaxris-gcp` (`1.4.3`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- GCS: bucket names must be a single DNS-style label; object paths stay under the data-root `gcs/` tree (`JoinUnderRoot`).
- Identity Toolkit: id tokens are HS256-signed with the process key; unsigned (`alg: none`) tokens are rejected for verify and Bearer use.
- Cloud Scheduler, Cloud Tasks, and Eventarc: naming a dispatch service account requires `iam.serviceAccounts.actAs` on create/update/`run` (Eventarc on create).
- Secret Manager / Cloud KMS: predefined roles (`viewer`, `secretAccessor`, `admin`, encrypter/decrypter) map to documented permission sets instead of `{service}.*`.
- Compute metadata: `.../token` mints only when Host is `metadata.google.internal` / `169.254.169.254` or the peer is link-local; tokens are random (not project-derived).

## 1.4.2

Patch after 1.4.1: Container Analysis list/summary responses emit gcloud Artifact Registry
attach URIs (`https://…@sha256-<hex>`) so `gcloud artifacts docker images list
--show-occurrences` nests ATTESTATION / PACKAGE_VULNERABILITY on image rows. Artifact
Registry `GetVersion` accepts `sha256:<hex>` path segments as aliases of stored
`sha256-<hex>` ids (unblocks `gcloud artifacts docker images describe` /
`vulnerabilities list`). Docker Hub: `kyaxris/noctaxris-gcp` (`1.4.2`, `1.4`, `1`,
`latest`).

## 1.4.1

Patch after 1.4.0: Container Analysis resource URI matching treats gcloud `@sha256-<hex>` filters as equal to stored `@sha256:<hex>` forms (with https/bare normalization). Docker Hub: `kyaxris/noctaxris-gcp` (`1.4.1`, `1.4`, `1`, `latest`).

## 1.4.0

Minor after 1.3.0: Cloud Run Knative Serving v1 for `gcloud run`, Container Analysis filters and vulnerabilitySummary for `gcloud artifacts`, GCS `mediaLink` so `gcloud storage cat` works. Docker Hub: `kyaxris/noctaxris-gcp` (`1.4.0`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Cloud Run Knative Serving v1

- Knative facade at `/apis/serving.knative.dev/v1` over the Admin API v2 store: services CRUD, revisions list/get/delete with `labelSelector`, read-only Configuration and Route mirrors. Region from Host (`us-central1-127.0.0.1` / `us-central1-run.googleapis.com`). Viewer gains `run.revisions.get` / `run.revisions.list`.

### Container Analysis

- Richer `ListOccurrences` filters (`kind`, spaced `resourceUrl`/`resourceUri`, AND/OR, https vs bare URI, `has_prefix`, `noteId`), `occurrences:vulnerabilitySummary`, pagination, location-scoped aliases. Document `api_endpoint_overrides/containeranalysis`. Binary Authorization still admits on exact `resourceUri`.

### GCS

- Object JSON includes `mediaLink` and `selfLink`. `GET /download/storage/v1/b/{bucket}/o/{object}` serves media. Media responses set `Content-Length` and `x-goog-hash` so `gcloud storage cat` works with `api_endpoint_overrides/storage`.

## 1.3.0

Minor after 1.2.0: Artifact Registry Docker V2, VPC-SC membership, Firestore REST owner-write, logging sink and view IAM, GCS XML HMAC IAM, CRM project create, Cloud Build step identity and named-SA actAs, KMS encrypt/decrypt EvaluateAny. Docker Hub: `kyaxris/noctaxris-gcp` (`1.3.0`, `1.3`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Artifact Registry Docker V2

- Docker Registry HTTP API V2 on the same `:4588` listener as Artifact Registry REST v1: `GET /v2/`, monolithic blob upload (`POST` + `PUT ?digest=`), blob and manifest `GET`/`HEAD`/`PUT`. Image names may be `project/repo/image`. Blobs are SQLite `BLOB` rows keyed by digest; no host `docker.sock` and no nested engine for pull.
- Bearer matches Artifact Registry REST. Root skips IAM. Pull uses `artifactregistry.repositories.downloadArtifacts` or `artifactregistry.dockerimages.get`. Push uses `artifactregistry.repositories.uploadArtifacts` or `artifactregistry.dockerimages.create`. Missing Bearer is `401` with `WWW-Authenticate: Bearer`. Denied is `403`. Manifest PUT upserts v1 package/version metadata so `listFiles` `sizeBytes` is the stored blob length when the digest exists.

### VPC Service Controls membership

- Optional enforce no longer treats same-project as an automatic allow. Callers outside the perimeter (unresolved WIF, host/user tokens, a caller project that is not a `resources` member) are denied even when the resource project matches. Perimeter members still allow. Token Creator `request.time` CEL still applies to in-perimeter callers. Operator root skip on IAM Credentials is unchanged. Deny text stays `Request is denied because of VPC Service Controls`. IAM Credentials stays restricted in this emulator.

### Firestore REST owner-write

- HTTP PATCH/POST on `:4588` for `projects/{p}/databases/(default)/documents/users/{uid}` uses the same owner-write ACL as gRPC (signed-in uid may write that document only).

### Logging sinks and views

- Sink `disabled` persists and is omitted from matching. `logging.views.get` is evaluated on the view resource (`roles/logging.viewAccessor`); list of other views can still succeed. Unscoped `entries:list` still applies exclusions; an exact `logName=` filter does not.

### GCS XML HMAC IAM

- After GOOG4 HMAC verifies, XML List/Get/Put evaluate the same bucket/project `storage.objects.*` IAM as JSON, as the HMAC key service account. HMAC still cannot mint OAuth.

### Cloud Resource Manager create

- Lab-lite `POST /v3/projects` persists a second project id. Cloud Build worker-pool create and pooled builds fail closed when the host project row is missing.

### Cloud Build nested steps

- Nested steps mint a lab Bearer for the build `serviceAccount` (email or `projects/.../serviceAccounts/EMAIL`; otherwise `{project}-compute@developer.gserviceaccount.com`) and set `CLOUDSDK_AUTH_ACCESS_TOKEN` on the step env. The hash lands in `access_tokens` like IAM `generateAccessToken`. Operator root `NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN` is not injected.
- `createBuild` and `retryBuild` with a named `serviceAccount` require `iam.serviceAccounts.actAs` on that account (or the parent project). An omitted `serviceAccount` is not gated. `cloudbuild.builds.create` alone is not enough.

### Nested API reachability

- `NOCTAXRIS_GCP_INJECT_HOST_GATEWAY=1` adds ExtraHosts `host.docker.internal:host-gateway` on Cloud Build `RunBuildStep` and sets `CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS` / `IAM` / `STORAGE` plus `STORAGE_EMULATOR_HOST` to `host.docker.internal:4588`. Go default is off (nil ExtraHosts). Default Compose uses `${NOCTAXRIS_GCP_INJECT_HOST_GATEWAY:-1}`. Overlay `compose.lab-host-gateway.yaml` still pins `1`. Cloud Run one-shot stays `NetworkMode: none`. Host `docker.sock` stays refused. Missing engine stays `WORKING` with `statusDetail` `nested engine not configured`.
- httpegress allows `http(s)://host.docker.internal:4588/...` as lab-local (port 4588 only) so private-pool `NO_PUBLIC_EGRESS` can use ExtraHosts URLs for IAM Credentials and GCS.

### KMS IAM

- `:encrypt`, `:decrypt`, and `cryptoKeys.get` use `EvaluateAny` on the crypto key resource and the parent project. A key IAM binding is enough. List and create stay project-scoped.

## 1.2.0

Minor after 1.1.1: nested Cloud Build step execution and private-pool `NO_PUBLIC_EGRESS`, IAM Credentials VPC-SC, Identity Toolkit identifier lookup, Binary Authorization on every container image, Go 1.27.1. Docker Hub: `kyaxris/noctaxris-gcp` (`1.2.0`, `1.2`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Toolchain

- Go 1.27.1. Digest-pinned `golang:1.27.1-bookworm`, `docker:29-dind`, `busybox:1.37`, and distroless `static-debian12:nonroot`. CI govulncheck `v1.8.0`. Go modules refreshed, including `google.golang.org/grpc` at the GO-2026-6443 patch (`v1.85.0-dev.0.20260825072537`). Nested Engine stays `github.com/moby/moby/client`. Lab alpine pin is `alpine:3.23` (`alpine:3.20` remains allowlisted).

### Identity

- Identity Toolkit `accounts:lookup`: client getAccountInfo stays `idToken` only (that uid). `email[]`, `localId[]`, `phoneNumber[]`, and `federatedUserId[]` require Bearer plus `firebaseauth.users.get` or `firebaseauth.users.list` (or root). Missing credentials return `401` `MISSING_ID_TOKEN`; authenticated callers without those permissions get `403`. Denied identifier lookups do not return `userRecord`.

### Audit and lab APIs

- Lab clock on the HTTP server (`clockMu` / `clockOverride`): `POST /_noctaxris-gcp/lab/clock:freeze`, `:unfreeze`, `:set`, and `POST /_noctaxris-gcp/lab/bulkSeed` (`suspicious-login`, `gcs-object-exfil`, `crypto-mining`) behind `NOCTAXRIS_GCP_LAB_FORENSICS` (default off, Bearer root). Logging and Cloud Audit inject timestamps use the lab clock. Bearer expiry and GOOG4 HMAC skew stay wall clock.
- Logging `POST /_noctaxris-gcp/lab/logs:inject` behind `NOCTAXRIS_GCP_LOGS_INJECT` (default off). `entries:list` filters `resource.type` (`http_load_balancer`, `cloud_run_revision`, `gce_subnetwork`, `cloudsql_database`, `dns_query`, plus CAL Data Access). Sensitive inject keys redact. Sinks/views/exclusions lite: `_Required` keeps Admin Activity and cannot be patched or deleted; `_Default` can drop Data Access.
- GCS XML List/Get/Put with GOOG4-HMAC-SHA256; `storage.hmacKeys` create/list/get/delete. HMAC Authorization cannot mint OAuth.
- Identity Toolkit v2 tenants; locked tenant sign-up returns `admin-restricted-operation`. Firestore Identity Toolkit users may write only `.../documents/users/{uid}`.
- Cloud Build private worker pools (host project `cloudbuild.workerpools.use`, `NO_PUBLIC_EGRESS` via `httpegress`: WAN deny, in-emulator GCS on loopback `:4588` allow). Nested engine runs steps when `NOCTAXRIS_GCP_DOCKER_HOST` is set; missing engine leaves the build `WORKING` (never `SUCCESS`). Cloud Functions `:generateDownloadUrl`. Container Analysis occurrence read/create and Binary Authorization project policy; Cloud Run service and job create/patch admit each non-empty container image under an `ENFORCED` policy only when Container Analysis has a matching occurrence (`resourceUri`).
- IAM Credentials host/path alias `POST /iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:generateAccessToken`. IAM `request.time` CEL uses the lab clock. VPC-SC optional enforce covers `cloudkms.googleapis.com` decrypt and IAM Credentials `generateAccessToken` / `signBlob` / `signJwt` (STS stays unrestricted). Cloud Run metadata at `/computeMetadata/v1` with `Metadata-Flavor: Google`.
- Cloud hosts TLS stays opt-in (`NOCTAXRIS_GCP_CLOUD_HOSTS`, listen `127.0.0.1:8443`, lab CA next to `master.key`). HTTP `:4588` remains the default. Prowler GCP still opens `*.googleapis.com` even when gcloud `api_endpoint_overrides` are set; Host/SNI is the path for that client.
- CRM v1 `GET /v1/projects` and Compute `GET /compute/v1/projects/{project}/regions` return list 200s so Prowler enumerate can start. Check PASS/FAIL is out of scope.

### Fixed

- Cloud Build `:retry` of a private-pool build requires `cloudbuild.workerpools.use` on the pool host project (same as create). Missing pool on retry is fail closed.
- VPC-SC KMS `:decrypt` places WIF `wif:{provider}:{subject}` in the pool project; unresolved callers are outside the perimeter, not the key project. Malformed perimeter status/spec JSON denies when enforce is on. Perimeter `resources` match CRM `projects/{number}` as well as project id.
- VPC-SC GCS object upload and Pub/Sub publish use the same caller placement as KMS decrypt. Unresolved WIF is outside the perimeter, not the bucket or topic project. Operator root still skips GCS upload and Pub/Sub publish. IAM Credentials `generateAccessToken` / `signBlob` / `signJwt` use that same placement (operator root skips). STS stays unrestricted.
- Cloud Run Binary Authorization admits every non-empty `containers[].image` on service and job create/patch (including job `template.template.containers`). An unattested sidecar is 403 under `ENFORCED`.

### Testing

- Unit coverage for `./internal/...` at lab bar (~70%); coverage profiles stay local-only (PR gates: unit + image + govulncheck)
- Prowler enumerate smoke under `tests/sdk/go` soft-skips when `prowler` is missing or `NOCTAXRIS_GCP_ENDPOINT` is unset. Live `prowler gcp` against Host/SNI TLS was not executed in this cut

## 1.1.1

Patch after 1.1.0: Go 1.26.6 for stdlib govulncheck findings. Docker Hub: `kyaxris/noctaxris-gcp` (`1.1.1`, `1.1`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.26.6 (clears GO-2026-5026, GO-2026-5942, GO-2026-5972, GO-2026-6089, GO-2026-6090, GO-2026-6091, GO-2026-6218)

## 1.1.0

Minor after 1.0.1: IAM WIF audiences and oidc-lab, custom role undelete, Managed Kafka LRO, Compute/LB/Armor depth, opt-in Terraform stacks, and Engine client migration to Moby. Docker Hub: `kyaxris/noctaxris-gcp` (`1.1.0`, `1.1`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Identity and policy

- IAM WIF: Provider `oidc.allowedAudiences` persisted on create/PATCH (`updateMask`); STS verify accepts stored audiences plus provider resource `aud` (string or array JWT `aud`)
- IAM STS: Lab `oidc-lab` issuer: public discovery + JWKS at `/_noctaxris-gcp/oidc-lab/.well-known/...` (no mint); discovery `jwks_uri` honored only at `{issuer}/.well-known/jwks.json`; generic `invalid subject_token` on verify failure
- IAM roles: Project custom role `:undelete` (`iam.roles.undelete`); get on soft-deleted role returns `deleted: true`

### Compute, networking, and brokers

- Managed Kafka: Cluster create/delete return done Operations (`create-{id}` / `delete-{id}`); create poll echoes typed Cluster `response`; `capacityConfig` / `gcpConfig` persist and echo on get/list; shared location Operations.get via Memorystore mount + hook
- Compute Engine: Instance GET echoes canonical `disks[]` / `bootDisk` / `initializeParams`; stable instance `id` (`numeric_id`); zone/region/global Operations.get return `status: DONE`
- Load balancing / Armor: Backend `securityPolicy` persist/echo; `POST .../setSecurityPolicy`; global `targetHttpsProxies` CRUD; backend/proxy insert/delete return DONE `compute#operation`

### Terraform and SDK

- Terraform: `lab-kafka` stack (`google_managed_kafka_cluster` via `managed_kafka_custom_endpoint` `…/v1/`; `capacity_config` + `network_configs`); opt-in via `STACK=lab-kafka` / `TF_GCP_PARITY=1` until Compose nested fail-closed apply+destroy earns default `STACKS`
- Terraform: `lab-compute-instance` stack (VPC + subnetwork + `google_compute_instance` boot disk); opt-in via `STACK=lab-compute-instance` / `TF_GCP_PARITY=1` (parity loop in `run-all.sh`; not in default `STACKS`)
- Terraform: `lab-lb-armor` stack (minimal `google_compute_security_policy` + `google_compute_backend_service` with `security_policy`; backend `setSecurityPolicy` + insert/delete DONE operations); opt-in via `STACK=lab-lb-armor` / `TF_GCP_PARITY=1`
- Terraform / SDK: `lab-dns` adds `google_dns_record_set`; Go live smoke `TestDNSChangesRrsetSmoke` (Changes + rrset get)
- SDK tests: Node.js and Python Pub/Sub push `oidcToken` smokes mirror Go (`oidcToken` round-trip + publish hard-fail; catcher dump unavailable soft-skips citing unit `TestPubSubOIDCPushCatcher`; empty dump soft-skips without that cite)

### Nested compute client

- Nested compute: Engine client migrates from `github.com/docker/docker` to `github.com/moby/moby/client` + `github.com/moby/moby/api`; `scripts/govulncheck-allowlist.txt` empty of Fixed-N/A Engine IDs
- Compose: `compose.engine.yaml` thinned to API env + depends_on so merge with base `compose.yaml` validates (no duplicate engine `security_opt`)

## 1.0.1

Default Compose turns nested DinD on; Terraform and SDK suites widen accordingly.

### Added

- Compose: Nested DinD (`noctaxris-gcp-engine`) in default `compose.yaml` with fail-closed nested create/invoke envs; `compose.lab-host-gateway.yaml`; `docker/smoke-nested.sh`
- CI: PR `ci.yml` gains compose-static, scoped race, smoke-core (engine on), path-filtered SDK/TF integration, weekly/dispatch nested smoke
- Terraform: Default stacks `lab-kms`, `lab-bigquery`, `lab-iam`, `lab-sql`, `lab-redis` (Managed Kafka remains honest skip)
- SDK tests: Multi-file Go/Node/Python smokes with Node/Python gap fill vs Go
- Memorystore: Delete returns done Operation (Terraform destroy waiters)
- GKE: Nested k3s one-shot on create budgets ~2s (soft-fail theatre on pull timeout)
- Cloud Armor: `setLabels` DONE Operation so Terraform provider apply completes
- Terraform: `big_query_custom_endpoint` name; `lab-iam` pins google `~> 5.45` + listener-root IAM endpoint

### Changed

- Nested defaults: Compose operators get fail-closed nested SQL/Kafka/Redis/Run; bare binary / unit tests still soft-fail when `DOCKER_HOST` empty
- Node SDK: `engines.node` minimum `>=24`

## 1.0.0

First major release after the hybrid lab-complete surface (identity, storage, serverless, nested SQL/Kafka/Redis/GKE, forensics/policy products, Hub release CI).

### Added

- Cloud Asset Inventory: `searchAllResources` / `listAssets` over projects, buckets, topics, SAs; `exportAssets` done-LRO theatre; feeds CRUD + history for `batchGetAssetsHistory`
- Cloud Audit Logs: Lab inject `POST /_noctaxris-gcp/lab/auditLogs:inject` (`NOCTAXRIS_GCP_AUDIT_INJECT=1` + Bearer root); SQLite CAL rows with `protoPayload` lite; list via Logging `entries:list` on `cloudaudit.googleapis.com` logNames; optional live `audit.Writer` sink mirror
- Access Context Manager: VPC Service Controls perimeter lite: accessPolicies + servicePerimeters CRUD theatre; optional `NOCTAXRIS_GCP_VPCSC_ENFORCE` denies cross-perimeter GCS upload/copy and Pub/Sub publish (incl. notification fanout)
- Organization Policy: REST v2 policies get/set/list on org/folder/project; constraints `iam.disableServiceAccountKeyCreation` + `storage.publicAccessPrevention`; IAM createKey and GCS public setIamPolicy enforce hooks
- Security Command Center: Sources/findings CRUD lite (org + project); lab `InjectFindings` (`NOCTAXRIS_GCP_SCC_INJECT=1`, default off)
- IAM: Opt-in STS OIDC verify (`NOCTAXRIS_GCP_STS_VERIFY=1`): RS256 JWT + iss/aud/exp via JWKS/discovery fetched only through `httpegress`; default theatre keeps any non-empty `subject_token`
- IAM: STS `POST /v1/token` WIF token-exchange theatre; `roles/iam.serviceAccountTokenCreator` on `generateAccessToken`; project custom roles CRUD with `includedPermissions`
- Authz: Org/folder IAM inheritance in Evaluate (CRM ancestry walk)
- HTTP catcher: Public `POST`/`GET /_noctaxris-gcp/http-catcher` accept + dump; Scheduler and Cloud Tasks short-circuit `IsLabCatcher`
- Scheduler / Tasks / Eventarc: Authenticated interservice dispatch: persist SA fields; mint registered lab Bearer on fire/dispatch/deliver to loopback Run/Functions `:invoke`
- Cloud Run / Functions: `:invoke` Invoker on service/function resource (`EvaluateAny`); seed `roles/run.invoker` / `roles/cloudfunctions.invoker`
- Cloud Functions + Eventarc: Functions v2 create with event trigger inserts Eventarc trigger (`destination.cloudFunction`); in-process deliver on Pub/Sub/GCS match
- HTTP egress: Shared `internal/kernel/httpegress` gate for Pub/Sub push, Eventarc HTTP, Cloud Tasks, Scheduler; lab catcher + loopback `:4588`; opt-in egress + exact allowlist; no redirects
- Cloud Storage: Bucket `retentionPolicy` fail-closed delete/overwrite; `notificationConfigs` CRUD with `OBJECT_FINALIZE` / `OBJECT_DELETE` Pub/Sub publish
- Pub/Sub: Push `oidcToken` theatre JWT; push DLQ counters aligned with pull
- Cloud SQL: REST `/sql/v1/` (+ `/sql/v1beta4/`) instances/users/databases; `sql#operation` DONE + Operations.get; optional nested Postgres/MySQL
- Managed Kafka: Clusters + topics CRUD; ACL metadata theatre; optional nested Redpanda; best-effort `rpk topic create`
- Memorystore: Nested Redis on shared `noctaxris-gcp-lab`; AUTH (`authEnabled`/`authString`); create returns completed Operation + Operations.get
- GKE: Container API v1 clusters CRUD; optional k3s one-shot with nested engine
- HTTP(S) LB / Cloud CDN: Backend/urlMap/forwardingRule metadata; public `/lb/...` and `/cdn/...` edges
- Bigtable: Instance Admin gRPC lite; Create returns done Operation
- Certificate Manager / Filestore: Create returns completed Operation; Operations.get immediate done theatre
- Cloud Build: Regional triggers via shared mux with Eventarc
- Cloud DNS: `changes.create` / `get` / `list` theatre applies rrset edits
- Compute Engine: Global Images list/get/family stubs for Terraform ResolveImage
- CI: Release gates (`ci-required.yml`) + Hub publish (`release.yml` on `v*`, `docker-nightly.yml`) for `kyaxris/noctaxris-gcp`

### Changed

- Nested engine: Opt-in `NOCTAXRIS_GCP_NESTED_ENGINE_FAIL_CLOSED` for SQL/Kafka/Redis create (FAILED_PRECONDITION + rollback); default soft-fail theatre
- Nested lab network: Memorystore Redis shares DinD bridge `noctaxris-gcp-lab` with SQL/Kafka (no host broker/DB publish)
- Service Usage: Seed `managedkafka.googleapis.com`; gate SQL/Kafka/GKE/Pub/Sub topic/GCS bucket creates when DISABLED
- Firebase Auth: Client `accounts:delete` / `accounts:update` require matching lab `idToken`
- IAM: Narrowed `{svc}.*` predefined grants; `roles/viewer` / `roles/editor` least-privilege tighten
- Image allowlist: Exact refs or trailing-`/` prefixes with digest; pinned nested SQL/Redis images
- Signed URL middleware: Bearer skip limited to `/storage/` and `/upload/storage/`
- SQLite: `SetMaxOpenConns(1)` + WAL for Eventarc delivery concurrency
- Dependencies: firestore, iam, secretmanager, genproto, otelhttp, modernc.org/libc bumps (go 1.26.5)

### Fixed

- Ready probe: Align with Noctaxris: SQLite `Ping`, optional nested-engine ping when `NOCTAXRIS_GCP_DOCKER_HOST` set, body `ready`; `ci-required` wait uses the same `curl | grep -q ready` loop
- Authz: Nil `Evaluator` fail-closed for non-root
- Create handlers: Get-after-create miss returns 500 (nested/edge services + Filestore/Spanner/Cert Manager/Build/Tasks)
- CRM folders: Folder IDs use UUID hex instead of `UnixNano` (Windows clock collide-on-create)
- Security: `IsPublicPath` path.Clean before `/cdn/` and `/lb/` public prefixes

## 0.5.0

### Added

- Terraform: `lab-armor` (`google_compute_security_policy` via `compute_custom_endpoint`; attribution label off for missing `setLabels`); `run.sh` default set includes it; README documents Certificate Manager / Filestore LRO skips (`certificate_manager_custom_endpoint` / `filestore_custom_endpoint`)
- Filestore: Instances CRUD theatre under `/file/v1/projects/.../locations/.../instances` (`tier`, `fileShares`, `networks`; no NFS; path prefix avoids Memorystore `/v1/.../instances` ServeMux clash)
- Vertex AI: Allowlisted publisher model `:predict` / `:generateContent` canned JSON; unknown modelId fail-closed
- IAM: WIF pool/provider CRUD theatre (metadata only; not real federation); `generateAccessToken` impersonation theatre (`scope`/`lifetime`, registers lab Bearer)
- Cloud Resource Manager: TagKeys + TagBindings lite under `/v3/tagKeys` and `/v3/tagBindings` (org `organizations/noctaxris-gcp-org`)
- Secret Manager: Rotation config store (`rotationPeriod`/`nextRotationTime`/`topics`); lab `:rotateSecret` creates a new version
- Cloud Storage: V4 HMAC signed URL generate (`:generateSignedUrl`) + query-signature verify on GET/PUT media
- Nested compute: Opt-in DinD scaffolding: `internal/compute` allowlist + TLS dial (`NOCTAXRIS_GCP_DOCKER_HOST` / `NOCTAXRIS_GCP_DOCKER_CERT_PATH`); Compose `compose.engine.yaml` (restricted) + `compose.engine-privileged.yaml`; Cloud Run soft-fail nested one-shot
- Cloud Run: Richer `:invoke` theatre (`labStatusCode` / `labDelayMs` + env aliases); `Invoker` interface with mock default and Docker-host hooks (no host `docker.sock`; tests need no DinD)
- Cloud Functions: Source upload accept theatre (`PUT`/`POST` generateUploadUrl path); `storageSource` create starts `DEPLOYING` then flips `ACTIVE` on upload
- Cloud Build: Persist per-step status in build JSON (`WORKING` on create, `SUCCESS` on getBuild, `CANCELLED` on cancel)
- Compute Engine: Instance `metadata` map normalize/return on get; firewall `:validate` allow/deny eval lite + `:testIamPermissions`
- Pub/Sub: Subscription `deadLetterPolicy` (topic + maxDeliveryAttempts) with pull-side dead-letter fanout; `enableExactlyOnceDelivery` theatre flag stored (REST + gRPC)
- BigQuery: `jobs.query` GROUP BY with COUNT/SUM, UNION ALL of two SELECTs, and `dataset.INFORMATION_SCHEMA.TABLES` stub
- Firestore: Atomic Commit (SQLite all-or-nothing) with `current_document` exists/not-exists preconditions; BatchWrite coverage
- Cloud Spanner: `:commit` mutation insert theatre (SQLite-backed rows); `:executeSql` / `:read` return inserted rows
- Cloud Armor: Compute `securityPolicies` CRUD + `addRule`/`removeRule`; lab `byteMatchSet` + `:validate` allow/deny preview
- Certificate Manager: certificates + certificateMaps CRUD theatre (`/v1/projects/.../locations/...`; `global` OK)
- SDK smokes: Soft-skip HTTP coverage for Cloud Armor, Certificate Manager, Filestore, Vertex AI generateContent, IAM generateAccessToken, GCS generateSignedUrl (Go/Node/Python)

### Changed

- govulncheck: Allowlist Docker Engine Fixed-in-N/A IDs that appear with `github.com/docker/docker` client (`GO-2026-4883/4887/5617/5668`)

### Fixed

- CI govulncheck: bump Go to 1.26.5 (clears `GO-2026-5856`); adopt Noctaxris-style `scripts/govulncheck-ci` + allowlist

## 0.4.0

### Added

- Compute Engine: Instances CRUD metadata theatre (status stop/start/reset; no nested VMs); VPC networks, regional subnetworks, firewalls CRUD lite under `/compute/v1/...`
- Cloud DNS: managedZones + resourceRecordSets CRUD (`dns/v1`); zone create seeds NS/SOA metadata
- Dataflow: regional jobs create/get/list theatre (`v1b3`); create=`RUNNING`, get advances to `DONE`; project-level jobs list
- Cloud Bigtable: Admin API v2 instances/tables CRUD theatre (cluster metadata lite; no data plane / no Bigtable server)
- Memorystore Redis: Location-scoped instances CRUD theatre (`tier`, `memorySizeGb`, host theatre; no Redis process)
- SDK smokes: Soft-skip HTTP coverage for Compute Engine, Cloud DNS, Bigtable, Memorystore, Dataflow (Go/Node/Python)
- Terraform: `lab-dns` (`google_dns_managed_zone` via `dns_custom_endpoint`); `lab-compute` (`google_compute_network` via `compute_custom_endpoint`); `run.sh` default set includes both; README documents skips for DNS Changes, Compute images/instances, and Bigtable gRPC

### Changed

- Artifact Registry: Repository IAM get/set; `files.list` and package `tags.list` metadata theatre; PATCH labels via `updateMask`
- Cloud Build: `builds:cancel` / `builds:retry`; project-scoped `triggers:run` theatre (no webhook)
- Cloud Workflows: PATCH workflow (revision bump on source change); execution `:cancel`; JSON `argument` validation; list `pageSize`
- Cloud Spanner: `PATCH .../ddl` stores statements (completed Operation); `sessions:batchCreate`; `:read` empty ResultSet; `:partitionQuery` stub; list instance configs stub
- App Engine: Service patch traffic split + `migrateTraffic` theatre; list instances empty stub
- Cloud Resource Manager: MoveFolder; SearchFolders; undelete folder; org getIamPolicy/setIamPolicy lite; project labels patch
- IAM: `signJwt` theatre (`alg=none` unsigned lab JWT; Credentials-shaped payload / `keyId` / `signedJwt`)
- Service Usage: `services:batchDisable`; richer get/list config (`apis`, `documentation.summary` for seeded titles)
- Pub/Sub: Snapshots create/get/list/delete lite (REST + gRPC metadata; seek-to-snapshot still rejected)

## 0.3.0

### Added

- Artifact Registry: Repositories CRUD; packages/versions list/get/delete plus lab metadata create (no blobs)
- Cloud Build: createBuild Operation theatre (`WORKING`→`SUCCESS` on get); project-scoped triggers create/get/list/delete
- App Engine: Admin API v1 control-plane theatre: apps create/get, services list/get, versions CRUD (runtime + env metadata; no serving)
- Cloud Resource Manager: Seeded lab org `organizations/noctaxris-gcp-org`, folders CRUD lite, project `parent` + ancestry theatre
- Cloud Workflows: Workflows CRUD (`sourceContents`); executions create/get/list with immediate SUCCEEDED theatre result
- Cloud Spanner: Instances/databases CRUD; session create; `:executeSql` empty ResultSet theatre (no Spanner binary)
- Terraform: Deepen `lab-storage` (GCS + Secret Manager + Pub/Sub topic); add `lab-run` (`google_cloud_run_v2_service` via `cloud_run_v2_custom_endpoint`); `tests/terraform/run.sh` runs both with soft-skip
- Cloud Run: Traffic metadata, jobs CRUD theatre, service IAM get/set, richer revisions, invoke header records
- Cloud Functions: generateUploadUrl theatre, patch merge, function IAM get/set
- Cloud Scheduler: 5-field cron next-run; OIDC audience stored (token stripped)
- Cloud Tasks: Rate limits / retryConfig / App Engine fields stored; `:run` forces dispatch
- Eventarc: Channel stub, attribute `values` maps, one retry on failed deliver
- Firebase Auth: Password-reset OOB lab, listUsers pagination, setCustomUserClaims, verifyIdToken for unsigned lab JWT
- Cloud KMS: `ASYMMETRIC_SIGN` / `RSA_SIGN_PSS_2048_SHA256` (SOFTWARE) with asymmetricSign + GetPublicKey; UpdateCryptoKey labels; cryptoKey getIamPolicy/setIamPolicy
- Cloud Logging: Sinks CRUD (metadata only); one-shot `entries:tail`; `entries:copy` completed-LRO theatre
- Cloud Monitoring: DeleteTimeSeries; alertPolicies CRUD metadata theatre; ALIGN_SUM alongside ALIGN_MEAN
- Firestore: Collection-group queries, ORDER BY + LIMIT, single-field inequality filters, FieldTransform `serverTimestamp` / `increment` on Commit, PartitionQuery single-partition stub
- Datastore: GQL subset and structured AND filters, AllocateIds, BeginTransaction / Rollback lab tokens for transactional Commit
- BigQuery: CREATE TABLE via `jobs.query`, `jobs.get`, `tabledata.list`, JOIN lite, dryRun queries, `insertAll` `skipInvalidRows`

### Changed

- Cloud Run service create/update returns a completed Operation LRO (Terraform `google_cloud_run_v2_service` OpAsync); GET still returns the service resource
- Terraform provider endpoint examples use versioned suffixes (`…/v1/`, `…/v2/`) matching hashicorp/google defaults
- Expanded Go, Node.js, and Python SDK HTTP soft-skip smokes beyond project+GCS to CRM org/folders, Pub/Sub, Secret Manager, Cloud Run, Artifact Registry, Workflows, and App Engine get (404 soft-skip)

### Fixed

- Server httptest coverage for Artifact Registry repo/package/version roundtrip, Cloud Build WORKING→SUCCESS plus project-scoped triggers, and Eventarc regional trigger coexistence after the Cloud Build path split

## 0.2.0

### Added

- Cloud Run Admin API v2 lab: services CRUD, revision metadata, in-process `:invoke` mock (no container / no host `docker.sock`)
- Cloud Functions v2 lab: control-plane CRUD, ACTIVE theatre, optional HTTP `:invoke` stub
- Cloud Scheduler v1 lab: jobs CRUD, cron storage, best-effort HTTP and Pub/Sub fire
- Cloud Tasks v2 lab: queues/tasks CRUD, scheduleTime storage, best-effort HTTP dispatch / `:run`
- BigQuery lab: datasets/tables CRUD, `insertAll`, limited `jobs.query` (SELECT/WHERE/LIMIT on inserted rows)
- Firebase Auth lab: Identity Toolkit email/password and admin user CRUD; unsigned lab custom tokens
- Cloud Monitoring lab: metric descriptors and time series write/list with basic aligners
- Cloud Datastore lab: gRPC Lookup / Commit / equality RunQuery (`DATASTORE_EMULATOR_HOST`)
- Eventarc lab: triggers for Pub/Sub publish and GCS finalize with best-effort HTTP / Cloud Run delivery
- `registerServerless` and `registerAnalytics` wiring from `server.New`

### Changed

- Deepened existing identity, data, secrets, Firestore, KMS, and Logging lab surfaces (IAM enable/disable and SA IAM; CRM project patch; Service Usage batchEnable; GCS bucket IAM / compose / copy / metadata; Pub/Sub REST mirror and push theatre; Secret Manager patch and per-secret IAM; Firestore field masks and richer filters; KMS version list/get/restore; Logging list/delete logs)
- Docs, README Services table, architecture registration table, and client endpoint override lists cover the full lab matrix
