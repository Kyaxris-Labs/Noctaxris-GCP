# Cloud KMS

Lab-complete Cloud KMS v1 REST for symmetric encrypt/decrypt and SOFTWARE RSA sign/verify.

## Status

**lab** - key rings; crypto keys (`ENCRYPT_DECRYPT`, `ASYMMETRIC_SIGN` with `RSA_SIGN_PSS_2048_SHA256`); version list/get; encrypt/decrypt (AES-GCM with optional `additionalAuthenticatedData`); asymmetricSign + GetPublicKey; UpdateCryptoKey (labels); destroy/restore version; keyRing and cryptoKey getIamPolicy/setIamPolicy/testIamPermissions with keyRing inheritance.

## Location

Lab default location is **`global`**. `us-central1` also works as a location string; create resources under the location you pass in the path.

## Wire protocol

REST on the shared listener (`http://127.0.0.1:4588`).

Colon method suffixes (`:encrypt`, `:decrypt`, `:destroy`, `:restore`, `:asymmetricSign`, `:getIamPolicy`, `:setIamPolicy`, `:testIamPermissions`) are parsed from the trailing path segment because ServeMux wildcards cannot embed `:` inside a segment.

| Method | Path |
|--------|------|
| `POST` | `/v1/projects/{p}/locations/{loc}/keyRings?keyRingId=` |
| `GET` | `/v1/projects/{p}/locations/{loc}/keyRings` |
| `GET` | `/v1/projects/{p}/locations/{loc}/keyRings/{ring}` |
| `GET` | `/v1/projects/{p}/locations/{loc}/keyRings/{ring}:getIamPolicy` (POST also accepted for lab compatibility) |
| `POST` | `.../keyRings/{ring}:setIamPolicy` / `:testIamPermissions` |
| `POST` | `/v1/projects/{p}/locations/{loc}/keyRings/{ring}/cryptoKeys?cryptoKeyId=` |
| `GET` | `/v1/projects/{p}/locations/{loc}/keyRings/{ring}/cryptoKeys` |
| `GET` | `/v1/projects/{p}/locations/{loc}/keyRings/{ring}/cryptoKeys/{key}` |
| `PATCH` | `.../cryptoKeys/{key}?updateMask=labels` |
| `GET`/`POST` | `.../cryptoKeys/{key}:getIamPolicy` |
| `POST` | `.../cryptoKeys/{key}:setIamPolicy` / `:testIamPermissions` |
| `GET` | `.../cryptoKeys/{key}/cryptoKeyVersions` |
| `GET` | `.../cryptoKeyVersions/{n}` |
| `GET` | `.../cryptoKeyVersions/{n}/publicKey` |
| `POST` | `.../cryptoKeys/{key}:encrypt` / `:decrypt` |
| `POST` | `.../cryptoKeyVersions/{n}:asymmetricSign` |
| `POST` | `.../cryptoKeyVersions/{n}:destroy` / `:restore` |
| `POST` | `.../cryptoKeyVersions/{n}:encrypt` / `:decrypt` |

### Symmetric (`ENCRYPT_DECRYPT`)

Request bodies use base64 `plaintext` / `ciphertext`. Key material is AES-256-GCM, sealed at rest with the store master key.

`GetPublicKey` on symmetric keys returns `FAILED_PRECONDITION` (no public key).

### Asymmetric (`ASYMMETRIC_SIGN`)

Create with:

```json
{
  "purpose": "ASYMMETRIC_SIGN",
  "versionTemplate": {
    "algorithm": "RSA_SIGN_PSS_2048_SHA256",
    "protectionLevel": "SOFTWARE"
  }
}
```

`asymmetricSign` accepts `digest.sha256` (base64, 32 bytes) or base64 `data` (hashed with SHA-256). Signature is RSA-PSS with salt length equal to hash. Clients verify locally with `GetPublicKey` PEM.

### UpdateCryptoKey / IAM

`PATCH` updates `labels` when `updateMask` is empty or contains `labels`.

Cloud KMS IAM policies use the shared `iam_policies` table keyed by the key ring or cryptoKey resource name. With `NOCTAXRIS_GCP_KMS_PRESERVE_BINDINGS=1`, the first policy written for a resource is recorded in `iam_policy_baselines`; later non-root `:setIamPolicy` calls must keep every baseline role/member pair (additions are allowed), and a write that drops one returns `FAILED_PRECONDITION`. `getIamPolicy` returns the stored policy or an empty binding policy; key rings and crypto keys support `:getIamPolicy`, `:setIamPolicy`, and `:testIamPermissions`. Real KMS uses `GET` for `getIamPolicy`; the emulator accepts GET and POST for compatibility. `:setIamPolicy` requires a top-level `policy` object; a body without `policy` returns HTTP 400 and leaves the stored policy unchanged. `:testIamPermissions` checks the requested permissions against the resource, its parent key ring (for keys/versions), and the project hierarchy, returning only granted permissions; a missing key ring or key returns an empty permission set, matching the KMS API rather than `NOT_FOUND`. Key ring IAM policies are inherited by all keys in the ring.

Destroying a version sets state `DESTROYED`. Later crypto ops return `FAILED_PRECONDITION`. Lab `:restore` returns the version to `ENABLED`.

`:decrypt` responses include `plaintext` and `plaintextCrc32c` (not the encrypt-only `verifiedPlaintextCrc32c` / `verifiedAdditionalAuthenticatedDataCrc32c` fields). `cryptoKeys.list` includes each key's `primary` version, matching `cryptoKeys.get`. Key ring, crypto key, and key version list endpoints accept `pageSize` / `pageToken` and return `nextPageToken`. `:testIamPermissions` rejects empty, comma-containing, or wildcard permission names with HTTP 400.

## Authz

Cloud KMS resources follow the Cloud KMS IAM hierarchy: cryptoKey/cryptoKeyVersion → keyRing → project → CRM folder/organization. Authorization evaluates the resource and its parent key ring and project; project bindings still inherit downward, and a key ring binding applies to every key in the ring.

- Key ring create is authorized on the project; key ring get/list/IAM use the key ring resource (project bindings inherit).
- Crypto key create/list are authorized on the parent key ring; get/update/encrypt/decrypt/sign/publicKey/IAM use the crypto key or its parent key ring/project.
- Crypto key version get/list/useToSign/viewPublicKey/destroy/restore use the key/version chain.

Permissions: `cloudkms.keyRings.create|get|list|getIamPolicy|setIamPolicy`, `cloudkms.cryptoKeys.create|get|list|update|getIamPolicy|setIamPolicy`, `cloudkms.cryptoKeyVersions.get|list|useToEncrypt|useToDecrypt|useToSign|viewPublicKey|destroy|restore`. `testIamPermissions` evaluates requested permissions on the resource hierarchy; `:getIamPolicy`/`:setIamPolicy` require `cloudkms.cryptoKeys.getIamPolicy`/`setIamPolicy` or `cloudkms.keyRings.getIamPolicy`/`setIamPolicy`.

`POST /_noctaxris-gcp/lab/iamBindingAllowlist` can still limit new members on the crypto key resource `projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys/{key}`. Existing members can be written again. The root principal skips that limit.

Predefined roles follow the documented permission sets: `roles/cloudkms.viewer` grants key ring/key/version get+list and key/keyRing `getIamPolicy` (no `setIamPolicy`, no crypto ops); `roles/cloudkms.admin` manages key rings, keys, versions, and IAM without crypto operations; `roles/cloudkms.cryptoKeyEncrypterDecrypter`, `cryptoKeyEncrypter`, `cryptoKeyDecrypter`, `cryptoOperator`, `signer`, `signerVerifier`, and `publicKeyViewer` grant only their matching crypto permissions (for example `cryptoKeyDecrypter` does not grant `cloudkms.cryptoKeys.get`).

When `NOCTAXRIS_GCP_VPCSC_ENFORCE` is on, `:decrypt` also checks VPC Service
Controls for `cloudkms.googleapis.com`. The caller project is the SA email
project, or the WIF pool project for `wif:{providerId}:{subject}`. A caller
that cannot be placed (including a WIF principal with no matching provider) is
outside the perimeter, not treated as the key project. Same-project is not a
skip; perimeter members in the key project still allow. Operator root does not
skip decrypt. Encrypt is not perimeter-restricted. STS is not
perimeter-restricted. See
[access-context-manager.md](access-context-manager.md).

## Client configuration

No official `*_EMULATOR_HOST` for KMS. Point the SDK with `WithEndpoint`:

```go
option.WithEndpoint("127.0.0.1:4588"),
option.WithoutAuthentication(), // still send Authorization: Bearer in practice for this emulator
option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
```

For REST clients, use base URL `http://127.0.0.1:4588/` and Bearer auth.

gcloud:

```bash
gcloud config set api_endpoint_overrides/cloudkms http://127.0.0.1:4588/
```

## Emulator limits

- SOFTWARE protection only; symmetric key material is AES-256-GCM sealed with the process master key at rest
- Secret Manager and other services may store a `kmsKeyName` for CMEK theatre; those names are not enforced through this KMS encrypt/decrypt path (payloads still use the lab master key)

## Deferred depth

- `ASYMMETRIC_DECRYPT`, MAC keys, HSM protection levels, import jobs, automatic rotation
- gRPC `KeyManagementService` (REST is the lab path; protos not wired)
- VPC-SC remains decrypt-only (no encrypt). STS stays unrestricted.

## Verification / CLI smoke

```bash
go test ./internal/services/kms/ ./internal/server/ -run 'KMS|VPCSC' -count=1
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
curl -s -H "Authorization: Bearer $TOKEN" \
  -X POST "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/keyRings?keyRingId=demo" \
  -d '{}'
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"purpose":"ENCRYPT_DECRYPT"}' \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/keyRings/demo/cryptoKeys?cryptoKeyId=lab"
PLAIN=$(printf 'hello-kms' | base64 -w0 2>/dev/null || printf 'hello-kms' | base64)
CT=$(curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"plaintext\":\"$PLAIN\"}" \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/keyRings/demo/cryptoKeys/lab:encrypt" | jq -r .ciphertext)
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"ciphertext\":\"$CT\"}" \
  "http://127.0.0.1:4588/v1/projects/noctaxris-gcp-local/locations/global/keyRings/demo/cryptoKeys/lab:decrypt"
```
