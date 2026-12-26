# Firestore

Lab-complete Firestore v1 gRPC on the shared Noctaxris-GCP port (`127.0.0.1:4588`),
plus REST document CRUD/list, query, commit, batchGet, and listCollectionIds on
`(default)` and named databases. Identity Toolkit owner access for `users/{uid}`
keeps the same ACL as gRPC on `(default)`.

## Status

**lab** — document CRUD with field masks, list, batch get, batch write, atomic Commit with lab transaction tokens / FieldTransforms / `current_document` exists preconditions, collection-group `RunQuery` with ORDER BY / LIMIT / inequality, and PartitionQuery stub.

## Wire protocol

| Surface | Notes |
|---------|-------|
| gRPC `google.firestore.v1.Firestore` | Primary |
| REST GET/PATCH/POST on `:4588` | Document CRUD/list on `(default)` and named databases; Identity Toolkit owner read/write for `projects/{p}/databases/(default)/documents/users/{uid}`; other principals need project IAM permissions. GET returns 404 when the document is missing |
| REST databases and queries | `GET/POST /v1/projects/{p}/databases` (create takes `?databaseId=` and a JSON body with optional `locationId`/`type`), `GET .../databases/{database}` return Firestore Native database resources; REST document GET on a collection path lists documents (`documents`, `nextPageToken`); `POST .../documents:commit`, `:batchGet`, `:runQuery`, and `:listCollectionIds` cover basic REST clients per database |
| Database | `(default)` plus named databases: 1–63 chars of `[A-Za-z0-9_-]`; named database metadata is persisted in SQLite and auto-registered on first successful write or transaction start; invalid ids return `INVALID_ARGUMENT` |

REST document GET on `.../documents/{collection}` lists immediate documents in
that collection; odd-length collection paths list nested collection documents.
REST `documents:commit` applies update/delete writes (with IAM checks per
document path), `documents:batchGet` returns found/missing entries, and
`documents:runQuery` accepts a basic `structuredQuery.from[0].collectionId` plus
optional `limit` and returns matching project documents. Unknown or extra
database names return 400 or 404. Named databases are accepted across
create/get/patch/list/commit/batchGet/runQuery/listCollectionIds; document paths
in a request must bind to the project and database named by the request.

Document names:

```text
projects/{project}/databases/{database}/documents/{collection}/{docId}
```

`{database}` is `(default)` or a valid named database id.

## Implemented RPCs

| RPC | Lab behavior |
|-----|----------------|
| `GetDocument` | Load by name |
| `CreateDocument` | Create; auto id when `document_id` empty |
| `UpdateDocument` | Replace fields, or merge top-level paths from `update_mask` |
| `DeleteDocument` | Delete by name |
| `ListDocuments` | Immediate child docs in a collection |
| `BatchGetDocuments` | Server stream; missing names reported |
| `BatchWrite` | Non-transactional update/delete writes; honors `update_mask`; per-write status |
| `Commit` | Applies writes atomically (SQLite all-or-nothing); `serverTimestamp` / `increment` FieldTransforms; `current_document` exists / not-exists; accepts BeginTransaction UUID token (consumed once) |
| `BeginTransaction` | Returns a lab UUID token for the database |
| `Rollback` | Clears a lab transaction token |
| `RunQuery` | Collection or collection-group (`all_descendants`); `EQUAL` / `IN` / `ARRAY_CONTAINS` / single-field inequality; `ORDER BY` + `LIMIT` |
| `PartitionQuery` | Returns one empty cursor partition (single logical partition stub) |

## Not implemented

| RPC | Response |
|-----|----------|
| `Listen` / bidirectional `Write` | `UNIMPLEMENTED` |
| Aggregations, pipelines | `UNIMPLEMENTED` (embedded default) |

## Authz

Permissions checked on `projects/{project}`:

- `datastore.entities.get`
- `datastore.entities.create`
- `datastore.entities.update`
- `datastore.entities.delete`
- `datastore.entities.list`

`BatchGetDocuments`, `BatchWrite`, and `Commit` bind every document name to the
authorized project: a path under `projects/{other}/databases/...` is
`InvalidArgument` even when the caller has IAM on the request project. Single-doc
RPCs already take the project from the resource name.

Identity Toolkit JWT principals (`iss` `https://securetoken.google.com/`) may
read or write only when the path under `/documents/` is exactly `users/{uid}`
matching the token `user_id` / `sub` (no nested suffix tricks). Other document
paths and other users' docs are denied. gRPC `GetDocument`, REST GET and PATCH
on `/v1/projects/{project}/databases/(default)/documents/users/{uid}`, and POST
create on `/documents/users?documentId=` use that same owner check, without
project IAM. REST GET returns the same JSON shape as PATCH (`name`, `fields`,
`createTime`, `updateTime`). This owner bypass applies only to `(default)`.
Other principals still need `datastore.entities.get` (read) or the matching
write permission. This is not a security-rules interpreter.

Named database metadata operations check `datastore.databases.list`,
`datastore.databases.get`, and `datastore.databases.create` on the project.

## Client configuration

Official Go / many SDKs honor:

```bash
export FIRESTORE_EMULATOR_HOST=127.0.0.1:4588
```

gcloud:

```bash
gcloud config set api_endpoint_overrides/firestore http://127.0.0.1:4588/
```

Bearer token required (root or registered access token). Cleartext h2c on the shared listener.

## Deferred depth

- `Listen` bidirectional streaming (real-time snapshots and writes); use polling `GetDocument` / `RunQuery` in the lab
- Real conflict detection / optimistic concurrency beyond atomic Commit and exists preconditions
- Composite indexes, nested field-path masks, multi-field inequalities
- Additional transforms (`arrayUnion`, `maximum` / `minimum`)

## Verification / CLI smoke

```bash
go test ./internal/services/firestore/ -count=1
export FIRESTORE_EMULATOR_HOST=127.0.0.1:4588
export TOKEN="$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN"
# gRPC CreateDocument / GetDocument against projects/$PROJECT/databases/(default)
# (official clients honor FIRESTORE_EMULATOR_HOST; Bearer still required)
go test ./tests/sdk/go/ -run FirestoreCreateGet -count=1
```
