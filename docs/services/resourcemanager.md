# Cloud Resource Manager

Lab-complete project get/list/search/patch (displayName + labels) and project IAM
policy methods on the Resource Manager REST surface, plus v1 getAncestry theatre,
a seeded organization with org IAM lite, folders CRUD including move, undelete,
and search, and TagKeys / TagBindings lite.

## Lab actions

| Action | Method | Path |
|--------|--------|------|
| List projects | `GET` | `/v3/projects` |
| List projects (v1) | `GET` | `/v1/projects` (`projectId`, `projectNumber`, `lifecycleState`, v1 `parent`) |
| Search projects | `POST` | `/v3/projects:search` |
| Create project (lab-lite) | `POST` | `/v3/projects` (`projectId`, optional `displayName`, `parent` stored) |
| Seed standalone project | `POST` | `/_noctaxris-gcp/lab/projects:seedStandalone` (only when `NOCTAXRIS_GCP_LAB_STANDALONE` is `1` or `true`) |
| Get project | `GET` | `/v3/projects/{project}` |
| Get project (v1) | `GET` | `/v1/projects/{project}` (`projectNumber`, `projectId`, `lifecycleState`, `name`, v1 `parent`) |
| Patch project | `PATCH` | `/v3/projects/{project}` |
| Get IAM policy | `POST` | `/v3/projects/{project}:getIamPolicy` |
| Set IAM policy | `POST` | `/v3/projects/{project}:setIamPolicy` |
| Test IAM permissions | `POST` | `/v3/projects/{project}:testIamPermissions` |
| Get ancestry (theatre) | `POST` | `/v1/projects/{project}:getAncestry` |

`GET /v1/projects/{project}` serves the v1 Project JSON used by `gcloud projects
describe`. The same path dispatches Cloud Asset Inventory v1 project colon
methods (`:searchAllResources`, `:batchGetAssetsHistory`) before falling back to
project get; unknown actions return `NOT_FOUND`.
| Get organization | `GET` | `/v3/organizations/{organization}` |
| Org get IAM policy | `POST` | `/v3/organizations/{organization}:getIamPolicy` |
| Org set IAM policy | `POST` | `/v3/organizations/{organization}:setIamPolicy` |
| List folders | `GET` | `/v3/folders?parent=` |
| Search folders | `GET` | `/v3/folders:search?query=` |
| Create folder | `POST` | `/v3/folders` |
| Get folder | `GET` | `/v3/folders/{folder}` |
| Patch folder | `PATCH` | `/v3/folders/{folder}` |
| Delete folder | `DELETE` | `/v3/folders/{folder}` |
| Move folder | `POST` | `/v3/folders/{folder}:move` |
| Undelete folder | `POST` | `/v3/folders/{folder}:undelete` |
| Folder get IAM policy | `POST` | `/v3/folders/{folder}:getIamPolicy` |
| Folder set IAM policy | `POST` | `/v3/folders/{folder}:setIamPolicy` |
| Create tag key | `POST` | `/v3/tagKeys` |
| List tag keys | `GET` | `/v3/tagKeys?parent=` |
| Get tag key | `GET` | `/v3/tagKeys/{tagKey}` |
| Delete tag key | `DELETE` | `/v3/tagKeys/{tagKey}` |
| Create tag binding | `POST` | `/v3/tagBindings` |
| List tag bindings | `GET` | `/v3/tagBindings?parent=` |
| Get tag binding | `GET` | `/v3/tagBindings/{tagBinding}` |
| Delete tag binding | `DELETE` | `/v3/tagBindings/{tagBinding}` |

Permissions checked (except `testIamPermissions`): `resourcemanager.projects.get`,
`resourcemanager.projects.list`, `resourcemanager.projects.search`, `resourcemanager.projects.create` (on the
body `parent`, default `organizations/noctaxris-gcp-org`),
`resourcemanager.projects.update`, `resourcemanager.projects.getIamPolicy`,
`resourcemanager.projects.setIamPolicy`, `resourcemanager.organizations.get`,
`resourcemanager.organizations.getIamPolicy`,
`resourcemanager.organizations.setIamPolicy`,
`resourcemanager.folders.create|get|list|update|delete|move|undelete`,
`resourcemanager.folders.getIamPolicy`, `resourcemanager.folders.setIamPolicy`,
`resourcemanager.tagKeys.create|get|list|delete`,
`resourcemanager.tagBindings.create|get|list|delete`.
List authorizes `resourcemanager.projects.list` on the `parent` query when one
is set, and on `projects/-` when it is omitted. The response includes a project
only when its stored parent is that query value, or when the query is
`projects/{that project}`. List and search then keep only projects the caller
can read (`resourcemanager.projects.get` or `list` on the project, or root),
support `pageSize`/`pageToken` with `nextPageToken`, and do not let one
project's grant expose sibling projects. `filter` on the v3 and v1 project list
supports `id`/`projectId`, `name`, `displayName`, `state`/`lifecycleState`,
`parent`, and `labels.<key>` terms (case-insensitive AND composition); invalid
filter fields return HTTP 400. An empty-parent project is not listed under the
lab organization. Search (`POST` or `GET /v3/projects:search`) requires an
authenticated principal and filters results the same way. Folder list/create
authorize against the `parent` resource; move checks the folder and
`destinationParent`. Folder search authorizes against `folders/-`.
Tag key create/list authorize against the TagKey `parent`; tag binding create/list
authorize against the binding `parent`. The root principal bypasses IAM
evaluation. `testIamPermissions` returns the subset of requested permissions the
caller holds; calling it does not require its own permission. REST
`:setIamPolicy` for projects, organizations, and folders requires a top-level
`policy` object; a body without `policy` returns HTTP 400 and leaves the stored
policy unchanged.

### Organization

The lab seeds one organization resource name:

`organizations/noctaxris-gcp-org`

The default project and any project created under that organization report
`parent` as `organizations/noctaxris-gcp-org`. `POST /v3/projects` stores the
parent it just authorized (`organizations/...` or `folders/...`). When the body
omits `parent`, that parent is the lab organization. `getAncestry` returns the
project, then each stored parent through the organization.

A project with an empty parent omits `parent` from v1 and v3 project JSON.
`getAncestry` returns only the project. Organization IAM does not apply, so a
binding on `organizations/noctaxris-gcp-org` does not grant on that project.
Org get/set IAM policy lite uses the shared policy store.

Authz `Evaluate` walks CRM ancestry for project and folder resources: resource
policy, then the stored project parent, then folder parents, then the
organization. A binding only on `organizations/noctaxris-gcp-org` grants
matching permissions on projects whose parent chain reaches that organization,
and on folders under that org. An empty project parent stops the walk.

### Standalone project

`NOCTAXRIS_GCP_LAB_STANDALONE` defaults off. Set it to `1` or `true` to register
`POST /_noctaxris-gcp/lab/projects:seedStandalone`. When the flag is off the
route is not registered. A call that already passed Bearer auth gets HTTP 404.
It does not return `PERMISSION_DENIED`. The path is not public. A request with
no Bearer token is unauthenticated.

The handler accepts only the process root Bearer token
(`NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN`). A token whose principal holds `roles/owner`
is not enough, including a token minted for the root service account email.

The JSON body field `name` is the seed name and the new project id. A second
call with the same name returns the same access token and does not mint
another. The response fields are `name` (`projects/{id}`), `projectId`,
`serviceAccountEmail`, and `accessToken`. The access token is not the root
token. The response does not include the root token.

The stored parent is empty, never a folder. The seed mints a service account
in the new project and grants `roles/owner` on `projects/{id}` only. It enables
the same Service Usage set as the default project. It does not copy the root
service account binding and does not mint the root service account email.

That principal can call APIs in the new project. It cannot use organization
IAM, get the default project, or call `setIamPolicy` on
`organizations/noctaxris-gcp-org`. Projects that still parent to the lab
organization continue to inherit organization IAM.

### Folders

Create body requires `parent` (`organizations/...` or `folders/...`) and
`displayName`. Delete marks `DELETE_REQUESTED` (soft delete); list omits deleted
folders unless `showDeleted=true`. Undelete restores `ACTIVE`. Move body requires
`destinationParent`. Search (`GET /v3/folders:search`) matches display name /
parent / state substring, or lite query forms `displayName=`, `parent=`,
`state=`. Patch updates `displayName` (optional `updateMask=displayName`). Lab
returns Folder JSON synchronously rather than an LRO Operation.

### Tag keys and bindings

TagKey create body requires `parent` (`organizations/...` or `projects/...`) and
`shortName`. Namespaced name is `{parentId}/{shortName}`. TagBinding create
accepts `parent` plus `tagValueNamespacedName` (or `tagValue` as a namespaced
string). The lab allocates `tagValues/{id}` and `tagBindings/{id}` without a
separate TagValues CRUD surface. No effective-tag policy evaluation.

List and search return stored CRM rows including lab-lite `POST /v3/projects`.
Search body field `query` matches project id or display name (case-insensitive
substring); empty query returns all.

`POST /v3/projects` persists a second project id so worker-pool host projects
are real CRM rows (not path-only). Duplicate `projectId` is `ALREADY_EXISTS`.
Cloud Build pool create and pooled builds fail closed when that host project
row is missing.

Patch project updates `displayName` and/or `labels` (`updateMask=displayName`,
`labels`, or both). The lab returns the Project JSON synchronously rather than
an LRO Operation.

## Emulator limits

- No delete project and no CRM LRO; create returns Project JSON immediately.
- No billing account or numeric `name`. Project `parent` is stored (organization, folder, or empty).
- TagValues are not a first-class CRUD API; bindings store namespaced names.
- Nested folder height/fanout constraints are not enforced beyond parent existence.
- Project `name` uses `projects/{projectId}` (string id), not a numeric project number.
- gRPC `Projects` / `Folders` / `Organizations` services are not registered yet; use REST.

## Deferred depth

- Project delete and CRM create LRO / billing account
- TagValues first-class CRUD (bindings store namespaced names only)
- gRPC Projects / Folders / Organizations service registration

## Verification / CLI smoke

```bash
go test ./internal/services/resourcemanager/ ./internal/kernel/authz/ ./internal/server/ -run 'CRM|Tag|OrgIAM|FolderIAM' -count=1
gcloud config set api_endpoint_overrides/cloudresourcemanager http://127.0.0.1:4588/
gcloud projects describe noctaxris-gcp-local --format=json
gcloud resource-manager folders list --organization=noctaxris-gcp-org --format=json
TOKEN=$NOCTAXRIS_GCP_ROOT_ACCESS_TOKEN
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:4588/v1/projects
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"parent":"organizations/noctaxris-gcp-org","shortName":"env"}' \
  http://127.0.0.1:4588/v3/tagKeys
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"parent":"projects/noctaxris-gcp-local","tagValueNamespacedName":"noctaxris-gcp-org/env/prod"}' \
  http://127.0.0.1:4588/v3/tagBindings
```

With `NOCTAXRIS_GCP_LAB_STANDALONE=1`, root can seed a standalone project:

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"standalone-demo"}' \
  http://127.0.0.1:4588/_noctaxris-gcp/lab/projects:seedStandalone
```

Point `CLOUDSDK_AUTH_ACCESS_TOKEN` (or Application Default Credentials equivalent)
at the emulator root Bearer token.

## SDK note

Go client `cloud.google.com/go/resourcemanager/apiv3` has no official emulator
host env var. Dial the lab with `option.WithEndpoint("127.0.0.1:4588")` and
insecure / WithoutAuthentication as required for local Bearer use.
