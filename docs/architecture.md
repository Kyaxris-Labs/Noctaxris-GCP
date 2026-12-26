# Architecture

Noctaxris-GCP is a single Go process that multiplexes Google-shaped REST and gRPC
on one loopback port.

```mermaid
flowchart TB
  subgraph clients [Clients]
    SDK[GCP SDKs / gcloud / curl]
  end

  subgraph process [noctaxris-gcp]
    H2C[h2c listener :4588]
    MW[Request ID + Bearer authn]
    REST[REST ServeMux]
    GRPC[grpc.Server]
    AUTHZ[IAM authz evaluator]
    STORE[(SQLite state.db)]
    AEAD[ChaCha20-Poly1305]
    AUDIT[audit.jsonl]
    INV[Cloud Run Invoker]

    subgraph services [Registered services]
      ID[CRM / IAM / Service Usage]
      DATA[GCS / Pub/Sub / Secret Manager]
      DOC[Firestore / KMS / Logging]
      CMP[Run / Functions / Scheduler / Tasks]
      AN[BQ / Firebase Auth / Monitoring / Datastore / Eventarc]
      APPS[Artifact Registry / Cloud Build / Workflows / Spanner / App Engine]
      CDATA[Compute / Bigtable / Memorystore / SQL / Kafka / DNS / Dataflow]
      SEC[Cloud Armor / Certificate Manager]
      STORAI[Filestore / Vertex AI]
      EDGE[GKE / LB / CDN]
    end
  end

  subgraph volumes [Volumes]
    DATAVOL[noctaxris-gcp-data]
    SECRETS[noctaxris-gcp-secrets / master.key]
  end

  subgraph nested [Opt-in nested DinD]
    ENGINE[noctaxris-gcp-engine TLS :2376]
    LABNET[noctaxris-gcp-lab bridge]
    SQL[Cloud SQL Postgres MySQL]
    REDIS[Memorystore Redis]
    KAFKA[Managed Kafka Redpanda]
    K3S[GKE k3s one-shot]
  end

  SDK -->|127.0.0.1:4588| H2C
  H2C --> MW
  MW -->|application/grpc| GRPC
  MW -->|other| REST
  REST --> ID
  REST --> DATA
  REST --> DOC
  REST --> CMP
  REST --> AN
  REST --> APPS
  REST --> CDATA
  REST --> SEC
  REST --> STORAI
  REST --> EDGE
  GRPC --> DATA
  GRPC --> DOC
  GRPC --> AN
  CMP --> INV
  INV -->|mock default| CMP
  INV -.->|NOCTAXRIS_GCP_DOCKER_HOST set| ENGINE
  CDATA -.->|TLS DinD| ENGINE
  EDGE -.->|TLS DinD| ENGINE
  ENGINE --> LABNET
  LABNET --> SQL
  LABNET --> REDIS
  LABNET --> KAFKA
  ENGINE --> K3S
  ID --> AUTHZ
  DATA --> AUTHZ
  DOC --> AUTHZ
  CMP --> AUTHZ
  AN --> AUTHZ
  APPS --> AUTHZ
  CDATA --> AUTHZ
  SEC --> AUTHZ
  STORAI --> AUTHZ
  EDGE --> AUTHZ
  AUTHZ --> STORE
  STORE --> DATAVOL
  AEAD --> SECRETS
  STORE --> AEAD
  REST --> AUDIT
  AUDIT --> DATAVOL
```

Nested SQL, Managed Kafka (Redpanda), Memorystore Redis, and Cloud Run long-lived
HTTP share the engine-internal `noctaxris-gcp-lab` bridge so containers can resolve
each other by DNS. Cloud Run one-shot invoke keeps `NetworkMode: none`. No broker
or DB ports are published to the operator host by default. The Compose volume
`noctaxris-gcp-data` is sealed API state only (not a DinD network).

## Kernel packages

| Package | Role |
|---------|------|
| `internal/config` | `NOCTAXRIS_GCP_*` load + loopback / TLS gate + Docker host validation |
| `internal/compute` | Nested DinD dial, image allowlist, Cloud Run one-shot invoker and long-lived HTTP start/proxy helpers, per-build Cloud Build metadata shim |
| `internal/kernel/authn` | Bearer extraction (Artifact Registry `/v2` Basic token alias); root vs registered tokens |
| `internal/kernel/authz` | IAM policy Evaluate / testIamPermissions (project parent + CRM folder/org ancestry) |
| `internal/kernel/audit` | JSONL audit writer |
| `internal/store` | SQLite schema, Seal/Unseal, EnsureRoot |
| `internal/gcperrors` | Google REST JSON errors + gRPC status helpers |
| `internal/server` | h2c routing, health, middleware, service registration |

## Service registration

`server.New` wires registration helpers after health routes, in this order:

| Helper | Surface |
|--------|---------|
| `registerIdentity` | Cloud Resource Manager (projects, org seed, folders), IAM Admin, Service Usage (REST); creates gRPC server + Bearer interceptors |
| `registerOrgPolicy` | Organization Policy API v2 (policies get/set/list; boolean constraints theatre) |
| `registerData` | Cloud Storage (REST), Pub/Sub (gRPC + REST), Secret Manager (REST + gRPC) |
| `registerDocsCrypto` | Firestore (gRPC), Cloud KMS (REST), Cloud Logging (REST) |
| `registerServerless` | Cloud Run, Cloud Functions, Cloud Scheduler, Cloud Tasks (REST) |
| `registerAnalytics` | BigQuery (REST), Firebase Auth / Identity Toolkit (REST), Cloud Monitoring (REST), Datastore (gRPC), Eventarc (REST) |
| `registerAppsBuild` | Artifact Registry, Cloud Build, Workflows, Cloud Spanner, App Engine (REST) |
| `registerComputeData` | Compute Engine (incl. VPC/firewall), Bigtable Admin, Memorystore Redis, Cloud SQL (`/sql/v1/`), Cloud DNS, Dataflow (REST) |
| `registerManagedKafka` | Managed Kafka clusters/topics/ACLs under `/v1/projects/.../locations/.../clusters` |
| `registerSecurity` | Cloud Armor (Compute securityPolicies), Certificate Manager (REST) |
| `registerAccessContextManager` | Access Context Manager accessPolicies + servicePerimeters (VPC SC lite) |
| `registerCloudAsset` | Cloud Asset Inventory search/list/export lite (+ feeds/history) |
| `registerStorageAI` | Filestore (`/file/v1/` instances), Vertex AI publisher predict/generateContent (REST) |
| `registerGKEEdge` | GKE Container API (`/container/v1/...`), HTTP(S) LB metadata + `/lb/...` dataplane, Cloud CDN + `/cdn/...` edge |

## Request path

1. Assign `X-Request-Id` when missing.
2. Skip auth for health / ready / version.
3. For REST: require Bearer (or Basic token credentials on Artifact Registry `/v2` paths); attach principal to context.
4. For gRPC: Bearer interceptor attaches principal; handlers re-check IAM.
5. Handlers call authz with `(principal, permission, resource)`.
6. Persist through the store; seal sensitive columns with the master key.
