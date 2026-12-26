package server

import (
	"net/http"
	urlpath "path"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/artifactregistry"
)

type requestScopeRequirement struct {
	services []string
	access   authn.AccessKind
	mapped   bool
}

func mappedScope(access authn.AccessKind, services ...string) requestScopeRequirement {
	return requestScopeRequirement{services: services, access: access, mapped: true}
}

// enforceRequestScopes checks explicit OAuth scopes after bearer authentication.
// Root tokens and unscoped lab tokens retain full access.
func (s *Server) enforceRequestScopes(w http.ResponseWriter, r *http.Request, p authn.Principal) bool {
	if p.IsRoot || !p.HasExplicitScopes() {
		return true
	}
	req := requiredRequestScope(r.URL.Path, r.Method)
	if !req.mapped {
		if authn.ScopeGrantsAllAPIs(p.Scopes) {
			return true
		}
		gcperrors.PermissionDenied(w, authn.InsufficientScopeMessage)
		return false
	}
	if !authn.ScopeAllowsAny(p.Scopes, req.services, req.access) {
		gcperrors.PermissionDenied(w, authn.InsufficientScopeMessage)
		return false
	}
	return true
}

func cleanScopePath(raw string) string {
	if raw == "" {
		return "/"
	}
	cleaned := urlpath.Clean(raw)
	if cleaned == "." {
		return "/"
	}
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func splitScopePath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func basePathSegment(seg string) string {
	if i := strings.IndexByte(seg, ':'); i >= 0 {
		return seg[:i]
	}
	return seg
}

func requestScopeAccess(method, path string) authn.AccessKind {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return authn.AccessRead
	case http.MethodPost:
		if isReadOnlyPOSTAction(path) {
			return authn.AccessRead
		}
	}
	return authn.AccessWrite
}

func isReadOnlyPOSTAction(path string) bool {
	if path == "/v2/entries:list" || path == "/v2/entries:tail" || path == "/v2/entries:copy" {
		return true
	}
	for _, suffix := range []string{
		":getIamPolicy",
		":testIamPermissions",
		"/documents:batchGet",
		"/documents:runQuery",
		"/documents:listCollectionIds",
		":searchAllResources",
		":batchGetAssetsHistory",
		"/services:batchGet",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

// requiredRequestScope maps an HTTP path to the API service and access class
// required to reach it. Unmapped paths fail closed for explicitly scoped tokens.
func requiredRequestScope(rawPath, method string) requestScopeRequirement {
	path := cleanScopePath(rawPath)
	access := requestScopeAccess(method, path)

	switch {
	case strings.HasPrefix(path, "/storage/v1") ||
		strings.HasPrefix(path, "/storage/xml") ||
		strings.HasPrefix(path, "/download/storage/v1") ||
		strings.HasPrefix(path, "/upload/storage/v1"):
		return mappedScope(access, authn.ServiceStorage)
	case strings.HasPrefix(path, "/compute/v1/"):
		return mappedScope(access, authn.ServiceCompute)
	case strings.HasPrefix(path, "/container/v1/"):
		return mappedScope(access, authn.ServiceGKE)
	case strings.HasPrefix(path, "/sql/v1/") || strings.HasPrefix(path, "/sql/v1beta4/"):
		return mappedScope(access, authn.ServiceCloudSQL)
	case strings.HasPrefix(path, "/dns/v1/"):
		return mappedScope(access, authn.ServiceDNS)
	case strings.HasPrefix(path, "/file/v1/"):
		return mappedScope(access, authn.ServiceFilestore)
	case strings.HasPrefix(path, "/bigquery/v2/"):
		return mappedScope(access, authn.ServiceBigQuery)
	case strings.HasPrefix(path, "/v1b3/"):
		return mappedScope(access, authn.ServiceDataflow)
	case strings.HasPrefix(path, "/identitytoolkit.googleapis.com/"):
		return mappedScope(access, authn.ServiceFirebaseAuth)
	case strings.HasPrefix(path, "/securetoken.googleapis.com/"):
		return mappedScope(access, authn.ServiceFirebaseAuth)
	case strings.HasPrefix(path, "/iamcredentials.googleapis.com/"):
		return mappedScope(access, authn.ServiceIAMCredentials)
	case strings.HasPrefix(path, "/apis/serving.knative.dev/v1/"):
		return mappedScope(access, authn.ServiceCloudRun)
	case path == "/v2" || path == "/v2/token" || artifactregistry.IsRegistryV2Path(path):
		return mappedScope(access, authn.ServiceArtifactRegistry)
	}

	segs := splitScopePath(path)
	if len(segs) == 0 {
		return requestScopeRequirement{access: access}
	}
	switch segs[0] {
	case "v1":
		return mapV1ScopePath(segs, access)
	case "v2":
		return mapV2ScopePath(segs, access)
	case "v3":
		return mapV3ScopePath(segs, access)
	}
	if strings.HasPrefix(path, "/_noctaxris-gcp/lab/") {
		switch path {
		case "/_noctaxris-gcp/lab/auditLogs:inject", "/_noctaxris-gcp/lab/logs:inject":
			return mappedScope(access, authn.ServiceLogging)
		case "/_noctaxris-gcp/lab/securitycenter:injectFindings":
			return mappedScope(access, authn.ServiceSecurityCenter)
		}
	}
	return requestScopeRequirement{access: access}
}

func mapV1ScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) < 2 {
		return requestScopeRequirement{access: access}
	}
	switch segs[1] {
	case "token":
		return mappedScope(access, authn.ServiceIAMCredentials)
	case "roles":
		return mappedScope(access, authn.ServiceIAM)
	case "accessPolicies", "operations":
		return mappedScope(access, authn.ServiceAccessContextManager)
	case "apps":
		return mappedScope(access, authn.ServiceAppEngine)
	case "projects":
		return mapV1ProjectsScopePath(segs, access)
	case "organizations":
		return mapV1OrgOrFolderScopePath(segs, access)
	case "folders":
		return mapV1OrgOrFolderScopePath(segs, access)
	}
	return requestScopeRequirement{access: access}
}

func mapV1ProjectsScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) == 2 {
		return mappedScope(access, authn.ServiceResourceManager)
	}
	if len(segs) == 3 {
		projectSeg := segs[2]
		if i := strings.IndexByte(projectSeg, ':'); i >= 0 {
			switch projectSeg[i+1:] {
			case "searchAllResources", "batchGetAssetsHistory", "exportAssets":
				return mappedScope(access, authn.ServiceCloudAsset)
			}
		}
		return mappedScope(access, authn.ServiceResourceManager)
	}
	resource := segs[3]
	switch {
	case resource == "serviceAccounts":
		last := segs[len(segs)-1]
		if action := last; strings.Contains(action, ":") {
			action = action[strings.IndexByte(action, ':')+1:]
			switch action {
			case "generateAccessToken", "generateIdToken", "signBlob", "signJwt":
				return mappedScope(access, authn.ServiceIAMCredentials)
			}
		}
		return mappedScope(access, authn.ServiceIAM)
	case resource == "roles":
		return mappedScope(access, authn.ServiceIAM)
	case resource == "locations":
		return mapV1LocationScopePath(segs, access)
	case resource == "secrets":
		return mappedScope(access, authn.ServiceSecretManager)
	case resource == "topics", resource == "subscriptions", resource == "snapshots":
		return mappedScope(access, authn.ServicePubSub)
	case resource == "builds", resource == "triggers":
		return mappedScope(access, authn.ServiceCloudBuild)
	case resource == "databases":
		return mappedScope(access, authn.ServiceFirestore)
	case resource == "occurrences":
		return mappedScope(access, authn.ServiceContainerAnalysis)
	case resource == "policy":
		return mappedScope(access, authn.ServiceBinaryAuthorization)
	case resource == "sources":
		return mappedScope(access, authn.ServiceSecurityCenter)
	case resource == "assets", resource == "feeds":
		return mappedScope(access, authn.ServiceCloudAsset)
	case resource == "services" || strings.HasPrefix(resource, "services:"):
		return mappedScope(access, authn.ServiceServiceUsage)
	case resource == "instances", resource == "instanceConfigs":
		return mappedScope(access, authn.ServiceSpanner)
	case resource == "global":
		return mappedScope(access, authn.ServiceCDN)
	}
	return requestScopeRequirement{access: access}
}

func mapV1LocationScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) == 4 {
		return mappedScope(access, authn.ServiceArtifactRegistry)
	}
	if len(segs) < 6 {
		return requestScopeRequirement{access: access}
	}
	resource := basePathSegment(segs[5])
	switch resource {
	case "workloadIdentityPools":
		return mappedScope(access, authn.ServiceIAM)
	case "workflows":
		return mappedScope(access, authn.ServiceWorkflows)
	case "builds", "workerPools":
		return mappedScope(access, authn.ServiceCloudBuild)
	case "triggers":
		return mappedScope(access, authn.ServiceCloudBuild, authn.ServiceEventarc)
	case "repositories":
		return mappedScope(access, authn.ServiceArtifactRegistry)
	case "keyRings", "cryptoKeys", "cryptoKeyVersions", "importJobs", "ekmConnections", "ekmConfig", "operations":
		return mappedScope(access, authn.ServiceKMS)
	case "functions":
		return mappedScope(access, authn.ServiceCloudFunctions)
	case "jobs":
		return mappedScope(access, authn.ServiceCloudScheduler)
	case "services":
		return mappedScope(access, authn.ServiceCloudRun)
	case "instances":
		return mappedScope(access, authn.ServiceMemorystore)
	case "clusters":
		return mappedScope(access, authn.ServiceManagedKafka)
	case "certificates", "certificateMaps":
		return mappedScope(access, authn.ServiceCertificateManager)
	case "occurrences":
		return mappedScope(access, authn.ServiceContainerAnalysis)
	case "channels":
		return mappedScope(access, authn.ServiceEventarc)
	case "publishers":
		return mappedScope(access, authn.ServiceVertexAI)
	case "buckets":
		return mappedScope(access, authn.ServiceLogging)
	}
	if strings.HasPrefix(resource, "cryptoKey") || strings.HasPrefix(resource, "keyRing") {
		return mappedScope(access, authn.ServiceKMS)
	}
	return requestScopeRequirement{access: access}
}

func mapV1OrgOrFolderScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) == 3 {
		seg := segs[2]
		if i := strings.IndexByte(seg, ':'); i >= 0 {
			switch seg[i+1:] {
			case "searchAllResources", "batchGetAssetsHistory", "exportAssets":
				return mappedScope(access, authn.ServiceCloudAsset)
			}
		}
		return mappedScope(access, authn.ServiceResourceManager)
	}
	if len(segs) >= 4 {
		switch segs[3] {
		case "sources":
			return mappedScope(access, authn.ServiceSecurityCenter)
		case "assets":
			return mappedScope(access, authn.ServiceCloudAsset)
		}
	}
	return requestScopeRequirement{access: access}
}

func mapV2ScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) < 2 {
		return requestScopeRequirement{access: access}
	}
	if strings.HasPrefix(segs[1], "entries:") {
		return mappedScope(access, authn.ServiceLogging)
	}
	switch segs[1] {
	case "token":
		return mappedScope(access, authn.ServiceArtifactRegistry)
	case "projects":
		return mapV2ProjectsScopePath(segs, access)
	case "folders", "organizations":
		if len(segs) >= 4 {
			switch segs[3] {
			case "policies", "constraints":
				return mappedScope(access, authn.ServiceOrgPolicy)
			}
		}
	}
	return requestScopeRequirement{access: access}
}

func mapV2ProjectsScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) <= 3 {
		return mappedScope(access, authn.ServiceCloudRun)
	}
	resource := basePathSegment(segs[3])
	switch resource {
	case "locations":
		return mapV2LocationScopePath(segs, access)
	case "logs", "sinks", "exclusions":
		return mappedScope(access, authn.ServiceLogging)
	case "instances":
		return mappedScope(access, authn.ServiceBigtable)
	case "tenants", "config":
		return mappedScope(access, authn.ServiceFirebaseAuth)
	case "policies", "constraints":
		return mappedScope(access, authn.ServiceOrgPolicy)
	}
	return mappedScope(access, authn.ServiceCloudRun)
}

func mapV2LocationScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) <= 5 {
		return mappedScope(access, authn.ServiceCloudRun)
	}
	resource := basePathSegment(segs[5])
	switch resource {
	case "buckets", "views", "links":
		return mappedScope(access, authn.ServiceLogging)
	case "functions":
		return mappedScope(access, authn.ServiceCloudFunctions)
	case "queues":
		return mappedScope(access, authn.ServiceCloudTasks)
	case "workloadIdentityPools":
		return mappedScope(access, authn.ServiceIAM)
	case "triggers":
		return mappedScope(access, authn.ServiceCloudBuild, authn.ServiceEventarc)
	}
	return mappedScope(access, authn.ServiceCloudRun)
}

func mapV3ScopePath(segs []string, access authn.AccessKind) requestScopeRequirement {
	if len(segs) < 2 {
		return requestScopeRequirement{access: access}
	}
	switch segs[1] {
	case "tagKeys", "tagBindings":
		return mappedScope(access, authn.ServiceResourceManager)
	case "folders", "organizations":
		return mappedScope(access, authn.ServiceResourceManager)
	case "projects":
		// /v3/projects:search uses a colon action on the collection segment.
		if len(segs) >= 4 {
			switch basePathSegment(segs[3]) {
			case "metricDescriptors", "timeSeries", "alertPolicies":
				return mappedScope(access, authn.ServiceMonitoring)
			}
		}
		return mappedScope(access, authn.ServiceResourceManager)
	}
	if strings.HasPrefix(segs[1], "projects:") {
		return mappedScope(access, authn.ServiceResourceManager)
	}
	return requestScopeRequirement{access: access}
}

// grpcScopeRequirement maps a gRPC full method to API service and access class.
func grpcScopeRequirement(fullMethod string) requestScopeRequirement {
	trimmed := strings.TrimPrefix(strings.TrimSpace(fullMethod), "/")
	servicePart, method, ok := strings.Cut(trimmed, "/")
	if !ok || servicePart == "" || method == "" {
		return requestScopeRequirement{}
	}
	var svc string
	switch {
	case strings.HasPrefix(servicePart, "google.pubsub."):
		svc = authn.ServicePubSub
	case strings.HasPrefix(servicePart, "google.cloud.secretmanager."):
		svc = authn.ServiceSecretManager
	case strings.HasPrefix(servicePart, "google.firestore."):
		svc = authn.ServiceFirestore
	case strings.HasPrefix(servicePart, "google.datastore."):
		svc = authn.ServiceDatastore
	case strings.HasPrefix(servicePart, "google.bigtable."):
		svc = authn.ServiceBigtable
	default:
		return requestScopeRequirement{}
	}
	access := authn.AccessWrite
	if isGRPCReadMethod(method) {
		access = authn.AccessRead
	}
	return mappedScope(access, svc)
}

func isGRPCReadMethod(method string) bool {
	for _, prefix := range []string{
		"Get", "List", "BatchGet", "Query", "RunQuery", "Lookup", "ReadRows",
		"SampleRowKeys", "AccessSecretVersion", "Listen", "Pull", "StreamingPull",
		"BeginTransaction",
	} {
		if strings.HasPrefix(method, prefix) {
			return true
		}
	}
	return false
}
