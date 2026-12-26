package authn

import (
	"fmt"
	"strings"
)

// ScopePrefix is the canonical prefix for Google OAuth 2.0 API scopes.
const ScopePrefix = "https://www.googleapis.com/auth/"

// AccessKind describes the operation class checked against an OAuth scope.
type AccessKind int

const (
	// AccessRead covers safe reads (GET/HEAD/OPTIONS and read-only query actions).
	AccessRead AccessKind = iota + 1
	// AccessWrite covers mutating calls (create/update/delete/action POSTs).
	AccessWrite
)

// Canonical API service identifiers used for scope enforcement.
const (
	ServiceStorage              = "storage"
	ServiceIAM                  = "iam"
	ServiceIAMCredentials       = "iamcredentials"
	ServiceResourceManager      = "resourcemanager"
	ServicePubSub               = "pubsub"
	ServiceSecretManager        = "secretmanager"
	ServiceKMS                  = "kms"
	ServiceCloudRun             = "cloudrun"
	ServiceCloudBuild           = "cloudbuild"
	ServiceCloudScheduler       = "cloudscheduler"
	ServiceCloudTasks           = "cloudtasks"
	ServiceArtifactRegistry     = "artifactregistry"
	ServiceFirestore            = "firestore"
	ServiceDatastore            = "datastore"
	ServiceLogging              = "logging"
	ServiceMonitoring           = "monitoring"
	ServiceCompute              = "compute"
	ServiceAccessContextManager = "accesscontextmanager"
	ServiceServiceUsage         = "serviceusage"
	ServiceDNS                  = "dns"
	ServiceFirebaseAuth         = "firebaseauth"
	ServiceBigQuery             = "bigquery"
	ServiceGKE                  = "gke"
	ServiceCloudSQL             = "cloudsql"
	ServiceSpanner              = "spanner"
	ServiceBigtable             = "bigtable"
	ServiceCloudFunctions       = "cloudfunctions"
	ServiceEventarc             = "eventarc"
	ServiceWorkflows            = "workflows"
	ServiceDataflow             = "dataflow"
	ServiceCertificateManager   = "certificatemanager"
	ServiceContainerAnalysis    = "containeranalysis"
	ServiceBinaryAuthorization  = "binaryauthorization"
	ServiceCloudAsset           = "cloudasset"
	ServiceSecurityCenter       = "securitycenter"
	ServiceOrgPolicy            = "orgpolicy"
	ServiceFilestore            = "filestore"
	ServiceMemorystore          = "memorystore"
	ServiceManagedKafka         = "managedkafka"
	ServiceVertexAI             = "vertexai"
	ServiceAppEngine            = "appengine"
	ServiceCDN                  = "cdn"
)

// InsufficientScopeMessage is the Google-style error message for scope denials.
const InsufficientScopeMessage = "Request had insufficient authentication scopes."

// NormalizeScopes trims, splits whitespace-separated values, and deduplicates scopes.
func NormalizeScopes(scopes []string) []string {
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		for _, field := range strings.Fields(raw) {
			if _, ok := seen[field]; ok {
				continue
			}
			seen[field] = struct{}{}
			out = append(out, field)
		}
	}
	return out
}

// ValidateOAuthScopeSyntax rejects malformed OAuth scope values. Unknown values
// that use the canonical prefix are accepted here and fail closed at enforcement.
func ValidateOAuthScopeSyntax(scope string) error {
	s := strings.TrimSpace(scope)
	if s == "" {
		return fmt.Errorf("invalid scope")
	}
	if s == "openid" || s == "email" || s == "profile" {
		return nil
	}
	if !strings.HasPrefix(s, ScopePrefix) || len(s) == len(ScopePrefix) {
		return fmt.Errorf("invalid scope %q", scope)
	}
	suffix := s[len(ScopePrefix):]
	if strings.ContainsAny(suffix, " \t\r\n") {
		return fmt.Errorf("invalid scope %q", scope)
	}
	return nil
}

// ValidateOAuthScopes validates every scope value in list.
func ValidateOAuthScopes(scopes []string) error {
	if len(scopes) == 0 {
		return fmt.Errorf("invalid scope")
	}
	for _, scope := range scopes {
		if err := ValidateOAuthScopeSyntax(scope); err != nil {
			return err
		}
	}
	return nil
}

type scopeRule struct {
	services map[string]struct{} // nil means any registered API service
	read     bool
	write    bool
}

var oauthScopeRules = buildScopeRules()

func buildScopeRules() map[string]scopeRule {
	rules := make(map[string]scopeRule)
	add := func(names []string, services []string, read, write bool) {
		var set map[string]struct{}
		if len(services) > 0 {
			set = make(map[string]struct{}, len(services))
			for _, svc := range services {
				set[svc] = struct{}{}
			}
		}
		rule := scopeRule{services: set, read: read, write: write}
		for _, name := range names {
			rules[name] = rule
		}
	}
	addService := func(base string, services ...string) {
		add([]string{base}, services, true, true)
		add([]string{
			base + ".read",
			base + ".readonly",
			base + ".read_only",
			base + ".read-only",
		}, services, true, false)
		add([]string{
			base + ".write",
			base + ".write_only",
			base + ".write-only",
		}, services, false, true)
		add([]string{
			base + ".admin",
			base + ".full_control",
			base + ".full-control",
		}, services, true, true)
	}

	// Global Cloud Platform scopes.
	add([]string{"cloud-platform"}, nil, true, true)
	add([]string{
		"cloud-platform.read-only",
		"cloud-platform.read_only",
		"cloud-platform.readonly",
	}, nil, true, false)

	// Cloud Storage (storage and legacy devstorage scope families).
	add([]string{"storage", "devstorage"}, []string{ServiceStorage}, true, true)
	add([]string{
		"storage.read", "storage.readonly", "storage.read_only", "storage.read-only",
		"devstorage.read", "devstorage.readonly", "devstorage.read_only", "devstorage.read-only",
	}, []string{ServiceStorage}, true, false)
	add([]string{
		"storage.write", "storage.write_only", "storage.write-only",
		"devstorage.write", "devstorage.write_only", "devstorage.write-only",
	}, []string{ServiceStorage}, false, true)
	add([]string{
		"storage.read_write", "storage.read-write", "storage.readwrite",
		"devstorage.read_write", "devstorage.read-write", "devstorage.readwrite",
	}, []string{ServiceStorage}, true, true)
	add([]string{
		"storage.full_control", "storage.full-control", "storage.fullcontrol",
		"devstorage.full_control", "devstorage.full-control", "devstorage.fullcontrol",
	}, []string{ServiceStorage}, true, true)

	addService("pubsub", ServicePubSub)
	addService("secretmanager", ServiceSecretManager)
	addService("cloudkms", ServiceKMS)
	add([]string{
		"cloudkms.cryptoKeyVersions.useToEncrypt",
		"cloudkms.cryptoKeyVersions.useToDecrypt",
		"cloudkms.cryptoKeyVersions.useToSign",
		"cloudkms.cryptoKeyVersions.useToVerify",
		"cloudkms.cryptoKeyVersions.useToMacVerify",
		"cloudkms.cryptoKeyVersions.useToMac",
		"cloudkms.cryptoKeyVersions.create",
		"cloudkms.cryptoKeys.create",
	}, []string{ServiceKMS}, false, true)
	add([]string{
		"cloudkms.cryptoKeyVersions.viewPublicKey",
		"cloudkms.cryptoKeys.get",
		"cloudkms.cryptoKeys.list",
		"cloudkms.keyRings.get",
		"cloudkms.keyRings.list",
	}, []string{ServiceKMS}, true, false)

	addService("compute", ServiceCompute)

	add([]string{"iam"}, []string{ServiceIAM, ServiceIAMCredentials}, true, true)
	add([]string{"iam.read", "iam.readonly", "iam.read_only", "iam.read-only"},
		[]string{ServiceIAM, ServiceIAMCredentials}, true, false)
	add([]string{"iam.write", "iam.write_only", "iam.write-only"},
		[]string{ServiceIAM, ServiceIAMCredentials}, false, true)
	addService("iamcredentials", ServiceIAMCredentials)

	addService("resourcemanager", ServiceResourceManager)
	addService("cloudresourcemanager", ServiceResourceManager)

	addService("run", ServiceCloudRun)
	addService("cloudrun", ServiceCloudRun)
	add([]string{"run.invoker"}, []string{ServiceCloudRun}, false, true)

	addService("cloudbuild", ServiceCloudBuild)
	addService("cloudscheduler", ServiceCloudScheduler)
	addService("scheduler", ServiceCloudScheduler)
	addService("cloudtasks", ServiceCloudTasks)
	addService("tasks", ServiceCloudTasks)

	add([]string{"artifactregistry"}, []string{ServiceArtifactRegistry}, true, true)
	add([]string{
		"artifactregistry.admin",
		"artifactregistry.full_control",
		"artifactregistry.full-control",
	}, []string{ServiceArtifactRegistry}, true, true)
	add([]string{
		"artifactregistry.read",
		"artifactregistry.readonly",
		"artifactregistry.read_only",
		"artifactregistry.read-only",
	}, []string{ServiceArtifactRegistry}, true, false)
	add([]string{
		"artifactregistry.read_write",
		"artifactregistry.read-write",
		"artifactregistry.readwrite",
	}, []string{ServiceArtifactRegistry}, true, true)
	add([]string{
		"artifactregistry.write",
		"artifactregistry.write_only",
		"artifactregistry.write-only",
	}, []string{ServiceArtifactRegistry}, false, true)

	addService("datastore", ServiceFirestore, ServiceDatastore)
	addService("firestore", ServiceFirestore, ServiceDatastore)
	addService("logging", ServiceLogging)
	add([]string{"logging.config"}, []string{ServiceLogging}, false, true)
	addService("monitoring", ServiceMonitoring)
	add([]string{"monitoring.viewer"}, []string{ServiceMonitoring}, true, false)
	addService("accesscontextmanager", ServiceAccessContextManager)

	addService("serviceusage", ServiceServiceUsage)
	add([]string{"service.management"}, []string{ServiceServiceUsage}, true, true)
	add([]string{"service.management.read", "service.management.readonly"},
		[]string{ServiceServiceUsage}, true, false)
	add([]string{"service.management.write"}, []string{ServiceServiceUsage}, false, true)
	add([]string{"serviceusage.services.use"}, []string{ServiceServiceUsage}, false, true)

	addService("dns", ServiceDNS)
	addService("clouddns", ServiceDNS)
	add([]string{"ndev.clouddns"}, []string{ServiceDNS}, true, true)
	add([]string{"ndev.clouddns.read", "ndev.clouddns.readonly", "ndev.clouddns.read_only"},
		[]string{ServiceDNS}, true, false)
	add([]string{"ndev.clouddns.readwrite", "ndev.clouddns.read_write"},
		[]string{ServiceDNS}, true, true)

	addService("firebaseauth", ServiceFirebaseAuth)
	addService("identitytoolkit", ServiceFirebaseAuth)
	addService("firebase", ServiceFirebaseAuth)
	addService("bigquery", ServiceBigQuery)
	add([]string{"bigquery.insertdata", "bigquery.insert_data"}, []string{ServiceBigQuery}, false, true)
	addService("gke", ServiceGKE)
	addService("container", ServiceGKE)
	addService("cloudsql", ServiceCloudSQL)
	addService("sqlservice.admin", ServiceCloudSQL)
	addService("spanner", ServiceSpanner)
	addService("bigtable", ServiceBigtable)
	addService("cloudfunctions", ServiceCloudFunctions)
	addService("eventarc", ServiceEventarc)
	addService("workflows", ServiceWorkflows)
	addService("dataflow", ServiceDataflow)
	addService("certificatemanager", ServiceCertificateManager)
	addService("containeranalysis", ServiceContainerAnalysis)
	addService("binaryauthorization", ServiceBinaryAuthorization)
	addService("cloudasset", ServiceCloudAsset)
	addService("securitycenter", ServiceSecurityCenter)
	addService("orgpolicy", ServiceOrgPolicy)
	addService("file", ServiceFilestore)
	addService("filestore", ServiceFilestore)
	addService("redis", ServiceMemorystore)
	addService("memorystore", ServiceMemorystore)
	addService("managedkafka", ServiceManagedKafka)
	addService("aiplatform", ServiceVertexAI)
	addService("vertexai", ServiceVertexAI)
	addService("appengine", ServiceAppEngine)
	addService("cdn", ServiceCDN)
	addService("cloudcdn", ServiceCDN)
	return rules
}

func scopeSuffix(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, ScopePrefix) {
		return raw[len(ScopePrefix):]
	}
	if strings.Contains(raw, "://") {
		return ""
	}
	return raw
}

func lookupScopeRule(raw string) (scopeRule, bool) {
	suffix := scopeSuffix(raw)
	if suffix == "" {
		return scopeRule{}, false
	}
	rule, ok := oauthScopeRules[suffix]
	return rule, ok
}

// ScopeGrantsAllAPIs reports whether scopes include the full cloud-platform scope.
func ScopeGrantsAllAPIs(scopes []string) bool {
	for _, raw := range scopes {
		for _, field := range strings.Fields(raw) {
			rule, ok := lookupScopeRule(field)
			if !ok || rule.services != nil {
				continue
			}
			if rule.read && rule.write {
				return true
			}
		}
	}
	return false
}

// ScopeAllows reports whether scopes permit access to service with access kind.
// An unscoped principal (len(scopes)==0) keeps full compatibility access.
func ScopeAllows(scopes []string, service string, access AccessKind) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, raw := range scopes {
		for _, field := range strings.Fields(raw) {
			rule, ok := lookupScopeRule(field)
			if !ok {
				continue
			}
			if rule.services != nil {
				if _, ok := rule.services[service]; !ok {
					continue
				}
			}
			switch access {
			case AccessRead:
				if rule.read {
					return true
				}
			case AccessWrite:
				if rule.write {
					return true
				}
			}
		}
	}
	return false
}

// ScopeAllowsAny reports whether scopes permit any of the candidate services.
func ScopeAllowsAny(scopes []string, services []string, access AccessKind) bool {
	if len(scopes) == 0 {
		return true
	}
	for _, svc := range services {
		if ScopeAllows(scopes, svc, access) {
			return true
		}
	}
	return false
}
