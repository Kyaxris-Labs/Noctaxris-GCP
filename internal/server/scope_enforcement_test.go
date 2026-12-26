package server

import (
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
)

func TestRequiredRequestScopeMapsMajorAPIs(t *testing.T) {
	cases := []struct {
		method   string
		path     string
		services []string
		access   authn.AccessKind
		mapped   bool
	}{
		{"GET", "/storage/v1/b/bucket", []string{authn.ServiceStorage}, authn.AccessRead, true},
		{"POST", "/upload/storage/v1/b/bucket/o", []string{authn.ServiceStorage}, authn.AccessWrite, true},
		{"GET", "/storage/v1/b/bucket/o/obj", []string{authn.ServiceStorage}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/serviceAccounts", []string{authn.ServiceIAM}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/serviceAccounts/sa:generateAccessToken", []string{authn.ServiceIAMCredentials}, authn.AccessWrite, true},
		{"GET", "/v3/projects/p", []string{authn.ServiceResourceManager}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/topics", []string{authn.ServicePubSub}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/topics", []string{authn.ServicePubSub}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/secrets", []string{authn.ServiceSecretManager}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/secrets", []string{authn.ServiceSecretManager}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/locations/global/keyRings", []string{authn.ServiceKMS}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/locations/global/keyRings", []string{authn.ServiceKMS}, authn.AccessWrite, true},
		{"GET", "/v2/projects/p/locations/us-central1/services", []string{authn.ServiceCloudRun}, authn.AccessRead, true},
		{"POST", "/v2/projects/p/locations/us-central1/services", []string{authn.ServiceCloudRun}, authn.AccessWrite, true},
		{"GET", "/apis/serving.knative.dev/v1/namespaces/p/services", []string{authn.ServiceCloudRun}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/builds", []string{authn.ServiceCloudBuild}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/builds/b", []string{authn.ServiceCloudBuild}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/us-central1/jobs", []string{authn.ServiceCloudScheduler}, authn.AccessRead, true},
		{"GET", "/v2/projects/p/locations/us-central1/queues", []string{authn.ServiceCloudTasks}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/us-central1/repositories", []string{authn.ServiceArtifactRegistry}, authn.AccessRead, true},
		{"GET", "/v2", []string{authn.ServiceArtifactRegistry}, authn.AccessRead, true},
		{"PUT", "/v2/repo/image/manifests/latest", []string{authn.ServiceArtifactRegistry}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/databases", []string{authn.ServiceFirestore}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/databases/(default)/documents:commit", []string{authn.ServiceFirestore}, authn.AccessWrite, true},
		{"POST", "/v1/projects/p/databases/(default)/documents:batchGet", []string{authn.ServiceFirestore}, authn.AccessRead, true},
		{"POST", "/v2/entries:list", []string{authn.ServiceLogging}, authn.AccessRead, true},
		{"POST", "/v2/entries:write", []string{authn.ServiceLogging}, authn.AccessWrite, true},
		{"GET", "/v2/projects/p/logs", []string{authn.ServiceLogging}, authn.AccessRead, true},
		{"GET", "/v2/projects/p/locations/us-central1/buckets", []string{authn.ServiceLogging}, authn.AccessRead, true},
		{"GET", "/v3/projects/p/timeSeries", []string{authn.ServiceMonitoring}, authn.AccessRead, true},
		{"POST", "/v3/projects/p/timeSeries", []string{authn.ServiceMonitoring}, authn.AccessWrite, true},
		{"GET", "/compute/v1/projects/p/zones/us-central1-a/instances", []string{authn.ServiceCompute}, authn.AccessRead, true},
		{"DELETE", "/compute/v1/projects/p/zones/us-central1-a/instances/vm", []string{authn.ServiceCompute}, authn.AccessWrite, true},
		{"GET", "/v1/accessPolicies", []string{authn.ServiceAccessContextManager}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/services", []string{authn.ServiceServiceUsage}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/services:batchEnable", []string{authn.ServiceServiceUsage}, authn.AccessWrite, true},
		{"POST", "/v1/projects/p/services:batchGet", []string{authn.ServiceServiceUsage}, authn.AccessRead, true},
		{"GET", "/dns/v1/projects/p/managedZones", []string{authn.ServiceDNS}, authn.AccessRead, true},
		{"POST", "/dns/v1/projects/p/managedZones", []string{authn.ServiceDNS}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/locations/us-central1/triggers", []string{authn.ServiceCloudBuild, authn.ServiceEventarc}, authn.AccessRead, true},
		{"GET", "/v2/projects/p/instances", []string{authn.ServiceBigtable}, authn.AccessRead, true},
		{"GET", "/sql/v1beta4/projects/p/instances", []string{authn.ServiceCloudSQL}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/us-central1/functions", []string{authn.ServiceCloudFunctions}, authn.AccessRead, true},
		{"POST", "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-1.5-flash:predict", []string{authn.ServiceVertexAI}, authn.AccessWrite, true},
		{"GET", "/v1/projects/p/locations/us-central1/workflows", []string{authn.ServiceWorkflows}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/pool/workloadIdentityPools", []string{authn.ServiceIAM}, authn.AccessRead, true},
		{"GET", "/bigquery/v2/projects/p/datasets", []string{authn.ServiceBigQuery}, authn.AccessRead, true},
		{"GET", "/container/v1/projects/p/locations/us-central1/clusters", []string{authn.ServiceGKE}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/us-central1/instances", []string{authn.ServiceMemorystore}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/locations/us-central1/clusters", []string{authn.ServiceManagedKafka}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/occurrences", []string{authn.ServiceContainerAnalysis}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/policy", []string{authn.ServiceBinaryAuthorization}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/sources", []string{authn.ServiceSecurityCenter}, authn.AccessRead, true},
		{"GET", "/v1/projects/p/assets", []string{authn.ServiceCloudAsset}, authn.AccessRead, true},
		{"GET", "/v2/projects/p/policies", []string{authn.ServiceOrgPolicy}, authn.AccessRead, true},
		{"POST", "/identitytoolkit.googleapis.com/v1/projects/p/accounts", []string{authn.ServiceFirebaseAuth}, authn.AccessWrite, true},
		{"OPTIONS", "/storage/v1/b", []string{authn.ServiceStorage}, authn.AccessRead, true},
		{"GET", "/v9/unmapped", nil, authn.AccessRead, false},
	}
	for _, tc := range cases {
		got := requiredRequestScope(tc.path, tc.method)
		if got.mapped != tc.mapped || got.access != tc.access {
			t.Fatalf("%s %s: mapped=%v access=%v want mapped=%v access=%v", tc.method, tc.path, got.mapped, got.access, tc.mapped, tc.access)
		}
		if !tc.mapped {
			continue
		}
		if len(got.services) != len(tc.services) {
			t.Fatalf("%s %s: services=%v want %v", tc.method, tc.path, got.services, tc.services)
		}
		for i := range tc.services {
			if got.services[i] != tc.services[i] {
				t.Fatalf("%s %s: services=%v want %v", tc.method, tc.path, got.services, tc.services)
			}
		}
	}
}

func TestGRPCScopeRequirement(t *testing.T) {
	req := grpcScopeRequirement("/google.pubsub.v1.Publisher/Publish")
	if !req.mapped || req.access != authn.AccessWrite || len(req.services) != 1 || req.services[0] != authn.ServicePubSub {
		t.Fatalf("publish req = %+v", req)
	}
	req = grpcScopeRequirement("/google.pubsub.v1.Subscriber/GetSubscription")
	if !req.mapped || req.access != authn.AccessRead || len(req.services) != 1 || req.services[0] != authn.ServicePubSub {
		t.Fatalf("get subscription req = %+v", req)
	}
	req = grpcScopeRequirement("/google.firestore.v1.Firestore/GetDocument")
	if !req.mapped || req.access != authn.AccessRead || req.services[0] != authn.ServiceFirestore {
		t.Fatalf("firestore get req = %+v", req)
	}
	req = grpcScopeRequirement("/google.datastore.v1.Datastore/Commit")
	if !req.mapped || req.access != authn.AccessWrite || req.services[0] != authn.ServiceDatastore {
		t.Fatalf("datastore commit req = %+v", req)
	}
	req = grpcScopeRequirement("/google.unknown.v1.Service/GetThing")
	if req.mapped {
		t.Fatalf("unknown gRPC method should be unmapped: %+v", req)
	}

	// Existing test callers pass nil interceptor info; scoped unknown methods fail closed.
	if err := enforceGRPCScopePrincipal(authn.Principal{Email: "sa@example.com", Scopes: []string{"https://www.googleapis.com/auth/pubsub"}}, ""); err == nil {
		t.Fatal("scoped token on unmapped gRPC method must be denied")
	}
	if err := enforceGRPCScopePrincipal(authn.Principal{Email: "sa@example.com", Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}}, ""); err != nil {
		t.Fatalf("global full scope should allow unmapped gRPC method: %v", err)
	}
	if err := enforceGRPCScopePrincipal(authn.Principal{Email: "sa@example.com"}, ""); err != nil {
		t.Fatalf("unscoped principal must stay full: %v", err)
	}
}
