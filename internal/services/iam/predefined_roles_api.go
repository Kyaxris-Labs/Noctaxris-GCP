package iam

import (
	"net/http"
	"strings"
	"unicode"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
)

var predefinedRoleIDs = []string{
	"accesscontextmanager.admin",
	"accesscontextmanager.editor",
	"accesscontextmanager.gcpAccessAdmin",
	"accesscontextmanager.policyAdmin",
	"accesscontextmanager.policyEditor",
	"accesscontextmanager.policyReader",
	"accesscontextmanager.viewer",
	"artifactregistry.admin",
	"artifactregistry.reader",
	"artifactregistry.repoAdmin",
	"artifactregistry.writer",
	"bigquery.admin",
	"bigquery.dataEditor",
	"bigquery.dataOwner",
	"bigquery.dataViewer",
	"bigquery.jobUser",
	"bigquery.metadataViewer",
	"bigquery.user",
	"binaryauthorization.admin",
	"binaryauthorization.attestorsAdmin",
	"binaryauthorization.attestorsViewer",
	"binaryauthorization.editor",
	"binaryauthorization.policyAdmin",
	"binaryauthorization.policyEditor",
	"binaryauthorization.policyViewer",
	"binaryauthorization.viewer",
	"cloudasset.admin",
	"cloudasset.owner",
	"cloudasset.viewer",
	"cloudbuild.builds.builder",
	"cloudbuild.builds.editor",
	"cloudbuild.builds.viewer",
	"cloudbuild.workerPoolUser",
	"cloudfunctions.admin",
	"cloudfunctions.developer",
	"cloudfunctions.invoker",
	"cloudfunctions.viewer",
	"cloudkms.admin",
	"cloudkms.cryptoKeyDecrypter",
	"cloudkms.cryptoKeyEncrypter",
	"cloudkms.cryptoKeyEncrypterDecrypter",
	"cloudkms.cryptoOperator",
	"cloudkms.publicKeyViewer",
	"cloudkms.signer",
	"cloudkms.signerVerifier",
	"cloudkms.viewer",
	"cloudscheduler.admin",
	"cloudscheduler.jobRunner",
	"cloudscheduler.viewer",
	"cloudtasks.admin",
	"cloudtasks.editor",
	"cloudtasks.enqueuer",
	"cloudtasks.queueAdmin",
	"cloudtasks.taskRunner",
	"cloudtasks.viewer",
	"containeranalysis.admin",
	"containeranalysis.notes.editor",
	"containeranalysis.notes.viewer",
	"containeranalysis.occurrences.editor",
	"containeranalysis.occurrences.viewer",
	"containeranalysis.viewer",
	"datastore.owner",
	"datastore.user",
	"datastore.viewer",
	"editor",
	"eventarc.admin",
	"eventarc.developer",
	"eventarc.eventReceiver",
	"eventarc.viewer",
	"firebaseauth.admin",
	"firebaseauth.viewer",
	"firestore.owner",
	"firestore.user",
	"firestore.viewer",
	"iam.roleAdmin",
	"iam.roleViewer",
	"iam.securityAdmin",
	"iam.securityReviewer",
	"iam.serviceAccountAdmin",
	"iam.serviceAccountOpenIdTokenCreator",
	"iam.serviceAccountTokenCreator",
	"iam.serviceAccountUser",
	"iam.serviceAccountViewer",
	"iam.workloadIdentityPoolAdmin",
	"iam.workloadIdentityPoolViewer",
	"iam.workloadIdentityUser",
	"identitytoolkit.admin",
	"identitytoolkit.viewer",
	"logging.admin",
	"logging.configWriter",
	"logging.logWriter",
	"logging.privateLogViewer",
	"logging.viewAccessor",
	"logging.viewer",
	"monitoring.admin",
	"monitoring.alertPolicyEditor",
	"monitoring.metricWriter",
	"monitoring.viewer",
	"orgpolicy.policyAdmin",
	"orgpolicy.policyViewer",
	"owner",
	"pubsub.admin",
	"pubsub.editor",
	"pubsub.publisher",
	"pubsub.subscriber",
	"pubsub.viewer",
	"resourcemanager.folderAdmin",
	"resourcemanager.folderEditor",
	"resourcemanager.folderIamAdmin",
	"resourcemanager.folderViewer",
	"resourcemanager.organizationAdmin",
	"resourcemanager.organizationViewer",
	"resourcemanager.projectCreator",
	"resourcemanager.projectIamAdmin",
	"resourcemanager.projectMover",
	"resourcemanager.projectViewer",
	"resourcemanager.tagAdmin",
	"resourcemanager.tagUser",
	"resourcemanager.tagViewer",
	"run.admin",
	"run.developer",
	"run.invoker",
	"run.viewer",
	"secretmanager.admin",
	"secretmanager.secretAccessor",
	"secretmanager.secretVersionManager",
	"secretmanager.viewer",
	"serviceusage.serviceUsageAdmin",
	"serviceusage.serviceUsageConsumer",
	"serviceusage.serviceUsageViewer",
	"spanner.admin",
	"spanner.databaseAdmin",
	"spanner.databaseReader",
	"spanner.databaseUser",
	"spanner.viewer",
	"storage.admin",
	"storage.hmacKeyAdmin",
	"storage.legacyBucketReader",
	"storage.legacyObjectReader",
	"storage.objectAdmin",
	"storage.objectCreator",
	"storage.objectViewer",
	"viewer",
}

func (h *Handler) mountPredefinedRoles(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/roles", h.listPredefinedRoles)
	mux.HandleFunc("GET /v1/roles/{role...}", h.getPredefinedRole)
}

func (h *Handler) listPredefinedRoles(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.principal(r); !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	offset, limit, err := restlab.ParsePageParams(r, 300, 1000)
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	roles := make([]map[string]any, 0, len(predefinedRoleIDs))
	for _, id := range predefinedRoleIDs {
		roles = append(roles, predefinedRoleJSON(id))
	}
	page, next := restlab.PageSlice(roles, offset, limit)
	out := map[string]any{"roles": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getPredefinedRole(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.principal(r); !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	rolePath := strings.Trim(strings.TrimSpace(r.PathValue("role")), "/")
	rolePath = strings.TrimPrefix(rolePath, "roles/")
	for _, id := range predefinedRoleIDs {
		if id == rolePath {
			writeJSON(w, http.StatusOK, predefinedRoleJSON(id))
			return
		}
	}
	gcperrors.NotFound(w, "Role not found: roles/"+rolePath)
}

func predefinedRoleJSON(id string) map[string]any {
	title := roleTitle(id)
	return map[string]any{
		"name":        "roles/" + id,
		"title":       title,
		"description": title + " predefined role.",
		"stage":       "GA",
		"etag":        "ACAB",
		"deleted":     false,
	}
}

func roleTitle(id string) string {
	service := ""
	name := id
	if idx := strings.IndexByte(id, '.'); idx >= 0 {
		service = id[:idx]
		name = id[idx+1:]
	}
	serviceTitle := strings.Join(splitRoleWords(service), " ")
	switch service {
	case "iam":
		serviceTitle = "IAM"
	case "cloudkms":
		serviceTitle = "Cloud KMS"
	case "bigquery":
		serviceTitle = "BigQuery"
	case "pubsub":
		serviceTitle = "Pub/Sub"
	case "cloudbuild":
		serviceTitle = "Cloud Build"
	case "cloudfunctions":
		serviceTitle = "Cloud Functions"
	case "cloudscheduler":
		serviceTitle = "Cloud Scheduler"
	case "cloudtasks":
		serviceTitle = "Cloud Tasks"
	case "secretmanager":
		serviceTitle = "Secret Manager"
	case "serviceusage":
		serviceTitle = "Service Usage"
	case "resourcemanager":
		serviceTitle = "Resource Manager"
	case "accesscontextmanager":
		serviceTitle = "Access Context Manager"
	case "artifactregistry":
		serviceTitle = "Artifact Registry"
	case "binaryauthorization":
		serviceTitle = "Binary Authorization"
	case "containeranalysis":
		serviceTitle = "Container Analysis"
	case "firebaseauth", "identitytoolkit":
		serviceTitle = "Firebase Authentication"
	case "orgpolicy":
		serviceTitle = "Organization Policy"
	}
	words := splitRoleWords(name)
	for i, word := range words {
		if word == "iam" {
			words[i] = "IAM"
		}
	}
	title := strings.Join(words, " ")
	if serviceTitle != "" {
		title = serviceTitle + " " + title
	}
	return strings.TrimSpace(title)
}

func splitRoleWords(value string) []string {
	var out []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			out = append(out, string(current))
			current = nil
		}
	}
	runes := []rune(value)
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' {
			flush()
			continue
		}
		if unicode.IsUpper(r) && i > 0 && len(current) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if !unicode.IsUpper(prev) || nextLower {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	if len(out) == 0 {
		return nil
	}
	out[0] = strings.ToUpper(out[0][:1]) + out[0][1:]
	for i := 1; i < len(out); i++ {
		out[i] = strings.ToUpper(out[i][:1]) + out[i][1:]
	}
	return out
}
