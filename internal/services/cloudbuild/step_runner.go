package cloudbuild

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/httpegress"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/labtoken"
	kmslab "github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/kms"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// StepRunner executes a persisted WORKING build. Tests inject an implementation.
type StepRunner interface {
	Run(ctx context.Context, build store.CbBuild) error
}

// BuildStep is one Cloud Build step from the request JSON.
type BuildStep struct {
	Image      string
	Entrypoint string
	Args       []string
	Env        []string
	Script     string
	SecretEnv  []string
	// WorkspaceDir is the emulator-side directory shared by build steps. It is
	// materialized with build source before step 1, copied into each nested
	// engine step container's /workspace, and synced back after the step exits.
	WorkspaceDir string
}

// EngineRunner runs steps on the nested engine (same family as Cloud Run :invoke).
// ExecuteStep, when set, skips Docker and is used by unit tests after egress checks.
// The returned string is treated as step stdout for buffered build logs (never log secret values).
type EngineRunner struct {
	Store       *store.Store
	Authz       authzEvaluator
	Invoker     compute.Invoker
	DockerHost  string
	TLSCertDir  string
	ExecuteStep func(ctx context.Context, step BuildStep) (stdout string, err error)
}

// authzEvaluator is the subset of authz.Evaluator used for build-SA Secret Manager access.
type authzEvaluator interface {
	Evaluate(principalEmail string, isRoot bool, permission, resource string) (bool, error)
	EvaluateAny(principalEmail string, isRoot bool, permission string, resources ...string) (bool, error)
}

var httpURLRe = regexp.MustCompile(`https?://[^\s"'\\<>]+`)

func (s *Service) runSteps(ctx context.Context, b store.CbBuild) {
	if b.Name == "" {
		return
	}
	_ = s.runner().Run(ctx, b)
}

func (s *Service) runner() StepRunner {
	if s != nil && s.StepRunner != nil {
		return s.StepRunner
	}
	var inv compute.Invoker
	host, cert := "", ""
	if s != nil {
		inv = s.Invoker
	}
	if inv == nil {
		inv = compute.NewInvokerFromEnv()
	}
	if d, ok := inv.(compute.DockerInvoker); ok {
		host = strings.TrimSpace(d.Host)
		cert = strings.TrimSpace(d.TLSCertDir)
	} else {
		host = strings.TrimSpace(os.Getenv(compute.EnvDockerHost))
		cert = strings.TrimSpace(os.Getenv(compute.EnvDockerCertPath))
	}
	var st *store.Store
	var az authzEvaluator
	if s != nil {
		st = s.Store
		az = s.Authz
	}
	return &EngineRunner{Store: st, Authz: az, Invoker: inv, DockerHost: host, TLSCertDir: cert}
}

func (r *EngineRunner) Run(ctx context.Context, build store.CbBuild) error {
	if r == nil || r.Store == nil {
		return nil
	}
	cur, ok, err := r.Store.GetCbBuild(build.Name)
	if err != nil {
		return err
	}
	if !ok || !isActiveBuildStatus(cur.Status) {
		return nil
	}
	if err := r.enforcePrivatePoolEgress(cur); err != nil {
		return r.failBuild(cur, err.Error())
	}
	workspaceDir, err := r.materializeBuildWorkspace(cur)
	if err != nil {
		return r.failBuild(cur, err.Error())
	}
	if r.ExecuteStep == nil && !r.engineReady() {
		_, _, err := r.Store.PutCbBuildProgress(cur.Name, "WORKING", "nested engine not configured", "", "")
		return err
	}
	steps := parseBuildSteps(cur.BuildJSON)
	buildSA := parseBuildServiceAccountEmail(cur.BuildJSON, cur.ProjectID)
	secretVals, err := r.resolveStepSecrets(cur.BuildJSON, steps, buildSA)
	if err != nil {
		return r.failBuild(cur, err.Error())
	}
	token, extraHosts, err := r.buildStepIdentity(cur)
	if err != nil {
		return r.failBuild(cur, err.Error())
	}
	metadataNetwork := ""
	if r.ExecuteStep == nil && len(steps) > 0 {
		email := parseBuildServiceAccountEmail(cur.BuildJSON, cur.ProjectID)
		metaOpts, err := r.buildMetadataOptions(cur, email)
		if err != nil {
			return r.failBuild(cur, "build metadata credentials: "+err.Error())
		}
		shim, cleanup, err := r.startBuildMetadata(ctx, email, token, metaOpts)
		if err != nil {
			return r.failBuild(cur, "build metadata credentials: "+err.Error())
		}
		defer cleanup()
		metadataNetwork = shim.NetworkName
	}
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return r.failBuild(cur, err.Error())
		}
		live, ok, err := r.Store.GetCbBuild(cur.Name)
		if err != nil {
			return err
		}
		if !ok || !isActiveBuildStatus(live.Status) {
			return nil
		}
		cur = live
		step.WorkspaceDir = workspaceDir
		step, err = withSecretEnv(step, secretVals)
		if err != nil {
			cur.BuildJSON = markStepStatusAt(cur.BuildJSON, i, "FAILURE")
			return r.failBuild(cur, err.Error())
		}
		step = withBuildIdentityEnv(step, token, extraHosts)
		stdout, err := r.runOneStep(ctx, step, extraHosts, metadataNetwork)
		if err != nil {
			_ = r.Store.AppendCbBuildLogs(cur.Name, fmt.Sprintf("=== Step %d ===\n%s\n", i, stdout))
			cur.BuildJSON = markStepStatusAt(cur.BuildJSON, i, "FAILURE")
			return r.failBuild(cur, err.Error())
		}
		if err := r.Store.AppendCbBuildLogs(cur.Name, fmt.Sprintf("=== Step %d ===\n%s\n", i, stdout)); err != nil {
			return err
		}
		cur.BuildJSON = markStepStatusAt(cur.BuildJSON, i, "SUCCESS")
		if _, _, err := r.Store.PutCbBuildProgress(cur.Name, "WORKING", "running steps", cur.BuildJSON, ""); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	jsonBody := store.MarkCbBuildStepsStatus(cur.BuildJSON, "SUCCESS")
	return r.finalizeBuild(cur, "SUCCESS", "steps executed", jsonBody, now)
}

func (r *EngineRunner) materializeBuildWorkspace(b store.CbBuild) (string, error) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(b.BuildJSON), &cfg); err != nil {
		return "", fmt.Errorf("INVALID_ARGUMENT: build JSON: %w", err)
	}
	spec, err := parseBuildSource(cfg)
	if err != nil {
		return "", fmt.Errorf("INVALID_ARGUMENT: %w", err)
	}
	if spec.kind != buildSourceNone && spec.kind != buildSourceStorage && spec.kind != buildSourceInline {
		return "", fmt.Errorf("FAILED_PRECONDITION: source.%s is not supported offline", spec.kind)
	}
	dir, err := r.Store.ResetCbWorkspace(b.BuildID)
	if err != nil {
		return "", fmt.Errorf("FAILED_PRECONDITION: prepare build workspace: %w", err)
	}
	if spec.kind == buildSourceNone {
		return dir, nil
	}
	if err := materializeBuildSource(r.Store, spec, dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (r *EngineRunner) runOneStep(ctx context.Context, step BuildStep, extraHosts []string, networkName string) (string, error) {
	if r.ExecuteStep != nil {
		return r.ExecuteStep(ctx, step)
	}
	host, cert := r.engineDial()
	cli, err := compute.Dial(host, cert)
	if err != nil {
		return "", fmt.Errorf("nested engine not configured: %w", err)
	}
	defer cli.Close()
	if !cli.Enabled() {
		return "", fmt.Errorf("nested engine not configured")
	}
	res, err := cli.RunBuildStep(ctx, compute.BuildStepRun{
		Image:        step.Image,
		Entrypoint:   step.Entrypoint,
		Cmd:          step.Args,
		Env:          step.Env,
		Script:       step.Script,
		ExtraHosts:   extraHosts,
		NetworkName:  networkName,
		WorkspaceDir: step.WorkspaceDir,
	})
	if err != nil {
		return res.Stdout, err
	}
	if res.ExitCode != 0 {
		return res.Stdout, fmt.Errorf("step exit %d", res.ExitCode)
	}
	return res.Stdout, nil
}

type secretManagerBinding struct {
	Env         string
	VersionName string
	KMSKeyName  string
	InlineValue string
}

func parseAvailableSecrets(buildJSON string) []secretManagerBinding {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err != nil || cfg == nil {
		return nil
	}
	avail, _ := cfg["availableSecrets"].(map[string]any)
	if avail == nil {
		return nil
	}
	list, _ := avail["secretManager"].([]any)
	out := make([]secretManagerBinding, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		env := stringField(m["env"])
		ver := stringField(m["versionName"])
		if env == "" || ver == "" {
			continue
		}
		out = append(out, secretManagerBinding{Env: env, VersionName: ver})
	}
	inline, _ := avail["inline"].([]any)
	for _, item := range inline {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kmsKey := stringField(m["kmsKeyName"])
		envMap, _ := m["envMap"].(map[string]any)
		for env, raw := range envMap {
			val, _ := raw.(string)
			if strings.TrimSpace(env) == "" || strings.TrimSpace(val) == "" || kmsKey == "" {
				continue
			}
			out = append(out, secretManagerBinding{Env: env, KMSKeyName: kmsKey, InlineValue: val})
		}
	}
	return out
}

// resolveStepSecrets loads Secret Manager values referenced by step secretEnv.
// Matches real Cloud Build: availableSecrets only maps names; a step must list
// secretEnv to receive them. Access is authorized as the build service account
// (secretmanager.versions.access on the secret resource or project).
func (r *EngineRunner) resolveStepSecrets(buildJSON string, steps []BuildStep, buildSA string) (map[string]string, error) {
	needed := map[string]struct{}{}
	for _, step := range steps {
		for _, name := range step.SecretEnv {
			if name != "" {
				needed[name] = struct{}{}
			}
		}
	}
	if len(needed) == 0 {
		return nil, nil
	}
	bindings := parseAvailableSecrets(buildJSON)
	byEnv := make(map[string]secretManagerBinding, len(bindings))
	for _, b := range bindings {
		byEnv[b.Env] = b
	}
	if r == nil || r.Store == nil {
		return nil, fmt.Errorf("secret manager store required")
	}
	out := make(map[string]string, len(needed))
	for name := range needed {
		b, ok := byEnv[name]
		if !ok {
			return nil, fmt.Errorf("secretEnv %q not in availableSecrets", name)
		}
		if b.KMSKeyName != "" {
			plain, derr := kmslab.DecryptSymmetricWithStore(r.Store, b.KMSKeyName, b.InlineValue, "")
			if derr != nil {
				return nil, fmt.Errorf("decrypt inline secret %s: %w", b.Env, derr)
			}
			out[name] = string(plain)
			continue
		}
		secretName, versionID, ok := store.ParseSecretVersionName(b.VersionName)
		if !ok {
			return nil, fmt.Errorf("invalid secret versionName %q", b.VersionName)
		}
		if err := r.requireBuildSASecretAccess(buildSA, secretName); err != nil {
			return nil, err
		}
		plain, _, err := r.Store.AccessSecretVersion(secretName, versionID)
		if err != nil {
			return nil, fmt.Errorf("access secret %s: %w", b.Env, err)
		}
		out[name] = string(plain)
	}
	return out, nil
}

func (r *EngineRunner) requireBuildSASecretAccess(buildSA, secretName string) error {
	if strings.TrimSpace(buildSA) == "" {
		return fmt.Errorf("build service account required for secretEnv")
	}
	if r.Authz == nil {
		// Fail closed when Authz is unset outside tests that inject secrets without IAM.
		return fmt.Errorf("secretmanager.versions.access denied for %s on %s", buildSA, secretName)
	}
	// Match Secret Manager handlers: secret resource OR project-level grant (EvaluateAny).
	resources := []string{secretName}
	if project := projectIDFromResourceName(secretName); project != "" {
		resources = append(resources, "projects/"+project)
	}
	ok, err := r.Authz.EvaluateAny(buildSA, false, "secretmanager.versions.access", resources...)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("secretmanager.versions.access denied for %s on %s", buildSA, secretName)
	}
	return nil
}

// projectIDFromResourceName extracts projects/{id}/... project id.
func projectIDFromResourceName(name string) string {
	parts := strings.Split(strings.TrimSpace(name), "/")
	if len(parts) >= 2 && parts[0] == "projects" && parts[1] != "" {
		return parts[1]
	}
	return ""
}

// withSecretEnv injects Secret Manager values listed in step.secretEnv only
// (real Cloud Build: availableSecrets alone does not populate step env).
func withSecretEnv(step BuildStep, secrets map[string]string) (BuildStep, error) {
	if len(step.SecretEnv) == 0 {
		return step, nil
	}
	if len(secrets) == 0 {
		return step, fmt.Errorf("secretEnv requires availableSecrets")
	}
	env := append([]string(nil), step.Env...)
	for _, name := range step.SecretEnv {
		val, ok := secrets[name]
		if !ok {
			return step, fmt.Errorf("secretEnv %q not in availableSecrets", name)
		}
		env = upsertEnv(env, name, val)
	}
	step.Env = env
	return step, nil
}

func (r *EngineRunner) failBuild(cur store.CbBuild, detail string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	body := store.MarkCbBuildStepsStatus(cur.BuildJSON, "FAILURE")
	return r.finalizeBuild(cur, "FAILURE", detail, body, now)
}

// finalizeBuild persists a terminal build state. When logsBucket is set, the
// buffered build log is also written to the emulator Cloud Storage store at
// log-<build-id>.txt. A missing or unwritable bucket fails the build closed
// instead of silently dropping the requested log copy.
func (r *EngineRunner) finalizeBuild(cur store.CbBuild, status, detail, buildJSON, finishTime string) error {
	finalStatus := status
	finalDetail := detail
	bucket, bucketErr := logsBucketFromBuildJSON(cur.BuildJSON)
	if bucketErr != nil {
		if finalStatus == "SUCCESS" {
			finalStatus = "FAILURE"
		}
		finalDetail = appendStatusDetail(finalDetail, "FAILED_PRECONDITION: logsBucket: "+bucketErr.Error())
	} else if bucket != "" {
		logsText, _, logsErr := r.Store.GetCbBuildLogs(cur.Name)
		if logsErr != nil {
			if finalStatus == "SUCCESS" {
				finalStatus = "FAILURE"
			}
			finalDetail = appendStatusDetail(finalDetail, "FAILED_PRECONDITION: logsBucket: read buffered logs: "+logsErr.Error())
		} else {
			objectName := store.CbLogObjectName(cur.BuildID)
			if _, putErr := r.Store.PutObjectBytes(bucket, objectName, "text/plain; charset=utf-8", []byte(logsText)); putErr != nil {
				if finalStatus == "SUCCESS" {
					finalStatus = "FAILURE"
				}
				finalDetail = appendStatusDetail(finalDetail, fmt.Sprintf("FAILED_PRECONDITION: logsBucket %q: %v", bucket, putErr))
			}
		}
	}
	_, _, err := r.Store.PutCbBuildProgress(cur.Name, finalStatus, finalDetail, buildJSON, finishTime)
	return err
}

func appendStatusDetail(existing, extra string) string {
	existing = strings.TrimSpace(existing)
	extra = strings.TrimSpace(extra)
	if existing == "" {
		return extra
	}
	if extra == "" {
		return existing
	}
	return existing + "; " + extra
}

func (r *EngineRunner) engineReady() bool {
	host, _ := r.engineDial()
	if host == "" {
		return false
	}
	lower := strings.ToLower(host)
	return !strings.Contains(lower, "docker.sock")
}

func (r *EngineRunner) engineDial() (host, cert string) {
	host = strings.TrimSpace(r.DockerHost)
	cert = strings.TrimSpace(r.TLSCertDir)
	if host != "" {
		return host, cert
	}
	if d, ok := r.Invoker.(compute.DockerInvoker); ok {
		return strings.TrimSpace(d.Host), strings.TrimSpace(d.TLSCertDir)
	}
	return "", ""
}

func (r *EngineRunner) enforcePrivatePoolEgress(b store.CbBuild) error {
	var cfg map[string]any
	_ = json.Unmarshal([]byte(b.BuildJSON), &cfg)
	poolName := workerPoolNameFromBuild(cfg)
	if poolName == "" {
		if cloudBuildRequireWorkerPool() {
			return fmt.Errorf("NO_PUBLIC_EGRESS denied build without a worker pool")
		}
		return nil
	}
	pool, ok, err := r.Store.GetCbWorkerPool(poolName)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("worker pool not found")
	}
	if !poolNoPublicEgress(pool) {
		return nil
	}
	for _, ep := range httpEndpointsFromBuildJSON(b.BuildJSON) {
		if isBuildMetadataEndpoint(ep) || isBuildInternalServiceEndpoint(ep) || isGoogleOAuthScopeURL(ep) {
			continue
		}
		if err := httpegress.Validate(ep); err != nil {
			return fmt.Errorf("NO_PUBLIC_EGRESS denied %s", ep)
		}
	}
	return nil
}

// isGoogleOAuthScopeURL reports OAuth scope identifiers such as
// https://www.googleapis.com/auth/cloudkms. They are permission strings, not
// outbound HTTP destinations, and must not trip step script URL scanning.
func isGoogleOAuthScopeURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	const prefix = "https://www.googleapis.com/auth/"
	return strings.HasPrefix(strings.ToLower(trimmed), prefix) && len(trimmed) > len(prefix)
}

// isBuildInternalServiceEndpoint reports lab-local internal service URLs on
// the briefing/app listener (port 8080) that a private-pool build may reach.
func isBuildInternalServiceEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return strings.EqualFold(u.Hostname(), "host.docker.internal") && u.Port() == "8080"
}

// isBuildMetadataEndpoint reports metadata-server URLs that live on the worker
// (the per-build metadata shim), not on the public internet. Real Cloud Build
// private pools with NO_PUBLIC_EGRESS still expose the metadata server.
func isBuildMetadataEndpoint(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	if port := u.Port(); port != "" && port != "80" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(u.Hostname())) {
	case "metadata.google.internal", "metadata", "169.254.169.254":
		return true
	default:
		return false
	}
}

func poolNoPublicEgress(p *store.CbWorkerPool) bool {
	if p == nil {
		return true
	}
	var ann map[string]any
	_ = json.Unmarshal([]byte(p.AnnotationsJSON), &ann)
	if ann == nil {
		return true
	}
	v, ok := ann["NO_PUBLIC_EGRESS"]
	if !ok {
		return true
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return true
		}
		return !strings.EqualFold(s, "false") && s != "0"
	default:
		return true
	}
}

func isActiveBuildStatus(status string) bool {
	switch status {
	case "WORKING", "QUEUED", "PENDING":
		return true
	default:
		return false
	}
}

func (r *EngineRunner) startBuildMetadata(ctx context.Context, email, token string, opts compute.BuildMetadataOptions) (compute.BuildMetadataShim, func(), error) {
	host, cert := r.engineDial()
	cli, err := compute.Dial(host, cert)
	if err != nil {
		return compute.BuildMetadataShim{}, nil, err
	}
	shim, err := cli.StartBuildMetadata(ctx, email, token, int(labtoken.DefaultLifetime/time.Second), opts)
	if err != nil {
		_ = cli.Close()
		return compute.BuildMetadataShim{}, nil, err
	}
	cleanup := func() {
		_ = cli.RemoveBuildMetadata(context.Background(), shim)
		_ = cli.Close()
	}
	return shim, cleanup, nil
}

func (r *EngineRunner) buildStepIdentity(build store.CbBuild) (token string, extraHosts []string, err error) {
	extraHosts = compute.HostGatewayExtraHosts()
	if r == nil || r.Store == nil {
		return "", extraHosts, fmt.Errorf("build service account store required")
	}
	email := parseBuildServiceAccountEmail(build.BuildJSON, build.ProjectID)
	if email == "" {
		return "", extraHosts, fmt.Errorf("build service account email required")
	}
	project := strings.TrimSpace(build.ProjectID)
	if project == "" {
		return "", extraHosts, fmt.Errorf("build project required")
	}
	if err := r.Store.EnsureServiceAccount(project, email, "cloud build service account"); err != nil {
		return "", extraHosts, err
	}
	tok, _, err := labtoken.Mint(r.Store, email, labtoken.DefaultLifetime)
	if err != nil {
		return "", extraHosts, err
	}
	return tok, extraHosts, nil
}

func (r *EngineRunner) buildMetadataOptions(build store.CbBuild, email string) (compute.BuildMetadataOptions, error) {
	sa, ok, err := r.Store.GetServiceAccount(email)
	if err != nil {
		return compute.BuildMetadataOptions{}, err
	}
	if !ok {
		return compute.BuildMetadataOptions{}, fmt.Errorf("build service account row missing")
	}
	projectID := strings.TrimSpace(build.ProjectID)
	projectNumber := store.LabProjectNumber(projectID)
	identityAllowed := false
	if buildServiceAccountExplicit(build.BuildJSON) && r.Authz != nil {
		saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", projectID, email)
		identityAllowed, err = r.Authz.EvaluateAny(email, false,
			"iam.serviceAccounts.getOpenIdToken", saResource, "projects/"+projectID)
		if err != nil {
			return compute.BuildMetadataOptions{}, err
		}
	}
	return compute.BuildMetadataOptions{
		ProjectID:              projectID,
		ProjectNumber:          projectNumber,
		ServiceAccountUniqueID: strings.TrimSpace(sa.UniqueID),
		IdentityAllowed:        identityAllowed,
	}, nil
}

func buildServiceAccountExplicit(buildJSON string) bool {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err != nil || cfg == nil {
		return false
	}
	return strings.TrimSpace(stringField(cfg["serviceAccount"])) != ""
}

func parseBuildServiceAccountEmail(buildJSON, projectID string) string {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err == nil && cfg != nil {
		if email := serviceAccountEmail(stringField(cfg["serviceAccount"])); email != "" {
			return email
		}
	}
	return labtoken.DefaultComputeSAEmail(projectID)
}

func serviceAccountEmail(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	const marker = "/serviceAccounts/"
	if i := strings.LastIndex(raw, marker); i >= 0 {
		return strings.TrimSpace(raw[i+len(marker):])
	}
	return raw
}

func withBuildIdentityEnv(step BuildStep, token string, extraHosts []string) BuildStep {
	env := append([]string(nil), step.Env...)
	if token != "" {
		env = upsertEnv(env, "CLOUDSDK_AUTH_ACCESS_TOKEN", token)
	}
	if len(extraHosts) > 0 {
		base := "http://host.docker.internal:" + httpegress.LabListenPort + "/"
		env = upsertEnv(env, "CLOUDSDK_API_ENDPOINT_OVERRIDES_IAMCREDENTIALS", base)
		env = upsertEnv(env, "CLOUDSDK_API_ENDPOINT_OVERRIDES_IAM", base)
		env = upsertEnv(env, "CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE", base)
		env = upsertEnv(env, "STORAGE_EMULATOR_HOST", "host.docker.internal:"+httpegress.LabListenPort)
	}
	step.Env = env
	return step
}

func upsertEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, e := range env {
		if strings.HasPrefix(e, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func parseBuildSteps(buildJSON string) []BuildStep {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err != nil || cfg == nil {
		return nil
	}
	list, _ := cfg["steps"].([]any)
	out := make([]BuildStep, 0, len(list))
	for _, step := range list {
		sm, ok := step.(map[string]any)
		if !ok {
			continue
		}
		bs := BuildStep{
			Image:      stringField(sm["name"]),
			Entrypoint: stringField(sm["entrypoint"]),
			Script:     stringField(sm["script"]),
			Args:       stringList(sm["args"]),
			Env:        stringList(sm["env"]),
			SecretEnv:  stringList(sm["secretEnv"]),
		}
		out = append(out, bs)
	}
	return out
}

func httpEndpointsFromBuildJSON(buildJSON string) []string {
	var seen []string
	add := func(vals []string) {
		for _, ep := range vals {
			if ep != "" {
				seen = append(seen, ep)
			}
		}
	}
	for _, step := range parseBuildSteps(buildJSON) {
		for _, a := range step.Args {
			add(httpEndpointsFromString(a))
		}
		for _, e := range step.Env {
			add(httpEndpointsFromString(e))
		}
		add(httpEndpointsFromString(step.Script))
	}
	return seen
}

func httpEndpointsFromString(s string) []string {
	matches := httpURLRe.FindAllString(s, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.TrimRight(m, ".,);]}'\"")
		if m != "" {
			out = append(out, m)
		}
	}
	return out
}

func markStepStatusAt(buildJSON string, index int, status string) string {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(buildJSON), &cfg); err != nil || cfg == nil {
		return buildJSON
	}
	list, _ := cfg["steps"].([]any)
	if index < 0 || index >= len(list) {
		return buildJSON
	}
	sm, ok := list[index].(map[string]any)
	if !ok {
		return buildJSON
	}
	sm["status"] = status
	list[index] = sm
	cfg["steps"] = list
	raw, err := json.Marshal(cfg)
	if err != nil {
		return buildJSON
	}
	return string(raw)
}

func stringField(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func stringList(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
