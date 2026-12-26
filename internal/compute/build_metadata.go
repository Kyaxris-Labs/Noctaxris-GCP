package compute

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/google/uuid"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// BuildMetadataImage is the pinned lab base used for the per-build metadata
// credential shim. Real Cloud Build steps discover step credentials on the
// local cloudbuild Docker network; the emulator mirrors that with an isolated
// per-build bridge and a tiny metadata HTTP server.
const BuildMetadataImage = "python:3.13-slim-bookworm"

// BuildMetadataPort is the metadata HTTP port inside the build network.
const BuildMetadataPort = 80

// BuildMetadataShim identifies a running per-build metadata credential shim.
type BuildMetadataShim struct {
	ContainerID string
	NetworkName string
}

// BuildMetadataOptions supplies worker/project facts for the per-build metadata
// shim (project-id endpoints and full-format identity claims).
type BuildMetadataOptions struct {
	ProjectID              string
	ProjectNumber          string
	ServiceAccountUniqueID string
	// IdentityAllowed reflects Cloud Build's documented requirement that a
	// user-specified build service account hold iam.serviceAccounts.getOpenIdToken.
	IdentityAllowed bool
}

// BuildMetadataAliases are the metadata DNS names available to build steps.
// Real Cloud Build documents both metadata.google.internal and metadata.
var BuildMetadataAliases = []string{"metadata.google.internal", "metadata"}

const buildMetadataServerScript = `import base64, hashlib, json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

EMAIL = os.environ["NOCTAXRIS_GCP_METADATA_EMAIL"]
TOKEN = os.environ["NOCTAXRIS_GCP_METADATA_TOKEN"]
EXPIRES_IN = int(os.environ.get("NOCTAXRIS_GCP_METADATA_EXPIRES_IN", "3600"))
PROJECT_ID = os.environ.get("NOCTAXRIS_GCP_METADATA_PROJECT_ID", "noctaxris-gcp-local")
PROJECT_NUMBER = os.environ.get("NOCTAXRIS_GCP_METADATA_PROJECT_NUMBER", "100000000001")
UNIQUE_ID = os.environ.get("NOCTAXRIS_GCP_METADATA_UNIQUE_ID", EMAIL)
SIGN_N = int(os.environ.get("NOCTAXRIS_GCP_METADATA_SIGN_N", "0"), 16)
SIGN_D = int(os.environ.get("NOCTAXRIS_GCP_METADATA_SIGN_D", "0"), 16)
SIGN_KID = os.environ.get("NOCTAXRIS_GCP_METADATA_KID", "noctaxris-gcp-oidc-lab")
IDENTITY_ALLOWED = os.environ.get("NOCTAXRIS_GCP_METADATA_IDENTITY_ALLOWED", "0") == "1"
SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_rs256(claims):
    header = {"alg": "RS256", "typ": "JWT", "kid": SIGN_KID}
    h = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = (h + "." + p).encode("ascii")
    digest = hashlib.sha256(signing_input).digest()
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    key_size = (SIGN_N.bit_length() + 7) // 8
    padding = b"\xff" * (key_size - len(prefix) - len(digest) - 3)
    if len(padding) < 8:
        raise ValueError("invalid RSA key")
    em = b"\x00\x01" + padding + b"\x00" + prefix + digest
    sig = pow(int.from_bytes(em, "big"), SIGN_D, SIGN_N).to_bytes(key_size, "big")
    return h + "." + p + "." + b64url(sig)


def identity_token(query):
    if not IDENTITY_ALLOWED:
        return 403, "Forbidden\n", "text/plain; charset=utf-8"
    audience = (query.get("audience") or [""])[0].strip()
    if not audience:
        return 400, "audience parameter is required\n", "text/plain; charset=utf-8"
    fmt = ((query.get("format") or ["standard"])[0].strip().lower() or "standard")
    if fmt not in ("standard", "full"):
        return 400, "invalid format parameter\n", "text/plain; charset=utf-8"
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "iat": now,
        "exp": now + 3600,
        "aud": audience,
        "sub": UNIQUE_ID,
        "azp": UNIQUE_ID,
        "email": EMAIL,
        "email_verified": True,
    }
    if fmt == "full":
        project_number = int(PROJECT_NUMBER)
        compute = {
            "project_id": PROJECT_ID,
            "project_number": project_number,
            "zone": "us-central1-a",
            "instance_id": str(project_number * 1000 + 1),
            "instance_name": "gcp-lab-worker",
            "instance_creation_timestamp": 1700000000,
            "instance_confidentiality": 0,
        }
        licenses = (query.get("licenses") or ["FALSE"])[0].strip().lower()
        if licenses in ("true", "1"):
            compute["license_id"] = ["1000204"]
        claims["google"] = {"compute_engine": compute}
    return 200, sign_rs256(claims), "application/text; charset=utf-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _reply(self, code, body, content_type="text/plain; charset=utf-8", head=False):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Metadata-Flavor", "Google")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_HEAD(self):
        self._handle(True)

    def do_GET(self):
        self._handle(False)

    def _handle(self, head):
        if self.headers.get("Metadata-Flavor") != "Google":
            self._reply(403, "Missing required header: Metadata-Flavor: Google\n", head=head)
            return
        if self.headers.get("X-Forwarded-For"):
            self._reply(403, "Invalid request. Requests with X-Forwarded-For header are not allowed\n", head=head)
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)
        prefix = "/computeMetadata/v1"
        if path in ("", "/"):
            self._reply(200, "computeMetadata/\n", head=head)
            return
        if path == prefix:
            self._reply(200, "instance/\nproject/\n", head=head)
            return
        if not path.startswith(prefix + "/"):
            self._reply(404, "Not Found\n", head=head)
            return
        rel = path[len(prefix) + 1:]
        if rel == "project/project-id":
            self._reply(200, PROJECT_ID, head=head)
        elif rel == "project/numeric-project-id":
            self._reply(200, PROJECT_NUMBER, head=head)
        elif rel == "instance/service-accounts":
            self._reply(200, "default/\n" + EMAIL + "/\n", head=head)
        elif rel in ("instance/service-accounts/default", "instance/service-accounts/" + EMAIL):
            doc = {"aliases": ["default"], "email": EMAIL, "scopes": SCOPES}
            self._reply(200, json.dumps(doc) + "\n", "application/json; charset=utf-8", head)
        elif rel in ("instance/service-accounts/default/email", "instance/service-accounts/" + EMAIL + "/email"):
            self._reply(200, EMAIL, head=head)
        elif rel in ("instance/service-accounts/default/scopes", "instance/service-accounts/" + EMAIL + "/scopes"):
            self._reply(200, "\n".join(SCOPES) + "\n", head=head)
        elif rel in ("instance/service-accounts/default/token", "instance/service-accounts/" + EMAIL + "/token"):
            doc = {"access_token": TOKEN, "expires_in": EXPIRES_IN, "token_type": "Bearer"}
            self._reply(200, json.dumps(doc) + "\n", "application/json; charset=utf-8", head)
        elif rel in ("instance/service-accounts/default/identity", "instance/service-accounts/" + EMAIL + "/identity"):
            code, body, ctype = identity_token(query)
            self._reply(code, body, ctype, head=head)
        else:
            self._reply(404, "Not Found\n", head=head)


server = ThreadingHTTPServer(("0.0.0.0", 80), Handler)
print("metadata-ready", flush=True)
server.serve_forever()
`

func buildMetadataProjectID(opt BuildMetadataOptions, email string) string {
	if p := strings.TrimSpace(opt.ProjectID); p != "" {
		return p
	}
	if at := strings.LastIndexByte(email, '@'); at >= 0 {
		domain := strings.TrimSpace(email[at+1:])
		if project := strings.TrimSuffix(domain, ".iam.gserviceaccount.com"); project != domain && project != "" {
			return project
		}
	}
	return "noctaxris-gcp-local"
}

func buildMetadataContainerConfig(email, token string, expiresIn int, opts ...BuildMetadataOptions) *container.Config {
	var opt BuildMetadataOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	projectID := buildMetadataProjectID(opt, email)
	projectNumber := strings.TrimSpace(opt.ProjectNumber)
	if projectNumber == "" {
		projectNumber = "100000000001"
	}
	uniqueID := strings.TrimSpace(opt.ServiceAccountUniqueID)
	if uniqueID == "" {
		uniqueID = projectNumber
	}
	signN, signD := "", ""
	if key, err := jwtutil.LabOIDCPrivateKey(); err == nil && key != nil {
		signN = key.N.Text(16)
		signD = key.D.Text(16)
	}
	identityAllowed := "0"
	if opt.IdentityAllowed {
		identityAllowed = "1"
	}
	port := network.MustParsePort(fmt.Sprintf("%d/tcp", BuildMetadataPort))
	return &container.Config{
		Image:      BuildMetadataImage,
		Entrypoint: []string{"python3"},
		Cmd:        []string{"-u", "-c", buildMetadataServerScript},
		Env: []string{
			"NOCTAXRIS_GCP_METADATA_EMAIL=" + email,
			"NOCTAXRIS_GCP_METADATA_TOKEN=" + token,
			fmt.Sprintf("NOCTAXRIS_GCP_METADATA_EXPIRES_IN=%d", expiresIn),
			"NOCTAXRIS_GCP_METADATA_PROJECT_ID=" + projectID,
			"NOCTAXRIS_GCP_METADATA_PROJECT_NUMBER=" + projectNumber,
			"NOCTAXRIS_GCP_METADATA_UNIQUE_ID=" + uniqueID,
			"NOCTAXRIS_GCP_METADATA_KID=" + jwtutil.LabOIDCKidForEnv(),
			"NOCTAXRIS_GCP_METADATA_SIGN_N=" + signN,
			"NOCTAXRIS_GCP_METADATA_SIGN_D=" + signD,
			"NOCTAXRIS_GCP_METADATA_IDENTITY_ALLOWED=" + identityAllowed,
		},
		Tty:          false,
		ExposedPorts: network.PortSet{port: struct{}{}},
		Labels:       map[string]string{"noctaxris-gcp.kind": "cloudbuild-metadata"},
	}
}

func buildMetadataHostConfig(networkName string) *container.HostConfig {
	return &container.HostConfig{
		AutoRemove:  false,
		NetworkMode: container.NetworkMode(networkName),
		Sysctls:     LabNetSysctls(),
	}
}

func buildMetadataNetworkingConfig(networkName string) *network.NetworkingConfig {
	aliases := append([]string(nil), BuildMetadataAliases...)
	return &network.NetworkingConfig{
		EndpointsConfig: map[string]*network.EndpointSettings{
			networkName: {Aliases: aliases},
		},
	}
}

// StartBuildMetadata creates a private per-build bridge network and starts a
// metadata shim on it. Only containers attached to that network can reach the
// shim, and the shim serves only the supplied build service-account token.
func (c *Client) StartBuildMetadata(ctx context.Context, email, token string, expiresIn int, opts ...BuildMetadataOptions) (BuildMetadataShim, error) {
	var shim BuildMetadataShim
	if !c.Enabled() {
		return shim, fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	email = strings.TrimSpace(email)
	token = strings.TrimSpace(token)
	if email == "" || token == "" {
		return shim, fmt.Errorf("compute: build metadata requires service account email and token")
	}
	if _, err := jwtutil.LabOIDCPrivateKey(); err != nil {
		return shim, fmt.Errorf("compute: build metadata signer key: %w", err)
	}
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	if err := AllowImagePull(BuildMetadataImage); err != nil {
		return shim, err
	}
	if err := c.Ping(ctx); err != nil {
		return shim, err
	}
	if err := c.ensureImage(ctx, BuildMetadataImage); err != nil {
		return shim, err
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	networkName := "noctaxris-gcp-cb-" + suffix
	containerName := "noctaxris-gcp-cb-meta-" + suffix
	if _, err := c.cli.NetworkCreate(ctx, networkName, client.NetworkCreateOptions{
		Driver: "bridge",
		Labels: map[string]string{"noctaxris-gcp": "cloudbuild"},
	}); err != nil {
		return shim, fmt.Errorf("compute: build metadata network create: %w", err)
	}
	shim.NetworkName = networkName

	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:           buildMetadataContainerConfig(email, token, expiresIn, opts...),
		HostConfig:       buildMetadataHostConfig(networkName),
		NetworkingConfig: buildMetadataNetworkingConfig(networkName),
		Name:             containerName,
	})
	if err != nil {
		_ = c.RemoveBuildMetadata(context.Background(), shim)
		return BuildMetadataShim{}, fmt.Errorf("compute: build metadata create: %w", err)
	}
	shim.ContainerID = create.ID
	if _, err := c.cli.ContainerStart(ctx, shim.ContainerID, client.ContainerStartOptions{}); err != nil {
		_ = c.RemoveBuildMetadata(context.Background(), shim)
		return BuildMetadataShim{}, fmt.Errorf("compute: build metadata start: %w", err)
	}
	if err := c.waitBuildMetadataReady(ctx, shim.ContainerID); err != nil {
		_ = c.RemoveBuildMetadata(context.Background(), shim)
		return BuildMetadataShim{}, err
	}
	return shim, nil
}

func (c *Client) waitBuildMetadataReady(ctx context.Context, containerID string) error {
	deadline := time.Now().Add(10 * time.Second)
	var lastLogs string
	for {
		inspect, err := c.cli.ContainerInspect(ctx, containerID, client.ContainerInspectOptions{})
		if err == nil && inspect.Container.State != nil && !inspect.Container.State.Running {
			lastLogs = c.buildContainerLogs(containerID)
			return fmt.Errorf("compute: build metadata exited early: %s", strings.TrimSpace(lastLogs))
		}
		logs := c.buildContainerLogs(containerID)
		if strings.Contains(logs, "metadata-ready") {
			return nil
		}
		if logs != "" {
			lastLogs = logs
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("compute: build metadata did not become ready: %s", strings.TrimSpace(lastLogs))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (c *Client) buildContainerLogs(containerID string) string {
	logs, err := c.cli.ContainerLogs(context.Background(), containerID, client.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
	})
	if err != nil {
		return ""
	}
	defer logs.Close()
	raw, _ := io.ReadAll(io.LimitReader(logs, 8192))
	return stripDockerLogHeader(raw)
}

// RemoveBuildMetadata force-removes the per-build shim container and network.
func (c *Client) RemoveBuildMetadata(ctx context.Context, shim BuildMetadataShim) error {
	if !c.Enabled() {
		return nil
	}
	var firstErr error
	if strings.TrimSpace(shim.ContainerID) != "" {
		if _, err := c.cli.ContainerRemove(ctx, shim.ContainerID, client.ContainerRemoveOptions{Force: true}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if strings.TrimSpace(shim.NetworkName) != "" {
		if _, err := c.cli.NetworkRemove(ctx, shim.NetworkName, client.NetworkRemoveOptions{}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
