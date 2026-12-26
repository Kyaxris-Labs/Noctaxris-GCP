// Nested DinD client for opt-in lab container runs (see package docs on invoker.go).
package compute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// Client talks to a nested Docker engine (never the host docker.sock by default).
// When DockerHost is empty, Dial returns a disabled Client that no-ops.
type Client struct {
	cli      *client.Client
	disabled bool
}

// Dial connects to dockerHost (e.g. tcp://noctaxris-gcp-engine:2376).
// Empty dockerHost returns a disabled Client with nil error (compute off).
// Non-empty host requires allowlisted tcp:// URL and TLS client PEMs.
func Dial(dockerHost, tlsCertPath string) (*Client, error) {
	if strings.TrimSpace(dockerHost) == "" {
		return &Client{disabled: true}, nil
	}
	if err := ValidateDockerHost(dockerHost, tlsCertPath); err != nil {
		return nil, err
	}
	p := strings.TrimSpace(tlsCertPath)
	opts := []client.Opt{
		client.WithHost(dockerHost),
		client.WithAPIVersionNegotiation(),
		client.WithTLSClientConfig(
			filepath.Join(p, "ca.pem"),
			filepath.Join(p, "cert.pem"),
			filepath.Join(p, "key.pem"),
		),
	}
	cli, err := client.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("compute: docker client: %w", err)
	}
	return &Client{cli: cli}, nil
}

// Enabled reports whether a nested engine endpoint is configured.
func (c *Client) Enabled() bool {
	return c != nil && !c.disabled && c.cli != nil
}

// Close releases the underlying Docker HTTP client.
func (c *Client) Close() error {
	if c == nil || c.cli == nil {
		return nil
	}
	return c.cli.Close()
}

// Ping checks that the nested engine is reachable.
func (c *Client) Ping(ctx context.Context) error {
	if !c.Enabled() {
		return fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	if _, err := c.cli.Ping(ctx, client.PingOptions{}); err != nil {
		return fmt.Errorf("compute: ping engine: %w", err)
	}
	return nil
}

// OneShotResult is the outcome of a nested lab container run.
type OneShotResult struct {
	Image    string
	ExitCode int64
	Stdout   string
}

// RunLabOneShot pulls (if needed) and runs a short-lived allowlisted image.
// Default command echoes a lab token so invoke responses prove nested exec.
func (c *Client) RunLabOneShot(ctx context.Context, imageRef string) (OneShotResult, error) {
	if !c.Enabled() {
		return OneShotResult{}, fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	ref := strings.TrimSpace(imageRef)
	if ref == "" {
		ref = DefaultLabImage
	}
	if err := AllowImagePull(ref); err != nil {
		return OneShotResult{}, err
	}
	if err := c.Ping(ctx); err != nil {
		return OneShotResult{}, err
	}
	if err := c.pullImage(ctx, ref); err != nil {
		return OneShotResult{}, err
	}

	name := "noctaxris-gcp-run-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: ref,
			Cmd:   []string{"echo", "noctaxris-gcp-nested-ok"},
			Tty:   false,
		},
		HostConfig: &container.HostConfig{
			AutoRemove:  false,
			NetworkMode: "none",
		},
		Name: name,
	})
	if err != nil {
		return OneShotResult{}, fmt.Errorf("compute: container create: %w", err)
	}
	id := create.ID
	defer func() {
		_, _ = c.cli.ContainerRemove(context.Background(), id, client.ContainerRemoveOptions{Force: true})
	}()

	if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return OneShotResult{}, fmt.Errorf("compute: container start: %w", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	wait := c.cli.ContainerWait(waitCtx, id, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	var exitCode int64
	select {
	case err := <-wait.Error:
		if err != nil {
			return OneShotResult{}, fmt.Errorf("compute: container wait: %w", err)
		}
	case st := <-wait.Result:
		if st.Error != nil {
			return OneShotResult{}, fmt.Errorf("compute: container wait: %s", st.Error.Message)
		}
		exitCode = st.StatusCode
	}

	logs, err := c.cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return OneShotResult{}, fmt.Errorf("compute: container logs: %w", err)
	}
	defer logs.Close()
	raw, _ := io.ReadAll(io.LimitReader(logs, 1<<20))
	return OneShotResult{
		Image:    ref,
		ExitCode: exitCode,
		Stdout:   strings.TrimSpace(stripDockerLogHeader(raw)),
	}, nil
}

// BuildStepRun is one Cloud Build step for nested engine execution.
type BuildStepRun struct {
	Image        string
	Entrypoint   string
	Cmd          []string
	Env          []string
	Script       string
	ExtraHosts   []string
	NetworkName  string
	WorkspaceDir string
}

// RunBuildStep pulls (if needed) and runs one allowlisted build step.
// Host docker.sock is never mounted. Network stays the engine default (not
// "none") so steps can dial the API, or joins a per-build network when
// NetworkName is set (Cloud Build metadata shim + step isolation). ExtraHosts
// is applied when non-empty (host.docker.internal:host-gateway). Cloud Build
// still gates destinations with httpegress.
func (c *Client) RunBuildStep(ctx context.Context, step BuildStepRun) (OneShotResult, error) {
	if !c.Enabled() {
		return OneShotResult{}, fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	ref := strings.TrimSpace(step.Image)
	if ref == "" && strings.TrimSpace(step.Script) != "" {
		ref = DefaultLabImage
	}
	if ref == "" {
		return OneShotResult{}, fmt.Errorf("compute: build step image is empty")
	}
	if err := AllowImagePull(ref); err != nil {
		return OneShotResult{}, err
	}
	if err := c.Ping(ctx); err != nil {
		return OneShotResult{}, err
	}
	if err := c.ensureImage(ctx, ref); err != nil {
		return OneShotResult{}, err
	}

	cmd := step.Cmd
	var entrypoint []string
	if strings.TrimSpace(step.Script) != "" {
		cmd = []string{"sh", "-c", step.Script}
	} else if ep := strings.TrimSpace(step.Entrypoint); ep != "" {
		entrypoint = []string{ep}
	}

	// Materialize the emulator-side workspace into a tar that is copied into
	// the step container's /workspace before the step starts. After the step
	// exits the container workspace is synced back so later steps see changes.
	var workspaceTar []byte
	if strings.TrimSpace(step.WorkspaceDir) != "" {
		archived, wsErr := archiveWorkspaceDir(step.WorkspaceDir)
		if wsErr != nil {
			return OneShotResult{}, fmt.Errorf("compute: build step workspace: %w", wsErr)
		}
		workspaceTar = archived
	}

	name := "noctaxris-gcp-cb-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	hostCfg := &container.HostConfig{
		AutoRemove: false,
		Sysctls:    LabNetSysctls(),
	}
	if strings.TrimSpace(step.NetworkName) != "" {
		hostCfg.NetworkMode = container.NetworkMode(strings.TrimSpace(step.NetworkName))
	}
	if len(step.ExtraHosts) > 0 {
		hostCfg.ExtraHosts = step.ExtraHosts
	}
	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:      ref,
			Entrypoint: entrypoint,
			Cmd:        cmd,
			Env:        step.Env,
			WorkingDir: "/workspace",
			Tty:        false,
		},
		HostConfig: hostCfg,
		Name:       name,
	})
	if err != nil {
		return OneShotResult{}, fmt.Errorf("compute: build step create: %w", err)
	}
	id := create.ID
	defer func() {
		_, _ = c.cli.ContainerRemove(context.Background(), id, client.ContainerRemoveOptions{Force: true})
	}()
	if len(workspaceTar) > 0 {
		if _, err := c.cli.CopyToContainer(ctx, id, client.CopyToContainerOptions{
			DestinationPath: "/",
			Content:         bytes.NewReader(workspaceTar),
		}); err != nil {
			return OneShotResult{}, fmt.Errorf("compute: build step workspace copy: %w", err)
		}
	}

	if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		return OneShotResult{}, fmt.Errorf("compute: build step start: %w", err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	wait := c.cli.ContainerWait(waitCtx, id, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	var exitCode int64
	select {
	case err := <-wait.Error:
		if err != nil {
			return OneShotResult{}, fmt.Errorf("compute: build step wait: %w", err)
		}
	case st := <-wait.Result:
		if st.Error != nil {
			return OneShotResult{}, fmt.Errorf("compute: build step wait: %s", st.Error.Message)
		}
		exitCode = st.StatusCode
	}

	logs, err := c.cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return OneShotResult{}, fmt.Errorf("compute: build step logs: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(logs, 1<<20))
	_ = logs.Close()
	result := OneShotResult{
		Image:    ref,
		ExitCode: exitCode,
		Stdout:   strings.TrimSpace(stripDockerLogHeader(raw)),
	}
	if strings.TrimSpace(step.WorkspaceDir) != "" {
		from, err := c.cli.CopyFromContainer(ctx, id, client.CopyFromContainerOptions{SourcePath: "/workspace"})
		if err != nil {
			return result, fmt.Errorf("compute: build step workspace read: %w", err)
		}
		syncErr := replaceWorkspaceFromTar(step.WorkspaceDir, from.Content)
		_ = from.Content.Close()
		if syncErr != nil {
			return result, fmt.Errorf("compute: build step workspace sync: %w", syncErr)
		}
	}
	return result, nil
}

// LabDaemonResult is a long-lived nested container started for lab databases/brokers.
type LabDaemonResult struct {
	ContainerID string
	Host        string
	Port        int
}

// LabDaemonNetwork is the shared DinD bridge for nested SQL, Kafka, Redis, and
// related lab daemons. Created on demand inside the engine; no host port publish.
const LabDaemonNetwork = "noctaxris-gcp-lab"

// StartLabDaemon pulls (if needed) and starts a long-lived allowlisted image on the lab bridge network.
// The returned Host is the Docker container name (resolvable from other containers on the same network).
func (c *Client) StartLabDaemon(ctx context.Context, imageRef, containerName string, env []string, port int) (LabDaemonResult, error) {
	if !c.Enabled() {
		return LabDaemonResult{}, fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	ref := strings.TrimSpace(imageRef)
	if ref == "" {
		return LabDaemonResult{}, fmt.Errorf("compute: image reference is empty")
	}
	if err := AllowImagePull(ref); err != nil {
		return LabDaemonResult{}, err
	}
	name := strings.TrimSpace(containerName)
	if name == "" {
		return LabDaemonResult{}, fmt.Errorf("compute: container name is empty")
	}
	if err := c.Ping(ctx); err != nil {
		return LabDaemonResult{}, err
	}
	if err := c.ensureLabNetwork(ctx); err != nil {
		return LabDaemonResult{}, err
	}
	if err := c.pullImage(ctx, ref); err != nil {
		return LabDaemonResult{}, err
	}

	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: ref,
			Env:   env,
			ExposedPorts: network.PortSet{
				network.MustParsePort(fmt.Sprintf("%d/tcp", port)): struct{}{},
			},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(LabDaemonNetwork),
			Sysctls:     LabNetSysctls(),
			RestartPolicy: container.RestartPolicy{
				Name: container.RestartPolicyUnlessStopped,
			},
		},
		Name: name,
	})
	if err != nil {
		return LabDaemonResult{}, fmt.Errorf("compute: daemon create: %w", err)
	}
	id := create.ID
	if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		_, _ = c.cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true})
		return LabDaemonResult{}, fmt.Errorf("compute: daemon start: %w", err)
	}
	return LabDaemonResult{
		ContainerID: id,
		Host:        name,
		Port:        port,
	}, nil
}

// RemoveLabDaemon force-removes a nested container by ID (no-op when id empty).
func (c *Client) RemoveLabDaemon(ctx context.Context, containerID string) error {
	if !c.Enabled() || strings.TrimSpace(containerID) == "" {
		return nil
	}
	_, err := c.cli.ContainerRemove(ctx, containerID, client.ContainerRemoveOptions{Force: true})
	return err
}

// ExecLabDaemon runs a command inside a nested lab daemon container (SQL users/databases, etc.).
func (c *Client) ExecLabDaemon(ctx context.Context, containerID string, cmd []string) error {
	if !c.Enabled() {
		return fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	ref := strings.TrimSpace(containerID)
	if ref == "" || len(cmd) == 0 {
		return fmt.Errorf("compute: lab daemon exec requires container and command")
	}
	execID, err := c.cli.ExecCreate(ctx, ref, client.ExecCreateOptions{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          cmd,
	})
	if err != nil {
		return fmt.Errorf("compute: lab daemon exec create: %w", err)
	}
	hijacked, err := c.cli.ExecAttach(ctx, execID.ID, client.ExecAttachOptions{})
	if err != nil {
		return fmt.Errorf("compute: lab daemon exec attach: %w", err)
	}
	defer hijacked.Close()
	_, _ = io.Copy(io.Discard, hijacked.Reader)
	inspect, err := c.cli.ExecInspect(ctx, execID.ID, client.ExecInspectOptions{})
	if err != nil {
		return fmt.Errorf("compute: lab daemon exec inspect: %w", err)
	}
	if inspect.ExitCode != 0 {
		return fmt.Errorf("compute: lab daemon exec exit %d", inspect.ExitCode)
	}
	return nil
}

// RedpandaOwner labels bind a nested broker to one Managed Kafka cluster resource.
type RedpandaOwner struct {
	Project   string
	Location  string
	ClusterID string
}

// EnsureRedpanda starts or reuses a long-lived Redpanda broker on the nested lab network.
// Reuse requires matching noctaxris-gcp.project/location/cluster-id labels when owner is set.
func (c *Client) EnsureRedpanda(ctx context.Context, containerName string, owner RedpandaOwner) (bootstrap, containerID string, err error) {
	if !c.Enabled() {
		return "", "", fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	name := strings.TrimSpace(containerName)
	if name == "" {
		return "", "", fmt.Errorf("compute: redpanda container name is empty")
	}
	ref := LabRedpandaImage
	if err := AllowImagePull(ref); err != nil {
		return "", "", err
	}
	if err := c.Ping(ctx); err != nil {
		return "", "", err
	}
	if err := c.ensureLabNetwork(ctx); err != nil {
		return "", "", err
	}

	labels := redpandaOwnerLabels(owner)
	inspect, err := c.cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err == nil {
		var existingLabels map[string]string
		if inspect.Container.Config != nil {
			existingLabels = inspect.Container.Config.Labels
		}
		if !redpandaLabelsMatch(existingLabels, owner) {
			return "", "", fmt.Errorf("compute: redpanda container %q owned by another cluster", name)
		}
		id := inspect.Container.ID
		if inspect.Container.State != nil && !inspect.Container.State.Running {
			if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
				return "", "", fmt.Errorf("compute: redpanda start existing: %w", err)
			}
		}
		return name + ":9092", id, nil
	}

	if err := c.pullImage(ctx, ref); err != nil {
		return "", "", err
	}
	create, err := c.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:  ref,
			Cmd:    RedpandaStartCmd(name),
			Tty:    false,
			Labels: labels,
			ExposedPorts: network.PortSet{
				network.MustParsePort("9092/tcp"): struct{}{},
			},
		},
		HostConfig: &container.HostConfig{
			NetworkMode: container.NetworkMode(LabDaemonNetwork),
			Sysctls:     LabNetSysctls(),
			RestartPolicy: container.RestartPolicy{
				Name: container.RestartPolicyUnlessStopped,
			},
		},
		Name: name,
	})
	if err != nil {
		return "", "", fmt.Errorf("compute: redpanda create: %w", err)
	}
	id := create.ID
	if _, err := c.cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		_, _ = c.cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true})
		return "", "", fmt.Errorf("compute: redpanda start: %w", err)
	}
	return name + ":9092", id, nil
}

// RemoveRedpanda stops and removes a nested broker by container name.
func (c *Client) RemoveRedpanda(ctx context.Context, containerName string) error {
	if !c.Enabled() {
		return nil
	}
	name := strings.TrimSpace(containerName)
	if name == "" {
		return nil
	}
	timeout := 10
	_, _ = c.cli.ContainerStop(ctx, name, client.ContainerStopOptions{Timeout: &timeout})
	_, err := c.cli.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true})
	return err
}

// CreateRedpandaTopic best-effort creates a topic inside a nested Redpanda via rpk.
// Soft callers should ignore errors when the engine is off or the container is missing.
func (c *Client) CreateRedpandaTopic(ctx context.Context, containerRef, topic string, partitions, replicationFactor int) error {
	if !c.Enabled() {
		return fmt.Errorf("compute: engine disabled (NOCTAXRIS_GCP_DOCKER_HOST empty)")
	}
	ref := strings.TrimSpace(containerRef)
	topic = strings.TrimSpace(topic)
	if ref == "" || topic == "" {
		return fmt.Errorf("compute: redpanda topic create requires container and topic")
	}
	if partitions <= 0 {
		partitions = 1
	}
	if replicationFactor <= 0 {
		replicationFactor = 1
	}
	cmd := []string{
		"rpk", "topic", "create", topic,
		"-p", fmt.Sprintf("%d", partitions),
		"-r", fmt.Sprintf("%d", replicationFactor),
	}
	execID, err := c.cli.ExecCreate(ctx, ref, client.ExecCreateOptions{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          cmd,
	})
	if err != nil {
		return fmt.Errorf("compute: redpanda topic exec create: %w", err)
	}
	hijacked, err := c.cli.ExecAttach(ctx, execID.ID, client.ExecAttachOptions{})
	if err != nil {
		return fmt.Errorf("compute: redpanda topic exec attach: %w", err)
	}
	defer hijacked.Close()
	_, _ = io.Copy(io.Discard, hijacked.Reader)
	inspect, err := c.cli.ExecInspect(ctx, execID.ID, client.ExecInspectOptions{})
	if err != nil {
		return fmt.Errorf("compute: redpanda topic exec inspect: %w", err)
	}
	if inspect.ExitCode != 0 {
		return fmt.Errorf("compute: rpk topic create exit %d", inspect.ExitCode)
	}
	return nil
}

// RedpandaContainerNameForCluster returns a stable nested container name scoped
// to project, location, and cluster id (SHA-256 prefix; no cross-tenant collapse).
func RedpandaContainerNameForCluster(project, location, clusterID string) string {
	key := strings.TrimSpace(project) + "\x00" + strings.TrimSpace(location) + "\x00" + strings.TrimSpace(clusterID)
	if strings.TrimSpace(project) == "" || strings.TrimSpace(location) == "" || strings.TrimSpace(clusterID) == "" {
		key = "invalid\x00" + key
	}
	sum := sha256.Sum256([]byte(key))
	return "noctaxris-gcp-kafka-" + hex.EncodeToString(sum[:12])
}

func redpandaOwnerLabels(owner RedpandaOwner) map[string]string {
	return map[string]string{
		"noctaxris-gcp.kind":       "managedkafka",
		"noctaxris-gcp.project":    strings.TrimSpace(owner.Project),
		"noctaxris-gcp.location":   strings.TrimSpace(owner.Location),
		"noctaxris-gcp.cluster-id": strings.TrimSpace(owner.ClusterID),
	}
}

func redpandaLabelsMatch(labels map[string]string, owner RedpandaOwner) bool {
	if strings.TrimSpace(owner.Project) == "" && strings.TrimSpace(owner.Location) == "" && strings.TrimSpace(owner.ClusterID) == "" {
		return true
	}
	if labels == nil {
		return false
	}
	return labels["noctaxris-gcp.project"] == strings.TrimSpace(owner.Project) &&
		labels["noctaxris-gcp.location"] == strings.TrimSpace(owner.Location) &&
		labels["noctaxris-gcp.cluster-id"] == strings.TrimSpace(owner.ClusterID)
}

func (c *Client) ensureLabNetwork(ctx context.Context) error {
	_, err := c.cli.NetworkInspect(ctx, LabDaemonNetwork, client.NetworkInspectOptions{})
	if err == nil {
		return nil
	}
	_, err = c.cli.NetworkCreate(ctx, LabDaemonNetwork, client.NetworkCreateOptions{
		Driver: "bridge",
		Labels: map[string]string{"noctaxris-gcp": "lab"},
	})
	if err != nil {
		return fmt.Errorf("compute: create lab network: %w", err)
	}
	return nil
}

func (c *Client) pullImage(ctx context.Context, ref string) error {
	rc, err := c.cli.ImagePull(ctx, ref, client.ImagePullOptions{})
	if err != nil {
		return fmt.Errorf("compute: pull %s: %w", ref, err)
	}
	defer rc.Close()
	_, _ = io.Copy(io.Discard, rc)
	return nil
}

// Docker multiplexes stdout/stderr with an 8-byte header per frame; strip all
// frames when present. Plain (unframed) output is returned unchanged.
func stripDockerLogHeader(b []byte) string {
	if len(b) < 8 || !dockerLogHeaderAt(b, 0) {
		return string(b)
	}
	out := make([]byte, 0, len(b))
	for off := 0; off < len(b); {
		if off+8 > len(b) || !dockerLogHeaderAt(b, off) {
			return string(b)
		}
		size := int(binary.BigEndian.Uint32(b[off+4 : off+8]))
		start := off + 8
		end := start + size
		if size < 0 || end > len(b) {
			return string(b)
		}
		out = append(out, b[start:end]...)
		off = end
	}
	return string(out)
}

func dockerLogHeaderAt(b []byte, off int) bool {
	return off+8 <= len(b) && (b[off] == 1 || b[off] == 2) &&
		b[off+1] == 0 && b[off+2] == 0 && b[off+3] == 0
}
