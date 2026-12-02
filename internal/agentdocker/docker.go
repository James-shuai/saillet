// Package agentdocker provides real host metric collection and safe,
// label-fenced Docker Engine Unix-socket container execution for saillet-agent.
package agentdocker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// ContainerNamePrefix is the default prefix for Saillet-managed containers.
	ContainerNamePrefix = "saillet-test-app-"
	// AltManagedPrefix is an alternate accepted prefix for Saillet-managed containers.
	AltManagedPrefix = "saillet-managed-"

	// LabelManaged marks a container as owned by Saillet. Every mutating
	// operation refuses to touch containers lacking saillet.managed=true.
	LabelManaged        = "saillet.managed"
	LabelManagedValue   = "true"
	LabelManagedBy      = "managed-by"
	LabelManagedByValue = "saillet-test"
	LabelResourceID     = "saillet.resource_id"
	LabelGeneration     = "saillet.generation"

	// DefaultMemoryLimitBytes caps managed test containers at 128 MiB so they
	// never trigger OOM on low-memory hosts.
	DefaultMemoryLimitBytes int64 = 128 * 1024 * 1024

	maxDockerAPIResponseBytes = 4 << 20
	maxPullStreamBytes        = 8 << 20
)

// ErrUnmanagedContainer is returned when an existing container lacks the
// required saillet.managed=true label.
var ErrUnmanagedContainer = errors.New("refusing to modify unmanaged container without saillet.managed=true label")

// HostMetrics contains host-level CPU, memory, and disk utilization readings.
// Nil fields represent unknown/unavailable metrics.
type HostMetrics struct {
	CPUPercent       *float64
	MemoryUsedBytes  *int64
	MemoryTotalBytes *int64
	MemoryPercent    *float64
	DiskUsedBytes    *int64
	DiskTotalBytes   *int64
	DiskPercent      *float64
}

// ApplySpec describes a declarative managed container to apply via Docker Engine.
type ApplySpec struct {
	ResourceID       string
	ImageDigest      string
	CommandArgs      []string
	Generation       int64
	ContainerName    string
	HostPort         int
	ContainerPort    int
	HostIP           string
	MemoryLimitBytes int64
}

// Client communicates with the local Docker Engine over a Unix domain socket
// using pure Go stdlib net/http.
type Client struct {
	socketPath string
	httpClient *http.Client
	transport  *http.Transport
}

// NewClient constructs a Unix-socket Docker Engine API client.
func NewClient(socketPath string) (*Client, error) {
	trimmed := strings.TrimSpace(socketPath)
	if trimmed == "" || containsControlChars(trimmed) {
		return nil, errors.New("invalid docker socket path")
	}
	cleaned := filepath.Clean(trimmed)
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", cleaned)
		},
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &Client{
		socketPath: cleaned,
		httpClient: &http.Client{Transport: transport},
		transport:  transport,
	}, nil
}

// Close releases idle connections on the underlying Unix-socket transport.
func (c *Client) Close() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ManagedContainerName deterministically maps a resource ID to a safe
// saillet-test-app-<12-alnum> container name.
func ManagedContainerName(resourceID string) (string, error) {
	if strings.TrimSpace(resourceID) == "" || containsControlChars(resourceID) {
		return "", errors.New("invalid resource_id")
	}
	var b strings.Builder
	b.Grow(12)
	for _, r := range resourceID {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		}
		if b.Len() == 12 {
			break
		}
	}
	if b.Len() == 0 {
		return "", errors.New("invalid resource_id: no alphanumeric characters")
	}
	return ContainerNamePrefix + b.String(), nil
}

func validateManagedContainerName(name string) error {
	if len(name) == 0 || len(name) > 128 || containsControlChars(name) {
		return errors.New("invalid container name")
	}
	var suffix string
	switch {
	case strings.HasPrefix(name, ContainerNamePrefix):
		suffix = strings.TrimPrefix(name, ContainerNamePrefix)
	case strings.HasPrefix(name, AltManagedPrefix):
		suffix = strings.TrimPrefix(name, AltManagedPrefix)
	default:
		return fmt.Errorf("container name %q must start with %q or %q", name, ContainerNamePrefix, AltManagedPrefix)
	}
	if suffix == "" {
		return fmt.Errorf("container name %q must have a non-empty suffix", name)
	}
	for _, r := range name {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlnum && r != '_' && r != '.' && r != '-' {
			return fmt.Errorf("container name %q contains invalid character %q", name, r)
		}
	}
	return nil
}

type containerInspect struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
	} `json:"State"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

func isManagedContainer(info *containerInspect) bool {
	if info == nil || info.Config.Labels == nil {
		return false
	}
	return info.Config.Labels[LabelManaged] == LabelManagedValue
}

func dockerErrorMessage(body []byte, statusCode int) string {
	var apiErr struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &apiErr) == nil && strings.TrimSpace(apiErr.Message) != "" {
		return fmt.Sprintf("docker api HTTP %d: %s", statusCode, strings.TrimSpace(apiErr.Message))
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed != "" {
		if len(trimmed) > 256 {
			trimmed = trimmed[:256]
		}
		return fmt.Sprintf("docker api HTTP %d: %s", statusCode, trimmed)
	}
	return fmt.Sprintf("docker api HTTP %d", statusCode)
}

func (c *Client) doRequest(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal docker request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build docker request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker request %s %s: %w", method, path, err)
	}
	return resp, nil
}

func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("docker api response exceeded size limit")
	}
	return data, nil
}

func (c *Client) inspectContainer(ctx context.Context, nameOrID string) (*containerInspect, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/containers/"+url.PathEscape(nameOrID)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := readLimitedBody(resp.Body, maxDockerAPIResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(dockerErrorMessage(raw, resp.StatusCode))
	}
	var info containerInspect
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, fmt.Errorf("decode container inspect: %w", err)
	}
	return &info, nil
}

func (c *Client) stopAndRemoveManaged(ctx context.Context, existing *containerInspect, containerName string) error {
	// Defense-in-depth: re-verify saillet.managed=true before any stop/delete.
	if !isManagedContainer(existing) {
		return fmt.Errorf("%w: %s", ErrUnmanagedContainer, containerName)
	}
	target := existing.ID
	if target == "" {
		target = containerName
	}

	stopResp, err := c.doRequest(ctx, http.MethodPost, "/containers/"+url.PathEscape(target)+"/stop?t=5", nil)
	if err != nil {
		return err
	}
	stopBody, _ := readLimitedBody(stopResp.Body, maxDockerAPIResponseBytes)
	_ = stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusNoContent &&
		stopResp.StatusCode != http.StatusNotModified &&
		stopResp.StatusCode != http.StatusNotFound {
		return errors.New(dockerErrorMessage(stopBody, stopResp.StatusCode))
	}

	delResp, err := c.doRequest(ctx, http.MethodDelete, "/containers/"+url.PathEscape(target), nil)
	if err != nil {
		return err
	}
	delBody, _ := readLimitedBody(delResp.Body, maxDockerAPIResponseBytes)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent && delResp.StatusCode != http.StatusNotFound {
		return errors.New(dockerErrorMessage(delBody, delResp.StatusCode))
	}
	return nil
}

func isBareDigest(imageRef string) bool {
	return strings.HasPrefix(imageRef, "sha256:") && !strings.ContainsAny(imageRef, "@/")
}

func (c *Client) findLocalImageByDigest(ctx context.Context, digest string) (string, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/images/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := readLimitedBody(resp.Body, maxDockerAPIResponseBytes)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(dockerErrorMessage(raw, resp.StatusCode))
	}
	var images []struct {
		ID          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
	}
	if err := json.Unmarshal(raw, &images); err != nil {
		return "", fmt.Errorf("decode local images: %w", err)
	}
	suffix := "@" + digest
	for _, img := range images {
		if img.ID == digest {
			return img.ID, nil
		}
		for _, rd := range img.RepoDigests {
			if strings.HasSuffix(rd, suffix) {
				if img.ID != "" {
					return img.ID, nil
				}
				return rd, nil
			}
		}
	}
	return "", nil
}

func (c *Client) ensureImage(ctx context.Context, imageRef string) (string, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/images/"+url.PathEscape(imageRef)+"/json", nil)
	if err != nil {
		return "", err
	}
	raw, readErr := readLimitedBody(resp.Body, maxDockerAPIResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return "", readErr
	}
	if resp.StatusCode == http.StatusOK {
		return imageRef, nil
	}
	if resp.StatusCode != http.StatusNotFound {
		return "", errors.New(dockerErrorMessage(raw, resp.StatusCode))
	}

	if isBareDigest(imageRef) {
		localRef, err := c.findLocalImageByDigest(ctx, imageRef)
		if err != nil {
			return "", err
		}
		if localRef != "" {
			return localRef, nil
		}
		return "", fmt.Errorf("image digest %s not found locally and cannot pull bare digest without repository", imageRef)
	}

	pullResp, err := c.doRequest(ctx, http.MethodPost, "/images/create?fromImage="+url.QueryEscape(imageRef), nil)
	if err != nil {
		return "", err
	}
	defer pullResp.Body.Close()

	if pullResp.StatusCode != http.StatusOK {
		errBody, _ := readLimitedBody(pullResp.Body, maxDockerAPIResponseBytes)
		return "", errors.New(dockerErrorMessage(errBody, pullResp.StatusCode))
	}

	scanner := bufio.NewScanner(io.LimitReader(pullResp.Body, maxPullStreamBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var evt struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if json.Unmarshal(line, &evt) == nil {
			if msg := strings.TrimSpace(evt.ErrorDetail.Message); msg != "" {
				return "", fmt.Errorf("docker image pull failed: %s", msg)
			}
			if msg := strings.TrimSpace(evt.Error); msg != "" {
				return "", fmt.Errorf("docker image pull failed: %s", msg)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read docker image pull stream: %w", err)
	}
	return imageRef, nil
}

type portBinding struct {
	HostIP   string `json:"HostIp,omitempty"`
	HostPort string `json:"HostPort"`
}

type containerCreateRequest struct {
	Image        string              `json:"Image"`
	Cmd          []string            `json:"Cmd,omitempty"`
	Labels       map[string]string   `json:"Labels"`
	ExposedPorts map[string]struct{} `json:"ExposedPorts,omitempty"`
	HostConfig   struct {
		Memory       int64                    `json:"Memory"`
		PortBindings map[string][]portBinding `json:"PortBindings,omitempty"`
	} `json:"HostConfig"`
}

// ApplyContainer safely creates and starts a labeled Saillet-managed container.
// If a container with the target name already exists, it MUST carry
// saillet.managed=true; otherwise ApplyContainer immediately refuses without
// modifying it.
func (c *Client) ApplyContainer(ctx context.Context, spec ApplySpec) (string, error) {
	if strings.TrimSpace(spec.ResourceID) == "" || containsControlChars(spec.ResourceID) {
		return "", errors.New("invalid resource_id")
	}
	imageRef := strings.TrimSpace(spec.ImageDigest)
	if imageRef == "" || containsControlChars(imageRef) || strings.ContainsAny(imageRef, " \t") {
		return "", errors.New("invalid image_digest")
	}
	for _, arg := range spec.CommandArgs {
		if containsControlChars(arg) {
			return "", errors.New("command_args cannot contain control characters")
		}
	}
	if spec.HostPort < 0 || spec.HostPort > 65535 {
		return "", errors.New("invalid host_port")
	}
	if spec.ContainerPort < 0 || spec.ContainerPort > 65535 {
		return "", errors.New("invalid container_port")
	}
	if spec.MemoryLimitBytes < 0 {
		return "", errors.New("invalid memory_limit_bytes")
	}

	var name string
	if spec.ContainerName != "" {
		if err := validateManagedContainerName(spec.ContainerName); err != nil {
			return "", err
		}
		name = spec.ContainerName
	} else {
		var err error
		name, err = ManagedContainerName(spec.ResourceID)
		if err != nil {
			return "", err
		}
	}

	existing, err := c.inspectContainer(ctx, name)
	if err != nil {
		return "", err
	}
	if existing != nil {
		if !isManagedContainer(existing) {
			return "", fmt.Errorf("%w: %s", ErrUnmanagedContainer, name)
		}
		if err := c.stopAndRemoveManaged(ctx, existing, name); err != nil {
			return "", err
		}
	}

	resolvedImage, err := c.ensureImage(ctx, imageRef)
	if err != nil {
		return "", err
	}

	memLimit := spec.MemoryLimitBytes
	if memLimit == 0 {
		memLimit = DefaultMemoryLimitBytes
	}

	reqBody := containerCreateRequest{
		Image: resolvedImage,
		Cmd:   spec.CommandArgs,
		Labels: map[string]string{
			LabelManaged:    LabelManagedValue,
			LabelManagedBy:  LabelManagedByValue,
			LabelResourceID: spec.ResourceID,
			LabelGeneration: strconv.FormatInt(spec.Generation, 10),
		},
	}
	reqBody.HostConfig.Memory = memLimit

	if spec.HostPort > 0 {
		cPort := spec.ContainerPort
		if cPort == 0 {
			cPort = 80
		}
		portKey := strconv.Itoa(cPort) + "/tcp"
		reqBody.ExposedPorts = map[string]struct{}{portKey: {}}
		reqBody.HostConfig.PortBindings = map[string][]portBinding{
			portKey: {{
				HostIP:   spec.HostIP,
				HostPort: strconv.Itoa(spec.HostPort),
			}},
		}
	}

	createResp, err := c.doRequest(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), reqBody)
	if err != nil {
		return "", err
	}
	createRaw, readErr := readLimitedBody(createResp.Body, maxDockerAPIResponseBytes)
	_ = createResp.Body.Close()
	if readErr != nil {
		return "", readErr
	}
	if createResp.StatusCode != http.StatusCreated && createResp.StatusCode != http.StatusOK {
		return "", errors.New(dockerErrorMessage(createRaw, createResp.StatusCode))
	}

	var created struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(createRaw, &created); err != nil || created.ID == "" {
		return "", errors.New("docker create returned empty container id")
	}

	startResp, err := c.doRequest(ctx, http.MethodPost, "/containers/"+url.PathEscape(created.ID)+"/start", nil)
	if err != nil {
		return "", err
	}
	startRaw, _ := readLimitedBody(startResp.Body, maxDockerAPIResponseBytes)
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusNoContent && startResp.StatusCode != http.StatusNotModified {
		return "", errors.New(dockerErrorMessage(startRaw, startResp.StatusCode))
	}

	return created.ID, nil
}

// StopContainer stops and removes the Saillet-managed container for resourceID.
// If the container does not exist, StopContainer returns nil.
// If the container exists without saillet.managed=true, StopContainer refuses
// immediately with ErrUnmanagedContainer and never modifies it.
func (c *Client) StopContainer(ctx context.Context, resourceID string) error {
	name, err := ManagedContainerName(resourceID)
	if err != nil {
		return err
	}
	existing, err := c.inspectContainer(ctx, name)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}
	if !isManagedContainer(existing) {
		return fmt.Errorf("%w: %s", ErrUnmanagedContainer, name)
	}
	return c.stopAndRemoveManaged(ctx, existing, name)
}

// CountManagedContainers returns the count of running containers carrying
// saillet.managed=true.
func (c *Client) CountManagedContainers(ctx context.Context) (int, error) {
	filters := url.QueryEscape(`{"label":["` + LabelManaged + `=` + LabelManagedValue + `"]}`)
	resp, err := c.doRequest(ctx, http.MethodGet, "/containers/json?filters="+filters, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	raw, err := readLimitedBody(resp.Body, maxDockerAPIResponseBytes)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New(dockerErrorMessage(raw, resp.StatusCode))
	}
	var items []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return 0, fmt.Errorf("decode containers list: %w", err)
	}
	count := 0
	for _, item := range items {
		if item.Labels != nil && item.Labels[LabelManaged] == LabelManagedValue {
			count++
		}
	}
	return count, nil
}

// parseProcStatCPU parses the aggregate "cpu ..." line from Linux /proc/stat
// and returns (totalTicks, idleTicks, ok).
func parseProcStatCPU(raw string) (uint64, uint64, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		// Standard Linux /proc/stat fields:
		// user nice system idle [iowait irq softirq steal]
		// (guest and guest_nice are already accounted in user/nice)
		limit := len(fields)
		if limit > 9 {
			limit = 9
		}
		var total uint64
		var idle uint64
		for i := 1; i < limit; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return 0, 0, false
			}
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		return total, idle, true
	}
	return 0, 0, false
}

// parseProcMeminfo parses Linux /proc/meminfo and returns (usedBytes, totalBytes, percent, ok).
func parseProcMeminfo(raw string) (int64, int64, float64, bool) {
	var memTotalKB int64 = -1
	var memAvailKB int64 = -1
	var memFreeKB int64
	var buffersKB int64
	var cachedKB int64

	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = val
		case "MemAvailable:":
			memAvailKB = val
		case "MemFree:":
			memFreeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		}
	}
	if memTotalKB <= 0 {
		return 0, 0, 0, false
	}
	if memAvailKB < 0 {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	if memAvailKB > memTotalKB {
		memAvailKB = memTotalKB
	}
	totalBytes := memTotalKB * 1024
	usedBytes := (memTotalKB - memAvailKB) * 1024
	if usedBytes < 0 {
		usedBytes = 0
	}
	pct := (float64(usedBytes) / float64(totalBytes)) * 100.0
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	return usedBytes, totalBytes, pct, true
}
