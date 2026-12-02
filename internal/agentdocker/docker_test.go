package agentdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type mockContainer struct {
	ID           string
	Name         string
	Image        string
	Cmd          []string
	Labels       map[string]string
	Memory       int64
	ExposedPorts map[string]struct{}
	PortBindings map[string][]portBinding
	Running      bool
}

type mockImage struct {
	ID          string
	RepoDigests []string
}

type mockDockerDaemon struct {
	mu         sync.Mutex
	containers map[string]*mockContainer // keyed by name
	byID       map[string]*mockContainer // keyed by ID
	images     map[string]*mockImage     // keyed by ref or ID
	pulledRefs []string
	stoppedIDs []string
	deletedIDs []string
	startedIDs []string
	nextSeq    int
}

func newMockDockerDaemon(t *testing.T) (*mockDockerDaemon, string, func()) {
	t.Helper()
	d := &mockDockerDaemon{
		containers: map[string]*mockContainer{},
		byID:       map[string]*mockContainer{},
		images:     map[string]*mockImage{},
	}

	sockPath := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket %s: %v", sockPath, err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(d.serveHTTP))
	srv.Listener = ln
	srv.Start()
	return d, sockPath, func() {
		srv.Close()
	}
}

func (d *mockDockerDaemon) addContainer(c *mockContainer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.containers[c.Name] = c
	d.byID[c.ID] = c
}

func (d *mockDockerDaemon) addImage(ref string, img *mockImage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.images[ref] = img
}

func (d *mockDockerDaemon) lookupContainerLocked(nameOrID string) *mockContainer {
	if c, ok := d.containers[nameOrID]; ok {
		return c
	}
	if c, ok := d.byID[nameOrID]; ok {
		return c
	}
	return nil
}

func (d *mockDockerDaemon) serveHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()

	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/containers/json":
		var list []map[string]any
		for _, c := range d.containers {
			if !c.Running {
				continue
			}
			list = append(list, map[string]any{
				"Id":     c.ID,
				"Names":  []string{"/" + c.Name},
				"Labels": c.Labels,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		if decoded, err := url.PathUnescape(target); err == nil {
			target = decoded
		}
		c := d.lookupContainerLocked(target)
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such container"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":   c.ID,
			"Name": "/" + c.Name,
			"State": map[string]any{
				"Running": c.Running,
			},
			"Config": map[string]any{
				"Labels": c.Labels,
			},
		})

	case r.Method == http.MethodPost && path == "/containers/create":
		name := r.URL.Query().Get("name")
		if name == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "name required"})
			return
		}
		if _, exists := d.containers[name]; exists {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "container name already in use"})
			return
		}
		var req containerCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
			return
		}
		d.nextSeq++
		id := fmt.Sprintf("cid-%04d-%s", d.nextSeq, name)
		c := &mockContainer{
			ID:           id,
			Name:         name,
			Image:        req.Image,
			Cmd:          req.Cmd,
			Labels:       req.Labels,
			Memory:       req.HostConfig.Memory,
			ExposedPorts: req.ExposedPorts,
			PortBindings: req.HostConfig.PortBindings,
			Running:      false,
		}
		d.containers[name] = c
		d.byID[id] = c
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})

	case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/start"):
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/start")
		c := d.lookupContainerLocked(target)
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.Running = true
		d.startedIDs = append(d.startedIDs, c.ID)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/stop"):
		target := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/stop")
		c := d.lookupContainerLocked(target)
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		c.Running = false
		d.stoppedIDs = append(d.stoppedIDs, c.ID)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/containers/"):
		target := strings.TrimPrefix(path, "/containers/")
		c := d.lookupContainerLocked(target)
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(d.containers, c.Name)
		delete(d.byID, c.ID)
		d.deletedIDs = append(d.deletedIDs, c.ID)
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && path == "/images/json":
		var list []map[string]any
		for _, img := range d.images {
			list = append(list, map[string]any{
				"Id":          img.ID,
				"RepoDigests": img.RepoDigests,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json"):
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/images/"), "/json")
		if decoded, err := url.PathUnescape(ref); err == nil {
			ref = decoded
		}
		if _, ok := d.images[ref]; !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": d.images[ref].ID})

	case r.Method == http.MethodPost && path == "/images/create":
		fromImage := r.URL.Query().Get("fromImage")
		d.pulledRefs = append(d.pulledRefs, fromImage)
		d.images[fromImage] = &mockImage{ID: "sha256:pulled-" + fromImage, RepoDigests: []string{fromImage}}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Pulling from test"}` + "\n" + `{"status":"Status: Downloaded newer image"}` + "\n"))

	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "unexpected route: " + r.Method + " " + path})
	}
}

func TestApplyAndStopManaged(t *testing.T) {
	daemon, sockPath, cleanup := newMockDockerDaemon(t)
	defer cleanup()

	client, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	resID := "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	imageRef := "ghcr.io/example/demo@sha256:" + strings.Repeat("a", 64)

	ctx := context.Background()
	cid, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:  resID,
		ImageDigest: imageRef,
		CommandArgs: []string{"--port=8080"},
		Generation:  3,
		HostPort:    18080,
	})
	if err != nil {
		t.Fatalf("ApplyContainer: %v", err)
	}
	if cid == "" {
		t.Fatal("expected non-empty container ID")
	}

	expectedName := "saillet-test-app-a1b2c3d4e5f6"
	daemon.mu.Lock()
	c := daemon.containers[expectedName]
	pulled := append([]string(nil), daemon.pulledRefs...)
	daemon.mu.Unlock()

	if len(pulled) != 1 || pulled[0] != imageRef {
		t.Fatalf("expected image pull for %q, got %v", imageRef, pulled)
	}
	if c == nil {
		t.Fatalf("expected container %q to exist", expectedName)
	}
	if !c.Running {
		t.Fatal("expected container to be started")
	}
	if c.Labels[LabelManaged] != "true" ||
		c.Labels[LabelManagedBy] != "saillet-test" ||
		c.Labels[LabelResourceID] != resID ||
		c.Labels[LabelGeneration] != "3" {
		t.Fatalf("unexpected labels: %+v", c.Labels)
	}
	if c.Memory != DefaultMemoryLimitBytes {
		t.Fatalf("expected default memory limit %d, got %d", DefaultMemoryLimitBytes, c.Memory)
	}
	if len(c.PortBindings["80/tcp"]) != 1 || c.PortBindings["80/tcp"][0].HostPort != "18080" {
		t.Fatalf("unexpected port bindings: %+v", c.PortBindings)
	}

	// Add an unrelated production container and verify CountManagedContainers ignores it.
	daemon.addContainer(&mockContainer{
		ID:      "prod-999",
		Name:    "prod-postgres",
		Labels:  map[string]string{"env": "prod"},
		Running: true,
	})
	count, err := client.CountManagedContainers(ctx)
	if err != nil {
		t.Fatalf("CountManagedContainers: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 managed container, got %d", count)
	}

	// Re-applying with a higher generation replaces the managed container safely.
	cid2, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:  resID,
		ImageDigest: imageRef,
		Generation:  4,
	})
	if err != nil {
		t.Fatalf("re-ApplyContainer: %v", err)
	}
	if cid2 == cid {
		t.Fatalf("expected new container ID on replace, got same %s", cid2)
	}

	// StopContainer cleanly stops and removes the managed container.
	if err := client.StopContainer(ctx, resID); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	daemon.mu.Lock()
	_, stillExists := daemon.containers[expectedName]
	prodStillExists := daemon.containers["prod-postgres"] != nil && daemon.containers["prod-postgres"].Running
	daemon.mu.Unlock()
	if stillExists {
		t.Fatalf("expected %s to be removed after StopContainer", expectedName)
	}
	if !prodStillExists {
		t.Fatal("production container must remain untouched")
	}

	// Idempotent stop on non-existent container succeeds.
	if err := client.StopContainer(ctx, resID); err != nil {
		t.Fatalf("idempotent StopContainer: %v", err)
	}
}

func TestRefuseUnmanaged(t *testing.T) {
	daemon, sockPath, cleanup := newMockDockerDaemon(t)
	defer cleanup()

	client, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	resID := "11112222-3333-4444-5555-666666666666"
	name := "saillet-test-app-111122223333"
	daemon.addContainer(&mockContainer{
		ID:      "unmanaged-prod-id",
		Name:    name,
		Labels:  map[string]string{"app": "user-workload"},
		Running: true,
	})

	ctx := context.Background()
	if _, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:  resID,
		ImageDigest: "alpine:3.19",
		Generation:  1,
	}); !errors.Is(err, ErrUnmanagedContainer) {
		t.Fatalf("expected ErrUnmanagedContainer on ApplyContainer, got %v", err)
	}

	if err := client.StopContainer(ctx, resID); !errors.Is(err, ErrUnmanagedContainer) {
		t.Fatalf("expected ErrUnmanagedContainer on StopContainer, got %v", err)
	}

	// Verify saillet.managed="false" is also refused.
	daemon.addContainer(&mockContainer{
		ID:      "unmanaged-false-id",
		Name:    "saillet-test-app-999988887777",
		Labels:  map[string]string{LabelManaged: "false"},
		Running: true,
	})
	if err := client.StopContainer(ctx, "99998888-7777-6666-5555-444444444444"); !errors.Is(err, ErrUnmanagedContainer) {
		t.Fatalf("expected ErrUnmanagedContainer when saillet.managed=false, got %v", err)
	}

	// Verify explicit non-prefixed ContainerName is refused immediately.
	if _, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:    resID,
		ContainerName: "prod-redis",
		ImageDigest:   "alpine:3.19",
		Generation:    1,
	}); err == nil {
		t.Fatal("expected error for non-managed container name prefix")
	}

	daemon.mu.Lock()
	stopped := len(daemon.stoppedIDs)
	deleted := len(daemon.deletedIDs)
	stillRunning := daemon.containers[name] != nil && daemon.containers[name].Running
	daemon.mu.Unlock()

	if stopped != 0 || deleted != 0 || !stillRunning {
		t.Fatalf("unmanaged container was mutated! stopped=%d deleted=%d running=%v", stopped, deleted, stillRunning)
	}
}

func TestBareDigestResolution(t *testing.T) {
	daemon, sockPath, cleanup := newMockDockerDaemon(t)
	defer cleanup()

	client, err := NewClient(sockPath)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	digest := "sha256:" + strings.Repeat("b", 64)
	ctx := context.Background()

	// Missing bare digest must return a clear error without attempting pull.
	if _, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:  "abcdef12-3456-7890-abcd-ef1234567890",
		ImageDigest: digest,
		Generation:  1,
	}); err == nil || !strings.Contains(err.Error(), "cannot pull bare digest") {
		t.Fatalf("expected bare digest error, got %v", err)
	}

	// Present as local RepoDigest resolves cleanly without pull.
	daemon.addImage("local-img-entry", &mockImage{
		ID:          "sha256:" + strings.Repeat("c", 64),
		RepoDigests: []string{"nginx@" + digest},
	})
	cid, err := client.ApplyContainer(ctx, ApplySpec{
		ResourceID:  "abcdef12-3456-7890-abcd-ef1234567890",
		ImageDigest: digest,
		Generation:  2,
	})
	if err != nil {
		t.Fatalf("ApplyContainer with local bare digest: %v", err)
	}
	if cid == "" {
		t.Fatal("expected non-empty container ID")
	}
}

func TestHostMetricsAndProcParsers(t *testing.T) {
	hm := CollectHostMetrics(t.TempDir())
	if hm.DiskTotalBytes == nil || *hm.DiskTotalBytes <= 0 {
		t.Fatalf("expected positive DiskTotalBytes, got %v", hm.DiskTotalBytes)
	}
	if hm.DiskPercent == nil || *hm.DiskPercent < 0 || *hm.DiskPercent > 100 {
		t.Fatalf("expected valid DiskPercent, got %v", hm.DiskPercent)
	}
	if hm.CPUPercent == nil || hm.MemoryUsedBytes == nil {
		t.Fatalf("expected CPUPercent and MemoryUsedBytes to be populated, got %+v", hm)
	}

	stat1 := "cpu  100 10 50 800 40 0 0 0 0 0\ncpu0 50 5 25 400 20 0 0 0 0 0\n"
	stat2 := "cpu  150 10 70 830 40 0 0 0 0 0\ncpu0 75 5 35 415 20 0 0 0 0 0\n"
	t1, i1, ok1 := parseProcStatCPU(stat1)
	t2, i2, ok2 := parseProcStatCPU(stat2)
	if !ok1 || !ok2 {
		t.Fatal("expected parseProcStatCPU to succeed")
	}
	// deltaTotal = 100, deltaIdle = 30 -> 70% busy
	if t2-t1 != 100 || i2-i1 != 30 {
		t.Fatalf("unexpected cpu deltas: total=%d idle=%d", t2-t1, i2-i1)
	}

	memRaw := "MemTotal:       4000000 kB\nMemFree:        1000000 kB\nMemAvailable:   1500000 kB\n"
	used, total, pct, ok := parseProcMeminfo(memRaw)
	if !ok {
		t.Fatal("expected parseProcMeminfo to succeed")
	}
	if total != 4000000*1024 || used != 2500000*1024 {
		t.Fatalf("unexpected memory bytes: used=%d total=%d", used, total)
	}
	if pct < 62.4 || pct > 62.6 {
		t.Fatalf("expected ~62.5%% memory, got %.2f%%", pct)
	}
}
