package transport

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"saillet/internal/domain"
)

func TestDashboardIncludesRecentPipelinesAndRuntimeEnvironments(t *testing.T) {
	h := setup(t)
	now := time.Now().UTC()

	proj := domain.Project{
		ID:        uuid.NewString(),
		Name:      "Live Dash Project",
		Slug:      "live-dash",
		Revision:  1,
		CreatedAt: now,
	}
	if err := h.db.Create(&proj).Error; err != nil {
		t.Fatal(err)
	}
	team := domain.Team{
		ID:        uuid.NewString(),
		ProjectID: proj.ID,
		Name:      "platform-team",
	}
	if err := h.db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	repo := domain.GitRepository{
		ID:            uuid.NewString(),
		ProjectID:     proj.ID,
		Name:          "java-web-repo",
		Provider:      "internal",
		DefaultBranch: "main",
		Visibility:    "private",
		Status:        "ready",
		CreatedAt:     now,
	}
	if err := h.db.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}

	pl := domain.PipelineDefinition{
		ID:            uuid.NewString(),
		ProjectID:     proj.ID,
		Name:          "java-web-build",
		RepositoryID:  repo.ID,
		Revision:      1,
		LatestVersion: 1,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := h.db.Create(&pl).Error; err != nil {
		t.Fatal(err)
	}
	pv := domain.PipelineV2Version{
		ID:            uuid.NewString(),
		PipelineID:    pl.ID,
		ProjectID:     proj.ID,
		RepositoryID:  repo.ID,
		Version:       1,
		SchemaVersion: 2,
		Definition:    domain.PipelineSpecV2{SchemaVersion: 2},
		InputHash:     "sha256:test",
		CreatedBy:     h.user.ID,
		CreatedAt:     now,
	}
	if err := h.db.Create(&pv).Error; err != nil {
		t.Fatal(err)
	}

	run := domain.PipelineV2Run{
		ID:                uuid.NewString(),
		ProjectID:         proj.ID,
		PipelineID:        pl.ID,
		PipelineVersionID: pv.ID,
		Version:           1,
		RepositoryID:      repo.ID,
		SourceRef:         "refs/heads/main",
		CommitSHA:         "abcdef123456",
		DefinitionHash:    "sha256:def",
		InputHash:         "sha256:in",
		Status:            domain.RunSucceeded,
		RequestedBy:       h.user.ID,
		Revision:          1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := h.db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}

	cluster := domain.Cluster{
		ID:               uuid.NewString(),
		ProjectID:        proj.ID,
		Name:             "k3s-live-01",
		RuntimeKind:      "kubernetes",
		Distribution:     "k3s",
		ProvisioningMode: "managed",
		Topology:         "single",
		APIEndpoint:      "https://10.0.0.10:6443",
		Status:           "ready",
		InstallStage:     "succeeded",
		Revision:         1,
		CreatedBy:        h.user.ID,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := h.db.Create(&cluster).Error; err != nil {
		t.Fatal(err)
	}

	cpu := 18.5
	mem := 42.0
	node := domain.ClusterNode{
		ID:                uuid.NewString(),
		ClusterID:         cluster.ID,
		Name:              "node-153",
		Role:              "control_plane",
		Architecture:      "amd64",
		OS:                "linux",
		Status:            "active",
		LastHeartbeatAt:   &now,
		LastCPUPercent:    &cpu,
		LastMemoryPercent: &mem,
		Revision:          1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := h.db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}

	app := domain.Application{
		ID:        uuid.NewString(),
		ProjectID: proj.ID,
		TeamID:    team.ID,
		Name:      "java-web",
		Slug:      "java-web",
		Revision:  1,
		CreatedAt: now,
	}
	if err := h.db.Create(&app).Error; err != nil {
		t.Fatal(err)
	}
	env := domain.Environment{
		ID:             uuid.NewString(),
		ProjectID:      proj.ID,
		ApplicationID:  app.ID,
		TeamID:         team.ID,
		Name:           "production",
		TargetKind:     "kubernetes",
		ClusterID:      cluster.ID,
		Namespace:      "java-demo",
		DeployStrategy: "rolling",
		NextGeneration: 1,
		Status:         "ready",
		Revision:       1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := h.db.Create(&env).Error; err != nil {
		t.Fatal(err)
	}

	st, body, _ := h.send("GET", "/api/v1/dashboard?project_id="+proj.ID, nil, "", nil)
	if st != 200 {
		t.Fatalf("expected 200, got %d: %v", st, body)
	}
	d := data(body)
	if d["telemetry_connected"] != true {
		t.Fatalf("expected telemetry_connected=true, got %v", d["telemetry_connected"])
	}
	recent, ok := d["recent_pipelines"].([]any)
	if !ok || len(recent) != 1 {
		t.Fatalf("expected 1 recent pipeline, got %#v", d["recent_pipelines"])
	}
	r0 := recent[0].(map[string]any)
	if r0["pipeline_name"] != "java-web-build" || r0["status"] != "succeeded" {
		t.Fatalf("unexpected recent pipeline item: %#v", r0)
	}
	envs, ok := d["runtime_environments"].([]any)
	if !ok || len(envs) != 2 {
		t.Fatalf("expected 2 runtime environments (cluster + app env), got %#v", d["runtime_environments"])
	}
	foundCluster := false
	foundAppEnv := false
	for _, raw := range envs {
		item := raw.(map[string]any)
		switch item["kind"] {
		case "cluster":
			foundCluster = true
			if item["nodes_online"] != float64(1) || item["cpu_percent"] != 18.5 {
				t.Fatalf("unexpected cluster runtime summary: %#v", item)
			}
		case "environment":
			foundAppEnv = true
			if item["env_scope"] != "production" || item["name"] != "java-web · production" {
				t.Fatalf("unexpected environment runtime summary: %#v", item)
			}
		}
	}
	if !foundCluster || !foundAppEnv {
		t.Fatalf("missing cluster=%v or env=%v in %#v", foundCluster, foundAppEnv, envs)
	}
}
