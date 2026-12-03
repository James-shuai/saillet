package transport

import (
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"saillet/internal/domain"
)

type dashboardRecentPipeline struct {
	ID           string    `json:"id"`
	PipelineID   string    `json:"pipeline_id"`
	PipelineName string    `json:"pipeline_name"`
	Version      int64     `json:"version"`
	SourceRef    string    `json:"source_ref"`
	CommitSHA    string    `json:"commit_sha"`
	Status       string    `json:"status"`
	Engine       string    `json:"engine"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type dashboardRuntimeEnvironment struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Name          string     `json:"name"`
	Subtitle      string     `json:"subtitle"`
	RuntimeKind   string     `json:"runtime_kind"`
	Distribution  string     `json:"distribution,omitempty"`
	Status        string     `json:"status"`
	EnvScope      string     `json:"env_scope,omitempty"`
	Namespace     string     `json:"namespace,omitempty"`
	NodesTotal    int        `json:"nodes_total"`
	NodesOnline   int        `json:"nodes_online"`
	CPUPercent    *float64   `json:"cpu_percent,omitempty"`
	MemoryPercent *float64   `json:"memory_percent,omitempty"`
	LastSampledAt *time.Time `json:"last_sampled_at,omitempty"`
	TargetPage    string     `json:"target_page"`
}

func (a *API) loadDashboardRecentPipelines(scopeProject func(*gorm.DB) *gorm.DB) ([]dashboardRecentPipeline, error) {
	var v2Runs []domain.PipelineV2Run
	if err := scopeProject(a.DB.Model(&domain.PipelineV2Run{})).Order("created_at DESC").Limit(8).Find(&v2Runs).Error; err != nil {
		return nil, err
	}
	var v1Runs []domain.PipelineRun
	if err := scopeProject(a.DB.Model(&domain.PipelineRun{})).Order("created_at DESC").Limit(8).Find(&v1Runs).Error; err != nil {
		return nil, err
	}

	pipelineIDs := make([]string, 0, len(v2Runs)+len(v1Runs))
	seen := make(map[string]struct{}, len(v2Runs)+len(v1Runs))
	for _, r := range v2Runs {
		if r.PipelineID != "" {
			if _, ok := seen[r.PipelineID]; !ok {
				seen[r.PipelineID] = struct{}{}
				pipelineIDs = append(pipelineIDs, r.PipelineID)
			}
		}
	}
	for _, r := range v1Runs {
		if r.PipelineID != "" {
			if _, ok := seen[r.PipelineID]; !ok {
				seen[r.PipelineID] = struct{}{}
				pipelineIDs = append(pipelineIDs, r.PipelineID)
			}
		}
	}

	pipelineNames := make(map[string]string, len(pipelineIDs))
	if len(pipelineIDs) > 0 {
		var defs []domain.PipelineDefinition
		if err := a.DB.Select("id, name").Where("id IN ?", pipelineIDs).Find(&defs).Error; err != nil {
			return nil, err
		}
		for _, d := range defs {
			pipelineNames[d.ID] = d.Name
		}
	}

	items := make([]dashboardRecentPipeline, 0, len(v2Runs)+len(v1Runs))
	for _, r := range v2Runs {
		items = append(items, dashboardRecentPipeline{
			ID:           r.ID,
			PipelineID:   r.PipelineID,
			PipelineName: firstNonEmpty(pipelineNames[r.PipelineID], r.PipelineID),
			Version:      r.Version,
			SourceRef:    r.SourceRef,
			CommitSHA:    r.CommitSHA,
			Status:       string(r.Status),
			Engine:       "v2",
			CreatedAt:    r.CreatedAt,
			UpdatedAt:    r.UpdatedAt,
		})
	}
	for _, r := range v1Runs {
		items = append(items, dashboardRecentPipeline{
			ID:           r.ID,
			PipelineID:   r.PipelineID,
			PipelineName: firstNonEmpty(pipelineNames[r.PipelineID], r.PipelineID),
			Version:      r.Version,
			SourceRef:    r.SourceRef,
			CommitSHA:    r.CommitSHA,
			Status:       string(r.Status),
			Engine:       "v1",
			CreatedAt:    r.CreatedAt,
			UpdatedAt:    r.UpdatedAt,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].ID > items[j].ID
	})
	if len(items) > 8 {
		items = items[:8]
	}
	return items, nil
}

func (a *API) loadDashboardRuntimeEnvironments(scopeProject func(*gorm.DB) *gorm.DB) ([]dashboardRuntimeEnvironment, bool, *time.Time, error) {
	var clusters []domain.Cluster
	if err := scopeProject(a.DB.Model(&domain.Cluster{})).Order("updated_at DESC").Limit(12).Find(&clusters).Error; err != nil {
		return nil, false, nil, err
	}

	clusterIDs := make([]string, 0, len(clusters))
	clusterNames := make(map[string]string, len(clusters))
	for _, cl := range clusters {
		clusterIDs = append(clusterIDs, cl.ID)
		clusterNames[cl.ID] = cl.Name
	}

	nodesByCluster := make(map[string][]domain.ClusterNode, len(clusters))
	allNodeIDs := make([]string, 0, len(clusters)*2)
	if len(clusterIDs) > 0 {
		var nodes []domain.ClusterNode
		if err := a.DB.Where("cluster_id IN ? AND revoked_at IS NULL", clusterIDs).Find(&nodes).Error; err != nil {
			return nil, false, nil, err
		}
		for _, n := range nodes {
			nodesByCluster[n.ClusterID] = append(nodesByCluster[n.ClusterID], n)
			allNodeIDs = append(allNodeIDs, n.ID)
		}
	}

	latestMetricByNode := make(map[string]domain.MetricSample, len(allNodeIDs))
	if len(allNodeIDs) > 0 {
		var samples []domain.MetricSample
		if err := a.DB.Where("node_id IN ?", allNodeIDs).Order("sampled_at DESC").Limit(len(allNodeIDs) * 2).Find(&samples).Error; err != nil {
			return nil, false, nil, err
		}
		for _, s := range samples {
			if _, exists := latestMetricByNode[s.NodeID]; !exists {
				latestMetricByNode[s.NodeID] = s
			}
		}
	}

	var telemetryConnected bool
	var telemetryLastSampledAt *time.Time
	items := make([]dashboardRuntimeEnvironment, 0, len(clusters)+8)

	for _, cl := range clusters {
		nodes := nodesByCluster[cl.ID]
		onlineCount := 0
		var cpuSum, memSum float64
		var cpuN, memN int
		var clusterLast *time.Time

		for _, n := range nodes {
			switch strings.ToLower(strings.TrimSpace(n.Status)) {
			case "active", "ready", "online":
				onlineCount++
			}
			cpuVal := n.LastCPUPercent
			memVal := n.LastMemoryPercent
			sampleTime := n.LastHeartbeatAt
			if s, ok := latestMetricByNode[n.ID]; ok {
				if cpuVal == nil {
					cpuVal = s.CPUPercent
				}
				if memVal == nil {
					memVal = s.MemoryPercent
				}
				if sampleTime == nil || s.SampledAt.After(*sampleTime) {
					t := s.SampledAt
					sampleTime = &t
				}
			}
			if sampleTime != nil {
				telemetryConnected = true
				if clusterLast == nil || sampleTime.After(*clusterLast) {
					t := *sampleTime
					clusterLast = &t
				}
				if telemetryLastSampledAt == nil || sampleTime.After(*telemetryLastSampledAt) {
					t := *sampleTime
					telemetryLastSampledAt = &t
				}
			}
			if cpuVal != nil {
				cpuSum += *cpuVal
				cpuN++
			}
			if memVal != nil {
				memSum += *memVal
				memN++
			}
		}

		var avgCPU, avgMem *float64
		if cpuN > 0 {
			v := cpuSum / float64(cpuN)
			avgCPU = &v
		}
		if memN > 0 {
			v := memSum / float64(memN)
			avgMem = &v
		}
		targetPage := "docker"
		if cl.RuntimeKind == "kubernetes" {
			targetPage = "kubernetes"
		}
		subtitle := firstNonEmpty(cl.APIEndpoint, cl.Distribution)
		items = append(items, dashboardRuntimeEnvironment{
			ID:            cl.ID,
			Kind:          "cluster",
			Name:          cl.Name,
			Subtitle:      subtitle,
			RuntimeKind:   cl.RuntimeKind,
			Distribution:  cl.Distribution,
			Status:        cl.Status,
			NodesTotal:    len(nodes),
			NodesOnline:   onlineCount,
			CPUPercent:    avgCPU,
			MemoryPercent: avgMem,
			LastSampledAt: clusterLast,
			TargetPage:    targetPage,
		})
	}

	var envs []domain.Environment
	if err := scopeProject(a.DB.Model(&domain.Environment{})).Order("updated_at DESC").Limit(12).Find(&envs).Error; err != nil {
		return nil, false, nil, err
	}
	appIDs := make([]string, 0, len(envs))
	appSeen := make(map[string]struct{}, len(envs))
	for _, env := range envs {
		if env.ApplicationID != "" {
			if _, ok := appSeen[env.ApplicationID]; !ok {
				appSeen[env.ApplicationID] = struct{}{}
				appIDs = append(appIDs, env.ApplicationID)
			}
		}
	}
	appNames := make(map[string]string, len(appIDs))
	if len(appIDs) > 0 {
		var apps []domain.Application
		if err := a.DB.Select("id, name").Where("id IN ?", appIDs).Find(&apps).Error; err != nil {
			return nil, false, nil, err
		}
		for _, app := range apps {
			appNames[app.ID] = app.Name
		}
	}
	for _, env := range envs {
		title := env.Name
		if appName := appNames[env.ApplicationID]; appName != "" {
			title = appName + " · " + env.Name
		}
		targetName := clusterNames[env.ClusterID]
		subtitle := firstNonEmpty(env.Namespace, targetName)
		if env.Namespace != "" && targetName != "" {
			subtitle = targetName + " / " + env.Namespace
		}
		items = append(items, dashboardRuntimeEnvironment{
			ID:          env.ID,
			Kind:        "environment",
			Name:        title,
			Subtitle:    subtitle,
			RuntimeKind: env.TargetKind,
			Status:      env.Status,
			EnvScope:    classifyEnvScope(env.Name),
			Namespace:   env.Namespace,
			TargetPage:  "applications",
		})
	}

	return items, telemetryConnected, telemetryLastSampledAt, nil
}

func classifyEnvScope(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(lower, "prod") || strings.Contains(name, "生产"):
		return "production"
	case strings.Contains(lower, "test") || strings.Contains(lower, "dev") || strings.Contains(lower, "stag") || strings.Contains(name, "测试") || strings.Contains(name, "预发"):
		return "test"
	default:
		return ""
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
