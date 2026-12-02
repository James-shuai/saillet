package application

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
)

// MetricSampleInput represents one sequenced host metric sample submitted by a node agent.
type MetricSampleInput struct {
	Sequence         int64     `json:"sequence"`
	SampledAt        time.Time `json:"sampled_at"`
	CPUPercent       *float64  `json:"cpu_percent,omitempty"`
	MemoryUsedBytes  *int64    `json:"memory_used_bytes,omitempty"`
	DiskUsedBytes    *int64    `json:"disk_used_bytes,omitempty"`
	MemoryTotalBytes *int64    `json:"memory_total_bytes,omitempty"`
	DiskTotalBytes   *int64    `json:"disk_total_bytes,omitempty"`
	MemoryPercent    *float64  `json:"memory_percent,omitempty"`
	DiskPercent      *float64  `json:"disk_percent,omitempty"`
	NetworkRXBytes   *int64    `json:"network_rx_bytes,omitempty"`
	NetworkTXBytes   *int64    `json:"network_tx_bytes,omitempty"`
	ContainerCount   *int      `json:"container_count,omitempty"`
}

// MetricsIngestResult summarizes accepted vs deduplicated metric samples.
type MetricsIngestResult struct {
	NodeID     string    `json:"node_id"`
	Accepted   int       `json:"accepted"`
	Duplicates int       `json:"duplicates"`
	ReceivedAt time.Time `json:"received_at"`
}

// NodeMetricsSnapshot exposes node health and telemetry; offline nodes return status="unknown"
// with nil metric values instead of fabricated zeros.
type NodeMetricsSnapshot struct {
	NodeID          string     `json:"node_id"`
	ClusterID       string     `json:"cluster_id"`
	NodeName        string     `json:"node_name"`
	NodeStatus      string     `json:"node_status"`
	Status          string     `json:"status"`
	WriteProtected  bool       `json:"write_protected"`
	CPUPercent      *float64   `json:"cpu_percent,omitempty"`
	MemoryUsedBytes *int64     `json:"memory_used_bytes,omitempty"`
	DiskUsedBytes   *int64     `json:"disk_used_bytes,omitempty"`
	MemoryPercent   *float64   `json:"memory_percent,omitempty"`
	DiskPercent     *float64   `json:"disk_percent,omitempty"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at,omitempty"`
}

// CreateAlertRuleInput defines parameters for creating a threshold alert rule.
type CreateAlertRuleInput struct {
	ProjectID       string  `json:"project_id"`
	Name            string  `json:"name"`
	Metric          string  `json:"metric"`
	Threshold       float64 `json:"threshold"`
	DurationSeconds int     `json:"duration_seconds"`
	Severity        string  `json:"severity"`
	Enabled         *bool   `json:"enabled"`
	CreatedBy       string  `json:"created_by"`
}

// HealthEvaluationResult summarizes node health transitions and alert updates.
type HealthEvaluationResult struct {
	SuspectNodes  int `json:"suspect_nodes"`
	OfflineNodes  int `json:"offline_nodes"`
	FiredAlerts   int `json:"fired_alerts"`
	ResolvedAlerts int `json:"resolved_alerts"`
}

func validateMetricSample(s MetricSampleInput) error {
	if s.Sequence < 0 || s.SampledAt.IsZero() {
		return agentError("VALIDATION_FAILED", "监控样本 sequence 与 sampled_at 无效")
	}
	if s.CPUPercent != nil && (math.IsNaN(*s.CPUPercent) || *s.CPUPercent < 0 || *s.CPUPercent > 100) {
		return agentError("VALIDATION_FAILED", "cpu_percent 须在 0-100 之间")
	}
	if s.MemoryPercent != nil && (math.IsNaN(*s.MemoryPercent) || *s.MemoryPercent < 0 || *s.MemoryPercent > 100) {
		return agentError("VALIDATION_FAILED", "memory_percent 须在 0-100 之间")
	}
	if s.DiskPercent != nil && (math.IsNaN(*s.DiskPercent) || *s.DiskPercent < 0 || *s.DiskPercent > 100) {
		return agentError("VALIDATION_FAILED", "disk_percent 须在 0-100 之间")
	}
	if s.MemoryUsedBytes != nil && *s.MemoryUsedBytes < 0 {
		return agentError("VALIDATION_FAILED", "memory_used_bytes 不能为负")
	}
	if s.DiskUsedBytes != nil && *s.DiskUsedBytes < 0 {
		return agentError("VALIDATION_FAILED", "disk_used_bytes 不能为负")
	}
	if s.MemoryTotalBytes != nil && *s.MemoryTotalBytes < 0 {
		return agentError("VALIDATION_FAILED", "memory_total_bytes 不能为负")
	}
	if s.DiskTotalBytes != nil && *s.DiskTotalBytes < 0 {
		return agentError("VALIDATION_FAILED", "disk_total_bytes 不能为负")
	}
	if s.NetworkRXBytes != nil && *s.NetworkRXBytes < 0 {
		return agentError("VALIDATION_FAILED", "network_rx_bytes 不能为负")
	}
	if s.NetworkTXBytes != nil && *s.NetworkTXBytes < 0 {
		return agentError("VALIDATION_FAILED", "network_tx_bytes 不能为负")
	}
	if s.ContainerCount != nil && *s.ContainerCount < 0 {
		return agentError("VALIDATION_FAILED", "container_count 不能为负")
	}
	return nil
}

func computePercent(explicit *float64, used, total *int64) *float64 {
	if explicit != nil {
		v := *explicit
		return &v
	}
	if used != nil && total != nil && *total > 0 {
		pct := (float64(*used) / float64(*total)) * 100.0
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		return &pct
	}
	return nil
}

// IngestNodeMetrics persists sequenced metric samples deduplicated on (node_id, sequence)
// and updates the node's latest snapshot and heartbeat timestamp.
func IngestNodeMetrics(tx *gorm.DB, nodeID string, samples []MetricSampleInput) (*MetricsIngestResult, error) {
	if !validUUID(nodeID) {
		return nil, agentError("VALIDATION_FAILED", "节点 ID 无效")
	}
	if len(samples) > 1000 {
		return nil, agentError("VALIDATION_FAILED", "单次上报样本不能超过 1000 条")
	}
	_, node, err := lockClusterAndNode(tx, nodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil || node.Status == "pending" {
		return nil, agentError("INVALID_STATE", "节点未激活或已吊销，禁止上报监控指标")
	}
	for _, s := range samples {
		if err := validateMetricSample(s); err != nil {
			return nil, err
		}
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}

	sorted := append([]MetricSampleInput(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Sequence < sorted[j].Sequence
	})

	accepted := 0
	duplicates := 0
	var latest *domain.MetricSample

	for _, s := range sorted {
		memPct := computePercent(s.MemoryPercent, s.MemoryUsedBytes, s.MemoryTotalBytes)
		diskPct := computePercent(s.DiskPercent, s.DiskUsedBytes, s.DiskTotalBytes)
		rec := domain.MetricSample{
			ID:               uuid.NewString(),
			NodeID:           node.ID,
			Sequence:         s.Sequence,
			SampledAt:        s.SampledAt.UTC(),
			ReceivedAt:       now,
			CPUPercent:       s.CPUPercent,
			MemoryUsedBytes:  s.MemoryUsedBytes,
			DiskUsedBytes:    s.DiskUsedBytes,
			MemoryTotalBytes: s.MemoryTotalBytes,
			DiskTotalBytes:   s.DiskTotalBytes,
			MemoryPercent:    memPct,
			DiskPercent:      diskPct,
			NetworkRXBytes:   s.NetworkRXBytes,
			NetworkTXBytes:   s.NetworkTXBytes,
			ContainerCount:   s.ContainerCount,
		}
		res := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "node_id"}, {Name: "sequence"}},
			DoNothing: true,
		}).Create(&rec)
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected == 0 {
			duplicates++
		} else {
			accepted++
			copyRec := rec
			latest = &copyRec
		}
	}

	updates := map[string]any{
		"last_heartbeat_at": now,
		"updated_at":        now,
	}
	if node.Status == "suspect" || node.Status == "offline" {
		updates["status"] = "active"
	}
	if latest != nil {
		if latest.CPUPercent != nil {
			updates["last_cpu_percent"] = *latest.CPUPercent
		}
		if latest.MemoryUsedBytes != nil {
			updates["last_memory_used_bytes"] = *latest.MemoryUsedBytes
		}
		if latest.DiskUsedBytes != nil {
			updates["last_disk_used_bytes"] = *latest.DiskUsedBytes
		}
		if latest.MemoryTotalBytes != nil {
			updates["last_memory_total_bytes"] = *latest.MemoryTotalBytes
		}
		if latest.DiskTotalBytes != nil {
			updates["last_disk_total_bytes"] = *latest.DiskTotalBytes
		}
		if latest.MemoryPercent != nil {
			updates["last_memory_percent"] = *latest.MemoryPercent
		}
		if latest.DiskPercent != nil {
			updates["last_disk_percent"] = *latest.DiskPercent
		}
	}
	if err := tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(updates).Error; err != nil {
		return nil, err
	}
	return &MetricsIngestResult{
		NodeID:     node.ID,
		Accepted:   accepted,
		Duplicates: duplicates,
		ReceivedAt: now,
	}, nil
}

// GetNodeMetricsSnapshot builds a node's metric snapshot; offline or stale (>90s) nodes
// return status="unknown" with nil metric fields so 0% is never fabricated.
func GetNodeMetricsSnapshot(tx *gorm.DB, nodeID string, now time.Time) (*NodeMetricsSnapshot, error) {
	var node domain.ClusterNode
	if err := tx.First(&node, "id = ?", nodeID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, agentError("NOT_FOUND", "节点不存在")
		}
		return nil, err
	}
	return buildNodeSnapshot(node, now.UTC()), nil
}

func buildNodeSnapshot(node domain.ClusterNode, now time.Time) *NodeMetricsSnapshot {
	snap := &NodeMetricsSnapshot{
		NodeID:          node.ID,
		ClusterID:       node.ClusterID,
		NodeName:        node.Name,
		NodeStatus:      node.Status,
		Status:          "unknown",
		LastHeartbeatAt: node.LastHeartbeatAt,
	}
	stale := node.LastHeartbeatAt == nil || now.Sub(node.LastHeartbeatAt.UTC()) > 90*time.Second
	if node.Status == "offline" || node.Status == "pending" || node.Status == "revoked" || stale {
		return snap
	}
	if node.LastCPUPercent == nil && node.LastMemoryUsedBytes == nil && node.LastDiskUsedBytes == nil {
		return snap
	}
	snap.Status = "ok"
	snap.CPUPercent = node.LastCPUPercent
	snap.MemoryUsedBytes = node.LastMemoryUsedBytes
	snap.DiskUsedBytes = node.LastDiskUsedBytes
	snap.MemoryPercent = node.LastMemoryPercent
	snap.DiskPercent = node.LastDiskPercent
	if node.LastDiskPercent != nil && *node.LastDiskPercent > 95.0 {
		snap.WriteProtected = true
	}
	return snap
}

// CreateAlertRule creates a validated threshold alert rule.
func CreateAlertRule(tx *gorm.DB, in CreateAlertRuleInput) (*domain.AlertRule, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !validEntityName(in.Name) || !validUUID(in.CreatedBy) {
		return nil, clusterError("VALIDATION_FAILED", "告警规则名称或创建人无效")
	}
	switch in.Metric {
	case "node_offline", "cpu_percent", "memory_percent", "disk_percent", "release_failed", "scan_failed":
	default:
		return nil, clusterError("VALIDATION_FAILED", "不支持的告警指标类型")
	}
	if in.Severity != "warning" && in.Severity != "critical" {
		return nil, clusterError("VALIDATION_FAILED", "告警级别须为 warning 或 critical")
	}
	if in.DurationSeconds < 0 || in.DurationSeconds > 86400 || math.IsNaN(in.Threshold) {
		return nil, clusterError("VALIDATION_FAILED", "告警阈值或持续时间无效")
	}
	if in.ProjectID != "" {
		if err := validateClusterProjectAndCreator(tx, in.ProjectID, in.CreatedBy); err != nil {
			return nil, err
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	rule := domain.AlertRule{
		ID:              uuid.NewString(),
		ProjectID:       in.ProjectID,
		Name:            in.Name,
		Metric:          in.Metric,
		Threshold:       in.Threshold,
		DurationSeconds: in.DurationSeconds,
		Severity:        in.Severity,
		Enabled:         enabled,
		CreatedBy:       in.CreatedBy,
		CreatedAt:       now,
	}
	if err := tx.Create(&rule).Error; err != nil {
		return nil, err
	}
	return &rule, nil
}

func upsertAlertEvent(tx *gorm.DB, rule domain.AlertRule, nodeID, projectID, fingerprint, message string, firing bool, now time.Time) (fired bool, resolved bool, err error) {
	var existing domain.AlertEvent
	err = tx.Where("fingerprint = ?", fingerprint).First(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if !firing {
			return false, false, nil
		}
		ev := domain.AlertEvent{
			ID:          uuid.NewString(),
			RuleID:      rule.ID,
			NodeID:      nodeID,
			ProjectID:   projectID,
			Fingerprint: fingerprint,
			Status:      "firing",
			Message:     message,
			FiredAt:     now,
		}
		if createErr := tx.Create(&ev).Error; createErr != nil {
			return false, false, createErr
		}
		return true, false, nil
	} else if err != nil {
		return false, false, err
	}
	if existing.Status == "suppressed" {
		return false, false, nil
	}
	if firing {
		if existing.Status != "firing" {
			if err := tx.Model(&existing).Updates(map[string]any{
				"status":      "firing",
				"message":     message,
				"fired_at":    now,
				"resolved_at": nil,
			}).Error; err != nil {
				return false, false, err
			}
			return true, false, nil
		}
		return false, false, nil
	}
	if existing.Status == "firing" {
		if err := tx.Model(&existing).Updates(map[string]any{
			"status":      "resolved",
			"resolved_at": now,
		}).Error; err != nil {
			return false, false, err
		}
		return false, true, nil
	}
	return false, false, nil
}

func nodeMetricSustained(tx *gorm.DB, node domain.ClusterNode, metric string, threshold float64, durationSeconds int, now time.Time) (bool, float64, error) {
	var current *float64
	switch metric {
	case "cpu_percent":
		current = node.LastCPUPercent
	case "memory_percent":
		current = node.LastMemoryPercent
	case "disk_percent":
		current = node.LastDiskPercent
	}
	if current == nil || *current <= threshold {
		return false, 0, nil
	}
	if durationSeconds <= 0 {
		return true, *current, nil
	}
	since := now.Add(-time.Duration(durationSeconds) * time.Second)
	var samples []domain.MetricSample
	if err := tx.Where("node_id = ? AND sampled_at >= ?", node.ID, since).Order("sampled_at ASC").Find(&samples).Error; err != nil {
		return false, 0, err
	}
	if len(samples) == 0 {
		return false, *current, nil
	}
	for _, s := range samples {
		var val *float64
		switch metric {
		case "cpu_percent":
			val = s.CPUPercent
		case "memory_percent":
			val = s.MemoryPercent
		case "disk_percent":
			val = s.DiskPercent
		}
		if val == nil || *val <= threshold {
			return false, *current, nil
		}
	}
	return true, *current, nil
}

// EvaluateNodeHealthAndAlerts transitions nodes past 30s/90s heartbeat thresholds
// to suspect/offline and evaluates all enabled alert rules.
func EvaluateNodeHealthAndAlerts(tx *gorm.DB, now time.Time) (*HealthEvaluationResult, error) {
	now = now.UTC()
	var nodes []domain.ClusterNode
	if err := tx.Where("status IN ?", []string{"active", "suspect", "offline"}).Find(&nodes).Error; err != nil {
		return nil, err
	}
	result := &HealthEvaluationResult{}
	nodeClusterProject := map[string]string{}
	var clusters []domain.Cluster
	if err := tx.Find(&clusters).Error; err != nil {
		return nil, err
	}
	for _, c := range clusters {
		nodeClusterProject[c.ID] = c.ProjectID
	}

	for i := range nodes {
		n := &nodes[i]
		if n.LastHeartbeatAt == nil {
			continue
		}
		age := now.Sub(n.LastHeartbeatAt.UTC())
		switch {
		case age > 90*time.Second:
			if n.Status != "offline" {
				if err := tx.Model(n).Updates(map[string]any{"status": "offline", "updated_at": now}).Error; err != nil {
					return nil, err
				}
				n.Status = "offline"
				result.OfflineNodes++
			}
		case age > 30*time.Second:
			if n.Status == "active" {
				if err := tx.Model(n).Updates(map[string]any{"status": "suspect", "updated_at": now}).Error; err != nil {
					return nil, err
				}
				n.Status = "suspect"
				result.SuspectNodes++
			}
		}
	}

	var rules []domain.AlertRule
	if err := tx.Where("enabled = ?", true).Find(&rules).Error; err != nil {
		return nil, err
	}
	for _, rule := range rules {
		switch rule.Metric {
		case "node_offline", "cpu_percent", "memory_percent", "disk_percent":
			for _, n := range nodes {
				projID := nodeClusterProject[n.ClusterID]
				if rule.ProjectID != "" && projID != rule.ProjectID {
					continue
				}
				fp := fmt.Sprintf("rule:%s:node:%s", rule.ID, n.ID)
				firing := false
				msg := ""
				if rule.Metric == "node_offline" {
					if n.Status == "offline" && n.LastHeartbeatAt != nil && now.Sub(n.LastHeartbeatAt.UTC()) >= 90*time.Second+time.Duration(rule.DurationSeconds)*time.Second {
						firing = true
						msg = fmt.Sprintf("node %s heartbeat offline for %s", n.Name, now.Sub(n.LastHeartbeatAt.UTC()).Round(time.Second))
					}
				} else if n.Status != "offline" && n.LastHeartbeatAt != nil && now.Sub(n.LastHeartbeatAt.UTC()) <= 90*time.Second {
					sustained, val, err := nodeMetricSustained(tx, n, rule.Metric, rule.Threshold, rule.DurationSeconds, now)
					if err != nil {
						return nil, err
					}
					if sustained {
						firing = true
						if rule.Metric == "disk_percent" && val > 95.0 {
							msg = fmt.Sprintf("node %s %s %.1f%% exceeded %.1f%% (write-protect triggered)", n.Name, rule.Metric, val, rule.Threshold)
						} else {
							msg = fmt.Sprintf("node %s %s %.1f%% exceeded %.1f%%", n.Name, rule.Metric, val, rule.Threshold)
						}
					}
				}
				fired, resolved, err := upsertAlertEvent(tx, rule, n.ID, projID, fp, msg, firing, now)
				if err != nil {
					return nil, err
				}
				if fired {
					result.FiredAlerts++
				}
				if resolved {
					result.ResolvedAlerts++
				}
			}
		case "scan_failed":
			q := tx.Model(&domain.ScanReport{}).Where("status = ?", "failed")
			if rule.ProjectID != "" {
				q = q.Where("project_id = ?", rule.ProjectID)
			}
			var count int64
			if err := q.Count(&count).Error; err != nil {
				return nil, err
			}
			fp := fmt.Sprintf("rule:%s:project:%s:scan_failed", rule.ID, rule.ProjectID)
			fired, resolved, err := upsertAlertEvent(tx, rule, "", rule.ProjectID, fp, fmt.Sprintf("%d failed image scans detected", count), float64(count) > rule.Threshold, now)
			if err != nil {
				return nil, err
			}
			if fired {
				result.FiredAlerts++
			}
			if resolved {
				result.ResolvedAlerts++
			}
		case "release_failed":
			q := tx.Model(&domain.NodeCommand{}).Where("status = ?", "failed")
			if rule.ProjectID != "" {
				q = q.Where("project_id = ?", rule.ProjectID)
			}
			var count int64
			if err := q.Count(&count).Error; err != nil {
				return nil, err
			}
			fp := fmt.Sprintf("rule:%s:project:%s:release_failed", rule.ID, rule.ProjectID)
			fired, resolved, err := upsertAlertEvent(tx, rule, "", rule.ProjectID, fp, fmt.Sprintf("%d failed commands detected", count), float64(count) > rule.Threshold, now)
			if err != nil {
				return nil, err
			}
			if fired {
				result.FiredAlerts++
			}
			if resolved {
				result.ResolvedAlerts++
			}
		}
	}
	return result, nil
}
