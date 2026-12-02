package application

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

func TestMetricsDeduplicationOfflineUnknownAndAlerts(t *testing.T) {
	env := newClusterTestEnv(t)
	var cluster *domain.Cluster
	var node *domain.ClusterNode
	now := time.Now().UTC().Truncate(time.Second)

	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		cluster, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:    env.project.ID,
			Name:         "metrics-k8s",
			RuntimeKind:  "kubernetes",
			Distribution: "k3s",
			CreatedBy:    env.admin.ID,
		})
		if e != nil {
			return e
		}
		node = &domain.ClusterNode{
			ID: uuid.NewString(), ClusterID: cluster.ID, Name: "node-metrics",
			Role: "worker", Architecture: "amd64", OS: "linux", Status: "active",
			LabelsJSON: "{}", TaintsJSON: "[]", Revision: 1,
			CreatedAt: now, UpdatedAt: now,
		}
		return tx.Create(node).Error
	}); err != nil {
		t.Fatal(err)
	}

	cpu := 93.5
	memUsed := int64(92 << 30)
	memTotal := int64(100 << 30)
	diskUsed := int64(96 << 30)
	diskTotal := int64(100 << 30)

	// Ingest samples with duplicate sequence.
	var ingestRes *MetricsIngestResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		ingestRes, e = IngestNodeMetrics(tx, node.ID, []MetricSampleInput{
			{Sequence: 1, SampledAt: now.Add(-10 * time.Second), CPUPercent: &cpu, MemoryUsedBytes: &memUsed, MemoryTotalBytes: &memTotal, DiskUsedBytes: &diskUsed, DiskTotalBytes: &diskTotal},
			{Sequence: 1, SampledAt: now.Add(-10 * time.Second), CPUPercent: &cpu},
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if ingestRes.Accepted != 1 || ingestRes.Duplicates != 1 {
		t.Fatalf("expected 1 accepted, 1 duplicate, got %+v", ingestRes)
	}

	// Create CPU (>90%), Disk warn (>85%), Disk critical (>95%), and offline alert rules.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		for _, r := range []CreateAlertRuleInput{
			{ProjectID: env.project.ID, Name: "high-cpu", Metric: "cpu_percent", Threshold: 90, DurationSeconds: 0, Severity: "warning", CreatedBy: env.admin.ID},
			{ProjectID: env.project.ID, Name: "disk-warn", Metric: "disk_percent", Threshold: 85, DurationSeconds: 0, Severity: "warning", CreatedBy: env.admin.ID},
			{ProjectID: env.project.ID, Name: "disk-crit", Metric: "disk_percent", Threshold: 95, DurationSeconds: 0, Severity: "critical", CreatedBy: env.admin.ID},
			{ProjectID: env.project.ID, Name: "node-down", Metric: "node_offline", Threshold: 1, DurationSeconds: 0, Severity: "critical", CreatedBy: env.admin.ID},
		} {
			if _, e := CreateAlertRule(tx, r); e != nil {
				return e
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Online evaluation fires CPU and Disk alerts.
	var eval1 *HealthEvaluationResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		eval1, e = EvaluateNodeHealthAndAlerts(tx, now)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if eval1.FiredAlerts != 3 {
		t.Fatalf("expected 3 fired alerts (cpu, disk warn, disk crit), got %+v", eval1)
	}

	snapOnline, err := GetNodeMetricsSnapshot(env.db, node.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapOnline.Status != "ok" || !snapOnline.WriteProtected || snapOnline.CPUPercent == nil || *snapOnline.CPUPercent != 93.5 {
		t.Fatalf("unexpected online snapshot: %+v", snapOnline)
	}

	// Simulate > 30s without heartbeat -> suspect.
	var evalSuspect *HealthEvaluationResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		evalSuspect, e = EvaluateNodeHealthAndAlerts(tx, now.Add(45*time.Second))
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if evalSuspect.SuspectNodes != 1 {
		t.Fatalf("expected 1 suspect node, got %+v", evalSuspect)
	}

	// Simulate > 90s without heartbeat -> offline, fires node_offline, resolves stale metric alerts,
	// and snapshot returns status="unknown" with nil metrics (never 0%).
	var evalOffline *HealthEvaluationResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		evalOffline, e = EvaluateNodeHealthAndAlerts(tx, now.Add(120*time.Second))
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if evalOffline.OfflineNodes != 1 || evalOffline.FiredAlerts != 1 {
		t.Fatalf("expected 1 offline node and 1 offline alert, got %+v", evalOffline)
	}

	snapOffline, err := GetNodeMetricsSnapshot(env.db, node.ID, now.Add(120*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if snapOffline.Status != "unknown" || snapOffline.NodeStatus != "offline" || snapOffline.CPUPercent != nil || snapOffline.MemoryUsedBytes != nil || snapOffline.DiskUsedBytes != nil {
		t.Fatalf("offline node must return unknown and nil metrics, got %+v", snapOffline)
	}
}
