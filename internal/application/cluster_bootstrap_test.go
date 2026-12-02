package application

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
)

func TestCreateManagedClusterBootstrapMethod(t *testing.T) {
	env := newClusterTestEnv(t)

	for _, bm := range []string{"", "k3s_native", "k3s_docker", "kubeadm"} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			c, e := CreateManagedCluster(tx, CreateClusterInput{
				ProjectID:       env.project.ID,
				Name:            "bm-" + uuid.NewString()[:8],
				RuntimeKind:     "kubernetes",
				Distribution:    "k3s",
				BootstrapMethod: bm,
				CreatedBy:       env.admin.ID,
			})
			if e != nil {
				return e
			}
			if c.BootstrapMethod != bm {
				t.Fatalf("expected bootstrap_method %q, got %q", bm, c.BootstrapMethod)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("CreateManagedCluster(%q) failed: %v", bm, err)
		}
	}

	// Reject invalid bootstrap_method or bootstrap_method on docker runtime.
	for _, tc := range []CreateClusterInput{
		{ProjectID: env.project.ID, Name: "bad-bm-1", RuntimeKind: "kubernetes", Distribution: "k3s", BootstrapMethod: "helm", CreatedBy: env.admin.ID},
		{ProjectID: env.project.ID, Name: "bad-bm-2", RuntimeKind: "docker", Distribution: "other", BootstrapMethod: "k3s_native", CreatedBy: env.admin.ID},
	} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := CreateManagedCluster(tx, tc)
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("expected VALIDATION_FAILED for %+v, got %v", tc, err)
		}
	}
}

func TestGenerateClusterBootstrapCommandPlansAndValidation(t *testing.T) {
	env := newClusterTestEnv(t)
	var cluster *domain.Cluster
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		cluster, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:       env.project.ID,
			Name:            "boot-k8s",
			RuntimeKind:     "kubernetes",
			Distribution:    "k3s",
			BootstrapMethod: "k3s_native",
			CreatedBy:       env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Plan A (k3s_native) control_plane new with defaults (cn, amd64, cp-1).
	var planACPCN *BootstrapCommandResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		planACPCN, e = GenerateClusterBootstrapCommand(tx, GenerateBootstrapCommandInput{
			ClusterID:     cluster.ID,
			Role:          "control_plane",
			Mode:          "k3s_native",
			CreatedBy:     env.admin.ID,
			PublicURL:     "https://saillet.example.com",
			AgentEndpoint: "https://saillet.example.com:8444",
			ServerCAPEM:   "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
		})
		return e
	}); err != nil {
		t.Fatalf("Plan A control_plane cn failed: %v", err)
	}
	if planACPCN.Node.Name != "cp-1" || planACPCN.Mirror != "cn" || planACPCN.Node.Architecture != "amd64" || planACPCN.BootstrapToken == "" {
		t.Fatalf("unexpected Plan A defaults: %+v", planACPCN)
	}
	for _, substr := range []string{
		"INSTALL_K3S_MIRROR=cn",
		"https://rancher-mirror.rancher.cn/k3s/k3s-install.sh",
		"saillet-agent enroll",
		"saillet-agent bootstrap-report",
		"--method 'k3s_native'",
	} {
		if !strings.Contains(planACPCN.Command, substr) {
			t.Fatalf("Plan A cn command missing %q:\n%s", substr, planACPCN.Command)
		}
	}

	// Re-issuing with same pending node_name upserts node and rotates bootstrap token cleanly.
	var planACPOfficial *BootstrapCommandResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		planACPOfficial, e = GenerateClusterBootstrapCommand(tx, GenerateBootstrapCommandInput{
			ClusterID:     cluster.ID,
			Role:          "control_plane",
			Mode:          "k3s_native",
			Mirror:        "official",
			NodeName:      "cp-1",
			Architecture:  "arm64",
			CreatedBy:     env.admin.ID,
			PublicURL:     "https://saillet.example.com",
			AgentEndpoint: "https://saillet.example.com:8444",
		})
		return e
	}); err != nil {
		t.Fatalf("Plan A upsert cp-1 failed: %v", err)
	}
	if planACPOfficial.Node.ID != planACPCN.Node.ID || planACPOfficial.BootstrapToken == planACPCN.BootstrapToken || planACPOfficial.Node.Architecture != "arm64" {
		t.Fatalf("expected pending node reuse and new token: old=%+v new=%+v", planACPCN, planACPOfficial)
	}
	if !strings.Contains(planACPOfficial.Command, "https://get.k3s.io") || strings.Contains(planACPOfficial.Command, "INSTALL_K3S_MIRROR=cn") {
		t.Fatalf("unexpected official Plan A command:\n%s", planACPOfficial.Command)
	}

	// 2. Plan A existing_cluster MUST NOT reinstall K3s.
	var planAExisting *BootstrapCommandResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		planAExisting, e = GenerateClusterBootstrapCommand(tx, GenerateBootstrapCommandInput{
			ClusterID:       cluster.ID,
			Role:            "control_plane",
			Mode:            "k3s_native",
			ExistingCluster: true,
			CreatedBy:       env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatalf("Plan A existing_cluster failed: %v", err)
	}
	if planAExisting.Node.Name != "cp-2" {
		t.Fatalf("expected auto cp-2, got %s", planAExisting.Node.Name)
	}
	if strings.Contains(planAExisting.Command, "k3s-install.sh") || strings.Contains(planAExisting.Command, "get.k3s.io") {
		t.Fatalf("existing_cluster must not reinstall k3s:\n%s", planAExisting.Command)
	}
	for _, substr := range []string{"/etc/rancher/k3s/k3s.yaml", "/var/lib/rancher/k3s/server/node-token", "saillet-agent bootstrap-report"} {
		if !strings.Contains(planAExisting.Command, substr) {
			t.Fatalf("Plan A existing missing %q:\n%s", substr, planAExisting.Command)
		}
	}

	// 3. Plan A worker.
	var planAWorker *BootstrapCommandResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		planAWorker, e = GenerateClusterBootstrapCommand(tx, GenerateBootstrapCommandInput{
			ClusterID: cluster.ID,
			Role:      "worker",
			Mode:      "k3s_native",
			Mirror:    "cn",
			CreatedBy: env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatalf("Plan A worker failed: %v", err)
	}
	if planAWorker.Node.Name != "worker-1" || planAWorker.HasJoinConfig {
		t.Fatalf("unexpected Plan A worker result: %+v", planAWorker)
	}
	for _, substr := range []string{"saillet-agent fetch-join-config", `K3S_URL="$MASTER_URL"`, `K3S_TOKEN="$JOIN_TOKEN"`} {
		if !strings.Contains(planAWorker.Command, substr) {
			t.Fatalf("Plan A worker missing %q:\n%s", substr, planAWorker.Command)
		}
	}

	// 4. Plan B (k3s_docker): new control_plane, existing_cluster, worker.
	for _, tc := range []struct {
		name     string
		in       GenerateBootstrapCommandInput
		mustHave []string
		mustNot  []string
	}{
		{
			name: "k3s_docker control_plane cn",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "control_plane", Mode: "k3s_docker", Mirror: "cn", CreatedBy: env.admin.ID,
			},
			mustHave: []string{"command -v docker", DefaultK3sImageCN, "docker run -d --name saillet-k3s-server", "--privileged", "saillet-agent bootstrap-report"},
		},
		{
			name: "k3s_docker control_plane existing",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "control_plane", Mode: "k3s_docker", Mirror: "official", ExistingCluster: true, CreatedBy: env.admin.ID,
			},
			mustHave: []string{"command -v docker", "docker exec", "saillet-agent bootstrap-report"},
			mustNot:  []string{"docker run -d --name saillet-k3s-server"},
		},
		{
			name: "k3s_docker worker official",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "worker", Mode: "k3s_docker", Mirror: "official", CreatedBy: env.admin.ID,
			},
			mustHave: []string{"command -v docker", DefaultK3sImageOfficial, "saillet-agent fetch-join-config", "docker run -d --name saillet-k3s-agent"},
		},
	} {
		var res *BootstrapCommandResult
		if err := env.db.Transaction(func(tx *gorm.DB) error {
			var e error
			res, e = GenerateClusterBootstrapCommand(tx, tc.in)
			return e
		}); err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		for _, m := range tc.mustHave {
			if !strings.Contains(res.Command, m) {
				t.Fatalf("%s missing %q:\n%s", tc.name, m, res.Command)
			}
		}
		for _, nm := range tc.mustNot {
			if strings.Contains(res.Command, nm) {
				t.Fatalf("%s unexpectedly contained %q:\n%s", tc.name, nm, res.Command)
			}
		}
	}

	// 5. Plan C (kubeadm): control_plane new cn, control_plane existing, worker.
	for _, tc := range []struct {
		name     string
		in       GenerateBootstrapCommandInput
		mustHave []string
		mustNot  []string
	}{
		{
			name: "kubeadm control_plane cn",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "control_plane", Mode: "kubeadm", Mirror: "cn", CreatedBy: env.admin.ID,
			},
			mustHave: []string{"mirrors.aliyun.com/kubernetes-new", "registry.aliyuncs.com/google_containers", "kubeadm init --pod-network-cidr='10.244.0.0/16'", "kube-flannel.yml", "kubeadm token create --print-join-command", "saillet-agent bootstrap-report"},
		},
		{
			name: "kubeadm control_plane existing",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "control_plane", Mode: "kubeadm", Mirror: "official", ExistingCluster: true, CreatedBy: env.admin.ID,
			},
			mustHave: []string{"/etc/kubernetes/admin.conf", "kubeadm token create --print-join-command", "saillet-agent bootstrap-report"},
			mustNot:  []string{"kubeadm init"},
		},
		{
			name: "kubeadm worker official",
			in: GenerateBootstrapCommandInput{
				ClusterID: cluster.ID, Role: "worker", Mode: "kubeadm", Mirror: "official", CreatedBy: env.admin.ID,
			},
			mustHave: []string{"pkgs.k8s.io", "saillet-agent fetch-join-config", "--field join_command", "kubeadm join "},
		},
	} {
		var res *BootstrapCommandResult
		if err := env.db.Transaction(func(tx *gorm.DB) error {
			var e error
			res, e = GenerateClusterBootstrapCommand(tx, tc.in)
			return e
		}); err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		for _, m := range tc.mustHave {
			if !strings.Contains(res.Command, m) {
				t.Fatalf("%s missing %q:\n%s", tc.name, m, res.Command)
			}
		}
		for _, nm := range tc.mustNot {
			if strings.Contains(res.Command, nm) {
				t.Fatalf("%s unexpectedly contained %q:\n%s", tc.name, nm, res.Command)
			}
		}
	}

	// 6. Reject invalid arguments and shell metacharacters.
	for _, bad := range []GenerateBootstrapCommandInput{
		{ClusterID: cluster.ID, Role: "admin", Mode: "k3s_native", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "worker", Mode: "unknown", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "worker", Mode: "k3s_native", Mirror: "bad", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "worker", Mode: "k3s_native", Architecture: "386", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "worker", Mode: "k3s_native", NodeName: "bad;rm -rf /", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "control_plane", Mode: "kubeadm", PodCIDR: "not-a-cidr", CreatedBy: env.admin.ID},
		{ClusterID: cluster.ID, Role: "control_plane", Mode: "k3s_docker", K3sImage: "bad image;id", CreatedBy: env.admin.ID},
	} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := GenerateClusterBootstrapCommand(tx, bad)
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("expected VALIDATION_FAILED for %+v, got %v", bad, err)
		}
	}
}

func TestJoinConfigEncryptionAndBootstrapReport(t *testing.T) {
	env := newClusterTestEnv(t)
	var clusterA, clusterB *domain.Cluster
	var nodeA, nodeB *domain.ClusterNode
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		clusterA, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID: env.project.ID, Name: "join-a", RuntimeKind: "kubernetes", Distribution: "upstream", CreatedBy: env.admin.ID,
		})
		if e != nil {
			return e
		}
		clusterB, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID: env.project.ID, Name: "join-b", RuntimeKind: "kubernetes", Distribution: "k3s", CreatedBy: env.admin.ID,
		})
		if e != nil {
			return e
		}
		now := time.Now().UTC()
		nodeA = &domain.ClusterNode{
			ID: uuid.NewString(), ClusterID: clusterA.ID, Name: "cp-a", Role: "control_plane",
			Architecture: "amd64", OS: "linux", Status: "active", LabelsJSON: "{}", TaintsJSON: "[]", Revision: 1, CreatedAt: now, UpdatedAt: now,
		}
		nodeB = &domain.ClusterNode{
			ID: uuid.NewString(), ClusterID: clusterB.ID, Name: "cp-b", Role: "control_plane",
			Architecture: "amd64", OS: "linux", Status: "active", LabelsJSON: "{}", TaintsJSON: "[]", Revision: 1, CreatedAt: now, UpdatedAt: now,
		}
		if e := tx.Create(nodeA).Error; e != nil {
			return e
		}
		return tx.Create(nodeB).Error
	}); err != nil {
		t.Fatal(err)
	}

	// Reject incomplete join config and unsafe master_url.
	for _, bad := range []SaveClusterJoinConfigInput{
		{ClusterID: clusterA.ID, Method: "k3s_native", MasterURL: "https://10.0.0.10:6443"},
		{ClusterID: clusterA.ID, Method: "k3s_native", MasterURL: "https://127.0.0.1:6443", JoinToken: "tok"},
		{ClusterID: clusterA.ID, Method: "kubeadm", JoinCommand: "kubeadm join 10.0.0.1:6443; id"},
	} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := SaveClusterJoinConfig(tx, env.keyring, bad)
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("expected VALIDATION_FAILED for %+v, got %v", bad, err)
		}
	}

	// Derive master_url from kubeadm join_command when omitted.
	joinCmd := "kubeadm join 10.20.30.40:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:" + strings.Repeat("a", 64)
	var saved *SaveClusterJoinConfigResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		saved, e = SaveClusterJoinConfig(tx, env.keyring, SaveClusterJoinConfigInput{
			ClusterID:   clusterA.ID,
			Method:      "kubeadm",
			JoinCommand: joinCmd,
		})
		return e
	}); err != nil {
		t.Fatalf("SaveClusterJoinConfig failed: %v", err)
	}
	if !saved.HasJoinConfig || saved.MasterURL != "https://10.20.30.40:6443" || saved.BootstrapMethod != "kubeadm" {
		t.Fatalf("unexpected SaveClusterJoinConfig result: %+v", saved)
	}

	// Verify AfterFind populates HasJoinConfig on Get/List and DecryptClusterJoinConfig roundtrips.
	var loaded domain.Cluster
	if err := env.db.First(&loaded, "id = ?", clusterA.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !loaded.HasJoinConfig || loaded.BootstrapMethod != "kubeadm" {
		t.Fatalf("expected AfterFind HasJoinConfig=true, got %+v", loaded)
	}
	_, decrypted, err := DecryptClusterJoinConfig(env.db, env.keyring, clusterA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted.JoinCommand != joinCmd || decrypted.MasterURL != "https://10.20.30.40:6443" || decrypted.JoinToken != "abcdef.0123456789abcdef" {
		t.Fatalf("unexpected decrypted join config: %+v", decrypted)
	}

	// Cross-cluster bootstrap-report MUST be rejected with FORBIDDEN.
	goodKC := "apiVersion: v1\nkind: Config\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.30.40:6443\nusers:\n- name: u1\n  user:\n    token: secret-tok\n"
	err = env.db.Transaction(func(tx *gorm.DB) error {
		_, e := ReportClusterBootstrap(tx, env.keyring, nodeB, ClusterBootstrapReportInput{
			ClusterID:       clusterA.ID,
			APIEndpoint:     "https://10.20.30.40:6443",
			Kubeconfig:      goodKC,
			BootstrapMethod: "kubeadm",
			JoinCommand:     joinCmd,
		})
		return e
	})
	if err == nil || !strings.Contains(err.Error(), "不属于目标集群") {
		t.Fatalf("expected cross-cluster rejection, got %v", err)
	}

	// Valid bootstrap-report from nodeA encrypts kubeconfig & join config and marks cluster ready.
	var rep *ClusterBootstrapReportResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		rep, e = ReportClusterBootstrap(tx, env.keyring, nodeA, ClusterBootstrapReportInput{
			ClusterID:       clusterA.ID,
			APIEndpoint:     "https://10.20.30.40:6443",
			Kubeconfig:      goodKC,
			BootstrapMethod: "kubeadm",
			JoinCommand:     joinCmd,
			K8sVersion:      "v1.31.4",
			CNI:             "flannel",
		})
		return e
	}); err != nil {
		t.Fatalf("ReportClusterBootstrap failed: %v", err)
	}
	if rep.Status != "ready" || rep.InstallStage != "succeeded" || !rep.HasJoinConfig {
		t.Fatalf("unexpected report result: %+v", rep)
	}
	kcPlain, err := DecryptClusterKubeconfig(env.db, env.keyring, clusterA.ID)
	if err != nil || kcPlain != strings.TrimSpace(goodKC) {
		t.Fatalf("kubeconfig decrypt mismatch: %v", err)
	}
}
