package application

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type clusterTestEnv struct {
	db      *gorm.DB
	keyring *SecretKeyring
	admin   domain.User
	dev     domain.User
	opUser  domain.User
	project domain.Project
	team    domain.Team
}

func newClusterTestEnv(t *testing.T) clusterTestEnv {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "clusters.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { sqlDB.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "master.json")
	if err := InitSecretKeyring(keyPath); err != nil {
		t.Fatal(err)
	}
	ring, err := LoadSecretKeyring(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	admin := domain.User{ID: uuid.NewString(), Username: "admin", DisplayName: "Admin", PasswordHash: PasswordHash("InitialPassword_123"), Role: "system_admin", Status: "active", CreatedAt: now}
	dev := domain.User{ID: uuid.NewString(), Username: "dev1", DisplayName: "Dev", PasswordHash: PasswordHash("InitialPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	opUser := domain.User{ID: uuid.NewString(), Username: "op1", DisplayName: "ClusterOp", PasswordHash: PasswordHash("InitialPassword_123"), Role: "user", Status: "active", CreatedAt: now}
	for _, u := range []domain.User{admin, dev, opUser} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}
	proj := domain.Project{ID: uuid.NewString(), Name: "Core", Slug: "core-app", Revision: 1, CreatedAt: now}
	if err := db.Create(&proj).Error; err != nil {
		t.Fatal(err)
	}
	team := domain.Team{ID: uuid.NewString(), ProjectID: proj.ID, Name: "Core Team"}
	if err := db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	for _, m := range []domain.ProjectMember{
		{ProjectID: proj.ID, UserID: admin.ID, Role: "project_owner"},
		{ProjectID: proj.ID, UserID: dev.ID, Role: "developer"},
		{ProjectID: proj.ID, UserID: opUser.ID, Role: "maintainer"},
	} {
		if err := db.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
	}
	return clusterTestEnv{db: db, keyring: ring, admin: admin, dev: dev, opUser: opUser, project: proj, team: team}
}

func clusterCode(err error) string {
	var ce *ClusterError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestClusterImportValidationAndInstallStateMachine(t *testing.T) {
	env := newClusterTestEnv(t)

	// Reject loopback / metadata api_endpoint.
	for _, badEndpoint := range []string{
		"https://127.0.0.1:6443",
		"https://localhost:6443",
		"https://169.254.169.254/latest",
		"http://10.0.0.5:6443",
	} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := CreateManagedCluster(tx, CreateClusterInput{
				ProjectID:    env.project.ID,
				Name:         "bad-ep-" + uuid.NewString()[:8],
				RuntimeKind:  "kubernetes",
				Distribution: "k3s",
				APIEndpoint:  badEndpoint,
				CreatedBy:    env.admin.ID,
			})
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("accepted unsafe endpoint %s: %v", badEndpoint, err)
		}
	}

	// Reject unsafe kubeconfig vectors (exec, auth-provider, cmd-path, file paths).
	badKubeconfigs := []string{
		"apiVersion: v1\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.0.10:6443\nusers:\n- name: u1\n  user:\n    exec:\n      command: /bin/sh\n",
		"apiVersion: v1\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.0.10:6443\nusers:\n- name: u1\n  user:\n    auth-provider:\n      name: oidc\n",
		"apiVersion: v1\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.0.10:6443\nusers:\n- name: u1\n  user:\n    cmd-path: /usr/bin/kubectl\n",
		"apiVersion: v1\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.0.10:6443\n    certificate-authority: /etc/kubernetes/pki/ca.crt\n",
		"apiVersion: v1\nclusters:\n- name: c1\n  cluster:\n    server: https://10.20.0.10:6443\nusers:\n- name: u1\n  user:\n    client-certificate: /root/client.crt\n",
	}
	for i, kc := range badKubeconfigs {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := ImportCluster(tx, env.keyring, ImportClusterInput{
				ProjectID:    env.project.ID,
				Name:         "bad-kc-" + string(rune('a'+i)),
				RuntimeKind:  "kubernetes",
				Distribution: "upstream",
				Kubeconfig:   kc,
				CreatedBy:    env.admin.ID,
			})
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("accepted unsafe kubeconfig %d: %v", i, err)
		}
	}

	// Valid kubeconfig is encrypted via SecretKeyring.
	goodKC := `{"apiVersion":"v1","kind":"Config","clusters":[{"name":"c1","cluster":{"server":"https://10.20.0.10:6443","certificate-authority-data":"dGVzdA=="}}],"users":[{"name":"u1","user":{"token":"secret-tok"}}]}`
	var imported *domain.Cluster
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		imported, e = ImportCluster(tx, env.keyring, ImportClusterInput{
			ProjectID:    env.project.ID,
			Name:         "imported-k8s",
			RuntimeKind:  "kubernetes",
			Distribution: "upstream",
			Kubeconfig:   goodKC,
			K8sVersion:   "v1.31.1",
			CNI:          "cilium",
			CreatedBy:    env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if imported.Status != "imported" || len(imported.KubeconfigCiphertext) == 0 {
		t.Fatalf("expected encrypted imported cluster: %+v", imported)
	}
	plain, err := DecryptClusterKubeconfig(env.db, env.keyring, imported.ID)
	if err != nil || plain != goodKC {
		t.Fatalf("kubeconfig decrypt mismatch: %v", err)
	}

	// Managed cluster install state machine: planned -> preflight -> downloading -> verifying -> installing -> joining -> validating -> succeeded.
	var managed *domain.Cluster
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		managed, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:    env.project.ID,
			Name:         "managed-k3s",
			RuntimeKind:  "kubernetes",
			Distribution: "k3s",
			APIEndpoint:  "https://10.20.0.20:6443",
			CreatedBy:    env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	// Skipping stage MUST fail.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := RunClusterInstallStage(tx, ClusterInstallStageInput{
			ClusterID: managed.ID,
			Stage:     "installing",
			Revision:  managed.Revision,
			ActorID:   env.admin.ID,
		})
		return e
	}); clusterCode(err) != "INVALID_STATE" {
		t.Fatalf("allowed skipped install stage: %v", err)
	}

	stages := []string{"preflight", "downloading", "verifying", "installing", "joining", "validating", "succeeded"}
	rev := managed.Revision
	var lastOp *domain.Operation
	for _, st := range stages {
		var res *InstallStageResult
		if err := env.db.Transaction(func(tx *gorm.DB) error {
			var e error
			res, e = RunClusterInstallStage(tx, ClusterInstallStageInput{
				ClusterID: managed.ID,
				Stage:     st,
				Revision:  rev,
				ActorID:   env.admin.ID,
			})
			return e
		}); err != nil {
			t.Fatalf("stage %s failed: %v", st, err)
		}
		rev = res.Cluster.Revision
		lastOp = res.Operation
	}
	if lastOp == nil || lastOp.Status != "succeeded" || lastOp.Stage != "succeeded" {
		t.Fatalf("expected succeeded operation: %+v", lastOp)
	}
}

func TestNodeCommandsRBACAndShellRejection(t *testing.T) {
	env := newClusterTestEnv(t)
	var cluster *domain.Cluster
	var node *domain.ClusterNode
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		cluster, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:    env.project.ID,
			Name:         "k8s-cmd",
			RuntimeKind:  "kubernetes",
			Distribution: "k3s",
			CreatedBy:    env.admin.ID,
		})
		if e != nil {
			return e
		}
		node = &domain.ClusterNode{
			ID: uuid.NewString(), ClusterID: cluster.ID, Name: "worker-1",
			Role: "worker", Architecture: "amd64", OS: "linux", Status: "active",
			LabelsJSON: "{}", TaintsJSON: "[]", Revision: 1,
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		}
		return tx.Create(node).Error
	}); err != nil {
		t.Fatal(err)
	}

	// Ordinary developer MUST NEVER cordon/drain/taint.
	for _, action := range []string{"cordon", "drain", "taint"} {
		payload := json.RawMessage(`{}`)
		if action == "taint" {
			payload = json.RawMessage(`{"taints":[{"key":"dedicated","value":"gpu","effect":"NoSchedule"}]}`)
		}
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := CreateNodeCommand(tx, CreateNodeCommandInput{
				NodeID:         node.ID,
				Action:         action,
				IdempotencyKey: "dev-" + action + "-123456",
				Payload:        payload,
				ActorID:        env.dev.ID,
			})
			return e
		})
		if clusterCode(err) != "FORBIDDEN" {
			t.Fatalf("developer allowed %s: %v", action, err)
		}
	}

	// Grant opUser cluster_operator policy (cluster:manage on node).
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateResourcePolicy(tx, env.admin.ID, CreateResourcePolicyInput{
			ProjectID:    env.project.ID,
			SubjectType:  "user",
			SubjectID:    env.opUser.ID,
			Effect:       "allow",
			Action:       "cluster:manage",
			ResourceType: "node",
			ResourceID:   "*",
			ClusterID:    cluster.ID,
			Namespace:    "*",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// cluster_operator CAN cordon.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateNodeCommand(tx, CreateNodeCommandInput{
			NodeID:         node.ID,
			Action:         "cordon",
			IdempotencyKey: "op-cordon-12345678",
			Payload:        json.RawMessage(`{"reason":"maintenance"}`),
			ActorID:        env.opUser.ID,
		})
		return e
	}); err != nil {
		t.Fatalf("cluster_operator failed cordon: %v", err)
	}

	// Reject raw shell strings / non-allowlisted action.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateNodeCommand(tx, CreateNodeCommandInput{
			NodeID:         node.ID,
			Action:         "exec_shell",
			IdempotencyKey: "bad-act-12345678",
			Payload:        json.RawMessage(`{"shell":"rm -rf /"}`),
			ActorID:        env.admin.ID,
		})
		return e
	}); clusterCode(err) != "VALIDATION_FAILED" {
		t.Fatalf("accepted non-allowlisted action: %v", err)
	}
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateNodeCommand(tx, CreateNodeCommandInput{
			NodeID:         node.ID,
			Action:         "cordon",
			IdempotencyKey: "bad-shell-12345678",
			Payload:        json.RawMessage(`{"shell":"echo pwned","reason":"ok"}`),
			ActorID:        env.admin.ID,
		})
		return e
	}); clusterCode(err) != "VALIDATION_FAILED" {
		t.Fatalf("accepted raw shell field: %v", err)
	}
}

func TestDockerGovernanceAndRegistryRobots(t *testing.T) {
	env := newClusterTestEnv(t)
	var cluster *domain.Cluster
	var node *domain.ClusterNode
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		cluster, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:    env.project.ID,
			Name:         "docker-prod",
			RuntimeKind:  "docker",
			Distribution: "other",
			CreatedBy:    env.admin.ID,
		})
		if e != nil {
			return e
		}
		node = &domain.ClusterNode{
			ID: uuid.NewString(), ClusterID: cluster.ID, Name: "docker-1",
			Role: "docker_host", Architecture: "amd64", OS: "linux", Status: "active",
			LabelsJSON: "{}", TaintsJSON: "[]", Revision: 1,
			CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		}
		return tx.Create(node).Error
	}); err != nil {
		t.Fatal(err)
	}

	// Reject docker.sock and root mounts.
	for _, badPath := range []string{"/", "/var/run/docker.sock", "/run/docker.sock", "/etc/passwd"} {
		err := env.db.Transaction(func(tx *gorm.DB) error {
			_, e := GrantDockerMount(tx, GrantDockerMountInput{
				NodeID:    node.ID,
				ProjectID: env.project.ID,
				HostPath:  badPath,
				CreatedBy: env.admin.ID,
			})
			return e
		})
		if clusterCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("accepted dangerous mount path %s: %v", badPath, err)
		}
	}

	// Valid mount grant succeeds.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := GrantDockerMount(tx, GrantDockerMountInput{
			NodeID:    node.ID,
			ProjectID: env.project.ID,
			HostPath:  "/srv/saillet/data",
			CreatedBy: env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// Register docker resource and allocate port; reject collision.
	var res1, res2 *domain.DockerResource
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		res1, e = RegisterDockerResource(tx, RegisterDockerResourceInput{
			NodeID: node.ID, ProjectID: env.project.ID, TeamID: env.team.ID,
			Kind: "container", LogicalName: "api-1", Status: "running",
		})
		if e != nil {
			return e
		}
		res2, e = RegisterDockerResource(tx, RegisterDockerResourceInput{
			NodeID: node.ID, ProjectID: env.project.ID, TeamID: env.team.ID,
			Kind: "container", LogicalName: "api-2", Status: "planned",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := AllocateDockerPort(tx, AllocateDockerPortInput{
			NodeID: node.ID, ProjectID: env.project.ID, Protocol: "tcp",
			HostIP: "0.0.0.0", HostPort: 8080, ResourceID: res1.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := AllocateDockerPort(tx, AllocateDockerPortInput{
			NodeID: node.ID, ProjectID: env.project.ID, Protocol: "tcp",
			HostIP: "10.0.0.5", HostPort: 8080, ResourceID: res2.ID,
		})
		return e
	}); clusterCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("allowed port collision: %v", err)
	}

	// Registry robots: pull-only, 30d default TTL, 24h overlap on rotation, immediate revoke.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateRegistryRobot(tx, CreateRegistryRobotInput{
			ProjectID: env.project.ID, Name: "bad-push", Scopes: "push", CreatedBy: env.admin.ID,
		})
		return e
	}); clusterCode(err) != "VALIDATION_FAILED" {
		t.Fatalf("allowed push scope on robot: %v", err)
	}

	var created *RegistryRobotSecretResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		created, e = CreateRegistryRobot(tx, CreateRegistryRobotInput{
			ProjectID: env.project.ID, Name: "ci-puller", CreatedBy: env.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if created.Robot.Scopes != "pull" || created.Secret == "" {
		t.Fatalf("unexpected robot: %+v", created)
	}
	if _, err := AuthenticateRegistryRobot(env.db, created.Robot.Username, created.Secret); err != nil {
		t.Fatal(err)
	}

	var rotated *RegistryRobotSecretResult
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		var e error
		rotated, e = RotateRegistryRobot(tx, created.Robot.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	// Both old and new secrets work during 24h overlap window.
	if _, err := AuthenticateRegistryRobot(env.db, rotated.Robot.Username, created.Secret); err != nil {
		t.Fatalf("old secret failed during 24h overlap: %v", err)
	}
	if _, err := AuthenticateRegistryRobot(env.db, rotated.Robot.Username, rotated.Secret); err != nil {
		t.Fatalf("new secret failed after rotation: %v", err)
	}

	// Revoke invalidates both immediately.
	if err := env.db.Transaction(func(tx *gorm.DB) error {
		_, e := RevokeRegistryRobot(tx, rotated.Robot.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{created.Secret, rotated.Secret} {
		if _, err := AuthenticateRegistryRobot(env.db, rotated.Robot.Username, s); clusterCode(err) != "INVALID_CREDENTIAL" {
			t.Fatalf("revoked robot secret still authenticated: %v", err)
		}
	}
}
