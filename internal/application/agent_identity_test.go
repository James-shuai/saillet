package application

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/agentpki"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/migrations"
)

type agentFixture struct {
	db        *gorm.DB
	authority *agentpki.Authority
	admin     domain.User
	project   domain.Project
	cluster   domain.Cluster
}

func newAgentFixture(t *testing.T) agentFixture {
	t.Helper()
	dir := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	t.Cleanup(func() { sqlDB.Close() })
	if err := migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	admin := domain.User{
		ID:           uuid.NewString(),
		Username:     "admin",
		DisplayName:  "Admin",
		PasswordHash: PasswordHash("InitialPassword_123"),
		Role:         "system_admin",
		Status:       "active",
		CreatedAt:    time.Now().UTC(),
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	project := domain.Project{
		ID:        uuid.NewString(),
		Name:      "Cluster Project",
		Slug:      "cluster-proj",
		Revision:  1,
		CreatedAt: time.Now().UTC(),
	}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(dir, "agent-ca")
	if err := agentpki.Init(caDir); err != nil {
		t.Fatal(err)
	}
	authority, err := agentpki.Load(caDir)
	if err != nil {
		t.Fatal(err)
	}
	var cluster *domain.Cluster
	err = db.Transaction(func(tx *gorm.DB) error {
		var e error
		cluster, e = CreateManagedCluster(tx, CreateClusterInput{
			ProjectID:    project.ID,
			Name:         "prod-k3s",
			RuntimeKind:  "kubernetes",
			Distribution: "k3s",
			Topology:     "single",
			CreatedBy:    admin.ID,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return agentFixture{db: db, authority: authority, admin: admin, project: project, cluster: *cluster}
}

func nodeKeyAndCSR(t *testing.T, key ed25519.PrivateKey) (string, string, ed25519.PrivateKey) {
	t.Helper()
	if key == nil {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "untrusted"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pubDER)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})), "sha256:" + hex.EncodeToString(sum[:]), key
}

func parseLeaf(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("missing certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func agentCode(err error) string {
	var ae *AgentError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func TestAgentEnrollmentBindingAndSingleUse(t *testing.T) {
	f := newAgentFixture(t)
	csr, fp, key := nodeKeyAndCSR(t, nil)

	var enr *NodeEnrollmentResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enr, e = CreateNodeEnrollment(tx, CreateNodeEnrollmentInput{
			ClusterID:         f.cluster.ID,
			Name:              "node-1",
			Role:              "control_plane",
			Architecture:      "amd64",
			OS:                "linux",
			PubkeyFingerprint: fp,
			CreatedBy:         f.admin.ID,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}

	// Wrong key fingerprint must fail.
	otherCSR, _, _ := nodeKeyAndCSR(t, nil)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, e := EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         otherCSR,
			OS:             "linux",
			Architecture:   "amd64",
		})
		return e
	})
	if agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("expected INVALID_CREDENTIAL for mismatched fingerprint, got %v", err)
	}

	// Wrong role binding must fail.
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, e := EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         csr,
			Role:           "worker",
			OS:             "linux",
			Architecture:   "amd64",
		})
		return e
	})
	if agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("expected INVALID_CREDENTIAL for mismatched role, got %v", err)
	}

	// Valid enrollment succeeds.
	var enrolled *NodeCertificateResult
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enrolled, e = EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         csr,
			ClusterID:      f.cluster.ID,
			NodeID:         enr.Node.ID,
			Role:           "control_plane",
			OS:             "linux",
			Architecture:   "amd64",
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if enrolled.Node.Status != "active" || enrolled.Node.PubkeyFingerprint != fp {
		t.Fatalf("unexpected enrolled node: %+v", enrolled.Node)
	}

	// Single-use token: second attempt MUST fail.
	secondCSR, _, _ := nodeKeyAndCSR(t, key)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, e := EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         secondCSR,
			OS:             "linux",
			Architecture:   "amd64",
		})
		return e
	})
	if agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("reused single-use token: %v", err)
	}
}

func TestAgentRenewOverlapConfirmRecoverAndRevoke(t *testing.T) {
	f := newAgentFixture(t)
	csr, fp, key := nodeKeyAndCSR(t, nil)
	var enr *NodeEnrollmentResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enr, e = CreateNodeEnrollment(tx, CreateNodeEnrollmentInput{
			ClusterID:         f.cluster.ID,
			Name:              "node-renew",
			Role:              "worker",
			Architecture:      "arm64",
			OS:                "linux",
			PubkeyFingerprint: fp,
			CreatedBy:         f.admin.ID,
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	var enrolled *NodeCertificateResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enrolled, e = EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         csr,
			OS:             "linux",
			Architecture:   "arm64",
		})
		return e
	}); err != nil {
		t.Fatal(err)
	}

	oldLeaf := parseLeaf(t, enrolled.CertificatePEM)
	renewCSR, _, _ := nodeKeyAndCSR(t, key)
	opID := uuid.NewString()

	// Too early (< 12h) must fail.
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RenewNode(tx, f.authority, oldLeaf, NodeRenewInput{CSRPEM: renewCSR, OperationID: opID})
		return e
	})
	if agentCode(err) != "RENEWAL_NOT_DUE" {
		t.Fatalf("expected RENEWAL_NOT_DUE, got %v", err)
	}

	// Simulate 13h elapsed.
	if err := f.db.Model(&domain.NodeCertificate{}).Where("node_id = ?", enrolled.Node.ID).Update("created_at", time.Now().UTC().Add(-13*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	var pending *NodeCertificateResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		pending, e = RenewNode(tx, f.authority, oldLeaf, NodeRenewInput{CSRPEM: renewCSR, OperationID: opID})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if pending.OverlapUntil == nil || pending.Serial == enrolled.Serial {
		t.Fatalf("expected pending cert with overlap window")
	}

	// During 15m overlap window before confirmation, old leaf STILL authenticates.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := AuthenticateNode(tx, oldLeaf, false)
		return e
	}); err != nil {
		t.Fatalf("old cert failed during overlap window: %v", err)
	}

	newLeaf := parseLeaf(t, pending.CertificatePEM)
	// Confirm new certificate.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := ConfirmNodeCertificate(tx, newLeaf, opID)
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// Old leaf MUST be superseded immediately after ConfirmNodeCertificate.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := AuthenticateNode(tx, oldLeaf, false)
		return e
	}); agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("old cert still active after confirmation: %v", err)
	}

	// Recovery with existing node & same key works.
	var recToken *NodeEnrollmentResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		recToken, e = CreateNodeRecovery(tx, enrolled.Node.ID, f.admin.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	// Wrong key cannot recover.
	wrongCSR, _, _ := nodeKeyAndCSR(t, nil)
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RecoverNode(tx, f.authority, NodeRecoverInput{RecoveryToken: recToken.RecoveryToken, CSRPEM: wrongCSR})
		return e
	}); agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("recovery accepted wrong key: %v", err)
	}
	// Matching key recovers node.
	recCSR, _, _ := nodeKeyAndCSR(t, key)
	var recovered *NodeCertificateResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		recovered, e = RecoverNode(tx, f.authority, NodeRecoverInput{RecoveryToken: recToken.RecoveryToken, CSRPEM: recCSR})
		return e
	}); err != nil {
		t.Fatal(err)
	}
	recLeaf := parseLeaf(t, recovered.CertificatePEM)

	// Revoke node and verify recovery and auth are refused.
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RevokeNode(tx, recovered.Node.ID, recovered.Node.Revision)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := AuthenticateNode(tx, recLeaf, false)
		return e
	}); agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("revoked node authenticated: %v", err)
	}
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateNodeRecovery(tx, recovered.Node.ID, f.admin.ID)
		return e
	}); agentCode(err) != "INVALID_STATE" {
		t.Fatalf("revoked node allowed recovery token: %v", err)
	}
}

func TestAgentEnrollmentAutoBindsPubkeyOnFirstUse(t *testing.T) {
	f := newAgentFixture(t)

	// Invalid non-empty fingerprint must still be rejected.
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := CreateNodeEnrollment(tx, CreateNodeEnrollmentInput{
			ClusterID:         f.cluster.ID,
			Name:              "node-invalid-fp",
			Role:              "worker",
			Architecture:      "amd64",
			OS:                "linux",
			PubkeyFingerprint: "not-a-valid-fingerprint",
			CreatedBy:         f.admin.ID,
		})
		return e
	})
	if agentCode(err) != "VALIDATION_FAILED" {
		t.Fatalf("expected VALIDATION_FAILED for invalid fingerprint, got %v", err)
	}

	// Empty fingerprint is allowed and auto-bound on first enrollment (TOFU).
	var enr *NodeEnrollmentResult
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enr, e = CreateNodeEnrollment(tx, CreateNodeEnrollmentInput{
			ClusterID:    f.cluster.ID,
			Name:         "node-tofu",
			Role:         "worker",
			Architecture: "amd64",
			OS:           "linux",
			CreatedBy:    f.admin.ID,
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if enr.Node.PubkeyFingerprint != "" {
		t.Fatalf("expected pending node fingerprint empty before first enroll, got %s", enr.Node.PubkeyFingerprint)
	}

	csr, fp, key := nodeKeyAndCSR(t, nil)
	var enrolled *NodeCertificateResult
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		enrolled, e = EnrollNode(tx, f.authority, NodeEnrollInput{
			BootstrapToken: enr.BootstrapToken,
			CSRPEM:         csr,
			OS:             "linux",
			Architecture:   "amd64",
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if enrolled.Node.Status != "active" || enrolled.Node.PubkeyFingerprint != fp {
		t.Fatalf("expected fingerprint bound to %s, got %+v", fp, enrolled.Node)
	}
	var storedEnr domain.NodeEnrollment
	if err := f.db.First(&storedEnr, "id = ?", enr.EnrollmentID).Error; err != nil {
		t.Fatal(err)
	}
	if storedEnr.PubkeyFingerprint != fp {
		t.Fatalf("expected enrollment pubkey_fingerprint=%s, got %s", fp, storedEnr.PubkeyFingerprint)
	}

	// Subsequent recovery still strictly enforces the bound key fingerprint.
	var recToken *NodeEnrollmentResult
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		var e error
		recToken, e = CreateNodeRecovery(tx, enrolled.Node.ID, f.admin.ID)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	wrongCSR, _, _ := nodeKeyAndCSR(t, nil)
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RecoverNode(tx, f.authority, NodeRecoverInput{RecoveryToken: recToken.RecoveryToken, CSRPEM: wrongCSR})
		return e
	}); agentCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("expected recovery with wrong key rejected, got %v", err)
	}
	sameCSR, _, _ := nodeKeyAndCSR(t, key)
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		_, e := RecoverNode(tx, f.authority, NodeRecoverInput{RecoveryToken: recToken.RecoveryToken, CSRPEM: sameCSR})
		return e
	}); err != nil {
		t.Fatalf("recovery with bound key failed: %v", err)
	}
}
