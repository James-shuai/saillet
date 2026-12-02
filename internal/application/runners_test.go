package application

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/domain"
	"saillet/internal/infrastructure"
	"saillet/internal/runnerpki"
	"saillet/migrations"
)

type runnerFixture struct {
	db        *gorm.DB
	authority *runnerpki.Authority
	project   string
	pool      *domain.RunnerPool
}

func newRunnerFixture(t *testing.T) runnerFixture {
	t.Helper()
	folder := t.TempDir()
	db, err := infrastructure.Open("sqlite", filepath.Join(folder, "runner.db"))
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := db.DB()
	t.Cleanup(func() { sql.Close() })
	if err = migrations.Apply(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	project := uuid.NewString()
	if err = db.Create(&domain.Project{ID: project, Name: "Runner fixture", Slug: "runner-test", Revision: 1, CreatedAt: time.Now()}).Error; err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(folder, "ca")
	if err = runnerpki.Init(dir); err != nil {
		t.Fatal(err)
	}
	authority, err := runnerpki.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := runnerFixture{db: db, authority: authority, project: project}
	err = db.Transaction(func(tx *gorm.DB) error {
		var err error
		f.pool, err = CreateRunnerPool(tx, RunnerPoolInput{ProjectID: project, Name: "Linux pool", OS: "linux", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 2, CPUMillis: 8000, MemoryBytes: 16 << 30, DiskBytes: 80 << 30})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func runnerCSR(t *testing.T, key ed25519.PrivateKey) (string, ed25519.PrivateKey) {
	t.Helper()
	if key == nil {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "untrusted-input"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})), key
}
func runnerLeaf(t *testing.T, raw string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		t.Fatal("missing cert")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
func (f runnerFixture) register(t *testing.T, name, fingerprint string) *RunnerBootstrapResult {
	t.Helper()
	var result *RunnerBootstrapResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = RegisterRunner(tx, RegisterRunnerInput{PoolID: f.pool.ID, Name: name, KeyFingerprint: fingerprint})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func (f runnerFixture) enroll(t *testing.T, token, csr string) *RunnerCertificateResult {
	t.Helper()
	var result *RunnerCertificateResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: token, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func runnerCode(err error) string {
	var re *RunnerError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}
func (f runnerFixture) authenticate(leaf *x509.Certificate, pending bool) error {
	return f.db.Transaction(func(tx *gorm.DB) error { _, err := AuthenticateRunner(tx, leaf, pending); return err })
}

func TestRunnerPoolValidationProjectIsolationAndSecretMetadata(t *testing.T) {
	f := newRunnerFixture(t)
	cases := []RunnerPoolInput{{ProjectID: f.project, Name: "short capacity", OS: "linux", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 2, CPUMillis: 4000, MemoryBytes: 16 << 30, DiskBytes: 80 << 30}, {ProjectID: f.project, Name: "untrusted", OS: "linux", Architecture: "amd64", TrustLevel: "untrusted", MaxConcurrent: 1, CPUMillis: 4000, MemoryBytes: 8 << 30, DiskBytes: 40 << 30}, {ProjectID: f.project, Name: "unsupported", OS: "darwin", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 1, CPUMillis: 4000, MemoryBytes: 8 << 30, DiskBytes: 40 << 30}}
	for _, in := range cases {
		if err := f.db.Transaction(func(tx *gorm.DB) error { _, err := CreateRunnerPool(tx, in); return err }); runnerCode(err) != "VALIDATION_FAILED" {
			t.Fatalf("accepted invalid pool: %v", err)
		}
	}
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := CreateRunnerPool(tx, RunnerPoolInput{ProjectID: uuid.NewString(), Name: "other project", OS: "linux", Architecture: "arm64", TrustLevel: "trusted", MaxConcurrent: 1, CPUMillis: 4000, MemoryBytes: 8 << 30, DiskBytes: 40 << 30})
		return err
	})
	if runnerCode(err) != "NOT_FOUND" {
		t.Fatalf("unknown project accepted: %v", err)
	}
	csr, _ := runnerCSR(t, nil)
	info, _ := runnerpki.ParseCSR([]byte(csr))
	registration := f.register(t, "registered", info.Fingerprint)
	var bootstrap domain.RunnerBootstrap
	if err = f.db.First(&bootstrap, "id = ?", registration.BootstrapID).Error; err != nil {
		t.Fatal(err)
	}
	if bootstrap.TokenHash != Hash(registration.BootstrapToken) || bootstrap.TokenHash == registration.BootstrapToken || bootstrap.ExpectedFingerprint != info.Fingerprint || bootstrap.RunnerID != registration.Runner.ID || bootstrap.Purpose != "enroll" {
		t.Fatal("bootstrap not scoped/hashed")
	}
	raw, _ := json.Marshal(bootstrap)
	if strings.Contains(string(raw), registration.BootstrapToken) || strings.Contains(string(raw), bootstrap.TokenHash) || strings.Contains(string(raw), info.Fingerprint) {
		t.Fatalf("internal bootstrap metadata exposed: %s", raw)
	}
	if delta := bootstrap.ExpiresAt.Sub(bootstrap.CreatedAt); delta != 15*time.Minute {
		t.Fatalf("token validity %v", delta)
	}
	wrong, _ := runnerCSR(t, nil)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: wrong, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("preregistered key not enforced: %v", err)
	}
	result := f.enroll(t, registration.BootstrapToken, csr)
	if result.Runner.ID != registration.Runner.ID || result.Runner.ProjectID != f.project || result.Runner.PoolID != f.pool.ID || result.Runner.Status != "active" || result.Runner.Revision != 2 {
		t.Fatalf("identity changed: %+v", result.Runner)
	}
	if err = f.authenticate(runnerLeaf(t, result.CertificatePEM), false); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerEnrollmentConcurrentReplayBindingAndExpiry(t *testing.T) {
	f := newRunnerFixture(t)
	registration := f.register(t, "concurrent", "")
	csr, _ := runnerCSR(t, nil)
	var wg sync.WaitGroup
	results := make(chan *RunnerCertificateResult, 8)
	failures := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var result *RunnerCertificateResult
			err := f.db.Transaction(func(tx *gorm.DB) error {
				var err error
				result, err = EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
				return err
			})
			if err != nil {
				failures <- err
			} else {
				results <- result
			}
		}()
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	firstSerial := ""
	issued := 0
	for result := range results {
		if firstSerial == "" {
			firstSerial = result.Runner.CertificateSerial
		}
		if result.Runner.CertificateSerial != firstSerial {
			t.Fatal("concurrent replay issued new identity/cert")
		}
		if !result.Replayed {
			issued++
		}
	}
	if issued != 1 {
		t.Fatalf("issued %d times", issued)
	}
	var count int64
	f.db.Model(&domain.RunnerCertificate{}).Count(&count)
	if count != 1 {
		t.Fatal("duplicate certificate rows")
	}
	wrong, _ := runnerCSR(t, nil)
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: wrong, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("different CSR token replay: %v", err)
	}
	if err = f.db.Model(&domain.RunnerBootstrap{}).Where("id = ?", registration.BootstrapID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("expired replay accepted: %v", err)
	}
	pending := f.register(t, "wrong-architecture", "")
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: pending.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "amd64"})
		return err
	})
	if runnerCode(err) != "VALIDATION_FAILED" {
		t.Fatalf("architecture ignored: %v", err)
	}
	var saved domain.RunnerIdentity
	f.db.First(&saved, "id = ?", pending.Runner.ID)
	if saved.Status != "pending" {
		t.Fatal("invalid enrollment committed state")
	}
}

func TestRunnerRenewalDeliveryConfirmFencingAndRevocation(t *testing.T) {
	f := newRunnerFixture(t)
	registration := f.register(t, "renewing", "")
	csr, key := runnerCSR(t, nil)
	result := f.enroll(t, registration.BootstrapToken, csr)
	old := runnerLeaf(t, result.CertificatePEM)
	renewalCSR, _ := runnerCSR(t, key)
	operation := uuid.NewString()
	renew := func(op, request string) (*RunnerCertificateResult, error) {
		var value *RunnerCertificateResult
		err := f.db.Transaction(func(tx *gorm.DB) error {
			var err error
			value, err = RenewRunner(tx, f.authority, old, RunnerRenewInput{OperationID: op, CSRPEM: request})
			return err
		})
		return value, err
	}
	if _, err := renew(operation, renewalCSR); runnerCode(err) != "RENEWAL_NOT_DUE" {
		t.Fatalf("early renewal accepted: %v", err)
	}
	if err := f.db.Model(&domain.RunnerCertificate{}).Where("runner_id = ?", result.Runner.ID).Update("created_at", time.Now().Add(-13*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	pending, err := renew(operation, renewalCSR)
	if err != nil {
		t.Fatal(err)
	}
	if pending.Replayed || pending.Runner.CertificateSerial != old.SerialNumber.Text(16) {
		t.Fatal("pending cert switched identity before confirmation")
	}
	next := runnerLeaf(t, pending.CertificatePEM)
	if err = f.authenticate(next, false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("unconfirmed cert authorized: %v", err)
	}
	if err = f.authenticate(next, true); err != nil {
		t.Fatal(err)
	}
	if err = f.authenticate(old, false); err != nil {
		t.Fatal("old certificate lost before delivery confirmation", err)
	}
	replay, err := renew(operation, renewalCSR)
	if err != nil || !replay.Replayed || replay.CertificatePEM != pending.CertificatePEM {
		t.Fatal("renewal delivery replay changed certificate", err)
	}
	if _, err = renew(uuid.NewString(), renewalCSR); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("multiple pending renewals accepted: %v", err)
	}
	changedDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "changed-same-key"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	differentCSR := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: changedDER}))
	if _, err = renew(operation, differentCSR); runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("operation bound to changed CSR: %v", err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error { _, err := ConfirmRunnerCertificate(tx, next, uuid.NewString()); return err })
	if runnerCode(err) != "OPERATION_CONFLICT" {
		t.Fatalf("wrong confirmation op: %v", err)
	}
	var confirmed *domain.RunnerIdentity
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		confirmed, err = ConfirmRunnerCertificate(tx, next, operation)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.CertificateSerial != next.SerialNumber.Text(16) || confirmed.Revision != 3 {
		t.Fatal("confirmation not committed")
	}
	if err = f.authenticate(old, false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("superseded certificate still authorized: %v", err)
	}
	if err = f.authenticate(next, false); err != nil {
		t.Fatal(err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error {
		again, err := ConfirmRunnerCertificate(tx, next, operation)
		if err == nil && again.Revision != confirmed.Revision {
			t.Fatal("confirmation replay mutated identity")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error { _, err := RevokeRunner(tx, confirmed.ID, 2); return err })
	if runnerCode(err) != "REVISION_CONFLICT" {
		t.Fatalf("stale revoke accepted: %v", err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error { _, err := RevokeRunner(tx, confirmed.ID, confirmed.Revision); return err })
	if err != nil {
		t.Fatal(err)
	}
	if err = f.authenticate(next, false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("revoked active TLS cert accepted: %v", err)
	}
	if _, err = renew(uuid.NewString(), renewalCSR); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("revoked identity renewed: %v", err)
	}
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("replay revived revoked identity: %v", err)
	}
}

func TestRunnerExpiredIdentityRecoveryKeepsKeyAndPoolRevocation(t *testing.T) {
	f := newRunnerFixture(t)
	registration := f.register(t, "recovering", "")
	csr, key := runnerCSR(t, nil)
	result := f.enroll(t, registration.BootstrapToken, csr)
	err := f.db.Transaction(func(tx *gorm.DB) error {
		_, err := RecoverRunner(tx, RecoverRunnerInput{RunnerID: result.Runner.ID, Revision: 2})
		return err
	})
	if runnerCode(err) != "INVALID_STATE" {
		t.Fatalf("healthy identity recovery accepted: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	f.db.Model(&domain.RunnerIdentity{}).Where("id = ?", result.Runner.ID).Update("certificate_expires_at", past)
	f.db.Model(&domain.RunnerCertificate{}).Where("runner_id = ?", result.Runner.ID).Update("not_after", past)
	if err = f.authenticate(runnerLeaf(t, result.CertificatePEM), false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("database-expired certificate accepted: %v", err)
	}
	var recovery *RunnerBootstrapResult
	err = f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		recovery, err = RecoverRunner(tx, RecoverRunnerInput{RunnerID: result.Runner.ID, Revision: 2})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if recovery.Runner.ID != result.Runner.ID || recovery.Runner.Revision != 3 {
		t.Fatal("recovery replaced identity")
	}
	wrong, _ := runnerCSR(t, nil)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: recovery.BootstrapToken, CSRPEM: wrong, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("recovery changed key: %v", err)
	}
	nextCSR, _ := runnerCSR(t, key)
	recovered := f.enroll(t, recovery.BootstrapToken, nextCSR)
	if recovered.Runner.ID != result.Runner.ID || recovered.Runner.KeyFingerprint != result.Runner.KeyFingerprint || recovered.Runner.CertificateSerial == result.Runner.CertificateSerial || recovered.Runner.Revision != 4 {
		t.Fatal("recovery did not preserve identity")
	}
	pending := f.register(t, "pending-after-recovery", "")
	err = f.db.Transaction(func(tx *gorm.DB) error { _, err := RevokeRunnerPool(tx, f.pool.ID, 1); return err })
	if err != nil {
		t.Fatal(err)
	}
	for _, leaf := range []*x509.Certificate{runnerLeaf(t, result.CertificatePEM), runnerLeaf(t, recovered.CertificatePEM)} {
		if err = f.authenticate(leaf, false); runnerCode(err) != "INVALID_CREDENTIAL" {
			t.Fatalf("revoked pool identity authorized: %v", err)
		}
	}
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: pending.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
		return err
	})
	if runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("revoked pool pending identity enrolled: %v", err)
	}
	var saved domain.RunnerIdentity
	f.db.First(&saved, "id = ?", recovered.Runner.ID)
	err = f.db.Transaction(func(tx *gorm.DB) error {
		_, err := RecoverRunner(tx, RecoverRunnerInput{RunnerID: saved.ID, Revision: saved.Revision})
		return err
	})
	if runnerCode(err) != "INVALID_STATE" {
		t.Fatalf("revoked pool recovered: %v", err)
	}
	var active int64
	f.db.Model(&domain.RunnerCertificate{}).Where("pool_id = ? AND status IN ?", f.pool.ID, []string{"active", "pending"}).Count(&active)
	if active != 0 {
		t.Fatal("pool revocation left active certificates")
	}
}

func TestRunnerRegistrationRollbackAndUnregisteredCertificateRefusal(t *testing.T) {
	f := newRunnerFixture(t)
	registration := f.register(t, "rollback", "")
	csr, _ := runnerCSR(t, nil)
	stopped := errors.New("simulate audit write failure")
	var leaked *RunnerCertificateResult
	err := f.db.Transaction(func(tx *gorm.DB) error {
		var err error
		leaked, err = EnrollRunner(tx, f.authority, RunnerEnrollInput{BootstrapToken: registration.BootstrapToken, CSRPEM: csr, OS: "linux", Architecture: "arm64"})
		if err != nil {
			return err
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if err = f.authenticate(runnerLeaf(t, leaked.CertificatePEM), false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("signed-but-uncommitted certificate accepted: %v", err)
	}
	var runner domain.RunnerIdentity
	f.db.First(&runner, "id = ?", registration.Runner.ID)
	if runner.Status != "pending" || runner.Revision != 1 {
		t.Fatal("failed transaction committed identity")
	}
	result := f.enroll(t, registration.BootstrapToken, csr)
	if result.Runner.CertificateSerial == leaked.Runner.CertificateSerial {
		t.Fatal("rolled-back serial was retained")
	}
	unknown, err := f.authority.Issue([]byte(csr), uuid.NewString(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = f.authenticate(runnerLeaf(t, unknown.CertificatePEM), false); runnerCode(err) != "INVALID_CREDENTIAL" {
		t.Fatalf("CA trust alone authorized unregistered runner: %v", err)
	}
}
