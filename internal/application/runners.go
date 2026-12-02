package application

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/domain"
	"saillet/internal/runnerpki"
)

type RunnerError struct{ Code, Message string }

func (e *RunnerError) Error() string         { return e.Message }
func runnerError(code, message string) error { return &RunnerError{code, message} }

var runnerFingerprint = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type RunnerPoolInput struct {
	ProjectID     string `json:"project_id"`
	Name          string `json:"name"`
	OS            string `json:"os"`
	Architecture  string `json:"architecture"`
	TrustLevel    string `json:"trust_level"`
	MaxConcurrent int    `json:"max_concurrent"`
	CPUMillis     int64  `json:"cpu_millis"`
	MemoryBytes   int64  `json:"memory_bytes"`
	DiskBytes     int64  `json:"disk_bytes"`
}
type RegisterRunnerInput struct {
	PoolID         string `json:"pool_id"`
	Name           string `json:"name"`
	KeyFingerprint string `json:"key_fingerprint"`
}
type RecoverRunnerInput struct {
	RunnerID string `json:"runner_id"`
	Revision int64  `json:"revision"`
}
type RunnerBootstrapResult struct {
	Runner         domain.RunnerIdentity `json:"runner"`
	BootstrapID    string                `json:"bootstrap_id"`
	BootstrapToken string                `json:"bootstrap_token,omitempty"`
	ExpiresAt      time.Time             `json:"expires_at"`
}
type RunnerEnrollInput struct {
	BootstrapToken string `json:"bootstrap_token"`
	CSRPEM         string `json:"csr_pem"`
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
}
type RunnerRenewInput struct {
	CSRPEM      string `json:"csr_pem"`
	OperationID string `json:"operation_id"`
}
type RunnerCertificateResult struct {
	Runner         domain.RunnerIdentity `json:"runner"`
	CertificatePEM string                `json:"certificate_pem"`
	CAPEM          string                `json:"ca_pem"`
	ExpiresAt      time.Time             `json:"expires_at"`
	OperationID    string                `json:"operation_id"`
	Replayed       bool                  `json:"replayed"`
}

func runnerName(name string) bool {
	if name == "" || len(name) > 100 || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func runnerUUID(id string) bool {
	parsed, err := uuid.Parse(id)
	return err == nil && parsed.String() == id
}
func runnerPool(tx *gorm.DB, id string) (*domain.RunnerPool, error) {
	var pool domain.RunnerPool
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&pool, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, runnerError("NOT_FOUND", "Runner池不存在")
	}
	if err != nil {
		return nil, err
	}
	return &pool, nil
}
func runnerIdentity(tx *gorm.DB, id string) (*domain.RunnerPool, *domain.RunnerIdentity, error) {
	var found domain.RunnerIdentity
	if err := tx.First(&found, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, runnerError("NOT_FOUND", "Runner不存在")
		}
		return nil, nil, err
	}
	pool, err := runnerPool(tx, found.PoolID)
	if err != nil {
		return nil, nil, err
	}
	var runner domain.RunnerIdentity
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&runner, "id = ? AND pool_id = ? AND project_id = ?", id, pool.ID, pool.ProjectID).Error; err != nil {
		return nil, nil, err
	}
	return pool, &runner, nil
}
func activeRunnerPool(pool *domain.RunnerPool) error {
	if pool.Status != "active" || pool.RevokedAt != nil {
		return runnerError("INVALID_STATE", "Runner池已吊销")
	}
	return nil
}

// All mutations accept the caller's transaction. Browser authorization/session
// revalidation and audit belong in that same transaction at the transport layer.
func CreateRunnerPool(tx *gorm.DB, in RunnerPoolInput) (*domain.RunnerPool, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !runnerUUID(in.ProjectID) || !runnerName(in.Name) || in.OS != "linux" || (in.Architecture != "amd64" && in.Architecture != "arm64") || in.TrustLevel != "trusted" || in.MaxConcurrent < 1 || in.MaxConcurrent > 8 || in.CPUMillis < 4000*int64(in.MaxConcurrent) || in.CPUMillis > 256000 || in.MemoryBytes < 8589934592*int64(in.MaxConcurrent) || in.MemoryBytes > 1<<50 || in.DiskBytes < 42949672960*int64(in.MaxConcurrent) || in.DiskBytes > 1<<60 {
		return nil, runnerError("VALIDATION_FAILED", "请指定有效项目、可信Linux池、架构及每并发至少4CPU/8GiB内存/40GiB磁盘的声明容量")
	}
	var project domain.Project
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&project, "id = ?", in.ProjectID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("NOT_FOUND", "项目不存在")
		}
		return nil, err
	}
	var count int64
	if err := tx.Model(&domain.RunnerPool{}).Where("project_id = ? AND name = ?", in.ProjectID, in.Name).Count(&count).Error; err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, runnerError("OPERATION_CONFLICT", "同项目Runner池名称已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	pool := domain.RunnerPool{ID: uuid.NewString(), ProjectID: in.ProjectID, Name: in.Name, OS: in.OS, Architecture: in.Architecture, TrustLevel: in.TrustLevel, MaxConcurrent: in.MaxConcurrent, CPUMillis: in.CPUMillis, MemoryBytes: in.MemoryBytes, DiskBytes: in.DiskBytes, Status: "active", Revision: 1, CreatedAt: now, UpdatedAt: now}
	if err := tx.Create(&pool).Error; err != nil {
		return nil, err
	}
	return &pool, nil
}
func issueRunnerBootstrap(tx *gorm.DB, runner *domain.RunnerIdentity, purpose string, now time.Time) (*RunnerBootstrapResult, error) {
	raw := "srb_" + Token()
	bootstrap := domain.RunnerBootstrap{ID: uuid.NewString(), RunnerID: runner.ID, PoolID: runner.PoolID, ProjectID: runner.ProjectID, TokenHash: Hash(raw), Purpose: purpose, ExpectedFingerprint: runner.KeyFingerprint, ExpiresAt: now.Add(15 * time.Minute), CreatedAt: now}
	if err := tx.Create(&bootstrap).Error; err != nil {
		return nil, err
	}
	return &RunnerBootstrapResult{Runner: *runner, BootstrapID: bootstrap.ID, BootstrapToken: raw, ExpiresAt: bootstrap.ExpiresAt}, nil
}
func RegisterRunner(tx *gorm.DB, in RegisterRunnerInput) (*RunnerBootstrapResult, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !runnerUUID(in.PoolID) || !runnerName(in.Name) || (in.KeyFingerprint != "" && !runnerFingerprint.MatchString(in.KeyFingerprint)) {
		return nil, runnerError("VALIDATION_FAILED", "Runner名称或公钥指纹无效")
	}
	pool, err := runnerPool(tx, in.PoolID)
	if err != nil {
		return nil, err
	}
	if err := activeRunnerPool(pool); err != nil {
		return nil, err
	}
	var count int64
	if err := tx.Model(&domain.RunnerIdentity{}).Where("pool_id = ? AND name = ?", pool.ID, in.Name).Count(&count).Error; err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, runnerError("OPERATION_CONFLICT", "同Runner池内名称已存在")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	runner := domain.RunnerIdentity{ID: uuid.NewString(), PoolID: pool.ID, ProjectID: pool.ProjectID, Name: in.Name, Status: "pending", KeyFingerprint: in.KeyFingerprint, Revision: 1, CreatedAt: now, UpdatedAt: now}
	if err := tx.Create(&runner).Error; err != nil {
		return nil, err
	}
	return issueRunnerBootstrap(tx, &runner, "enroll", now)
}
func RecoverRunner(tx *gorm.DB, in RecoverRunnerInput) (*RunnerBootstrapResult, error) {
	pool, runner, err := runnerIdentity(tx, in.RunnerID)
	if err != nil {
		return nil, err
	}
	if runner.Revision != in.Revision {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更，请刷新")
	}
	if err := activeRunnerPool(pool); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if runner.Status != "active" || runner.RevokedAt != nil || runner.CertificateExpiresAt == nil || runner.CertificateExpiresAt.After(now) || !runnerFingerprint.MatchString(runner.KeyFingerprint) {
		return nil, runnerError("INVALID_STATE", "仅可恢复已过期且未吊销的原Runner身份")
	}
	if err := tx.Model(&domain.RunnerBootstrap{}).Where("runner_id = ? AND used_at IS NULL AND revoked_at IS NULL", runner.ID).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	result := tx.Model(&domain.RunnerIdentity{}).Where("id = ? AND revision = ? AND status = 'active'", runner.ID, in.Revision).Updates(map[string]any{"revision": gorm.Expr("revision + 1"), "updated_at": now})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更，请刷新")
	}
	runner.Revision++
	runner.UpdatedAt = now
	return issueRunnerBootstrap(tx, runner, "recover", now)
}
func RevokeRunner(tx *gorm.DB, id string, revision int64) (*domain.RunnerIdentity, error) {
	_, runner, err := runnerIdentity(tx, id)
	if err != nil {
		return nil, err
	}
	if runner.Revision != revision {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更，请刷新")
	}
	if runner.Status == "revoked" || runner.RevokedAt != nil {
		return nil, runnerError("INVALID_STATE", "Runner已吊销")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	result := tx.Model(&domain.RunnerIdentity{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", id, revision).Updates(map[string]any{"status": "revoked", "revision": gorm.Expr("revision + 1"), "revoked_at": now, "updated_at": now})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更，请刷新")
	}
	if err := tx.Model(&domain.RunnerBootstrap{}).Where("runner_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.RunnerCertificate{}).Where("runner_id = ? AND status IN ?", id, []string{"active", "pending"}).Update("status", "revoked").Error; err != nil {
		return nil, err
	}
	runner.Status = "revoked"
	runner.Revision++
	runner.RevokedAt = &now
	runner.UpdatedAt = now
	return runner, nil
}
func RevokeRunnerPool(tx *gorm.DB, id string, revision int64) (*domain.RunnerPool, error) {
	pool, err := runnerPool(tx, id)
	if err != nil {
		return nil, err
	}
	if pool.Revision != revision {
		return nil, runnerError("REVISION_CONFLICT", "Runner池已变更，请刷新")
	}
	if err := activeRunnerPool(pool); err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	result := tx.Model(&domain.RunnerPool{}).Where("id = ? AND revision = ? AND status = 'active'", id, revision).Updates(map[string]any{"status": "revoked", "revision": gorm.Expr("revision + 1"), "revoked_at": now, "updated_at": now})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("REVISION_CONFLICT", "Runner池已变更，请刷新")
	}
	if err := tx.Model(&domain.RunnerIdentity{}).Where("pool_id = ? AND revoked_at IS NULL", id).Updates(map[string]any{"status": "revoked", "revision": gorm.Expr("revision + 1"), "revoked_at": now, "updated_at": now}).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.RunnerBootstrap{}).Where("pool_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.RunnerCertificate{}).Where("pool_id = ? AND status IN ?", id, []string{"active", "pending"}).Update("status", "revoked").Error; err != nil {
		return nil, err
	}
	pool.Status = "revoked"
	pool.Revision++
	pool.RevokedAt = &now
	pool.UpdatedAt = now
	return pool, nil
}
func runnerCertificateResult(authority *runnerpki.Authority, runner *domain.RunnerIdentity, cert *domain.RunnerCertificate, replayed bool) *RunnerCertificateResult {
	return &RunnerCertificateResult{Runner: *runner, CertificatePEM: cert.CertificatePEM, CAPEM: string(authority.CAPEM()), ExpiresAt: cert.NotAfter, OperationID: cert.OperationID, Replayed: replayed}
}
func EnrollRunner(tx *gorm.DB, authority *runnerpki.Authority, in RunnerEnrollInput) (*RunnerCertificateResult, error) {
	if authority == nil {
		return nil, runnerError("PKI_UNAVAILABLE", "Runner签发CA未配置")
	}
	if !strings.HasPrefix(in.BootstrapToken, "srb_") || len(in.BootstrapToken) != 47 {
		return nil, runnerError("INVALID_CREDENTIAL", "注册凭证无效或已过期")
	}
	csr, err := runnerpki.ParseCSR([]byte(in.CSRPEM))
	if err != nil {
		return nil, runnerError("VALIDATION_FAILED", "CSR格式、签名或公钥不符合Runner要求")
	}
	var found domain.RunnerBootstrap
	if err := tx.First(&found, "token_hash = ?", Hash(in.BootstrapToken)).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, runnerError("INVALID_CREDENTIAL", "注册凭证无效或已过期")
		}
		return nil, err
	}
	pool, runner, err := runnerIdentity(tx, found.RunnerID)
	if err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "注册身份不可用")
	}
	var bootstrap domain.RunnerBootstrap
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&bootstrap, "id = ?", found.ID).Error; err != nil {
		return nil, err
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if pool.Status != "active" || pool.RevokedAt != nil || runner.RevokedAt != nil || runner.Status == "revoked" || bootstrap.RevokedAt != nil || !bootstrap.ExpiresAt.After(now) || bootstrap.PoolID != pool.ID || bootstrap.ProjectID != pool.ProjectID || runner.ProjectID != pool.ProjectID {
		return nil, runnerError("INVALID_CREDENTIAL", "注册凭证无效、已过期或身份已吊销")
	}
	if in.OS != pool.OS || in.Architecture != pool.Architecture {
		return nil, runnerError("VALIDATION_FAILED", "Runner操作系统或架构不符合登记池")
	}
	if bootstrap.ExpectedFingerprint != "" && bootstrap.ExpectedFingerprint != csr.Fingerprint {
		return nil, runnerError("INVALID_CREDENTIAL", "CSR公钥与登记身份不符")
	}
	if bootstrap.UsedAt != nil {
		if bootstrap.CSRHash != csr.Hash {
			return nil, runnerError("OPERATION_CONFLICT", "注册凭证已绑定其他CSR")
		}
		var cert domain.RunnerCertificate
		if err := tx.First(&cert, "runner_id = ? AND serial = ? AND status = 'active'", runner.ID, bootstrap.CertificateSerial).Error; err != nil || runner.CertificateSerial != bootstrap.CertificateSerial || runner.Status != "active" {
			return nil, runnerError("INVALID_CREDENTIAL", "原注册证书已失效")
		}
		if !cert.NotAfter.After(now) {
			return nil, runnerError("INVALID_CREDENTIAL", "原注册证书已过期")
		}
		return runnerCertificateResult(authority, runner, &cert, true), nil
	}
	if bootstrap.Purpose == "enroll" {
		if runner.Status != "pending" || runner.CertificateSerial != "" {
			return nil, runnerError("INVALID_STATE", "Runner已完成注册")
		}
	} else if bootstrap.Purpose == "recover" {
		if runner.Status != "active" || runner.CertificateExpiresAt == nil || runner.CertificateExpiresAt.After(now) || runner.KeyFingerprint != csr.Fingerprint {
			return nil, runnerError("INVALID_STATE", "恢复条件已变化或原身份公钥不符")
		}
	} else {
		return nil, runnerError("INVALID_CREDENTIAL", "注册凭证用途无效")
	}
	issued, err := authority.Issue([]byte(in.CSRPEM), runner.ID, now)
	if err != nil {
		return nil, runnerError("PKI_UNAVAILABLE", "Runner证书暂无法签发")
	}
	if err := tx.Model(&domain.RunnerCertificate{}).Where("runner_id = ? AND status IN ?", runner.ID, []string{"active", "pending"}).Update("status", "superseded").Error; err != nil {
		return nil, err
	}
	cert := domain.RunnerCertificate{ID: uuid.NewString(), RunnerID: runner.ID, PoolID: pool.ID, ProjectID: pool.ProjectID, Serial: issued.Serial, CertificatePEM: issued.CertificatePEM, CSRHash: issued.CSRHash, KeyFingerprint: issued.Fingerprint, Status: "active", OperationID: bootstrap.ID, PreviousSerial: runner.CertificateSerial, NotBefore: issued.NotBefore, NotAfter: issued.NotAfter, CreatedAt: now, ConfirmedAt: &now}
	if err := tx.Create(&cert).Error; err != nil {
		return nil, err
	}
	result := tx.Model(&domain.RunnerBootstrap{}).Where("id = ? AND used_at IS NULL AND revoked_at IS NULL", bootstrap.ID).Updates(map[string]any{"used_at": now, "csr_hash": csr.Hash, "certificate_serial": cert.Serial})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("OPERATION_CONFLICT", "注册凭证已被使用")
	}
	updates := map[string]any{"status": "active", "key_fingerprint": csr.Fingerprint, "certificate_serial": cert.Serial, "certificate_expires_at": cert.NotAfter, "updated_at": now, "revision": gorm.Expr("revision + 1")}
	if runner.EnrolledAt == nil {
		updates["enrolled_at"] = now
		runner.EnrolledAt = &now
	}
	result = tx.Model(&domain.RunnerIdentity{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", runner.ID, runner.Revision).Updates(updates)
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更")
	}
	runner.Status = "active"
	runner.KeyFingerprint = csr.Fingerprint
	runner.CertificateSerial = cert.Serial
	runner.CertificateExpiresAt = &cert.NotAfter
	runner.Revision++
	runner.UpdatedAt = now
	return runnerCertificateResult(authority, runner, &cert, false), nil
}

// The transport must first verify the TLS chain against the dedicated Runner
// CA. The exact issued leaf and current database state are checked on EVERY
// request; a trusted but unrelated node/client certificate grants no identity.
func AuthenticateRunner(tx *gorm.DB, leaf *x509.Certificate, allowPending bool) (*domain.RunnerIdentity, error) {
	if leaf == nil {
		return nil, runnerError("INVALID_CREDENTIAL", "需要有效Runner客户端证书")
	}
	id, err := runnerpki.Identity(leaf)
	if err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "客户端证书不是Runner身份")
	}
	pool, runner, err := runnerIdentity(tx, id)
	if err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner身份不存在")
	}
	if pool.Status != "active" || pool.RevokedAt != nil || runner.Status != "active" || runner.RevokedAt != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner或所属池已失效")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var cert domain.RunnerCertificate
	if err := tx.First(&cert, "runner_id = ? AND serial = ? AND pool_id = ? AND project_id = ?", id, leaf.SerialNumber.Text(16), pool.ID, pool.ProjectID).Error; err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书未登记")
	}
	if cert.Status != "active" && !(allowPending && cert.Status == "pending") {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书已吊销、被替代或尚未确认")
	}
	if cert.Status == "active" && runner.CertificateSerial != cert.Serial {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书不是当前执行身份")
	}
	if cert.Status == "pending" && cert.PreviousSerial != runner.CertificateSerial {
		return nil, runnerError("INVALID_CREDENTIAL", "续期证书来源已失效")
	}
	block, rest := pem.Decode([]byte(cert.CertificatePEM))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, leaf.Raw) {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书与登记记录不符")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书公钥无效")
	}
	fingerprint := sha256.Sum256(publicDER)
	if cert.KeyFingerprint != runner.KeyFingerprint || runner.KeyFingerprint != "sha256:"+hex.EncodeToString(fingerprint[:]) || now.Before(cert.NotBefore) || !cert.NotAfter.After(now) || now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now) {
		return nil, runnerError("INVALID_CREDENTIAL", "Runner证书公钥不符或已过期")
	}
	return runner, nil
}
func RenewRunner(tx *gorm.DB, authority *runnerpki.Authority, leaf *x509.Certificate, in RunnerRenewInput) (*RunnerCertificateResult, error) {
	if authority == nil {
		return nil, runnerError("PKI_UNAVAILABLE", "Runner签发CA未配置")
	}
	if !runnerUUID(in.OperationID) {
		return nil, runnerError("VALIDATION_FAILED", "续期operation_id须为UUID")
	}
	csr, err := runnerpki.ParseCSR([]byte(in.CSRPEM))
	if err != nil {
		return nil, runnerError("VALIDATION_FAILED", "CSR格式、签名或公钥不符合Runner要求")
	}
	runner, err := AuthenticateRunner(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if csr.Fingerprint != runner.KeyFingerprint {
		return nil, runnerError("INVALID_CREDENTIAL", "续期仅允许原Runner公钥；更换公钥需要新的管理员登记")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var previous domain.RunnerCertificate
	if err := tx.First(&previous, "runner_id = ? AND serial = ?", runner.ID, runner.CertificateSerial).Error; err != nil {
		return nil, err
	}
	var replay domain.RunnerCertificate
	found := tx.First(&replay, "runner_id = ? AND operation_id = ?", runner.ID, in.OperationID).Error
	if found == nil {
		if replay.CSRHash != csr.Hash || replay.PreviousSerial != previous.Serial {
			return nil, runnerError("OPERATION_CONFLICT", "续期operation_id已绑定其他输入")
		}
		if (replay.Status != "pending" && replay.Status != "active") || !replay.NotAfter.After(now) {
			return nil, runnerError("INVALID_STATE", "原续期证书已失效")
		}
		return runnerCertificateResult(authority, runner, &replay, true), nil
	}
	if !errors.Is(found, gorm.ErrRecordNotFound) {
		return nil, found
	}
	if now.Before(previous.CreatedAt.Add(12 * time.Hour)) {
		return nil, runnerError("RENEWAL_NOT_DUE", "证书签发12小时后方可续期")
	}
	var pending int64
	if err := tx.Model(&domain.RunnerCertificate{}).Where("runner_id = ? AND status = 'pending'", runner.ID).Count(&pending).Error; err != nil {
		return nil, err
	}
	if pending != 0 {
		return nil, runnerError("OPERATION_CONFLICT", "已有待确认的续期证书，请使用原operation_id恢复交付")
	}
	issued, err := authority.Issue([]byte(in.CSRPEM), runner.ID, now)
	if err != nil {
		return nil, runnerError("PKI_UNAVAILABLE", "Runner证书暂无法续期")
	}
	cert := domain.RunnerCertificate{ID: uuid.NewString(), RunnerID: runner.ID, PoolID: runner.PoolID, ProjectID: runner.ProjectID, Serial: issued.Serial, CertificatePEM: issued.CertificatePEM, CSRHash: issued.CSRHash, KeyFingerprint: issued.Fingerprint, Status: "pending", OperationID: in.OperationID, PreviousSerial: previous.Serial, NotBefore: issued.NotBefore, NotAfter: issued.NotAfter, CreatedAt: now}
	if err := tx.Create(&cert).Error; err != nil {
		return nil, err
	}
	return runnerCertificateResult(authority, runner, &cert, false), nil
}
func ConfirmRunnerCertificate(tx *gorm.DB, leaf *x509.Certificate, operationID string) (*domain.RunnerIdentity, error) {
	if !runnerUUID(operationID) {
		return nil, runnerError("VALIDATION_FAILED", "确认operation_id须为UUID")
	}
	runner, err := AuthenticateRunner(tx, leaf, true)
	if err != nil {
		return nil, err
	}
	var cert domain.RunnerCertificate
	if err := tx.First(&cert, "runner_id = ? AND serial = ?", runner.ID, leaf.SerialNumber.Text(16)).Error; err != nil {
		return nil, err
	}
	if cert.OperationID != operationID || cert.PreviousSerial == "" {
		return nil, runnerError("OPERATION_CONFLICT", "证书与续期操作不符")
	}
	if cert.Status == "active" && cert.ConfirmedAt != nil && runner.CertificateSerial == cert.Serial {
		return runner, nil
	}
	if cert.Status != "pending" || cert.PreviousSerial != runner.CertificateSerial {
		return nil, runnerError("INVALID_STATE", "续期证书来源已失效")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	result := tx.Model(&domain.RunnerCertificate{}).Where("runner_id = ? AND serial = ? AND status = 'active'", runner.ID, cert.PreviousSerial).Update("status", "superseded")
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("INVALID_STATE", "原证书已失效")
	}
	result = tx.Model(&domain.RunnerCertificate{}).Where("id = ? AND status = 'pending'", cert.ID).Updates(map[string]any{"status": "active", "confirmed_at": now})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("OPERATION_CONFLICT", "续期确认已变化")
	}
	result = tx.Model(&domain.RunnerIdentity{}).Where("id = ? AND revision = ? AND revoked_at IS NULL AND certificate_serial = ?", runner.ID, runner.Revision, cert.PreviousSerial).Updates(map[string]any{"certificate_serial": cert.Serial, "certificate_expires_at": cert.NotAfter, "revision": gorm.Expr("revision + 1"), "updated_at": now})
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected != 1 {
		return nil, runnerError("REVISION_CONFLICT", "Runner已变更")
	}
	runner.CertificateSerial = cert.Serial
	runner.CertificateExpiresAt = &cert.NotAfter
	runner.Revision++
	runner.UpdatedAt = now
	return runner, nil
}
