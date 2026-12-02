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
	"saillet/internal/agentpki"
	"saillet/internal/domain"
)

// AgentError represents a typed domain/validation error in agent identity operations.
type AgentError struct {
	Code    string
	Message string
}

func (e *AgentError) Error() string         { return e.Message }
func agentError(code, message string) error { return &AgentError{Code: code, Message: message} }

var agentFingerprintPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CreateNodeEnrollmentInput configures creation of a 15-minute single-use bootstrap token.
type CreateNodeEnrollmentInput struct {
	ClusterID         string `json:"cluster_id"`
	NodeID            string `json:"node_id"`
	Name              string `json:"name"`
	Role              string `json:"role"`
	Architecture      string `json:"architecture"`
	OS                string `json:"os"`
	PubkeyFingerprint string `json:"pubkey_fingerprint"`
	CreatedBy         string `json:"created_by"`
}

// NodeEnrollmentResult returns a newly minted one-time enrollment or recovery token.
type NodeEnrollmentResult struct {
	Node           domain.ClusterNode `json:"node"`
	EnrollmentID   string             `json:"enrollment_id"`
	BootstrapToken string             `json:"bootstrap_token,omitempty"`
	RecoveryToken  string             `json:"recovery_token,omitempty"`
	Purpose        string             `json:"purpose"`
	ExpiresAt      time.Time          `json:"expires_at"`
	AgentCAPEM     string             `json:"agent_ca_pem,omitempty"`
	ServerCAPEM    string             `json:"server_ca_pem,omitempty"`
	AgentEndpoint  string             `json:"agent_endpoint,omitempty"`
}

// NodeEnrollInput holds node enrollment credentials and CSR.
type NodeEnrollInput struct {
	BootstrapToken string `json:"bootstrap_token"`
	CSRPEM         string `json:"csr_pem"`
	ClusterID      string `json:"cluster_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	Role           string `json:"role,omitempty"`
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
}

// NodeRenewInput holds a node certificate renewal CSR and idempotent operation ID.
type NodeRenewInput struct {
	CSRPEM      string `json:"csr_pem"`
	OperationID string `json:"operation_id"`
}

// NodeRecoverInput holds a single-use recovery token and CSR matching the original node key.
type NodeRecoverInput struct {
	RecoveryToken string `json:"recovery_token"`
	CSRPEM        string `json:"csr_pem"`
	NodeID        string `json:"node_id,omitempty"`
}

// NodeCertificateResult returns the node identity, signed certificate PEM, and Agent CA PEM.
type NodeCertificateResult struct {
	Node           domain.ClusterNode `json:"node"`
	CertificatePEM string             `json:"certificate_pem"`
	CAPEM          string             `json:"ca_pem"`
	Serial         string             `json:"serial"`
	ExpiresAt      time.Time          `json:"expires_at"`
	OverlapUntil   *time.Time         `json:"overlap_until,omitempty"`
	OperationID    string             `json:"operation_id"`
	Replayed       bool               `json:"replayed"`
}

func validEntityName(name string) bool {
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

func validUUID(id string) bool {
	parsed, err := uuid.Parse(id)
	return err == nil && parsed.String() == id && id != "00000000-0000-0000-0000-000000000000"
}

func validNodeRoleForCluster(runtimeKind, role string) bool {
	switch runtimeKind {
	case "docker":
		return role == "docker_host" || role == "single"
	case "kubernetes":
		return role == "control_plane" || role == "worker" || role == "single"
	default:
		return false
	}
}

func lockClusterAndNode(tx *gorm.DB, nodeID string) (*domain.Cluster, *domain.ClusterNode, error) {
	var found domain.ClusterNode
	if err := tx.First(&found, "id = ?", nodeID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, agentError("NOT_FOUND", "节点不存在")
		}
		return nil, nil, err
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", found.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, agentError("NOT_FOUND", "集群不存在")
		}
		return nil, nil, err
	}
	var node domain.ClusterNode
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&node, "id = ? AND cluster_id = ?", nodeID, cluster.ID).Error; err != nil {
		return nil, nil, err
	}
	return &cluster, &node, nil
}

// CreateNodeEnrollment registers or binds a pending node and issues a 15-minute single-use
// bootstrap token. When pubkey_fingerprint is provided it enforces pre-binding; when omitted,
// the node's Ed25519 key fingerprint is bound automatically on first enrollment (TOFU).
func CreateNodeEnrollment(tx *gorm.DB, in CreateNodeEnrollmentInput) (*NodeEnrollmentResult, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Role = strings.TrimSpace(in.Role)
	in.OS = strings.TrimSpace(in.OS)
	in.Architecture = strings.TrimSpace(in.Architecture)
	in.PubkeyFingerprint = strings.TrimSpace(in.PubkeyFingerprint)
	if !validUUID(in.ClusterID) || !validUUID(in.CreatedBy) {
		return nil, agentError("VALIDATION_FAILED", "集群 ID 或操作人无效")
	}
	if in.PubkeyFingerprint != "" && !agentFingerprintPattern.MatchString(in.PubkeyFingerprint) {
		return nil, agentError("VALIDATION_FAILED", "公钥指纹格式无效，应为 sha256:<64位十六进制>")
	}
	if in.OS == "" {
		in.OS = "linux"
	}
	if in.Architecture == "" {
		in.Architecture = "amd64"
	}
	if in.OS != "linux" || (in.Architecture != "amd64" && in.Architecture != "arm64") {
		return nil, agentError("VALIDATION_FAILED", "仅支持 linux amd64/arm64 节点")
	}
	var cluster domain.Cluster
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cluster, "id = ?", in.ClusterID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, agentError("NOT_FOUND", "集群不存在")
		}
		return nil, err
	}
	if !validNodeRoleForCluster(cluster.RuntimeKind, in.Role) {
		return nil, agentError("VALIDATION_FAILED", "节点角色与集群运行时类型不匹配")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}

	var node domain.ClusterNode
	if in.NodeID != "" {
		if !validUUID(in.NodeID) {
			return nil, agentError("VALIDATION_FAILED", "节点 ID 无效")
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&node, "id = ? AND cluster_id = ?", in.NodeID, cluster.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil, agentError("NOT_FOUND", "节点不存在")
			}
			return nil, err
		}
		if node.Status != "pending" || node.RevokedAt != nil {
			return nil, agentError("INVALID_STATE", "仅待注册节点可创建引导凭证")
		}
		if node.Role != in.Role || (in.PubkeyFingerprint != "" && node.PubkeyFingerprint != "" && node.PubkeyFingerprint != in.PubkeyFingerprint) {
			return nil, agentError("VALIDATION_FAILED", "节点角色或公钥指纹与已登记记录不符")
		}
		if node.PubkeyFingerprint == "" && in.PubkeyFingerprint != "" {
			if err := tx.Model(&node).Updates(map[string]any{"pubkey_fingerprint": in.PubkeyFingerprint, "updated_at": now}).Error; err != nil {
				return nil, err
			}
			node.PubkeyFingerprint = in.PubkeyFingerprint
			node.UpdatedAt = now
		}
	} else {
		if !validEntityName(in.Name) {
			return nil, agentError("VALIDATION_FAILED", "节点名称无效")
		}
		var count int64
		if err := tx.Model(&domain.ClusterNode{}).Where("cluster_id = ? AND name = ?", cluster.ID, in.Name).Count(&count).Error; err != nil {
			return nil, err
		}
		if count != 0 {
			return nil, agentError("OPERATION_CONFLICT", "同集群内节点名称已存在")
		}
		node = domain.ClusterNode{
			ID:                uuid.NewString(),
			ClusterID:         cluster.ID,
			Name:              in.Name,
			Role:              in.Role,
			Architecture:      in.Architecture,
			OS:                in.OS,
			Status:            "pending",
			PubkeyFingerprint: in.PubkeyFingerprint,
			LabelsJSON:        "{}",
			TaintsJSON:        "[]",
			Revision:          1,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := tx.Create(&node).Error; err != nil {
			return nil, err
		}
	}

	if err := tx.Model(&domain.NodeEnrollment{}).Where("node_id = ? AND used_at IS NULL AND revoked_at IS NULL", node.ID).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	enrFP := in.PubkeyFingerprint
	if enrFP == "" {
		enrFP = node.PubkeyFingerprint
	}
	raw := "sab_" + Token()
	enr := domain.NodeEnrollment{
		ID:                uuid.NewString(),
		ClusterID:         cluster.ID,
		NodeID:            node.ID,
		Purpose:           "bootstrap",
		TokenHash:         Hash(raw),
		PubkeyFingerprint: enrFP,
		ExpiresAt:         now.Add(15 * time.Minute),
		CreatedBy:         in.CreatedBy,
		CreatedAt:         now,
	}
	if err := tx.Create(&enr).Error; err != nil {
		return nil, err
	}
	return &NodeEnrollmentResult{
		Node:           node,
		EnrollmentID:   enr.ID,
		BootstrapToken: raw,
		Purpose:        "bootstrap",
		ExpiresAt:      enr.ExpiresAt,
	}, nil
}

func nodeCertificateResult(authority *agentpki.Authority, node *domain.ClusterNode, cert *domain.NodeCertificate, replayed bool) *NodeCertificateResult {
	return &NodeCertificateResult{
		Node:           *node,
		CertificatePEM: cert.CertificatePEM,
		CAPEM:          string(authority.CAPEM()),
		Serial:         cert.Serial,
		ExpiresAt:      cert.NotAfter,
		OverlapUntil:   cert.OverlapUntil,
		OperationID:    cert.OperationID,
		Replayed:       replayed,
	}
}

// EnrollNode consumes a 15-minute single-use bootstrap token and issues a 24-hour node certificate.
func EnrollNode(tx *gorm.DB, authority *agentpki.Authority, in NodeEnrollInput) (*NodeCertificateResult, error) {
	if authority == nil {
		return nil, agentError("PKI_UNAVAILABLE", "Agent CA 未配置")
	}
	if !strings.HasPrefix(in.BootstrapToken, "sab_") || len(in.BootstrapToken) != 47 {
		return nil, agentError("INVALID_CREDENTIAL", "节点引导凭证无效或已过期")
	}
	csr, err := agentpki.ParseCSR([]byte(in.CSRPEM))
	if err != nil {
		return nil, agentError("VALIDATION_FAILED", "CSR 格式、签名或公钥不符合 Agent 要求")
	}
	var found domain.NodeEnrollment
	if err := tx.First(&found, "token_hash = ?", Hash(in.BootstrapToken)).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, agentError("INVALID_CREDENTIAL", "节点引导凭证无效或已过期")
		}
		return nil, err
	}
	var enr domain.NodeEnrollment
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&enr, "id = ?", found.ID).Error; err != nil {
		return nil, err
	}
	cluster, node, err := lockClusterAndNode(tx, enr.NodeID)
	if err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "注册节点身份不可用")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if enr.Purpose != "bootstrap" || enr.RevokedAt != nil || enr.UsedAt != nil || !enr.ExpiresAt.After(now) || enr.ClusterID != cluster.ID || node.Status == "revoked" || node.RevokedAt != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点引导凭证无效、已使用、已过期或节点已吊销")
	}
	if (in.ClusterID != "" && in.ClusterID != enr.ClusterID) || (in.NodeID != "" && in.NodeID != enr.NodeID) || (in.Role != "" && in.Role != node.Role) {
		return nil, agentError("INVALID_CREDENTIAL", "引导凭证绑定上下文不匹配")
	}
	if (enr.PubkeyFingerprint != "" && enr.PubkeyFingerprint != csr.Fingerprint) || (node.PubkeyFingerprint != "" && node.PubkeyFingerprint != csr.Fingerprint) {
		return nil, agentError("INVALID_CREDENTIAL", "CSR 公钥指纹与节点登记不符")
	}
	if (in.OS != "" && in.OS != node.OS) || (in.Architecture != "" && in.Architecture != node.Architecture) {
		return nil, agentError("VALIDATION_FAILED", "节点操作系统或架构与登记信息不符")
	}
	if node.Status != "pending" || node.CertificateSerial != "" {
		return nil, agentError("INVALID_STATE", "节点已完成注册")
	}
	issued, err := authority.IssueNodeCert([]byte(in.CSRPEM), node.ID, now)
	if err != nil {
		return nil, agentError("PKI_UNAVAILABLE", "节点证书签发失败")
	}
	if err := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND status IN ?", node.ID, []string{"active", "pending"}).Update("status", "superseded").Error; err != nil {
		return nil, err
	}
	cert := domain.NodeCertificate{
		ID:                uuid.NewString(),
		NodeID:            node.ID,
		Serial:            issued.Serial,
		PubkeyFingerprint: issued.Fingerprint,
		CertificatePEM:    issued.CertificatePEM,
		CSRHash:           issued.CSRHash,
		Status:            "active",
		OperationID:       enr.ID,
		NotBefore:         issued.NotBefore,
		NotAfter:          issued.NotAfter,
		CreatedAt:         now,
		ConfirmedAt:       &now,
	}
	if err := tx.Create(&cert).Error; err != nil {
		return nil, err
	}
	res := tx.Model(&domain.NodeEnrollment{}).Where("id = ? AND used_at IS NULL AND revoked_at IS NULL", enr.ID).Updates(map[string]any{
		"used_at":            now,
		"pubkey_fingerprint": csr.Fingerprint,
		"csr_hash":           csr.Hash,
		"certificate_serial": cert.Serial,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("OPERATION_CONFLICT", "引导凭证已被使用")
	}
	res = tx.Model(&domain.ClusterNode{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", node.ID, node.Revision).Updates(map[string]any{
		"status":                 "active",
		"pubkey_fingerprint":     csr.Fingerprint,
		"certificate_serial":     cert.Serial,
		"certificate_expires_at": cert.NotAfter,
		"last_heartbeat_at":      now,
		"revision":               gorm.Expr("revision + 1"),
		"updated_at":             now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("REVISION_CONFLICT", "节点状态已变更")
	}
	node.Status = "active"
	node.PubkeyFingerprint = csr.Fingerprint
	node.CertificateSerial = cert.Serial
	node.CertificateExpiresAt = &cert.NotAfter
	node.LastHeartbeatAt = &now
	node.Revision++
	node.UpdatedAt = now
	return nodeCertificateResult(authority, node, &cert, false), nil
}

// AuthenticateNode verifies an mTLS leaf certificate against Agent CA identity and current DB state.
func AuthenticateNode(tx *gorm.DB, leaf *x509.Certificate, allowPending bool) (*domain.ClusterNode, error) {
	if leaf == nil {
		return nil, agentError("INVALID_CREDENTIAL", "需要有效 Agent 客户端证书")
	}
	nodeID, err := agentpki.Identity(leaf)
	if err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "客户端证书不是 Node Agent 身份")
	}
	_, node, err := lockClusterAndNode(tx, nodeID)
	if err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点身份不存在")
	}
	if node.Status == "pending" || node.Status == "revoked" || node.RevokedAt != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点未激活或已吊销")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var cert domain.NodeCertificate
	if err := tx.First(&cert, "node_id = ? AND serial = ?", node.ID, leaf.SerialNumber.Text(16)).Error; err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书未登记")
	}
	if cert.RevokedAt != nil || (cert.Status != "active" && !(allowPending && cert.Status == "pending")) {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书已吊销、被替代或尚未确认")
	}
	if cert.Status == "active" && node.CertificateSerial != cert.Serial {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书不是当前激活身份")
	}
	if cert.Status == "pending" {
		if cert.PreviousSerial != node.CertificateSerial {
			return nil, agentError("INVALID_CREDENTIAL", "续期证书来源已失效")
		}
		if cert.OverlapUntil != nil && now.After(*cert.OverlapUntil) {
			return nil, agentError("INVALID_CREDENTIAL", "续期确认重叠窗口已过期")
		}
	}
	block, rest := pem.Decode([]byte(cert.CertificatePEM))
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(block.Bytes, leaf.Raw) {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书与登记记录不符")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书公钥无效")
	}
	fp := "sha256:" + hex.EncodeToString(sha256.New().Sum(nil)[:0])
	sum := sha256.Sum256(pubDER)
	fp = "sha256:" + hex.EncodeToString(sum[:])
	if cert.PubkeyFingerprint != node.PubkeyFingerprint || node.PubkeyFingerprint != fp || now.Before(cert.NotBefore) || !cert.NotAfter.After(now) || now.Before(leaf.NotBefore) || !leaf.NotAfter.After(now) {
		return nil, agentError("INVALID_CREDENTIAL", "节点证书公钥不符或已过期")
	}
	return node, nil
}

// RenewNode enforces the 12h renewal window, issues a 24h pending certificate, and grants
// a 15-minute overlap window during which the old certificate stays valid until ConfirmNodeCertificate.
func RenewNode(tx *gorm.DB, authority *agentpki.Authority, leaf *x509.Certificate, in NodeRenewInput) (*NodeCertificateResult, error) {
	if authority == nil {
		return nil, agentError("PKI_UNAVAILABLE", "Agent CA 未配置")
	}
	if !validUUID(in.OperationID) {
		return nil, agentError("VALIDATION_FAILED", "续期 operation_id 须为 UUID")
	}
	csr, err := agentpki.ParseCSR([]byte(in.CSRPEM))
	if err != nil {
		return nil, agentError("VALIDATION_FAILED", "CSR 格式、签名或公钥不符合 Agent 要求")
	}
	node, err := AuthenticateNode(tx, leaf, false)
	if err != nil {
		return nil, err
	}
	if csr.Fingerprint != node.PubkeyFingerprint {
		return nil, agentError("INVALID_CREDENTIAL", "续期仅允许原节点公钥")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	var previous domain.NodeCertificate
	if err := tx.First(&previous, "node_id = ? AND serial = ?", node.ID, node.CertificateSerial).Error; err != nil {
		return nil, err
	}
	var replay domain.NodeCertificate
	found := tx.First(&replay, "node_id = ? AND operation_id = ?", node.ID, in.OperationID).Error
	if found == nil {
		if replay.CSRHash != csr.Hash || replay.PreviousSerial != previous.Serial {
			return nil, agentError("OPERATION_CONFLICT", "续期 operation_id 已绑定其他请求")
		}
		if (replay.Status != "pending" && replay.Status != "active") || !replay.NotAfter.After(now) {
			return nil, agentError("INVALID_STATE", "原续期证书已失效")
		}
		return nodeCertificateResult(authority, node, &replay, true), nil
	}
	if !errors.Is(found, gorm.ErrRecordNotFound) {
		return nil, found
	}
	if now.Before(previous.CreatedAt.Add(12 * time.Hour)) {
		return nil, agentError("RENEWAL_NOT_DUE", "证书签发 12 小时后方可续期")
	}
	// Expire any stale unconfirmed pending cert past its 15m overlap window.
	if err := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND status = 'pending' AND overlap_until IS NOT NULL AND overlap_until < ?", node.ID, now).Update("status", "superseded").Error; err != nil {
		return nil, err
	}
	var pending int64
	if err := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND status = 'pending'", node.ID).Count(&pending).Error; err != nil {
		return nil, err
	}
	if pending != 0 {
		return nil, agentError("OPERATION_CONFLICT", "已有待确认的续期证书，请使用原 operation_id 确认")
	}
	issued, err := authority.IssueNodeCert([]byte(in.CSRPEM), node.ID, now)
	if err != nil {
		return nil, agentError("PKI_UNAVAILABLE", "节点证书暂无法续期")
	}
	overlap := now.Add(15 * time.Minute)
	cert := domain.NodeCertificate{
		ID:                uuid.NewString(),
		NodeID:            node.ID,
		Serial:            issued.Serial,
		PubkeyFingerprint: issued.Fingerprint,
		CertificatePEM:    issued.CertificatePEM,
		CSRHash:           issued.CSRHash,
		PreviousSerial:    previous.Serial,
		Status:            "pending",
		OperationID:       in.OperationID,
		NotBefore:         issued.NotBefore,
		NotAfter:          issued.NotAfter,
		OverlapUntil:      &overlap,
		CreatedAt:         now,
	}
	if err := tx.Create(&cert).Error; err != nil {
		return nil, err
	}
	return nodeCertificateResult(authority, node, &cert, false), nil
}

// ConfirmNodeCertificate activates a pending renewed certificate and supersedes the previous certificate.
func ConfirmNodeCertificate(tx *gorm.DB, leaf *x509.Certificate, operationID string) (*domain.ClusterNode, error) {
	if !validUUID(operationID) {
		return nil, agentError("VALIDATION_FAILED", "确认 operation_id 须为 UUID")
	}
	node, err := AuthenticateNode(tx, leaf, true)
	if err != nil {
		return nil, err
	}
	var cert domain.NodeCertificate
	if err := tx.First(&cert, "node_id = ? AND serial = ?", node.ID, leaf.SerialNumber.Text(16)).Error; err != nil {
		return nil, err
	}
	if cert.OperationID != operationID || cert.PreviousSerial == "" {
		return nil, agentError("OPERATION_CONFLICT", "证书与续期操作不符")
	}
	if cert.Status == "active" && cert.ConfirmedAt != nil && node.CertificateSerial == cert.Serial {
		return node, nil
	}
	if cert.Status != "pending" || cert.PreviousSerial != node.CertificateSerial {
		return nil, agentError("INVALID_STATE", "续期证书来源已失效")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if cert.OverlapUntil != nil && now.After(*cert.OverlapUntil) {
		return nil, agentError("INVALID_STATE", "续期确认重叠窗口已过期")
	}
	res := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND serial = ? AND status = 'active'", node.ID, cert.PreviousSerial).Update("status", "superseded")
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("INVALID_STATE", "原证书已失效")
	}
	res = tx.Model(&domain.NodeCertificate{}).Where("id = ? AND status = 'pending'", cert.ID).Updates(map[string]any{"status": "active", "confirmed_at": now})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("OPERATION_CONFLICT", "续期确认已变更")
	}
	res = tx.Model(&domain.ClusterNode{}).Where("id = ? AND revision = ? AND revoked_at IS NULL AND certificate_serial = ?", node.ID, node.Revision, cert.PreviousSerial).Updates(map[string]any{
		"certificate_serial":     cert.Serial,
		"certificate_expires_at": cert.NotAfter,
		"revision":               gorm.Expr("revision + 1"),
		"updated_at":             now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("REVISION_CONFLICT", "节点状态已变更")
	}
	node.CertificateSerial = cert.Serial
	node.CertificateExpiresAt = &cert.NotAfter
	node.Revision++
	node.UpdatedAt = now
	return node, nil
}

// CreateNodeRecovery creates a 15-minute single-use recover-node token bound to an existing
// non-revoked node ID and its registered public key fingerprint.
func CreateNodeRecovery(tx *gorm.DB, nodeID, createdBy string) (*NodeEnrollmentResult, error) {
	if !validUUID(nodeID) || !validUUID(createdBy) {
		return nil, agentError("VALIDATION_FAILED", "节点 ID 或操作人无效")
	}
	_, node, err := lockClusterAndNode(tx, nodeID)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, agentError("INVALID_STATE", "已吊销节点不可恢复")
	}
	if !agentFingerprintPattern.MatchString(node.PubkeyFingerprint) {
		return nil, agentError("INVALID_STATE", "节点尚未绑定有效公钥指纹")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.NodeEnrollment{}).Where("node_id = ? AND used_at IS NULL AND revoked_at IS NULL", node.ID).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	raw := "sar_" + Token()
	enr := domain.NodeEnrollment{
		ID:                uuid.NewString(),
		ClusterID:         node.ClusterID,
		NodeID:            node.ID,
		Purpose:           "recover",
		TokenHash:         Hash(raw),
		PubkeyFingerprint: node.PubkeyFingerprint,
		ExpiresAt:         now.Add(15 * time.Minute),
		CreatedBy:         createdBy,
		CreatedAt:         now,
	}
	if err := tx.Create(&enr).Error; err != nil {
		return nil, err
	}
	return &NodeEnrollmentResult{
		Node:          *node,
		EnrollmentID:  enr.ID,
		RecoveryToken: raw,
		Purpose:       "recover",
		ExpiresAt:     enr.ExpiresAt,
	}, nil
}

// RecoverNode redeems a single-use recover-node token bound to an existing non-revoked node
// and matching key fingerprint, issuing a fresh 24-hour certificate.
func RecoverNode(tx *gorm.DB, authority *agentpki.Authority, in NodeRecoverInput) (*NodeCertificateResult, error) {
	if authority == nil {
		return nil, agentError("PKI_UNAVAILABLE", "Agent CA 未配置")
	}
	if !strings.HasPrefix(in.RecoveryToken, "sar_") || len(in.RecoveryToken) != 47 {
		return nil, agentError("INVALID_CREDENTIAL", "恢复凭证无效或已过期")
	}
	csr, err := agentpki.ParseCSR([]byte(in.CSRPEM))
	if err != nil {
		return nil, agentError("VALIDATION_FAILED", "CSR 格式、签名或公钥不符合 Agent 要求")
	}
	var found domain.NodeEnrollment
	if err := tx.First(&found, "token_hash = ?", Hash(in.RecoveryToken)).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, agentError("INVALID_CREDENTIAL", "恢复凭证无效或已过期")
		}
		return nil, err
	}
	var enr domain.NodeEnrollment
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&enr, "id = ?", found.ID).Error; err != nil {
		return nil, err
	}
	_, node, err := lockClusterAndNode(tx, enr.NodeID)
	if err != nil {
		return nil, agentError("INVALID_CREDENTIAL", "节点身份不可用")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, agentError("INVALID_STATE", "已吊销节点不可恢复")
	}
	if enr.Purpose != "recover" || enr.RevokedAt != nil || enr.UsedAt != nil || !enr.ExpiresAt.After(now) {
		return nil, agentError("INVALID_CREDENTIAL", "恢复凭证无效、已使用或已过期")
	}
	if in.NodeID != "" && in.NodeID != node.ID {
		return nil, agentError("INVALID_CREDENTIAL", "恢复凭证与节点 ID 不匹配")
	}
	if enr.PubkeyFingerprint != csr.Fingerprint || node.PubkeyFingerprint != csr.Fingerprint {
		return nil, agentError("INVALID_CREDENTIAL", "恢复 CSR 公钥与原节点身份不符")
	}
	issued, err := authority.IssueNodeCert([]byte(in.CSRPEM), node.ID, now)
	if err != nil {
		return nil, agentError("PKI_UNAVAILABLE", "节点恢复证书签发失败")
	}
	if err := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND status IN ?", node.ID, []string{"active", "pending"}).Update("status", "superseded").Error; err != nil {
		return nil, err
	}
	cert := domain.NodeCertificate{
		ID:                uuid.NewString(),
		NodeID:            node.ID,
		Serial:            issued.Serial,
		PubkeyFingerprint: issued.Fingerprint,
		CertificatePEM:    issued.CertificatePEM,
		CSRHash:           issued.CSRHash,
		PreviousSerial:    node.CertificateSerial,
		Status:            "active",
		OperationID:       enr.ID,
		NotBefore:         issued.NotBefore,
		NotAfter:          issued.NotAfter,
		CreatedAt:         now,
		ConfirmedAt:       &now,
	}
	if err := tx.Create(&cert).Error; err != nil {
		return nil, err
	}
	res := tx.Model(&domain.NodeEnrollment{}).Where("id = ? AND used_at IS NULL AND revoked_at IS NULL", enr.ID).Updates(map[string]any{
		"used_at":            now,
		"pubkey_fingerprint": csr.Fingerprint,
		"csr_hash":           csr.Hash,
		"certificate_serial": cert.Serial,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("OPERATION_CONFLICT", "恢复凭证已被使用")
	}
	nextStatus := node.Status
	if nextStatus == "pending" || nextStatus == "suspect" || nextStatus == "offline" {
		nextStatus = "active"
	}
	res = tx.Model(&domain.ClusterNode{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", node.ID, node.Revision).Updates(map[string]any{
		"status":                 nextStatus,
		"certificate_serial":     cert.Serial,
		"certificate_expires_at": cert.NotAfter,
		"last_heartbeat_at":      now,
		"revision":               gorm.Expr("revision + 1"),
		"updated_at":             now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("REVISION_CONFLICT", "节点状态已变更")
	}
	node.Status = nextStatus
	node.CertificateSerial = cert.Serial
	node.CertificateExpiresAt = &cert.NotAfter
	node.LastHeartbeatAt = &now
	node.Revision++
	node.UpdatedAt = now
	return nodeCertificateResult(authority, node, &cert, false), nil
}

// RevokeNode permanently revokes a node identity and all of its enrollments and certificates.
func RevokeNode(tx *gorm.DB, nodeID string, revision int64) (*domain.ClusterNode, error) {
	if !validUUID(nodeID) || revision < 1 {
		return nil, agentError("VALIDATION_FAILED", "节点 ID 或版本无效")
	}
	_, node, err := lockClusterAndNode(tx, nodeID)
	if err != nil {
		return nil, err
	}
	if node.Revision != revision {
		return nil, agentError("REVISION_CONFLICT", "节点已变更，请刷新")
	}
	if node.Status == "revoked" || node.RevokedAt != nil {
		return nil, agentError("INVALID_STATE", "节点已吊销")
	}
	now, err := pipelineDBNow(tx)
	if err != nil {
		return nil, err
	}
	res := tx.Model(&domain.ClusterNode{}).Where("id = ? AND revision = ? AND revoked_at IS NULL", node.ID, revision).Updates(map[string]any{
		"status":     "revoked",
		"revoked_at": now,
		"revision":   gorm.Expr("revision + 1"),
		"updated_at": now,
	})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, agentError("REVISION_CONFLICT", "节点已变更，请刷新")
	}
	if err := tx.Model(&domain.NodeEnrollment{}).Where("node_id = ? AND revoked_at IS NULL", node.ID).Update("revoked_at", now).Error; err != nil {
		return nil, err
	}
	if err := tx.Model(&domain.NodeCertificate{}).Where("node_id = ? AND status IN ?", node.ID, []string{"active", "pending"}).Updates(map[string]any{
		"status":     "revoked",
		"revoked_at": now,
	}).Error; err != nil {
		return nil, err
	}
	node.Status = "revoked"
	node.RevokedAt = &now
	node.Revision++
	node.UpdatedAt = now
	return node, nil
}
