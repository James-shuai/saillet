package transport

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"saillet/internal/agentpki"
	"saillet/internal/application"
	"saillet/internal/domain"
)

// LoadAgentAuthority loads an explicit or existing Agent CA without creating keys on startup.
func LoadAgentAuthority(dataDir string) (*agentpki.Authority, error) {
	directory := os.Getenv("SAILLET_AGENT_CA_DIR")
	explicit := directory != ""
	if !explicit {
		directory = filepath.Join(dataDir, "keys", "agent-ca")
	}
	if _, err := os.Lstat(directory); err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return nil, nil
		}
		return nil, fmt.Errorf("agent CA is unavailable; check SAILLET_AGENT_CA_DIR")
	}
	authority, err := agentpki.Load(directory)
	if err != nil {
		return nil, fmt.Errorf("agent CA is unavailable or invalid; check SAILLET_AGENT_CA_DIR")
	}
	return authority, nil
}

type agentHandler struct {
	api       *API
	authority *agentpki.Authority
}

// resolveAgentSecretVault loads the optional SecretKeyring matching clusters/http vault conventions.
func resolveAgentSecretVault() *application.SecretKeyring {
	if explicit := strings.TrimSpace(os.Getenv("SAILLET_MASTER_KEY_FILE")); explicit != "" {
		absPath, err := filepath.Abs(explicit)
		if err != nil {
			return nil
		}
		vault, err := application.LoadSecretKeyring(absPath)
		if err != nil {
			return nil
		}
		return vault
	}
	dataDir := strings.TrimSpace(os.Getenv("SAILLET_DATA_DIR"))
	if dataDir == "" {
		dataDir = "./data"
	}
	for _, name := range []string{"master-keyring.json", "master.json"} {
		candidate, err := filepath.Abs(filepath.Join(dataDir, "keys", name))
		if err != nil {
			continue
		}
		if vault, err := application.LoadSecretKeyring(candidate); err == nil {
			return vault
		}
	}
	return nil
}

// NewAgentHandler exposes the Node Agent TLS 1.3 + mTLS protocol on a dedicated listener.
func NewAgentHandler(db *gorm.DB, authority *agentpki.Authority) http.Handler {
	h := &agentHandler{
		api:       &API{DB: db, SecretVault: resolveAgentSecretVault()},
		authority: authority,
	}
	r := gin.New()
	r.Use(gin.Recovery(), func(c *gin.Context) {
		c.Set("request_id", uuid.NewString())
		c.Header("X-Request-ID", c.GetString("request_id"))
		c.Header("Cache-Control", "no-store")
		c.Header("X-Content-Type-Options", "nosniff")
		limit := int64(65536)
		if c.Request.URL.Path == "/agent/v1/metrics" || strings.HasPrefix(c.Request.URL.Path, "/agent/v1/clusters/") {
			limit = 262144
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		if c.GetHeader("Origin") != "" {
			h.api.fail(c, 403, "ORIGIN_DENIED", "Agent 协议不接受浏览器来源")
			return
		}
		if c.Request.Method == http.MethodPost && !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "application/json") {
			h.api.fail(c, 415, "UNSUPPORTED_MEDIA_TYPE", "请使用 application/json")
			return
		}
		if c.Request.TLS == nil {
			h.api.fail(c, 403, "TLS_REQUIRED", "Agent 接口仅接受受信任 TLS 连接")
			return
		}
		if authority == nil {
			h.api.fail(c, 503, "PKI_UNAVAILABLE", "Agent CA 未配置")
			return
		}
		c.Next()
	})
	r.POST("/agent/v1/enroll", h.enroll)
	r.POST("/agent/v1/recover", h.recover)
	r.POST("/agent/v1/renew", h.renew)
	r.POST("/agent/v1/confirm", h.confirm)
	r.GET("/agent/v1/commands/poll", h.pollCommands)
	r.POST("/agent/v1/commands/result", h.reportResult)
	r.POST("/agent/v1/metrics", h.reportMetrics)
	r.POST("/agent/v1/clusters/:id/bootstrap-report", h.reportBootstrap)
	r.GET("/agent/v1/clusters/:id/join-config", h.getJoinConfig)
	r.NoRoute(func(c *gin.Context) { h.api.fail(c, 404, "NOT_FOUND", "Agent 接口不存在") })
	return r
}

func (h *agentHandler) secretVault() *application.SecretKeyring {
	if h.api.SecretVault != nil {
		return h.api.SecretVault
	}
	return resolveAgentSecretVault()
}

func (h *agentHandler) agentPeer(c *gin.Context) (*x509.Certificate, error) {
	state := c.Request.TLS
	if state == nil || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return nil, problem(401, "MTLS_REQUIRED", "需要有效的 Agent 客户端证书")
	}
	leaf := state.PeerCertificates[0]
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(h.authority.CAPEM()) {
		return nil, problem(503, "PKI_UNAVAILABLE", "Agent CA 不可用")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, problem(401, "CERTIFICATE_INVALID", "Agent 客户端证书无效")
	}
	if _, err := agentpki.Identity(leaf); err != nil {
		return nil, problem(401, "CERTIFICATE_INVALID", "客户端证书不是 Node Agent 身份")
	}
	return leaf, nil
}

func (h *agentHandler) failErr(c *gin.Context, err error) {
	err = clusterFailure(err)
	var p *apiError
	if errors.As(err, &p) {
		h.api.fail(c, p.Status, p.Code, p.Message)
		return
	}
	h.api.fail(c, 503, "AGENT_UNAVAILABLE", "Agent 协议服务暂不可用")
}

func agentIdentityAudit(tx *gorm.DB, c *gin.Context, node domain.ClusterNode, action, target string) error {
	var n int64
	if err := tx.Model(&domain.AuditEvent{}).Where("actor_id = ? AND action = ? AND target_id = ?", node.ID, action, target).Count(&n).Error; err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return audit(tx, c, node.ID, "", action, target, "succeeded")
}

func (h *agentHandler) enroll(c *gin.Context) {
	var in application.NodeEnrollInput
	if !h.api.bind(c, &in) {
		return
	}
	var res *application.NodeCertificateResult
	err := h.api.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		res, err = application.EnrollNode(tx, h.authority, in)
		if err != nil {
			return err
		}
		block, _ := pem.Decode([]byte(res.CertificatePEM))
		if block == nil {
			return errors.New("invalid issued certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		return agentIdentityAudit(tx, c, res.Node, "agent.enroll", cert.SerialNumber.Text(16))
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, res)
}

func (h *agentHandler) recover(c *gin.Context) {
	var in application.NodeRecoverInput
	if !h.api.bind(c, &in) {
		return
	}
	var res *application.NodeCertificateResult
	err := h.api.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		res, err = application.RecoverNode(tx, h.authority, in)
		if err != nil {
			return err
		}
		return agentIdentityAudit(tx, c, res.Node, "agent.recover", res.Serial)
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, res)
}

func (h *agentHandler) renew(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	var in application.NodeRenewInput
	if !h.api.bind(c, &in) {
		return
	}
	var res *application.NodeCertificateResult
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		res, err = application.RenewNode(tx, h.authority, leaf, in)
		if err != nil {
			return err
		}
		return agentIdentityAudit(tx, c, res.Node, "agent.certificate.renew", in.OperationID)
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, res)
}

func (h *agentHandler) confirm(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	var in struct {
		OperationID string `json:"operation_id"`
	}
	if !h.api.bind(c, &in) {
		return
	}
	var node *domain.ClusterNode
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		var err error
		node, err = application.ConfirmNodeCertificate(tx, leaf, in.OperationID)
		if err != nil {
			return err
		}
		return agentIdentityAudit(tx, c, *node, "agent.certificate.confirm", in.OperationID)
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, node)
}

func (h *agentHandler) pollCommands(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	items := []domain.NodeCommand{}
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		node, err := application.AuthenticateNode(tx, leaf, false)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Where("node_id = ? AND status IN ? AND deadline_at > ?", node.ID, []string{"pending", "dispatched"}, now).
			Order("generation ASC, created_at ASC").Limit(50).Find(&items).Error; err != nil {
			return err
		}
		ids := make([]string, 0, len(items))
		for i := range items {
			if items[i].Status == "pending" {
				ids = append(ids, items[i].ID)
				items[i].Status = "dispatched"
				items[i].UpdatedAt = now
			}
		}
		if len(ids) > 0 {
			if err := tx.Model(&domain.NodeCommand{}).Where("id IN ? AND status = 'pending'", ids).
				Updates(map[string]any{"status": "dispatched", "updated_at": now}).Error; err != nil {
				return err
			}
		}
		return tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(map[string]any{
			"last_heartbeat_at": now,
			"updated_at":        now,
		}).Error
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, gin.H{"items": items})
}

func (h *agentHandler) reportResult(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	var in struct {
		CommandID    string `json:"command_id"`
		Status       string `json:"status"`
		EvidenceRef  string `json:"evidence_ref"`
		ErrorMessage string `json:"error_message"`
	}
	if !h.api.bind(c, &in) {
		return
	}
	if in.Status != "succeeded" && in.Status != "failed" && in.Status != "unknown" {
		h.api.fail(c, 422, "VALIDATION_FAILED", "命令上报状态无效")
		return
	}
	var cmd domain.NodeCommand
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		node, err := application.AuthenticateNode(tx, leaf, false)
		if err != nil {
			return err
		}
		if err := tx.First(&cmd, "id = ? AND node_id = ?", in.CommandID, node.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return problem(404, "NOT_FOUND", "节点命令不存在")
			}
			return err
		}
		if cmd.Status == "succeeded" || cmd.Status == "failed" {
			return nil
		}
		now := time.Now().UTC()
		if err := tx.Model(&cmd).Updates(map[string]any{
			"status":        in.Status,
			"evidence_ref":  strings.TrimSpace(in.EvidenceRef),
			"error_message": strings.TrimSpace(in.ErrorMessage),
			"updated_at":    now,
		}).Error; err != nil {
			return err
		}
		cmd.Status = in.Status
		cmd.EvidenceRef = strings.TrimSpace(in.EvidenceRef)
		cmd.ErrorMessage = strings.TrimSpace(in.ErrorMessage)
		cmd.UpdatedAt = now

		if in.Status == "succeeded" {
			switch cmd.Action {
			case "cordon":
				if err := tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(map[string]any{"status": "cordoned", "updated_at": now}).Error; err != nil {
					return err
				}
			case "drain":
				if err := tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(map[string]any{"status": "draining", "updated_at": now}).Error; err != nil {
					return err
				}
			case "label":
				var payload struct {
					Labels map[string]string `json:"labels"`
				}
				if json.Unmarshal([]byte(cmd.PayloadJSON), &payload) == nil && len(payload.Labels) > 0 {
					current := map[string]string{}
					_ = json.Unmarshal([]byte(node.LabelsJSON), &current)
					for k, v := range payload.Labels {
						current[k] = v
					}
					encoded, _ := json.Marshal(current)
					if err := tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(map[string]any{"labels_json": string(encoded), "updated_at": now}).Error; err != nil {
						return err
					}
				}
			case "taint":
				var payload struct {
					Taints []any `json:"taints"`
				}
				if json.Unmarshal([]byte(cmd.PayloadJSON), &payload) == nil && len(payload.Taints) > 0 {
					encoded, _ := json.Marshal(payload.Taints)
					if err := tx.Model(&domain.ClusterNode{}).Where("id = ?", node.ID).Updates(map[string]any{"taints_json": string(encoded), "updated_at": now}).Error; err != nil {
						return err
					}
				}
			}
		}
		return audit(tx, c, node.ID, cmd.ProjectID, "agent.command.result", cmd.ID, in.Status)
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, &cmd)
}

func (h *agentHandler) reportMetrics(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	var in struct {
		Samples []application.MetricSampleInput `json:"samples"`
	}
	if !h.api.bind(c, &in) {
		return
	}
	var ack *application.MetricsIngestResult
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		node, err := application.AuthenticateNode(tx, leaf, false)
		if err != nil {
			return err
		}
		ack, err = application.IngestNodeMetrics(tx, node.ID, in.Samples)
		return err
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, ack)
}

func (h *agentHandler) reportBootstrap(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	var in struct {
		APIEndpoint     string `json:"api_endpoint"`
		Kubeconfig      string `json:"kubeconfig"`
		BootstrapMethod string `json:"bootstrap_method"`
		JoinToken       string `json:"join_token"`
		CACertHash      string `json:"ca_cert_hash"`
		JoinCommand     string `json:"join_command"`
		K8sVersion      string `json:"k8s_version"`
		CNI             string `json:"cni"`
	}
	if !h.api.bind(c, &in) {
		return
	}
	var res *application.ClusterBootstrapReportResult
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		node, err := application.AuthenticateNode(tx, leaf, false)
		if err != nil {
			return err
		}
		res, err = application.ReportClusterBootstrap(tx, h.secretVault(), node, application.ClusterBootstrapReportInput{
			ClusterID:       c.Param("id"),
			APIEndpoint:     in.APIEndpoint,
			Kubeconfig:      in.Kubeconfig,
			BootstrapMethod: in.BootstrapMethod,
			JoinToken:       in.JoinToken,
			CACertHash:      in.CACertHash,
			JoinCommand:     in.JoinCommand,
			K8sVersion:      in.K8sVersion,
			CNI:             in.CNI,
		})
		if err != nil {
			return err
		}
		return audit(tx, c, node.ID, "", "agent.cluster.bootstrap_report", res.ClusterID, "succeeded")
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, res)
}

func (h *agentHandler) getJoinConfig(c *gin.Context) {
	leaf, err := h.agentPeer(c)
	if err != nil {
		h.failErr(c, err)
		return
	}
	clusterID := c.Param("id")
	var cluster *domain.Cluster
	var cfg *domain.ClusterJoinConfig
	err = h.api.DB.Transaction(func(tx *gorm.DB) error {
		node, err := application.AuthenticateNode(tx, leaf, false)
		if err != nil {
			return err
		}
		if node.ClusterID != clusterID {
			return problem(403, "FORBIDDEN", "节点证书不属于目标集群")
		}
		cluster, cfg, err = application.DecryptClusterJoinConfig(tx, h.secretVault(), clusterID)
		if err != nil {
			return err
		}
		return agentIdentityAudit(tx, c, *node, "agent.cluster.join_config", cluster.ID)
	})
	if err != nil {
		h.failErr(c, err)
		return
	}
	h.api.ok(c, 200, gin.H{
		"cluster_id":       cluster.ID,
		"distribution":     cluster.Distribution,
		"bootstrap_method": cfg.Method,
		"api_endpoint":     cluster.APIEndpoint,
		"master_url":       cfg.MasterURL,
		"join_token":       cfg.JoinToken,
		"ca_cert_hash":     cfg.CACertHash,
		"join_command":     cfg.JoinCommand,
	})
}
