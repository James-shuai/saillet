package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"saillet/internal/application"
	"saillet/internal/domain"
	"saillet/internal/publisher"
)

func (a *API) registerClusterRoutes(auth *gin.RouterGroup) {
	auth.GET("/clusters", a.listClusters)
	auth.POST("/clusters", a.createManagedCluster)
	auth.GET("/clusters/:id", a.getCluster)
	auth.PATCH("/clusters/:id", a.updateCluster)
	auth.DELETE("/clusters/:id", a.deleteCluster)
	auth.GET("/clusters/:id/inspect", a.inspectCluster)
	auth.GET("/clusters/:id/namespaces", a.listClusterNamespaces)
	auth.GET("/clusters/:id/docker-resources", a.listClusterDockerResources)
	auth.POST("/clusters/:id/import", a.importCluster)
	auth.POST("/clusters/:id/preflight", a.preflightCluster)
	auth.POST("/clusters/:id/install-stage", a.runClusterInstallStage)
	auth.POST("/clusters/:id/bootstrap-command", a.createClusterBootstrapCommand)
	auth.POST("/clusters/:id/join-config", a.saveClusterJoinConfig)
	auth.GET("/clusters/:id/nodes", a.listClusterNodes)
	auth.POST("/clusters/:id/enrollments", a.createNodeEnrollment)

	auth.POST("/nodes/:id/operations", a.createNodeOperation)
	auth.POST("/nodes/:id/recover", a.createNodeRecovery)
	auth.POST("/nodes/:id/revoke", a.revokeNode)
	auth.POST("/nodes/:id/containers", a.createDockerContainer)
	auth.POST("/nodes/:id/volumes", a.createDockerVolume)
	auth.POST("/nodes/:id/networks", a.createDockerNetwork)
	auth.POST("/nodes/:id/mount-grants", a.createDockerMountGrant)
	auth.POST("/nodes/:id/ports", a.allocateDockerPort)

	auth.GET("/metrics", a.getMetrics)
	auth.GET("/alerts/rules", a.listAlertRules)
	auth.POST("/alerts/rules", a.createAlertRule)
	auth.PATCH("/alerts/rules/:id", a.updateAlertRule)
	auth.DELETE("/alerts/rules/:id", a.deleteAlertRule)
	auth.GET("/alerts/events", a.listAlertEvents)
	auth.POST("/alerts/evaluate", a.evaluateAlerts)

	auth.GET("/projects/:id/robots", a.listRegistryRobots)
	auth.POST("/projects/:id/robots", a.createRegistryRobot)
	auth.POST("/robots/:id/rotate", a.rotateRegistryRobot)
	auth.POST("/robots/:id/revoke", a.revokeRegistryRobot)
}

func clusterFailure(err error) error {
	var ce *application.ClusterError
	if errors.As(err, &ce) {
		return problem(clusterHTTPStatus(ce.Code), ce.Code, ce.Message)
	}
	var ae *application.AgentError
	if errors.As(err, &ae) {
		return problem(clusterHTTPStatus(ae.Code), ae.Code, ae.Message)
	}
	return err
}

func clusterHTTPStatus(code string) int {
	switch code {
	case "NOT_FOUND":
		return http.StatusNotFound
	case "INVALID_CREDENTIAL", "UNAUTHORIZED":
		return http.StatusUnauthorized
	case "FORBIDDEN":
		return http.StatusForbidden
	case "REVISION_CONFLICT", "INVALID_STATE", "RENEWAL_NOT_DUE", "OPERATION_CONFLICT":
		return http.StatusConflict
	case "PKI_UNAVAILABLE", "SECRET_VAULT_UNAVAILABLE":
		return http.StatusServiceUnavailable
	default:
		return http.StatusUnprocessableEntity
	}
}

func clusterSessionTransaction(tx *gorm.DB, c *gin.Context) error {
	var current domain.User
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", user(c).ID).Error != nil || current.Status != "active" || current.MustChangePassword {
		return problem(401, "SESSION_EXPIRED", "账号状态已变更，请重新登录")
	}
	session, ok := c.Get("session")
	active, okSession := session.(domain.Session)
	var n int64
	if !ok || !okSession || tx.Model(&domain.Session{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires > ?", active.ID, current.ID, time.Now().UTC()).Count(&n).Error != nil || n != 1 {
		return problem(401, "SESSION_EXPIRED", "会话已失效，请重新登录")
	}
	return nil
}

func (a *API) clusterWrite(c *gin.Context, input any, fn func(*gorm.DB) (any, int, error)) {
	key := c.GetHeader("Idempotency-Key")
	if len(key) < 8 || len(key) > 128 {
		a.fail(c, 400, "IDEMPOTENCY_KEY_REQUIRED", "请提供 8–128 字符的 Idempotency-Key")
		return
	}
	raw, _ := json.Marshal(input)
	hash := application.KeyedHash(a.RequestHashKey, string(raw))
	route := c.Request.Method + " " + c.Request.URL.Path
	var response any
	var status int
	var replay bool

	err := a.DB.Transaction(func(tx *gorm.DB) error {
		if err := clusterSessionTransaction(tx, c); err != nil {
			return err
		}
		record := domain.IdempotencyRecord{
			ID:          uuid.NewString(),
			ActorID:     user(c).ID,
			Route:       route,
			Key:         key,
			RequestHash: hash,
			CreatedAt:   time.Now().UTC(),
		}
		inserted := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&record)
		if inserted.Error != nil {
			return inserted.Error
		}
		if inserted.RowsAffected == 0 {
			record = domain.IdempotencyRecord{}
			if err := tx.First(&record, "actor_id = ? AND route = ? AND key = ?", user(c).ID, route, key).Error; err != nil {
				return err
			}
			if record.RequestHash != hash {
				return problem(409, "IDEMPOTENCY_CONFLICT", "同一幂等键不能用于不同请求")
			}
			response, status, replay = json.RawMessage(record.Response), record.Status, true
			return nil
		}
		value, s, err := fn(tx)
		if err != nil {
			return clusterFailure(err)
		}
		response, status = value, s
		stored := stripOneTimeSecrets(value)
		encoded, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		return tx.Model(&record).Updates(map[string]any{"response": string(encoded), "status": status}).Error
	})
	if err != nil {
		var p *apiError
		if errors.As(err, &p) {
			a.fail(c, p.Status, p.Code, p.Message)
		} else {
			a.fail(c, 503, "CLUSTER_UNAVAILABLE", "集群服务暂不可用")
		}
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	if replay {
		c.Header("X-Idempotent-Replayed", "true")
	}
	response = annotateSecretAvailability(response, replay)
	a.ok(c, status, response)
}

func stripOneTimeSecrets(value any) any {
	switch v := value.(type) {
	case *application.NodeEnrollmentResult:
		safe := *v
		safe.BootstrapToken = ""
		safe.RecoveryToken = ""
		return &safe
	case *application.BootstrapCommandResult:
		safe := *v
		if safe.BootstrapToken != "" {
			safe.Command = strings.ReplaceAll(safe.Command, safe.BootstrapToken, "<ONE_TIME_TOKEN_ALREADY_ISSUED>")
		}
		safe.BootstrapToken = ""
		if v.Enrollment != nil {
			enrCopy := *v.Enrollment
			safe.Enrollment = &enrCopy
		}
		return &safe
	case *application.RegistryRobotSecretResult:
		safe := *v
		safe.Secret = ""
		return &safe
	default:
		return value
	}
}

func annotateSecretAvailability(value any, replay bool) any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var payload map[string]any
	if json.Unmarshal(encoded, &payload) != nil {
		return value
	}
	if _, ok := payload["enrollment_id"]; ok {
		payload["secret_available"] = !replay
		if replay {
			delete(payload, "bootstrap_token")
			delete(payload, "recovery_token")
		}
		return payload
	}
	if _, hasCmd := payload["command"]; hasCmd {
		if _, hasEnr := payload["enrollment"]; hasEnr {
			payload["secret_available"] = !replay
			if replay {
				delete(payload, "bootstrap_token")
			}
			return payload
		}
	}
	if _, ok := payload["robot"]; ok {
		payload["secret_available"] = !replay
		if replay {
			delete(payload, "secret")
		}
		return payload
	}
	return value
}

func (a *API) authorizeClusterScope(c *gin.Context, projectID, action string) bool {
	if projectID == "" {
		if user(c).Role != "system_admin" {
			a.fail(c, 403, "FORBIDDEN", "仅系统管理员可操作平台级集群")
			return false
		}
		return true
	}
	return a.guard(c, projectID, action)
}

func (a *API) loadClusterForAction(c *gin.Context, clusterID, action string) (*domain.Cluster, bool) {
	var cluster domain.Cluster
	if a.DB.First(&cluster, "id = ?", clusterID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "集群不存在或无权访问")
		return nil, false
	}
	if !a.authorizeClusterScope(c, cluster.ProjectID, action) {
		return nil, false
	}
	return &cluster, true
}

func (a *API) listClusters(c *gin.Context) {
	q := a.DB.Order("id")
	if p := c.Query("project_id"); p != "" {
		if !a.guard(c, p, "read") {
			return
		}
		q = q.Where("project_id = ?", p)
	} else if user(c).Role != "system_admin" {
		q = q.Where("project_id != '' AND project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
	}
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	items := []domain.Cluster{}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "集群列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	for i := range items {
		items[i].HasJoinConfig = len(items[i].JoinCiphertext) > 0
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}

func (a *API) createManagedCluster(c *gin.Context) {
	var in struct {
		ProjectID       string `json:"project_id"`
		Name            string `json:"name"`
		RuntimeKind     string `json:"runtime_kind"`
		Distribution    string `json:"distribution"`
		Topology        string `json:"topology"`
		APIEndpoint     string `json:"api_endpoint"`
		BootstrapMethod string `json:"bootstrap_method"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !a.authorizeClusterScope(c, in.ProjectID, "project:edit") {
		return
	}
	a.clusterWrite(c, in, func(tx *gorm.DB) (any, int, error) {
		cluster, err := application.CreateManagedCluster(tx, application.CreateClusterInput{
			ProjectID:       in.ProjectID,
			Name:            in.Name,
			RuntimeKind:     in.RuntimeKind,
			Distribution:    in.Distribution,
			Topology:        in.Topology,
			APIEndpoint:     in.APIEndpoint,
			BootstrapMethod: in.BootstrapMethod,
			CreatedBy:       user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		return cluster, 201, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.create", cluster.ID, "succeeded")
	})
}

func (a *API) getCluster(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "read")
	if !ok {
		return
	}
	cluster.HasJoinConfig = len(cluster.JoinCiphertext) > 0
	var capRecord domain.ClusterCapability
	var capPtr *domain.ClusterCapability
	if a.DB.First(&capRecord, "cluster_id = ?", cluster.ID).Error == nil {
		capPtr = &capRecord
	}
	a.ok(c, 200, gin.H{
		"cluster":         cluster,
		"capabilities":    capPtr,
		"has_kubeconfig":  len(cluster.KubeconfigCiphertext) > 0,
		"has_join_config": cluster.HasJoinConfig,
	})
}

func (a *API) importCluster(c *gin.Context) {
	var in struct {
		ProjectID            string `json:"project_id"`
		Name                 string `json:"name"`
		RuntimeKind          string `json:"runtime_kind"`
		Distribution         string `json:"distribution"`
		Topology             string `json:"topology"`
		APIEndpoint          string `json:"api_endpoint"`
		Kubeconfig           string `json:"kubeconfig"`
		K8sVersion           string `json:"k8s_version"`
		CNI                  string `json:"cni"`
		Ingress              string `json:"ingress"`
		StorageClass         string `json:"storage_class"`
		HostMetricsAvailable bool   `json:"host_metrics_available"`
		ExecSupported        bool   `json:"exec_supported"`
	}
	if !a.bind(c, &in) {
		return
	}
	clusterID := c.Param("id")
	if clusterID == "new" {
		clusterID = ""
	}
	if clusterID != "" {
		var existing domain.Cluster
		if a.DB.First(&existing, "id = ?", clusterID).Error == nil {
			if !a.authorizeClusterScope(c, existing.ProjectID, "project:edit") {
				return
			}
			if in.ProjectID == "" {
				in.ProjectID = existing.ProjectID
			}
		} else if !a.authorizeClusterScope(c, in.ProjectID, "project:edit") {
			return
		}
	} else if !a.authorizeClusterScope(c, in.ProjectID, "project:edit") {
		return
	}

	reqInput := application.ImportClusterInput{
		ClusterID:            clusterID,
		ProjectID:            in.ProjectID,
		Name:                 in.Name,
		RuntimeKind:          in.RuntimeKind,
		Distribution:         in.Distribution,
		Topology:             in.Topology,
		APIEndpoint:          in.APIEndpoint,
		Kubeconfig:           in.Kubeconfig,
		K8sVersion:           in.K8sVersion,
		CNI:                  in.CNI,
		Ingress:              in.Ingress,
		StorageClass:         in.StorageClass,
		HostMetricsAvailable: in.HostMetricsAvailable,
		ExecSupported:        in.ExecSupported,
		CreatedBy:            user(c).ID,
	}
	a.clusterWrite(c, gin.H{"cluster_id": clusterID, "project_id": in.ProjectID, "name": in.Name, "api_endpoint": in.APIEndpoint, "kubeconfig_hash": application.Hash(in.Kubeconfig)}, func(tx *gorm.DB) (any, int, error) {
		cluster, err := application.ImportCluster(tx, a.SecretVault, reqInput)
		if err != nil {
			return nil, 0, err
		}
		var inspectRes *publisher.K8sClusterInspectResult
		if strings.TrimSpace(in.Kubeconfig) != "" {
			probeCtx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
			ins, probeErr := publisher.InspectKubernetesCluster(probeCtx, in.Kubeconfig)
			cancel()
			if probeErr == nil && ins != nil && ins.Reachable {
				inspectRes = ins
				now := time.Now().UTC()
				if e := tx.Model(&domain.Cluster{}).Where("id = ?", cluster.ID).Updates(map[string]any{"status": "ready", "updated_at": now}).Error; e == nil {
					cluster.Status = "ready"
					cluster.UpdatedAt = now
				}
				if ins.ServerVersion != "" {
					_ = tx.Model(&domain.ClusterCapability{}).Where("cluster_id = ?", cluster.ID).Updates(map[string]any{"k8s_version": ins.ServerVersion, "detected_at": now}).Error
				}
			} else if ins != nil {
				inspectRes = ins
			}
		}
		outMap := map[string]any{}
		if rawCluster, mErr := json.Marshal(cluster); mErr == nil {
			_ = json.Unmarshal(rawCluster, &outMap)
		}
		if inspectRes != nil {
			outMap["inspect"] = inspectRes
		}
		if len(outMap) == 0 {
			return cluster, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.import", cluster.ID, "succeeded")
		}
		return outMap, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.import", cluster.ID, "succeeded")
	})
}

func (a *API) decryptClusterKubeconfig(cluster domain.Cluster) (string, error) {
	if a.SecretVault == nil {
		return "", fmt.Errorf("secret vault is unavailable")
	}
	if len(cluster.KubeconfigCiphertext) == 0 {
		return "", fmt.Errorf("cluster %s has no sealed kubeconfig", cluster.ID)
	}
	val, err := a.SecretVault.Open(cluster.ProjectID, cluster.ID, "cluster:kubeconfig", 1, application.SecretEnvelope{
		KeyVersion: cluster.KubeconfigKeyVersion,
		Nonce:      cluster.KubeconfigNonce,
		Ciphertext: cluster.KubeconfigCiphertext,
	})
	if err != nil || strings.TrimSpace(val.Secret) == "" {
		return "", fmt.Errorf("decrypt cluster kubeconfig failed")
	}
	return val.Secret, nil
}

func (a *API) runClusterInspect(ctx context.Context, cluster domain.Cluster) (*publisher.K8sClusterInspectResult, error) {
	if cluster.RuntimeKind != "kubernetes" {
		return &publisher.K8sClusterInspectResult{
			Reachable:  false,
			Nodes:      []publisher.K8sNodeSummary{},
			Namespaces: []string{},
			CheckedAt:  time.Now().UTC(),
			Error:      "仅 Kubernetes 集群支持在线 API 检查",
		}, nil
	}
	kubeRaw, err := a.decryptClusterKubeconfig(cluster)
	if err != nil {
		return &publisher.K8sClusterInspectResult{
			Reachable:  false,
			Nodes:      []publisher.K8sNodeSummary{},
			Namespaces: []string{},
			CheckedAt:  time.Now().UTC(),
			Error:      "集群尚未配置或导入 Kubeconfig",
		}, nil
	}
	ins, insErr := publisher.InspectKubernetesCluster(ctx, kubeRaw)
	if ins != nil && ins.Reachable {
		now := time.Now().UTC()
		_ = a.DB.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&domain.Cluster{}).Where("id = ?", cluster.ID).Updates(map[string]any{"status": "ready", "updated_at": now}).Error; err != nil {
				return err
			}
			if ins.ServerVersion != "" {
				var capRow domain.ClusterCapability
				if tx.First(&capRow, "cluster_id = ?", cluster.ID).Error == nil {
					_ = tx.Model(&domain.ClusterCapability{}).Where("cluster_id = ?", cluster.ID).Updates(map[string]any{"k8s_version": ins.ServerVersion, "detected_at": now}).Error
				} else {
					_ = tx.Create(&domain.ClusterCapability{
						ClusterID:  cluster.ID,
						K8sVersion: ins.ServerVersion,
						DetectedAt: now,
					}).Error
				}
			}
			return nil
		})
	}
	return ins, insErr
}

func (a *API) inspectCluster(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "read")
	if !ok {
		return
	}
	ins, _ := a.runClusterInspect(c.Request.Context(), *cluster)
	a.ok(c, 200, ins)
}

func (a *API) listClusterNamespaces(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "read")
	if !ok {
		return
	}
	ins, _ := a.runClusterInspect(c.Request.Context(), *cluster)
	items := []string{}
	if ins != nil && len(ins.Namespaces) > 0 {
		items = ins.Namespaces
	}
	a.ok(c, 200, gin.H{"items": items, "reachable": ins != nil && ins.Reachable, "error": func() string {
		if ins != nil {
			return ins.Error
		}
		return ""
	}()})
}

func (a *API) listClusterDockerResources(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "read")
	if !ok {
		return
	}
	nodeIDs := a.DB.Model(&domain.ClusterNode{}).Select("id").Where("cluster_id = ?", cluster.ID)
	resources := []domain.DockerResource{}
	if a.DB.Where("node_id IN (?)", nodeIDs).Order("created_at DESC, id DESC").Limit(100).Find(&resources).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "Docker 资源列表暂不可用")
		return
	}
	ports := []domain.DockerPortAllocation{}
	_ = a.DB.Where("node_id IN (?)", nodeIDs).Order("host_port ASC, id ASC").Limit(100).Find(&ports).Error
	a.ok(c, 200, gin.H{"resources": resources, "ports": ports})
}

func (a *API) updateCluster(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct {
		Name            *string `json:"name"`
		Distribution    *string `json:"distribution"`
		Topology        *string `json:"topology"`
		APIEndpoint     *string `json:"api_endpoint"`
		BootstrapMethod *string `json:"bootstrap_method"`
		Kubeconfig      *string `json:"kubeconfig"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.clusterWrite(c, gin.H{"cluster_id": cluster.ID, "name": in.Name, "distribution": in.Distribution, "topology": in.Topology, "api_endpoint": in.APIEndpoint, "bootstrap_method": in.BootstrapMethod, "has_kubeconfig": in.Kubeconfig != nil && strings.TrimSpace(*in.Kubeconfig) != ""}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.Cluster
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", cluster.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "集群不存在")
		}
		now := time.Now().UTC()
		updates := map[string]any{
			"updated_at": now,
			"revision":   cur.Revision + 1,
		}
		if in.Name != nil {
			name := strings.TrimSpace(*in.Name)
			if name == "" || len(name) > 80 {
				return nil, 0, problem(422, "VALIDATION_FAILED", "集群名称须为 1–80 个字符")
			}
			var dup int64
			if err := tx.Model(&domain.Cluster{}).Where("name = ? AND id != ?", name, cur.ID).Count(&dup).Error; err != nil {
				return nil, 0, err
			}
			if dup != 0 {
				return nil, 0, problem(409, "OPERATION_CONFLICT", "集群名称已存在")
			}
			updates["name"] = name
		}
		if in.Distribution != nil {
			d := strings.TrimSpace(*in.Distribution)
			switch d {
			case "k3s", "kubeadm", "upstream", "other":
				updates["distribution"] = d
			default:
				return nil, 0, problem(422, "VALIDATION_FAILED", "不支持的集群发行版")
			}
		}
		if in.Topology != nil {
			topo := strings.TrimSpace(*in.Topology)
			switch topo {
			case "single", "multi", "ha":
				updates["topology"] = topo
			default:
				return nil, 0, problem(422, "VALIDATION_FAILED", "不支持的集群拓扑")
			}
		}
		if in.APIEndpoint != nil {
			ep := strings.TrimSpace(*in.APIEndpoint)
			if ep != "" {
				validated, err := application.ValidateClusterAPIEndpoint(ep)
				if err != nil {
					return nil, 0, err
				}
				ep = validated
			}
			updates["api_endpoint"] = ep
		}
		if in.BootstrapMethod != nil {
			bm, bmErr := application.ValidateBootstrapMethod(*in.BootstrapMethod, true)
			if bmErr != nil {
				return nil, 0, bmErr
			}
			if cur.RuntimeKind == "docker" && bm != "" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "仅 Kubernetes 集群支持引导安装方式")
			}
			updates["bootstrap_method"] = bm
		}
		if in.Kubeconfig != nil && strings.TrimSpace(*in.Kubeconfig) != "" {
			if cur.RuntimeKind != "kubernetes" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "仅 Kubernetes 集群可更新 Kubeconfig")
			}
			if a.SecretVault == nil {
				return nil, 0, problem(503, "SECRET_VAULT_UNAVAILABLE", "主密钥服务未就绪，无法加密保存 Kubeconfig")
			}
			serverFromKube, err := application.ValidateKubeconfigText(*in.Kubeconfig)
			if err != nil {
				return nil, 0, err
			}
			envelope, err := a.SecretVault.Seal(cur.ProjectID, cur.ID, "cluster:kubeconfig", 1, application.SecretValue{Secret: strings.TrimSpace(*in.Kubeconfig)})
			if err != nil {
				return nil, 0, problem(503, "SECRET_VAULT_UNAVAILABLE", "Kubeconfig 加密失败")
			}
			updates["kubeconfig_key_version"] = envelope.KeyVersion
			updates["kubeconfig_nonce"] = envelope.Nonce
			updates["kubeconfig_ciphertext"] = envelope.Ciphertext
			if _, hasExplicitEp := updates["api_endpoint"]; !hasExplicitEp && cur.APIEndpoint == "" {
				updates["api_endpoint"] = serverFromKube
			}
			updates["status"] = "ready"
		}
		if err := tx.Model(&domain.Cluster{}).Where("id = ?", cur.ID).Updates(updates).Error; err != nil {
			return nil, 0, err
		}
		var updated domain.Cluster
		if err := tx.First(&updated, "id = ?", cur.ID).Error; err != nil {
			return nil, 0, err
		}
		return updated, 200, audit(tx, c, user(c).ID, updated.ProjectID, "cluster.update", updated.ID, "succeeded")
	})
}

func (a *API) deleteCluster(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	a.mutate(c, gin.H{"cluster_id": cluster.ID}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.Cluster
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", cluster.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "集群不存在")
		}
		var envCount int64
		if err := tx.Model(&domain.Environment{}).Where("cluster_id = ? OR docker_node_id IN (?)", cur.ID, tx.Model(&domain.ClusterNode{}).Select("id").Where("cluster_id = ?", cur.ID)).Count(&envCount).Error; err != nil {
			return nil, 0, err
		}
		if envCount > 0 {
			return nil, 0, problem(409, "CLUSTER_IN_USE", "该集群/主机池仍被应用环境引用，请先在应用发布中解绑或删除对应环境")
		}
		nodeIDs := tx.Model(&domain.ClusterNode{}).Select("id").Where("cluster_id = ?", cur.ID)
		for _, stmt := range []func(*gorm.DB) *gorm.DB{
			func(d *gorm.DB) *gorm.DB { return d.Where("node_id IN (?)", nodeIDs).Delete(&domain.DockerPortAllocation{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("node_id IN (?)", nodeIDs).Delete(&domain.DockerMountGrant{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("node_id IN (?)", nodeIDs).Delete(&domain.DockerResource{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("node_id IN (?)", nodeIDs).Delete(&domain.MetricSample{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("node_id IN (?)", nodeIDs).Delete(&domain.NodeCertificate{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("cluster_id = ?", cur.ID).Delete(&domain.NodeCommand{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("cluster_id = ?", cur.ID).Delete(&domain.NodeEnrollment{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("cluster_id = ?", cur.ID).Delete(&domain.ClusterNode{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("cluster_id = ?", cur.ID).Delete(&domain.ClusterCapability{}) },
			func(d *gorm.DB) *gorm.DB { return d.Where("id = ?", cur.ID).Delete(&domain.Cluster{}) },
		} {
			if err := stmt(tx).Error; err != nil {
				return nil, 0, err
			}
		}
		return gin.H{"deleted_id": cur.ID, "name": cur.Name}, 200, audit(tx, c, user(c).ID, cur.ProjectID, "cluster.delete", cur.ID, "succeeded")
	})
}

func (a *API) preflightCluster(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct{}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	_ = in
	rev, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.clusterWrite(c, gin.H{"id": cluster.ID, "stage": "preflight", "revision": rev}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.RunClusterInstallStage(tx, application.ClusterInstallStageInput{
			ClusterID: cluster.ID,
			Stage:     "preflight",
			Revision:  rev,
			ActorID:   user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.preflight", cluster.ID, "succeeded")
	})
}

func (a *API) runClusterInstallStage(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct {
		Stage string `json:"stage"`
		Error string `json:"error"`
	}
	if !a.bind(c, &in) {
		return
	}
	rev, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.clusterWrite(c, gin.H{"id": cluster.ID, "stage": in.Stage, "error": in.Error, "revision": rev}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.RunClusterInstallStage(tx, application.ClusterInstallStageInput{
			ClusterID: cluster.ID,
			Stage:     in.Stage,
			Revision:  rev,
			ActorID:   user(c).ID,
			Error:     in.Error,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.install_stage", cluster.ID, "succeeded")
	})
}

func (a *API) listClusterNodes(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "read")
	if !ok {
		return
	}
	items := []domain.ClusterNode{}
	q := a.DB.Where("cluster_id = ?", cluster.ID).Order("id")
	if cursor := c.Query("cursor"); cursor != "" {
		q = q.Where("id > ?", cursor)
	}
	if q.Limit(101).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "节点列表暂不可用")
		return
	}
	next := ""
	if len(items) > 100 {
		next = items[99].ID
		items = items[:100]
	}
	a.ok(c, 200, gin.H{"items": items, "next_cursor": next})
}

func extractCertPEMBlocks(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var out bytes.Buffer
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			_ = pem.Encode(&out, blk)
		}
	}
	return strings.TrimSpace(out.String())
}

func resolveAgentServerCAPEM() string {
	if caPath := strings.TrimSpace(os.Getenv("SAILLET_AGENT_TLS_CA")); caPath != "" {
		if pemText := extractCertPEMBlocks(caPath); pemText != "" {
			return pemText
		}
	}
	if certPath := strings.TrimSpace(os.Getenv("SAILLET_AGENT_TLS_CERT")); certPath != "" {
		siblingCA := filepath.Join(filepath.Dir(certPath), "ca.pem")
		if pemText := extractCertPEMBlocks(siblingCA); pemText != "" {
			return pemText
		}
		if pemText := extractCertPEMBlocks(certPath); pemText != "" {
			return pemText
		}
	}
	return ""
}

func resolveAgentPublicEndpoint(publicURL string) string {
	if explicit := strings.TrimSpace(os.Getenv("SAILLET_AGENT_PUBLIC_URL")); explicit != "" {
		return strings.TrimRight(explicit, "/")
	}
	addr := strings.TrimSpace(os.Getenv("SAILLET_AGENT_ADDR"))
	if addr == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	host := "127.0.0.1"
	if parsed, parseErr := url.Parse(strings.TrimSpace(publicURL)); parseErr == nil {
		if h := parsed.Hostname(); h != "" {
			host = h
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}

func (a *API) populateAgentBootstrapMetadata(res *application.NodeEnrollmentResult) {
	if res == nil {
		return
	}
	if a.AgentAuthority != nil {
		res.AgentCAPEM = string(a.AgentAuthority.CAPEM())
	}
	res.ServerCAPEM = resolveAgentServerCAPEM()
	res.AgentEndpoint = resolveAgentPublicEndpoint(a.PublicURL)
}

func (a *API) createNodeEnrollment(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct {
		NodeID            string `json:"node_id"`
		Name              string `json:"name"`
		Role              string `json:"role"`
		Architecture      string `json:"architecture"`
		OS                string `json:"os"`
		PubkeyFingerprint string `json:"pubkey_fingerprint"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.clusterWrite(c, gin.H{"cluster_id": cluster.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.CreateNodeEnrollment(tx, application.CreateNodeEnrollmentInput{
			ClusterID:         cluster.ID,
			NodeID:            in.NodeID,
			Name:              in.Name,
			Role:              in.Role,
			Architecture:      in.Architecture,
			OS:                in.OS,
			PubkeyFingerprint: in.PubkeyFingerprint,
			CreatedBy:         user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		a.populateAgentBootstrapMetadata(res)
		return res, 201, audit(tx, c, user(c).ID, cluster.ProjectID, "node.enrollment.create", res.Node.ID, "succeeded")
	})
}

func (a *API) createClusterBootstrapCommand(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct {
		Role            string `json:"role"`
		Mode            string `json:"mode"`
		Mirror          string `json:"mirror"`
		NodeName        string `json:"node_name"`
		Architecture    string `json:"architecture"`
		ExistingCluster bool   `json:"existing_cluster"`
		PodCIDR         string `json:"pod_cidr"`
		K3sImage        string `json:"k3s_image"`
	}
	if !a.bind(c, &in) {
		return
	}
	agentCAPEM := ""
	if a.AgentAuthority != nil {
		agentCAPEM = string(a.AgentAuthority.CAPEM())
	}
	serverCAPEM := resolveAgentServerCAPEM()
	agentEndpoint := resolveAgentPublicEndpoint(a.PublicURL)

	a.clusterWrite(c, gin.H{"cluster_id": cluster.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.GenerateClusterBootstrapCommand(tx, application.GenerateBootstrapCommandInput{
			ClusterID:       cluster.ID,
			Role:            in.Role,
			Mode:            in.Mode,
			Mirror:          in.Mirror,
			NodeName:        in.NodeName,
			Architecture:    in.Architecture,
			ExistingCluster: in.ExistingCluster,
			PodCIDR:         in.PodCIDR,
			K3sImage:        in.K3sImage,
			CreatedBy:       user(c).ID,
			PublicURL:       a.PublicURL,
			AgentEndpoint:   agentEndpoint,
			AgentCAPEM:      agentCAPEM,
			ServerCAPEM:     serverCAPEM,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 201, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.bootstrap_command", res.Node.ID, "succeeded")
	})
}

func (a *API) saveClusterJoinConfig(c *gin.Context) {
	cluster, ok := a.loadClusterForAction(c, c.Param("id"), "project:edit")
	if !ok {
		return
	}
	var in struct {
		Method      string `json:"method"`
		MasterURL   string `json:"master_url"`
		JoinToken   string `json:"join_token"`
		CACertHash  string `json:"ca_cert_hash"`
		JoinCommand string `json:"join_command"`
	}
	if !a.bind(c, &in) {
		return
	}
	reqDigest := gin.H{
		"cluster_id":        cluster.ID,
		"method":            in.Method,
		"master_url":        in.MasterURL,
		"join_token_hash":   application.Hash(in.JoinToken),
		"ca_cert_hash":      in.CACertHash,
		"join_command_hash": application.Hash(in.JoinCommand),
	}
	a.clusterWrite(c, reqDigest, func(tx *gorm.DB) (any, int, error) {
		res, err := application.SaveClusterJoinConfig(tx, a.SecretVault, application.SaveClusterJoinConfigInput{
			ClusterID:   cluster.ID,
			Method:      in.Method,
			MasterURL:   in.MasterURL,
			JoinToken:   in.JoinToken,
			CACertHash:  in.CACertHash,
			JoinCommand: in.JoinCommand,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "cluster.join_config.save", cluster.ID, "succeeded")
	})
}

func (a *API) createNodeOperation(c *gin.Context) {
	var node domain.ClusterNode
	if a.DB.First(&node, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "节点不存在")
		return
	}
	var cluster domain.Cluster
	if a.DB.First(&cluster, "id = ?", node.ClusterID).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "集群不存在")
		return
	}
	var in struct {
		Action        string          `json:"action"`
		ProjectID     string          `json:"project_id"`
		EnvironmentID string          `json:"environment_id"`
		Generation    int64           `json:"generation"`
		Payload       json.RawMessage `json:"payload"`
		TTLSeconds    int             `json:"ttl_seconds"`
	}
	if !a.bind(c, &in) {
		return
	}
	effectiveProject := in.ProjectID
	if effectiveProject == "" {
		effectiveProject = cluster.ProjectID
	}
	if effectiveProject != "" && user(c).Role != "system_admin" {
		if !a.guard(c, effectiveProject, "read") {
			return
		}
	}
	key := c.GetHeader("Idempotency-Key")
	a.clusterWrite(c, gin.H{"node_id": node.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		cmd, err := application.CreateNodeCommand(tx, application.CreateNodeCommandInput{
			NodeID:         node.ID,
			Action:         in.Action,
			ProjectID:      effectiveProject,
			EnvironmentID:  in.EnvironmentID,
			Generation:     in.Generation,
			IdempotencyKey: key,
			Payload:        in.Payload,
			ActorID:        user(c).ID,
			TTLSeconds:     in.TTLSeconds,
		})
		if err != nil {
			return nil, 0, err
		}
		return cmd, 201, audit(tx, c, user(c).ID, effectiveProject, "node.command.create", cmd.ID, "succeeded")
	})
}

func (a *API) createNodeRecovery(c *gin.Context) {
	var node domain.ClusterNode
	if a.DB.First(&node, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "节点不存在")
		return
	}
	cluster, ok := a.loadClusterForAction(c, node.ClusterID, "project:edit")
	if !ok {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	a.clusterWrite(c, gin.H{"node_id": node.ID, "action": "recover"}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.CreateNodeRecovery(tx, node.ID, user(c).ID)
		if err != nil {
			return nil, 0, err
		}
		a.populateAgentBootstrapMetadata(res)
		return res, 201, audit(tx, c, user(c).ID, cluster.ProjectID, "node.recovery.create", node.ID, "succeeded")
	})
}

func (a *API) revokeNode(c *gin.Context) {
	var node domain.ClusterNode
	if a.DB.First(&node, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "节点不存在")
		return
	}
	cluster, ok := a.loadClusterForAction(c, node.ClusterID, "project:edit")
	if !ok {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	rev, ok := a.pipelineRevision(c)
	if !ok {
		return
	}
	a.clusterWrite(c, gin.H{"node_id": node.ID, "revision": rev}, func(tx *gorm.DB) (any, int, error) {
		updated, err := application.RevokeNode(tx, node.ID, rev)
		if err != nil {
			return nil, 0, err
		}
		return updated, 200, audit(tx, c, user(c).ID, cluster.ProjectID, "node.revoke", node.ID, "succeeded")
	})
}

func (a *API) registerDockerKind(c *gin.Context, kind string) {
	nodeID := c.Param("id")
	var in struct {
		ProjectID     string `json:"project_id"`
		TeamID        string `json:"team_id"`
		EnvironmentID string `json:"environment_id"`
		LogicalName   string `json:"logical_name"`
		PhysicalID    string `json:"physical_id"`
		Status        string `json:"status"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !a.guard(c, in.ProjectID, "pipeline:manage") {
		return
	}
	a.clusterWrite(c, gin.H{"node_id": nodeID, "kind": kind, "input": in}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.RegisterDockerResource(tx, application.RegisterDockerResourceInput{
			NodeID:        nodeID,
			ProjectID:     in.ProjectID,
			TeamID:        in.TeamID,
			EnvironmentID: in.EnvironmentID,
			Kind:          kind,
			LogicalName:   in.LogicalName,
			PhysicalID:    in.PhysicalID,
			Status:        in.Status,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 201, audit(tx, c, user(c).ID, in.ProjectID, "docker."+kind+".create", res.ID, "succeeded")
	})
}

func (a *API) createDockerContainer(c *gin.Context) { a.registerDockerKind(c, "container") }
func (a *API) createDockerVolume(c *gin.Context)    { a.registerDockerKind(c, "volume") }
func (a *API) createDockerNetwork(c *gin.Context)   { a.registerDockerKind(c, "network") }

func (a *API) createDockerMountGrant(c *gin.Context) {
	nodeID := c.Param("id")
	var in struct {
		ProjectID string `json:"project_id"`
		HostPath  string `json:"host_path"`
		ReadOnly  *bool  `json:"read_only"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !a.guard(c, in.ProjectID, "pipeline:manage") {
		return
	}
	a.clusterWrite(c, gin.H{"node_id": nodeID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		grant, err := application.GrantDockerMount(tx, application.GrantDockerMountInput{
			NodeID:    nodeID,
			ProjectID: in.ProjectID,
			HostPath:  in.HostPath,
			ReadOnly:  in.ReadOnly,
			CreatedBy: user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		return grant, 201, audit(tx, c, user(c).ID, in.ProjectID, "docker.mount_grant.create", grant.ID, "succeeded")
	})
}

func (a *API) allocateDockerPort(c *gin.Context) {
	nodeID := c.Param("id")
	var in struct {
		ProjectID  string `json:"project_id"`
		Protocol   string `json:"protocol"`
		HostIP     string `json:"host_ip"`
		HostPort   int    `json:"host_port"`
		ResourceID string `json:"resource_id"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !a.guard(c, in.ProjectID, "pipeline:manage") {
		return
	}
	a.clusterWrite(c, gin.H{"node_id": nodeID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		alloc, err := application.AllocateDockerPort(tx, application.AllocateDockerPortInput{
			NodeID:     nodeID,
			ProjectID:  in.ProjectID,
			Protocol:   in.Protocol,
			HostIP:     in.HostIP,
			HostPort:   in.HostPort,
			ResourceID: in.ResourceID,
		})
		if err != nil {
			return nil, 0, err
		}
		return alloc, 201, audit(tx, c, user(c).ID, in.ProjectID, "docker.port.allocate", alloc.ID, "succeeded")
	})
}

func (a *API) getMetrics(c *gin.Context) {
	now := time.Now().UTC()
	if nodeID := c.Query("node_id"); nodeID != "" {
		var node domain.ClusterNode
		if a.DB.First(&node, "id = ?", nodeID).Error != nil {
			a.fail(c, 404, "NOT_FOUND", "节点不存在")
			return
		}
		if _, ok := a.loadClusterForAction(c, node.ClusterID, "read"); !ok {
			return
		}
		snap, err := application.GetNodeMetricsSnapshot(a.DB, nodeID, now)
		if err != nil {
			a.fail(c, 503, "METRICS_UNAVAILABLE", "监控指标暂不可用")
			return
		}
		a.ok(c, 200, snap)
		return
	}
	q := a.DB.Model(&domain.ClusterNode{}).Order("id")
	if clusterID := c.Query("cluster_id"); clusterID != "" {
		if _, ok := a.loadClusterForAction(c, clusterID, "read"); !ok {
			return
		}
		q = q.Where("cluster_id = ?", clusterID)
	} else if user(c).Role != "system_admin" {
		q = q.Where("cluster_id IN (?)", a.DB.Model(&domain.Cluster{}).Select("id").Where("project_id != '' AND project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID)))
	}
	var nodes []domain.ClusterNode
	if q.Limit(100).Find(&nodes).Error != nil {
		a.fail(c, 503, "METRICS_UNAVAILABLE", "监控指标暂不可用")
		return
	}
	items := make([]*application.NodeMetricsSnapshot, 0, len(nodes))
	for _, n := range nodes {
		snap, err := application.GetNodeMetricsSnapshot(a.DB, n.ID, now)
		if err == nil {
			items = append(items, snap)
		}
	}
	a.ok(c, 200, list(items))
}

func (a *API) listAlertRules(c *gin.Context) {
	q := a.DB.Order("id")
	if p := c.Query("project_id"); p != "" {
		if !a.guard(c, p, "read") {
			return
		}
		q = q.Where("project_id = ?", p)
	} else if user(c).Role != "system_admin" {
		q = q.Where("project_id != '' AND project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
	}
	items := []domain.AlertRule{}
	if q.Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "告警规则暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createAlertRule(c *gin.Context) {
	var in struct {
		ProjectID       string  `json:"project_id"`
		Name            string  `json:"name"`
		Metric          string  `json:"metric"`
		Threshold       float64 `json:"threshold"`
		DurationSeconds int     `json:"duration_seconds"`
		Severity        string  `json:"severity"`
		Enabled         *bool   `json:"enabled"`
	}
	if !a.bind(c, &in) {
		return
	}
	if !a.authorizeClusterScope(c, in.ProjectID, "pipeline:manage") {
		return
	}
	a.clusterWrite(c, in, func(tx *gorm.DB) (any, int, error) {
		rule, err := application.CreateAlertRule(tx, application.CreateAlertRuleInput{
			ProjectID:       in.ProjectID,
			Name:            in.Name,
			Metric:          in.Metric,
			Threshold:       in.Threshold,
			DurationSeconds: in.DurationSeconds,
			Severity:        in.Severity,
			Enabled:         in.Enabled,
			CreatedBy:       user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		return rule, 201, audit(tx, c, user(c).ID, rule.ProjectID, "alert_rule.create", rule.ID, "succeeded")
	})
}

func (a *API) updateAlertRule(c *gin.Context) {
	var existing domain.AlertRule
	if a.DB.First(&existing, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "告警规则不存在")
		return
	}
	if !a.authorizeClusterScope(c, existing.ProjectID, "pipeline:manage") {
		return
	}
	var in struct {
		Name            *string  `json:"name"`
		Metric          *string  `json:"metric"`
		Threshold       *float64 `json:"threshold"`
		DurationSeconds *int     `json:"duration_seconds"`
		Severity        *string  `json:"severity"`
		Enabled         *bool    `json:"enabled"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.clusterWrite(c, gin.H{"rule_id": existing.ID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		var cur domain.AlertRule
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, "id = ?", existing.ID).Error; err != nil {
			return nil, 0, problem(404, "NOT_FOUND", "告警规则不存在")
		}
		if in.Name != nil {
			name := strings.TrimSpace(*in.Name)
			if name == "" || len(name) > 100 {
				return nil, 0, problem(422, "VALIDATION_FAILED", "规则名称须为 1–100 个字符")
			}
			cur.Name = name
		}
		if in.Metric != nil {
			m := strings.TrimSpace(*in.Metric)
			switch m {
			case "cpu_percent", "memory_percent", "disk_percent", "node_offline", "release_failed", "scan_failed":
				cur.Metric = m
			default:
				return nil, 0, problem(422, "VALIDATION_FAILED", "不支持的监控指标")
			}
		}
		if in.Threshold != nil {
			if *in.Threshold < 0 || *in.Threshold > 100000 {
				return nil, 0, problem(422, "VALIDATION_FAILED", "阈值超出有效范围")
			}
			cur.Threshold = *in.Threshold
		}
		if in.DurationSeconds != nil {
			if *in.DurationSeconds < 0 || *in.DurationSeconds > 86400 {
				return nil, 0, problem(422, "VALIDATION_FAILED", "持续时间须在 0–86400 秒之间")
			}
			cur.DurationSeconds = *in.DurationSeconds
		}
		if in.Severity != nil {
			sev := strings.TrimSpace(*in.Severity)
			if sev != "warning" && sev != "critical" {
				return nil, 0, problem(422, "VALIDATION_FAILED", "告警级别须为 warning 或 critical")
			}
			cur.Severity = sev
		}
		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if err := tx.Save(&cur).Error; err != nil {
			return nil, 0, err
		}
		return cur, 200, audit(tx, c, user(c).ID, cur.ProjectID, "alert_rule.update", cur.ID, "succeeded")
	})
}

func (a *API) deleteAlertRule(c *gin.Context) {
	var existing domain.AlertRule
	if a.DB.First(&existing, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "告警规则不存在")
		return
	}
	if !a.authorizeClusterScope(c, existing.ProjectID, "pipeline:manage") {
		return
	}
	a.mutate(c, gin.H{"rule_id": existing.ID}, func(tx *gorm.DB) (any, int, error) {
		if err := tx.Where("rule_id = ?", existing.ID).Delete(&domain.AlertEvent{}).Error; err != nil {
			return nil, 0, err
		}
		res := tx.Where("id = ?", existing.ID).Delete(&domain.AlertRule{})
		if res.Error != nil {
			return nil, 0, res.Error
		}
		if res.RowsAffected == 0 {
			return nil, 0, problem(404, "NOT_FOUND", "告警规则不存在")
		}
		return gin.H{"deleted_id": existing.ID, "name": existing.Name}, 200, audit(tx, c, user(c).ID, existing.ProjectID, "alert_rule.delete", existing.ID, "succeeded")
	})
}

func (a *API) listAlertEvents(c *gin.Context) {
	q := a.DB.Order("fired_at DESC, id DESC")
	if p := c.Query("project_id"); p != "" {
		if !a.guard(c, p, "read") {
			return
		}
		q = q.Where("project_id = ?", p)
	} else if user(c).Role != "system_admin" {
		q = q.Where("project_id != '' AND project_id IN (?)", a.DB.Model(&domain.ProjectMember{}).Select("project_id").Where("user_id = ?", user(c).ID))
	}
	if st := strings.TrimSpace(c.Query("status")); st != "" {
		q = q.Where("status = ?", st)
	}
	items := []domain.AlertEvent{}
	if q.Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "告警事件暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) evaluateAlerts(c *gin.Context) {
	if user(c).Role != "system_admin" {
		a.fail(c, 403, "FORBIDDEN", "仅系统管理员可手动触发全局健康评估")
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	var res *application.HealthEvaluationResult
	err := a.DB.Transaction(func(tx *gorm.DB) error {
		var e error
		res, e = application.EvaluateNodeHealthAndAlerts(tx, time.Now().UTC())
		return e
	})
	if err != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "告警评估失败")
		return
	}
	a.ok(c, 200, res)
}

func (a *API) listRegistryRobots(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "read") {
		return
	}
	items := []domain.RegistryRobot{}
	if a.DB.Where("project_id = ?", projectID).Order("id").Limit(100).Find(&items).Error != nil {
		a.fail(c, 503, "DATABASE_UNAVAILABLE", "Registry Robot 暂不可用")
		return
	}
	a.ok(c, 200, list(items))
}

func (a *API) createRegistryRobot(c *gin.Context) {
	projectID := c.Param("id")
	if !a.guard(c, projectID, "credential:manage") {
		return
	}
	var in struct {
		EnvironmentID string `json:"environment_id"`
		Name          string `json:"name"`
		Scopes        string `json:"scopes"`
		TTLDays       int    `json:"ttl_days"`
	}
	if !a.bind(c, &in) {
		return
	}
	a.clusterWrite(c, gin.H{"project_id": projectID, "input": in}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.CreateRegistryRobot(tx, application.CreateRegistryRobotInput{
			ProjectID:     projectID,
			EnvironmentID: in.EnvironmentID,
			Name:          in.Name,
			Scopes:        in.Scopes,
			TTLDays:       in.TTLDays,
			CreatedBy:     user(c).ID,
		})
		if err != nil {
			return nil, 0, err
		}
		return res, 201, audit(tx, c, user(c).ID, projectID, "registry.robot.create", res.Robot.ID, "succeeded")
	})
}

func (a *API) rotateRegistryRobot(c *gin.Context) {
	var robot domain.RegistryRobot
	if a.DB.First(&robot, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "Registry Robot 不存在")
		return
	}
	if !a.guard(c, robot.ProjectID, "credential:manage") {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	a.clusterWrite(c, gin.H{"robot_id": robot.ID, "action": "rotate"}, func(tx *gorm.DB) (any, int, error) {
		res, err := application.RotateRegistryRobot(tx, robot.ID)
		if err != nil {
			return nil, 0, err
		}
		return res, 200, audit(tx, c, user(c).ID, robot.ProjectID, "registry.robot.rotate", robot.ID, "succeeded")
	})
}

func (a *API) revokeRegistryRobot(c *gin.Context) {
	var robot domain.RegistryRobot
	if a.DB.First(&robot, "id = ?", c.Param("id")).Error != nil {
		a.fail(c, 404, "NOT_FOUND", "Registry Robot 不存在")
		return
	}
	if !a.guard(c, robot.ProjectID, "credential:manage") {
		return
	}
	if !a.bindRegistryOptionalEmpty(c) {
		return
	}
	a.clusterWrite(c, gin.H{"robot_id": robot.ID, "action": "revoke"}, func(tx *gorm.DB) (any, int, error) {
		revoked, err := application.RevokeRegistryRobot(tx, robot.ID)
		if err != nil {
			return nil, 0, err
		}
		return revoked, 200, audit(tx, c, user(c).ID, robot.ProjectID, "registry.robot.revoke", robot.ID, "succeeded")
	})
}
