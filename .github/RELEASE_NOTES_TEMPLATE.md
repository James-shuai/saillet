## Saillet __VERSION__

***Saillet — A lighter way to ship.***

Unified, security-first DevSecOps & Application Delivery platform in **Go** and **Vue 3** — bringing native Git hosting (Smart HTTP + SSH), Merge Requests, 7-step DAG CI pipelines, an EdDSA OCI `/v2/` governance gateway, AES-256-GCM secrets vault, Rancher-style Kubernetes/Docker delivery with live SSE logs, and TLS 1.3 mTLS Node Agents & Runners into three compact Go binaries.

---

### What's New in __VERSION__

- **Rancher-Style One-Click Kubernetes Cluster & Node Provisioning**:
  - **Plan A (`k3s_native`)**: Single-command K3s Master initialization and Worker node join with **`cn` / `official` mirror selection**.
  - **Plan B (`k3s_docker`)**: Containerized K3s (`rancher/k3s`) Master and Worker provisioning requiring only Docker on the host.
  - **Plan C (`kubeadm`)**: Standard Kubernetes (`kubeadm` + Flannel) Master setup and Worker join command generation.
  - **Existing Cluster Support**: Attach an already-running K3s/K8s Master without reinstalling (**`Attach Existing Master`** -> `saillet-agent bootstrap-report` via mTLS), and manually configure encrypted worker join credentials (**`Configure Join Credentials`** -> `POST /api/v1/clusters/{id}/join-config`) on imported clusters so new Worker nodes can join with one-click commands.
- **Light & Dark UI Theme Mode**: Instant Light/Dark theme switching persisted in `localStorage` (`saillet_theme`).
- **Persistent Top-Bar Context Filters**: `Project`, `Environment`, and `Resource` context filters in the top bar now persist cleanly across browser refreshes.
- **Live-Only Console Cleanup**: Removed the standalone static preview mode and top-right notifications bell so every workspace operates directly against live backend APIs.

### Quick Start (Docker Compose)

```sh
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/__VERSION__/docker-compose.yml
docker compose up -d
docker compose logs saillet   # read the one-time generated admin password
```

Open `http://localhost:8688` and sign in directly to the live console. Set `SAILLET_IMAGE=ghcr.io/james-shuai/saillet:__VERSION__` to pull from GHCR instead of Docker Hub.

### Container Images (`linux/amd64`, `linux/arm64`)

| Component | Docker Hub (Default) | GitHub Container Registry (GHCR Mirror) |
| :--- | :--- | :--- |
| **Control Plane (`saillet`)** | `docker pull jamesshuai/saillet:__VERSION__` | `docker pull ghcr.io/james-shuai/saillet:__VERSION__` |
| **Build Runner (`saillet-runner`)** | `docker pull jamesshuai/saillet-runner:__VERSION__` | `docker pull ghcr.io/james-shuai/saillet-runner:__VERSION__` |
| **Node Agent (`saillet-agent`)** | `docker pull jamesshuai/saillet-agent:__VERSION__` | `docker pull ghcr.io/james-shuai/saillet-agent:__VERSION__` |

### Verify Downloaded Binary Archives

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### Documentation

- [README (English)](https://github.com/James-shuai/saillet/blob/__VERSION__/README.md) | [README (简体中文)](https://github.com/James-shuai/saillet/blob/__VERSION__/README.zh-CN.md)
- [Operations Manual (English)](https://github.com/James-shuai/saillet/blob/__VERSION__/docs/OPERATIONS_MANUAL.md) | [平台详细操作手册 (简体中文)](https://github.com/James-shuai/saillet/blob/__VERSION__/docs/OPERATIONS_MANUAL.zh-CN.md)

<details>
<summary>简体中文更新说明 / Chinese Release Summary</summary>

**Saillet（轻帆）__VERSION__** 整合了原生 Git 托管（Smart HTTP + SSH）、合并请求（MR）、7 步 DAG 构建流水线、EdDSA OCI `/v2/` 治理网关、AES-256-GCM 机密库、Rancher 风格一键 Kubernetes/Docker 集群与节点编排（含副本扩缩容、滚动重启与实时 SSE 容器日志流）以及基于 TLS 1.3 mTLS 的独立 Runner / Agent。

**__VERSION__ 核心更新：**
- **Rancher 风格一键 Kubernetes 集群与节点编排**：支持 **方案 A（`k3s_native`）**、**方案 B（`k3s_docker` 容器化 K3s）** 与 **方案 C（`kubeadm` + Flannel）**，内置 `cn` / `official` 镜像源切换；支持 **关联已有 Master（`Attach Existing Master`，通过 mTLS `saillet-agent bootstrap-report` 免重装接入）**，以及为导入集群 **手动配置节点加入凭据（`Configure Join Credentials` -> `POST /api/v1/clusters/{id}/join-config`）** 后一键加入 Worker 节点。
- **浅色 / 深色主题切换**：支持全局浅色与深色 UI 主题一键切换并持久化保存（`saillet_theme`）。
- **顶栏上下文筛选跨刷新持久化**：顶栏 `项目`、`环境`、`资源` 筛选条件在刷新浏览器后自动保持。
- **纯真实控制台精简**：移除独立静态预览模式与右上角通知铃铛图标，登录即直连真实后端控制面。

**快速体验（Docker Compose）：**
```sh
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/__VERSION__/docker-compose.yml
docker compose up -d
docker compose logs saillet   # 查看首次自动生成的管理员一次性密码
```

访问 `http://localhost:8688` 直接登录实时控制台。

</details>
