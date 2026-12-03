[简体中文](./README.zh-CN.md) | [English](./README.md)

# Saillet · 轻帆

***Saillet · 轻帆 — A lighter way to ship.*** **让交付更轻松。**

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](./go.mod)
[![Vue 3](https://img.shields.io/badge/Vue-3.5%20%2B%20Element%20Plus-4FC08D?logo=vuedotjs&logoColor=white)](./web/package.json)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Bilingual UI](https://img.shields.io/badge/UI-zh--CN%20%7C%20en--US-6366F1)](./web/src/utils/i18n.ts)

**Saillet（音译接近“赛利特”，中文产品名：轻帆）** 是一个基于 Go 与 Vue 3 构建的一体化、安全优先 DevSecOps 与应用交付平台。它将私有 Git 托管、合并请求（MR）、DAG CI 流水线、OCI `/v2/` 治理网关、加密配置与机密库、Docker/Kubernetes 应用发布、节点监控告警以及可校验备份/离线交付，整合进 **3 个静态编译 Go 二进制文件** 与 **内嵌 Web 控制台** 中。

📖 **[详细文档与平台操作手册](./docs/OPERATIONS_MANUAL.zh-CN.md)**

---

## 为什么选择轻帆（Saillet）？

许多研发团队仅仅为了构建、扫描、审批并上线应用，就不得不拼接并长期维护 **GitLab + Jenkins + Harbor + ArgoCD + Prometheus + Vault** 这套沉重栈：

- **高昂的集成税**：五六套独立系统意味着重复的账号权限模型、脆弱的 Webhook 胶水脚本、割裂的审计链路，以及永无止境的版本升级摩擦。
- **凭证四处散落**：静态 CI Runner Token、共享 kubeconfig 与长期有效镜像仓库密码往往分散在构建脚本和工作节点中。
- **沉重的基础资源开销**：在交付第一个业务容器之前，整套多工具栈往往先消耗 8–16 GB+ 内存。

Saillet 用 **单一主控平面（`saillet`，约 45 MB）**、**隔离构建执行器（`saillet-runner`，约 11 MB）** 与 **轻量节点代理（`saillet-agent`，约 11 MB）** 解决这一痛点——内置 **Vue 3 + Element Plus 控制台**，拒绝多余运行时膨胀：

- **分钟级本机体验**：内置 **SQLite（WAL 模式）**，单二进制即可启动由真实后端驱动的完整实时控制台。
- **生产级可扩展拓扑**：生产环境对接 **PostgreSQL 16**、**Zot**（上游 OCI 仓库）、**BuildKit** 与 **Docker / K3s / Kubernetes**，节点与构建端均通过独立 **TLS 1.3 mTLS** 通道通信。

---

## 快速开始（Docker Compose 三步启动）

使用仓库根目录的 [`docker-compose.yml`](./docker-compose.yml) 即可在 3 步内拉取预编译多架构镜像（默认 **Docker Hub**：`jamesshuai/saillet:v0.1.2`，内置 SQLite WAL 与首次启动自动初始化，同时提供 **GHCR** 镜像源）：

```sh
# 1. 下载 docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/main/docker-compose.yml

# 2. 后台启动 Saillet
docker compose up -d

# 3. 查看启动日志获取首次自动生成的管理员一次性密码
docker compose logs saillet
```

- **登录控制台**：浏览器访问 `http://localhost:8688`，使用用户名 `admin` 与日志中打印的一次性密码直接登录实时控制台（首次登录强制修改为 12–128 位新密码）。
- **完整使用教程**：登录后的项目创建、Git 托管、流水线构建、镜像扫描及 Kubernetes/Docker 发布步骤请参考 [平台详细操作手册](./docs/OPERATIONS_MANUAL.zh-CN.md)。

### 常用 Docker Compose 环境变量

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SAILLET_IMAGE` | `jamesshuai/saillet:v0.1.2` | 控制面镜像地址（改为 `ghcr.io/james-shuai/saillet:v0.1.2` 可切换为 GHCR） |
| `SAILLET_HTTP_PORT` | `8688` | 宿主机映射的 Web 控制台、API、Git HTTP 与 `/v2/` 端口 |
| `SAILLET_SSH_PORT` | `2222` | 宿主机映射的内置 Git SSH 端口 |
| `SAILLET_PUBLIC_URL` | `http://localhost:8688` | 对外访问 Origin（配置 HTTPS 反向代理后需同步改写为 `https://...` 域名） |
| `SAILLET_ADMIN_USERNAME` | `admin` | 首次启动初始化的管理员用户名 |
| `SAILLET_ADMIN_PASSWORD` | *(首次自动生成)* | 可选预设初始密码（12–128 位）；留空则在首次启动日志中随机生成并打印一次 |

```sh
# 示例：改用 GHCR 镜像源、映射 18080 端口并预设初始密码启动
SAILLET_IMAGE=ghcr.io/james-shuai/saillet:v0.1.2 SAILLET_HTTP_PORT=18080 SAILLET_ADMIN_PASSWORD='ChangeMeNow123!' docker compose up -d
```

### 官方多架构镜像对照表（`linux/amd64`, `linux/arm64`）

| 组件 | Docker Hub（默认） | GHCR 镜像源 | 核心用途 |
| :--- | :--- | :--- | :--- |
| **控制面（`saillet`）** | `jamesshuai/saillet:v0.1.2` | `ghcr.io/james-shuai/saillet:v0.1.2` | 必装核心服务：Web 控制台、API、Git、流水线、OCI 网关、机密库与 K8s 发布 |
| **构建执行端（`saillet-runner`）** | `jamesshuai/saillet-runner:v0.1.2` | `ghcr.io/james-shuai/saillet-runner:v0.1.2` | 可选独立构建机：通过 TLS 1.3 mTLS 连接主控，调度 BuildKit + Trivy |
| **节点代理（`saillet-agent`）** | `jamesshuai/saillet-agent:v0.1.2` | `ghcr.io/james-shuai/saillet-agent:v0.1.2` | 可选节点代理：采集 Linux 主机监控指标，并执行带 `saillet.managed=true` 隔离的 Docker/节点操作 |

> 如需对接 PostgreSQL 16 与 Zot OCI 仓库的多主机生产部署，请参考 [`deploy/compose.yaml`](./deploy/compose.yaml)。

### 三端组件分工与 Rancher 风格一键建群 / 节点接入指南（K3s / Kubernetes / Docker）

个人体验只运行主控平面 **`saillet`**（1 个容器）即可；在 **「基础设施 → Kubernetes」** 中可直接使用 **Rancher 风格一键集群与节点编排**（也支持导入已有 `kubeconfig` 或接入独立的 **`saillet-runner`** 与 **`saillet-agent`**）：

1. **Rancher 风格一键建群与节点扩缩（`POST /api/v1/clusters/{id}/bootstrap-command`）**：
   - **方案 A（`k3s_native` 原生 K3s）**：支持 **`cn`（国内镜像源）** / **`official`（官方源）** 一键切换，生成单条 K3s Master 初始化命令与 Worker 节点加入命令，自动注册 `saillet-agent` mTLS 通道并将 `kubeconfig` 与节点加入凭据自动上报回控制面。
   - **方案 B（`k3s_docker` 容器化 K3s）**：基于 `rancher/k3s` 容器部署 Master 与 Worker 节点，**宿主机仅需安装 Docker**（同样支持 `cn` / `official` 镜像源），无需改动宿主机 systemd 服务。
   - **方案 C（`kubeadm` 标准 Kubernetes）**：生成标准 Kubernetes（`kubeadm` + Flannel CNI）Master 初始化命令与 Worker 加入命令，支持 `cn` / `official` 镜像源切换。
2. **已有集群接入支持（免重装关联 Master 与手动配置 Join 凭据）**：
   - **关联已有 Master（`Attach Existing Master`）**：无需重装已有 K3s / `kubeadm` 主节点，生成并执行基于 TLS 1.3 mTLS 的 `saillet-agent bootstrap-report` 命令，即可自动上报已有集群 API 端点、`kubeconfig` 与加入凭据。
   - **配置节点加入凭据（`Configure Join Credentials` -> `POST /api/v1/clusters/{id}/join-config`）**：对于通过 **「基础设施 → Kubernetes → 加密导入集群」** 导入的集群，可在控制台手动配置并加密保存加入凭据（API 端点、K3s `node-token` 或 `kubeadm` Token/CA Hash），从而继续为新 Worker 节点生成一键加入命令，并随时点击 **探测实时状态** 校验连通性。
3. **Docker 宿主机接入（`saillet-agent`）**：
   - 进入控制台 **「基础设施 → Docker 主机 → 新建主机池 → 签发注册令牌」**（生成 15 分钟单次 `sab_...` 令牌及一键脚本），在目标 Linux Docker 主机运行脚本（或使用容器镜像 `jamesshuai/saillet-agent:v0.1.2` 执行 `enroll` 后常驻 `serve`），即可实时上报监控并纳管 `saillet.managed=true` 容器。
4. **独立构建节点接入（`saillet-runner`）**：
   - 进入 **「系统设置 → Runner 管理」** 创建 Runner 池并签发 15 分钟引导令牌，按要求在 `work_dir` 外配置 `0600` 权限的 `runner.json` 后，配合 BuildKit（`buildkitd`）运行 `saillet-runner` 二进制或 `jamesshuai/saillet-runner:v0.1.2`。

详细建群步骤、端口放行清单与容器化部署参数请阅读 [详细操作手册第 8 章](./docs/OPERATIONS_MANUAL.zh-CN.md#8-基础设施kubernetes-集群docker-主机监控告警与-runneragent-运维)。

---

## 系统架构与核心能力

```mermaid
flowchart TB
  User["浏览器控制台 / Git HTTP & SSH / OIDC IdP / Webhook"] -->|"HTTPS / SSH"| CP

  subgraph CP["控制面: saillet (~45 MB, 内嵌 Vue 3 + Element Plus UI)"]
    direction TB
    Auth["本地认证 · OIDC · PAT · SSH 公钥 · Casbin 五维策略 · K8s 准入校验"]
    Git["原生 Git (Smart HTTP + SSH + 合并请求) · 只读外部代码源 · Webhook 收件箱"]
    CI["流水线 v2 (7 步 DAG + 12 套模板 + 直接交付) · 事务 Inbox/Outbox"]
    OCI["EdDSA OCI /v2/ 网关 · 配额账本 · _platform_release_ Pin · CVE 扫描与 PDF 报告"]
    CD["发布编排器 · AES-256-GCM 机密库 · 节点健康告警 · 备份与离线校验"]
  end

  CP <-->|"SQLite WAL / PostgreSQL 16"| DB[("数据库与原生 Git 裸仓库")]
  CP <-->|"HTTP /v2/ 代理"| ZOT[("Zot OCI 上游仓库")]
  CP -->|"HTTPS Kubernetes API (加密 Kubeconfig)"| K8S["K3s / 标准与大型 Kubernetes 集群"]

  Runner["saillet-runner (~11 MB) · BuildKit (buildctl) + Trivy"] <-->|"TLS 1.3 mTLS · /runner/v1/*"| CP
  Agent["saillet-agent (~11 MB) · Linux /proc 遥测 + Docker Unix Socket"] <-->|"TLS 1.3 mTLS · /agent/v1/*"| CP
```

### 1. 控制面（`saillet` — [`cmd/server`](./cmd/server)）

- **身份认证、OIDC 与凭证体系**：
  - Argon2id 本地密码散列、15 分钟访问会话 + 7 天轮换刷新会话、CSRF 与 `Origin` 校验，以及首次登录强制改密。
  - 支持 `RS256` / `ES256` / `EdDSA` 的 OIDC 登录（PKCE、单次 `state`/`nonce` 防重放与显式本地账号绑定）。
  - 单项目、权限受限的个人访问令牌（PAT，`slt_...`，仅存 SHA-256 哈希且原值仅创建时展示一次）与用户 SSH 公钥管理。
- **项目权限、Casbin 五维策略与 K8s 准入校验**：
  - 采用精简的项目成员权限模型（非项目成员默认拒绝，已加入项目的活跃成员共享日常研发交付权限），并叠加支持显式拒绝优先的 Casbin **5 维资源策略**（`主体 × 动作 × 资源类型/范围 [cluster, namespace, api_group, subresource, labels] × 效果 × 标签匹配表达式`、项目团队、全局用户组与 `system_admin` 作用域保护）。
  - 内置 Kubernetes 工作负载准入校验（[`internal/application/admission.go`](./internal/application/admission.go)），强制不可变归属标签、PodSpec 安全基线与跨团队资源引用检查。
- **原生 Git、合并请求与外部代码源**：
  - 原生 Git 裸仓库与 Smart HTTP（`/git/<project>/<repo>.git`），配备跨进程写锁、重启恢复对账（中断推送标为 `unknown` 而非盲目重放）与 `pre-receive` 实时鉴权/默认分支保护。
  - 原生 Git SSH 服务端（`SAILLET_GIT_SSH_ADDR` / `saillet init-ssh-host-key`），使用 Ed25519 主机密钥与用户 SSH 公钥。
  - 基于 `git merge-tree --write-tree` 与原子 `git update-ref --stdin` 的合并请求（MR）流程。
  - 带行号展示的在线代码阅读器、大文件 UTF-8 分片预览（`?partial=1`）、原始文件下载（`/raw`，上限 32 MiB），以及集成在版本对比与合并请求中的交互式 **Split / Unified `DiffViewer`**。
  - 支持 **GitHub**、**GitLab** 与 **通用 HTTPS Git** 的只读外部代码源接入（含 CIDR 白名单与 SSRF/重定向隔离；Gitee 与 Codeup 在未核验请求头契约前显式关闭），以及带签名校验的 GitHub/GitLab/通用 Webhook 收件箱。
- **流水线 v2（7 步 DAG 与直接交付）**：
  - 不可变版本化流水线定义，支持最多 32 个节点、**7 种标准步骤**：`checkout`、`build`、`push`、`scan`、`approval`、`deploy`、`verify`（60–1800 秒超时、严格祖先输出引用 `${{ steps.<id>.outputs.<key> }}`、禁止任意 Shell 注入）。
  - **12 套内置 `@sha256` 固定基础镜像构建模板**（`java-jar`、`java-gradle`、`java-war`、`go`、`node-static`、`node-server`、`python`、`dotnet`、`rust`、`php`、`cpp`、`ruby`），配合 **3 种构建模式**（可视化多语言环境一键配置、从 Git 仓库选择 Dockerfile、平台在线编写 Dockerfile）。
  - 事务性 Inbox/Outbox 调度记录，默认采用精简的 **无审批直接交付** 流程（`/api/v1/system/capabilities` 中 `pipeline_approvals: false`，支持按需开启安全扫描开关，历史 `approval` 步骤自动放行，同时控制面保留审批接口）。
- **EdDSA OCI `/v2/` 网关与配额账本**：
  - 内置 Ed25519 JWT Bearer 令牌签发器（`/api/v1/registry/token`）与代理 **Zot** 的 `/v2/` OCI 网关，支持镜像元数据与分层清单检视（`/images/:ref/inspect`）及 Docker `.tar` 导出（`/images/:ref/export`）。
  - 事务性项目配额账本与预留扣减、不可变 digest 解析、保留策略、发布制品自动锁定（`_platform_release_*` 前缀保护），以及经 API 管理的只读拉取 Robot 账号（`srr_...`，支持 24 小时轮换重叠期）。
  - 内置独立按需 CVE 漏洞扫描引擎（`saillet-cve-scanner/1.0`，支持 `OSV.dev` 在线情报 + 离线规则库）与 **双语 PDF 报告导出**（`/scans/:id/report.pdf?lang=...`），同时保留 `saillet-runner` 侧可选 Trivy 扫描集成。
- **应用发布编排与 AES-256-GCM 机密库**：
  - 版本化 AES-256-GCM 主密钥环（`SAILLET_MASTER_KEY_FILE`），密文通过 AAD 绑定 `(project_id, resource_id, purpose, version)`，并提供 `saillet reencrypt-secrets` 密钥轮换重加密 CLI。
  - 不可变 `ConfigVersion` / `SecretVersion` 快照、确定性 `plan_hash`、`If-Match` 乐观锁版本并发控制、代次严格递增的无审批 `AppRelease` 直接交付（`require_approval: false`）、**异常即冻结**保护（`unknown_frozen`），以及真实 Kubernetes API 发布与一键回滚（`SAILLET_REAL_PUBLISHER=1`）。
  - 支持 Kubernetes 实时集群巡检（`/clusters/:id/inspect`、`/namespaces`）、Deployment/Pod/Events 工作负载实时检视（`/workloads`）、**副本扩缩容（0–20）**（`/scale`）、**滚动重启**（`/restart`）、自动 **`NodePort` Service** 管理、Pod 日志快照（`/logs`），以及基于 Kubernetes `follow=true` 的 **实时 SSE 容器日志流（`/logs/stream`）**（控制台内置自动滚动与暂停/恢复）。
- **主机监控与告警引擎**：
  - 后台评估节点状态（`online` / `suspect` / `offline`），节点离线时如实返回 **`unknown`（`nil` 指标）**，绝不伪造 `0%` 数据；支持项目级阈值告警规则自动触发与恢复关闭。
- **平台备份与离线交付校验**：
  - 通过 CLI（`saillet backup` / `saillet verify-backup`）或管理 API 生成一致的 SQLite（`VACUUM INTO`）与数据目录快照（`git/repos`、`runner-sources`、`artifacts`），**严格排除 `<dataDir>/keys`** 以防明文备份泄露私钥。
  - 支持 Ed25519 签名离线包清单校验（`SAILLET_OFFLINE_PUBLIC_KEY_FILE`）与平台兼容性检查。
- **内嵌实时双语 Web 控制台**：
  - Vue 3 + Element Plus + Pinia + Tailwind CSS 前端资源直接内嵌于 `bin/saillet`（[`internal/webassets/embed.go`](./internal/webassets/embed.go)），全部界面直连真实后端 API，支持 **浅色 / 深色主题切换**（`saillet_theme`）、**顶栏项目切换跨刷新持久化**（`saillet_selected_project`）以及一键 `zh-CN` / `en-US` 语言切换。

### 2. 构建执行端（`saillet-runner` — [`cmd/runner`](./cmd/runner)）

- 通过独立 **TLS 1.3 mTLS** 端口（`SAILLET_RUNNER_ADDR`）与专用 Runner Ed25519 CA（`saillet init-runner-ca`）接入控制面。
- 管理员预登记执行池后发放 15 分钟单次引导令牌；签发 24 小时客户端证书，满 12 小时支持同公钥续期与原子确认。
- **短租约预留与确定性源码交接**：
  - 60 秒预留租约、15 秒心跳续期，HMAC 任务票据仅驻留内存（绝不落盘、入库或写入日志/URL）。
  - 基于 `saillet-source-tar-v1` 的确定性源码归档与分块传输（单块 `<= 1 MiB`，单归档上限 `64 MiB`，本地工作区 `256 MiB` 硬限 + `flock` + 原子 `journal.json`），支持跨 Runner `prepare-build-input` 与只读 `preflight` 预检。
- **BuildKit + Trivy 执行桥接**（[`internal/runnerexec/executor.go`](./internal/runnerexec/executor.go)）：
  - `saillet-runner execute-build` 调用 `buildctl`（本地 `buildkitd` socket 或容器内 `docker exec`），可选触发构建后 Trivy 漏洞扫描，实时流式上传脱敏分段日志（`<= 32 KiB`，自动脱敏 `Bearer`、`slt_`/`sltask_` 及 PEM 私钥）与 OCI-layout tar 制品（`<= 32 MiB`）。

### 3. 运行时节点代理（`saillet-agent` — [`cmd/agent`](./cmd/agent)）

- 通过独立 **TLS 1.3 mTLS** 端口（`SAILLET_AGENT_ADDR`）与专用 Agent Ed25519 CA（`saillet init-agent-ca`）接入控制面。
- 使用绑定 `(cluster_id, node_id, role, pubkey_fingerprint)` 的 15 分钟单次 `sab_...` 引导/恢复令牌注册；签发 24 小时 Ed25519 证书，满 12 小时可续期并享有 15 分钟重叠确认窗口。
- `saillet-agent serve` 执行 **自动证书续期**（当证书剩余有效期 `<= 11h` 时自动触发，5 分钟失败重试退避，采用 `.pending` + `/agent/v1/confirm` 原子切换），并在控制台提供包含 `GET /downloads/saillet-agent` 的一键注册安装脚本。
- **真实主机遥测与离线缓冲**：
  - 读取 Linux `/proc/stat`、`/proc/meminfo` 与 `statfs` 指标（[`internal/agentdocker/metrics_linux.go`](./internal/agentdocker/metrics_linux.go)），统计受管容器数量，并在 `flock` 保护的 `journal.json` 中缓冲最多 `1,000` 条（`24h`）样本，结合单调递增 `sequence` 防止重复入库。
- **白名单动作与标签隔离的 Docker 生命周期**：
  - 仅执行严格白名单内的声明式动作（`cordon`、`drain`、`label`、`taint`、`rotate_cert`、`docker_apply`、`docker_stop`、`install_stage`），拒绝任意 Shell；本地记录按环境维度生效的 **防过期代次重放围栏**（`MaxGenerationByEnv`）。
  - 使用纯 Go 标准库 `net/http` 通过 Unix Socket 直连 Docker Engine（[`internal/agentdocker/docker.go`](./internal/agentdocker/docker.go)），**任何缺少 `saillet.managed=true` 标签的已有容器一律拒绝变更**，默认施加 `128 MiB` 内存上限并受控制面宿主机挂载授权与端口冲突分配约束。

---

## 与主流开源平台对比及核心优势

| 对比维度 | **Saillet · 轻帆** | **GitLab CE** | **Jenkins + Harbor + ArgoCD / Rancher** | **Coolify / 1Panel / Dokploy** | **Woodpecker / Drone / Gitea Actions** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **资源占用与部署形态** | 3 个 Go 二进制（主控 `~45 MB` + Runner/Agent `~11 MB`）；单机 SQLite 或 PG 16 + Zot | 庞大 Ruby/Go 单体架构（起步常需 `4–8 GB+` 内存） | 需同时部署、升级和维护 4 套以上独立服务 | 轻量单机/小规模 Docker PaaS | 轻量 CI Runner 引擎；需外接 Git/镜像库/CD |
| **原生 Git + MR + 代码源** | 内置裸仓库（Smart HTTP + SSH）、MR（`merge-tree`）、分支保护、GitHub/GitLab/HTTPS 只读适配与 Webhook | 行业标杆级集成 Git/MR 体系 | 依赖外置 Git 与 Webhook 胶水脚本 | 主要从外部 Git 拉取；无原生代码托管与 MR | 依赖外部代码托管平台（Gitea/GitHub/GitLab） |
| **CI DAG 与构建隔离** | 7 步 v2 DAG、12 套 `@sha256` 模板与 3 种构建模式、mTLS 租约、确定性源码 tar、BuildKit + Trivy | 完整 GitLab Runner 与 `.gitlab-ci.yml` | Groovy 流水线灵活，但插件安全与维护成本高 | 偏重构建包 / Compose 构建，缺乏 DAG 级治理 | 容器化单步 CI 简洁，但缺乏镜像发布绑定治理 |
| **OCI 治理与 Digest 固定** | 内置 EdDSA `/v2/` 网关、事务性配额账本、`_platform_release_*` 自动 Pin、镜像检视与 `.tar` 导出、内置 CVE 扫描与双语 PDF 报告 | 内置 Registry 与基础清理策略 | Harbor 单独管理镜像与扫描，与 CI/CD 状态分离 | 依赖本机 Docker 缓存或外部镜像库 | 无镜像配额账本与生产发布 Pin 保护 |
| **应用交付与目标安全性** | 无审批直接交付、代次发布、`If-Match` 乐观锁、`unknown_frozen` 冻结对账、K8s 实时运维（0–20 扩缩容/滚动重启/SSE 日志）、Docker 标签隔离（`saillet.managed=true`） | 依赖 CI 脚本或 Kas 代理部署 | ArgoCD 在 K8s GitOps 成熟，但与 Docker/CI 割裂 | Docker/Compose 上线快，缺少多团队隔离护栏 | 仅通过 CI 脚本部署，缺少环境冻结与回滚账本 |
| **RBAC 与机密库** | 精简项目成员权限 + Casbin 五维策略（`主体/集群/命名空间/标签`、显式拒绝与 `system_admin` 作用域保护）、K8s 准入校验、内置 AAD 绑定 AES-256-GCM 机密库 | 项目/群组级 RBAC 成熟；提供 CI 变量 | 权限分散在 4+ 套系统中，常需外接 Vault | 基础主机/团队角色与环境变量存储 | 仓库级 Secrets，缺乏集群/命名空间粒度策略 |
| **零信任节点与 Runner 身份** | 独立 Runner/Agent Ed25519 CA、TLS 1.3 mTLS、24h 证书轮换、防重放代次围栏 | Runner 长期注册令牌（默认非 mTLS 短证书 PKI） | 混用静态 Token、SSH 密钥与 JNLP 凭证 | 主要依赖 SSH 密钥或宿主机 Socket | 共享 Runner Secret 或 Agent RPC Token |
| **离线交付与备份校验** | 排除 `keys/` 的一致性快照、`verify-backup` 恢复演练、Ed25519 离线包验签 | Omnibus 备份（密钥需额外手动分离保管） | 各组件需分别制定备份与恢复方案 | 偏宿主机/卷备份，无签名离线交付校验 | 仅数据库备份，无签名离线包校验体系 |
| **开箱即用双语界面** | 内置 `zh-CN / en-US` 实时切换 | 社区翻译包 | 各插件/组件以英文为主 | 中英文混杂或部分界面未完整本地化 | 英文为主，社区部分汉化 |

### Saillet 的 6 大差异化优势

1. **一体化但不臃肿**：将原生 Git、MR、7 步 DAG CI、EdDSA OCI 代理网关、Docker/K8s 发布、主机告警与可验证备份浓缩进一个 **约 45 MB 的 Go 二进制（`bin/saillet`）**，自带 Vue 3 控制台。
2. **零信任身份与执行通道（`TLS 1.3 mTLS`）**：`saillet-runner` 与 `saillet-agent` 永不持有管理员静态 Token 或浏览器 Cookie；每个节点和执行器均使用独立 Ed25519 CA、24 小时轮换短证书与防重放代次围栏。
3. **乐观并发控制与“未知即冻结”安全机制**：所有关键写操作强制 `If-Match` 版本锁；当 K8s 发布或健康探测遇到网络分区或超时时，平台立即将环境冻结为 `unknown_frozen`，绝不盲目重试；Docker 宿主机操作严格检查 `saillet.managed=true`，绝不误伤宿主机已有容器。
4. **基于 OCI Digest 固定的直接交付与统一治理**：环境默认采用精简的 **无审批直接交付** 流程（`pipeline_approvals: false`，支持按需开启安全扫描开关，同时控制面保留审批接口）并部署不可变 `sha256` 摘要镜像，配合自动 `_platform_release_*` 制品 Pin 保护，防止清理策略误删线上工作负载。
5. **内置 AES-256-GCM 机密库与离线/灾备能力**：版本化机密通过 AAD 绑定上下文并提供 `reencrypt-secrets` 轮换命令；备份流程自动排除 `<dataDir>/keys`，支持跨主机一致性校验与恢复演练（`saillet verify-backup`）以及 Ed25519 离线交付包验签。
6. **开箱即用的双语与明暗主题控制台（`zh-CN` / `en-US` · 浅色 / 深色模式）**：前端全量支持简体中文与英文即时切换、浅色/深色主题切换（`saillet_theme`）以及顶栏上下文筛选器跨刷新持久化，兼顾国内工程团队与国际开源社区协作习惯。

---

## 部署目标支持矩阵（诚实、透明的当前支持边界）

针对用户最关心的 **“Docker 主机、K3s、大型 Kubernetes 集群是否支持？”**，以下是基于当前源码实现的精确说明：

| 目标运行环境 | 当前支持状态 | 接入与治理方式 | 已实现能力与安全护栏 |
| :--- | :--- | :--- | :--- |
| **Docker 宿主机** | **已支持**（通过 `saillet-agent` 节点操作） | `saillet-agent` 通过 TLS 1.3 mTLS（`/agent/v1/*`）接入控制面，并经 Unix Socket 直连宿主机 Docker Engine（[`internal/agentdocker/docker.go`](./internal/agentdocker/docker.go)）。 | 真实 Linux `/proc` 与磁盘遥测；受 `saillet.managed=true` 严格隔离的 `docker_apply` / `docker_stop`；默认 `128 MiB` 内存限制；控制面宿主机路径挂载白名单（禁止 `/`、`docker.sock`、系统目录）与端口冲突预分配。 |
| **K3s 集群**（单节点 / 多节点） | **已支持**（一键建群扩缩 + Kubeconfig 导入 + `saillet-agent`） | 支持通过 **方案 A（`k3s_native`）** / **方案 B（`k3s_docker`）**（可选 `cn` / `official` 镜像源）一键部署、**关联已有 Master（`Attach Existing Master` -> `saillet-agent bootstrap-report`）**，或导入 `kubeconfig` + **配置加入凭据（`Configure Join Credentials` -> `POST /api/v1/clusters/{id}/join-config`）**。 | 启用 `SAILLET_REAL_PUBLISHER=1` 后，直接调用 K8s HTTPS API 创建/更新 `apps/v1` Deployment 与自动 **`NodePort` Service**（[`internal/publisher/k8s_live.go`](./internal/publisher/k8s_live.go)），注入 `ConfigVersion`/`SecretVersion` 环境变量、校验 `saillet.managed=true` 归属、轮询 `observedGeneration` 与 `availableReplicas`，并支持一键回滚、实时集群/命名空间巡检（`/clusters/:id/inspect`、`/namespaces`）、Deployment/Pod/Events 工作负载检视（`/workloads`）、**副本扩缩容（0–20）**（`/scale`）、**滚动重启**（`/restart`）、Pod 日志快照（`/logs`）与基于 `follow=true` 的 **实时 SSE 容器日志流（`/logs/stream`）**（控制台内置自动滚动与暂停/恢复）。 |
| **标准与大型 Kubernetes 集群**（`kubeadm`、云厂商托管 K8s、自建 HA 集群） | **已支持一键编排、应用发布与治理** | 支持 **方案 C（`kubeadm` + Flannel）** 一键初始化与扩缩、**关联已有 Master（`saillet-agent bootstrap-report`）**，或导入任意规模既有集群的 `kubeconfig`（支持 128 KiB 以内标准 YAML/JSON，拒绝 `exec` / `auth-provider` / 宿主机路径字段）并可选通过 `POST /api/v1/clusters/{id}/join-config` 配置 Worker 加入凭据。 | 提供免 GitOps 的 `sha256` digest 固定发布与回滚、自动命名空间检查与 **`NodePort` Service** 管理、`saillet.environment_id` 环境归属隔离、五维策略与工作负载准入校验、实时集群/命名空间/工作负载检视（`/inspect`、`/namespaces`、`/workloads`）、**副本扩缩容（0–20）**（`/scale`）、**滚动重启**（`/restart`）、Pod 日志快照与 **实时 SSE 容器日志流**（`/logs`、`/logs/stream`，基于 `follow=true`），以及白名单节点维护（`cordon`、`drain`、`label`、`taint`）。 |

### 当前范围、验证边界与演进路线图

Saillet 严格区分“已完成编码与沙箱测试的能力”与“尚待外部真实基础设施验收/规划中的能力”（详见 [`deploy/release-status.json`](./deploy/release-status.json) 及 `/api/v1/system/capabilities`）：

- **当前已验证范围**：全部 Go 包通过 `go test -race` 与 `go vet`；Vue 3 前端通过 `vue-tsc`、`prettier --check` 与生产构建；编译后的 3 个二进制文件已在隔离 SQLite、原生 Git 与真实 TLS 1.3 mTLS 夹具环境下跑通全部 **19 组集成 smoke 测试**（`make integration`）。
- **诚实边界与路线图**：
  1. **外部真实环境联调验收**：针对真实 **PostgreSQL 16**、**Zot**、**BuildKit**、**Docker Engine**、**K3s** 与 **多节点 Kubernetes 集群** 的跨机联调尚未签收，[`deploy/release-status.json`](./deploy/release-status.json) 中对应门禁保持 `false`（`scripts/check-release.py` 默认阻断未验证发行）。
  2. **流水线自动调度执行闭环**：`saillet-runner execute-build` 及执行事实/BuildKit/Trivy 协议桥接（`SAILLET_RUNNER_EXECUTION_FACTS_ENABLED=1`）已编码接入，但控制面自动调度无人值守 `build` 执行与外部 Linux 隔离验收尚待完成（`/api/v1/system/capabilities` 中 `pipeline_execution` 与 `runner_execution` 保持 `false`）。
  3. **Rancher 风格与裸机 K8s 安装引导**：控制面现已支持生成 Rancher 风格一键建群、节点加入与已有 Master 关联命令（`POST /api/v1/clusters/{id}/bootstrap-command` 覆盖 `k3s_native` / `k3s_docker` / `kubeadm`，配合 `POST /api/v1/clusters/{id}/join-config` 与 mTLS `saillet-agent bootstrap-report`），而 `POST /clusters/:id/install-stage` 负责跟踪 8 阶段状态机（`planned -> preflight -> downloading -> verifying -> installing -> joining -> validating -> succeeded`），暂不采用无代理 SSH 推送装机。
  4. **Release Publisher 直连 Docker 目标**：当前 `SAILLET_REAL_PUBLISHER=1` 对 `target_kind=kubernetes` 环境执行真实 API 发布；Docker 主机容器目前通过受控节点运维命令（`docker_apply` / `docker_stop`）下发，尚未接入发布引擎一键直发。
  5. **扩展工作负载与代码源适配器**：Helm Chart、`StatefulSet` / `Ingress` / CRD 编排、真实 `traefik_canary` 流量灰度、**Gitee / Codeup** 外部代码源适配、外部仓库服务端克隆/状态回写以及离线 Trivy 漏洞库镜像同步已列入后续路线图。

---

## 源码构建与生产部署

### 方案 A：本机体验（单二进制 + 内嵌 SQLite）

**环境要求**：Go `1.27+`、Node.js `24 LTS`、原生 `git`、C 编译器（`go-sqlite3` 需要 CGO；使用 PostgreSQL 驱动无需 CGO）。

```sh
# 1. 在项目内安装依赖（缓存于 .cache/ 与 web/node_modules/），构建内嵌前端并初始化 SQLite
make setup

# 2. 初始化唯一管理员账号（一次性随机密码仅在终端打印一次）
make init-admin

# 3. 启动 Saillet 控制面（默认监听 http://127.0.0.1:8688）
make run
```

- 浏览器访问 `http://127.0.0.1:8688` 直接登录由真实后端驱动的实时控制台（首次登录强制修改初始密码）。
- **前端热更新开发**：终端 1 运行 `make dev`，终端 2 运行 `cd web && sh ../scripts/project-env.sh npm run dev`，随后访问 `http://localhost:5173`。

### 方案 B：多主机生产拓扑部署

标准生产拓扑将 **控制面 + PostgreSQL 16 + Zot** 与隔离的 **构建节点**（`saillet-runner` + BuildKit）及 **运行时节点**（`saillet-agent` + Docker / K3s / Kubernetes）解耦：

1. **构建三端二进制**（或参考 [`deploy/compose.yaml`](./deploy/compose.yaml)、[`deploy/config.example.yaml`](./deploy/config.example.yaml) 与 [`deploy/systemd/`](./deploy/systemd/)）：
   ```sh
   make build runner agent
   # 产物：bin/saillet (~45 MB), bin/saillet-runner (~11 MB), bin/saillet-agent (~11 MB)
   ```
2. **显式初始化 PostgreSQL 结构与密码学材料**（密钥独立存放于代码与备份目录之外，目录 `0700`、密钥文件 `0600`）：
   ```sh
   export SAILLET_DB_DRIVER=postgres
   export SAILLET_DB_DSN='postgres://saillet:<DB_PASSWORD>@postgres.internal:5432/saillet?sslmode=require'
   export SAILLET_DATA_DIR=/var/lib/saillet
   export SAILLET_MASTER_KEY_FILE=/etc/saillet/keys/master-keyring.json

   ./bin/saillet migrate
   ./bin/saillet init-master-key
   ./bin/saillet init-runner-ca
   ./bin/saillet init-agent-ca
   ./bin/saillet init-ssh-host-key
   ./bin/saillet init-admin
   ```
3. **在 HTTPS 反向代理后启动控制面**：确保代理入口与 `SAILLET_PUBLIC_URL`（如 `https://platform.example.com`）一致，并按需开启 Runner mTLS 端口（`SAILLET_RUNNER_ADDR`）、Agent mTLS 端口（`SAILLET_AGENT_ADDR`）、Git SSH（`SAILLET_GIT_SSH_ADDR`）、OCI 网关（`SAILLET_OCI_UPSTREAM_URL`）及 K8s 真实发布开关（`SAILLET_REAL_PUBLISHER=1`）。
4. **注册 `saillet-runner` 与 `saillet-agent`**：在控制台或管理员 API 签发 15 分钟单次引导令牌，节点侧完成 `enroll` 后运行 `serve` / `execute-build`，且保证密钥与 `0600` 配置文件位于工作区之外。详见 [平台详细操作手册](./docs/OPERATIONS_MANUAL.zh-CN.md) 与 [`docs/examples/runner-source.example.json`](./docs/examples/runner-source.example.json)。

---

## 配置参考

### 控制面（`saillet`）环境变量

| 环境变量 | 默认值 | 用途说明 |
| :--- | :--- | :--- |
| `SAILLET_ADDR` | `127.0.0.1:8688` | Web 控制台、API、Smart HTTP Git 与 `/v2/` OCI 网关监听地址 |
| `SAILLET_PUBLIC_URL` | `http://localhost:8688` | 对外访问 Origin（无末尾斜线；非 loopback 地址强制 HTTPS） |
| `SAILLET_DATA_DIR` | `./data` | SQLite 数据文件、Git 裸仓库、源码快照、制品与默认 `keys/` 目录 |
| `SAILLET_DB_DRIVER` | `sqlite` | 数据库驱动（`sqlite` 或 `postgres`） |
| `SAILLET_DB_DSN` | `<SAILLET_DATA_DIR>/saillet.db` | SQLite 文件路径或 PostgreSQL 连接串（通过受限环境文件注入） |
| `SAILLET_MASTER_KEY_FILE` | `<SAILLET_DATA_DIR>/keys/master-keyring.json` | AES-256-GCM 主密钥环文件（属主匹配、`0600` 权限、禁止软链接） |
| `SAILLET_ADMIN_USERNAME` | `admin` | 仅 `init-admin` 使用的初始管理员用户名 |
| `SAILLET_ADMIN_PASSWORD` | *(随机生成)* | 可选 12–128 位管理员密码；未设置时自动生成并仅打印一次 |
| `SAILLET_OCI_UPSTREAM_URL` | *(关闭)* | 上游 Zot 仓库地址（如 `http://127.0.0.1:5000`），设置后开启 `/v2/` 网关 |
| `SAILLET_OCI_PULL_HOST` | *(自动推导)* | 实时 K8s 发布解析镜像引用时使用的镜像仓库主机前缀 |
| `SAILLET_REAL_PUBLISHER` | `0` | 设为 `1` 时在创建/回滚 `AppRelease` 后触发真实 K8s API 下发与健康探测 |
| `SAILLET_GIT_SSH_ADDR` | *(关闭)* | 原生 Git SSH 服务监听地址（如 `:2222`） |
| `SAILLET_GIT_SSH_HOST_KEY` | `<SAILLET_DATA_DIR>/keys/ssh_host_ed25519.pem` | `init-ssh-host-key` 生成的 Ed25519 SSH 主机私钥 |
| `SAILLET_RUNNER_CA_DIR` | `<SAILLET_DATA_DIR>/keys/runner-ca` | `init-runner-ca` 初始化的 Runner 专用 Ed25519 CA 目录 |
| `SAILLET_RUNNER_ADDR` | *(关闭)* | `saillet-runner` 专用 TLS 1.3 mTLS 监听地址（如 `127.0.0.1:9443`） |
| `SAILLET_RUNNER_TLS_CERT` / `SAILLET_RUNNER_TLS_KEY` | *(未设置)* | Runner TLS 服务端 `serverAuth` 证书（含 DNS/IP SAN）与 `0600` 私钥 |
| `SAILLET_RUNNER_LEASES_ENABLED` | `0` | 设为 `1` 开启 Runner 执行前作业预留与心跳（依赖 `SAILLET_RUNNER_ADDR`） |
| `SAILLET_RUNNER_SOURCES_ENABLED` | `0` | 设为 `1` 开启 `saillet-source-tar-v1` 分块源码快照交接（依赖租约开关） |
| `SAILLET_RUNNER_CHECKOUT_ENABLED` | `0` | 设为 `1` 开启可信 Runner checkout 完成状态确认（依赖源码快照开关） |
| `SAILLET_RUNNER_BUILD_INPUTS_ENABLED` | `0` | 设为 `1` 开启跨 Runner 构建输入读取交接（依赖 checkout 开关） |
| `SAILLET_RUNNER_EXECUTION_FACTS_ENABLED` | `0` | 设为 `1` 开启 `execute-build` 执行启动、脱敏日志、制品上传与完成上报接口 |
| `SAILLET_AGENT_CA_DIR` | `<SAILLET_DATA_DIR>/keys/agent-ca` | `init-agent-ca` 初始化的 Node Agent 专用 Ed25519 CA 目录 |
| `SAILLET_AGENT_ADDR` | *(关闭)* | `saillet-agent` 专用 TLS 1.3 mTLS 监听地址（如 `127.0.0.1:9444`） |
| `SAILLET_AGENT_TLS_CERT` / `SAILLET_AGENT_TLS_KEY` | *(未设置)* | Agent TLS 服务端 `serverAuth` 证书（含 DNS/IP SAN）与 `0600` 私钥 |
| `SAILLET_AGENT_TLS_CA` | *(未设置 / 自动推导)* | 嵌入控制台一键注册脚本的服务端 TLS CA 证书 PEM 文件路径 |
| `SAILLET_AGENT_PUBLIC_URL` | *(自动推导)* | 供 `saillet-agent` 注册使用的显式对外 HTTPS mTLS 接入地址 |
| `SAILLET_AGENT_BIN_PATH` | *(未设置 / `<exe_dir>/saillet-agent`)* | 通过 `GET /downloads/saillet-agent` 提供下载的 `saillet-agent` 二进制路径 |
| `SAILLET_OFFLINE_PUBLIC_KEY_FILE` | *(未设置)* | 用于校验离线交付包签名的 Ed25519 公钥 PEM 文件 |
| `SAILLET_RELEASE_STATUS_FILE` | *(仓库默认)* | 覆盖 `/api/v1/system/compatibility` 读取的 `release-status.json` 路径 |
| `SAILLET_BACKUP_DIR` / `SAILLET_RESTORE_DIR` | *(CLI 参数/临时目录)* | `saillet backup` 与 `saillet verify-backup` 默认目录覆盖 |

### 控制面 CLI 子命令

`saillet` 支持：`serve`（默认）、`migrate`、`init-admin`、`init-master-key`、`init-runner-ca`、`init-agent-ca`、`init-ssh-host-key`、`backup`、`verify-backup`、`reencrypt-secrets`。

### `saillet-runner` 与 `saillet-agent` CLI

- **`saillet-runner`**（`0600` JSON 配置文件含 `server_origin`、`server_ca_file`、`client_cert_file`、`client_key_file`、`work_dir`、`architecture`、`free_slots`、`complete_checkout`）：
  - `check`、`prepare-source`、`prepare-build-input`、`execute-build`、`status`、`preflight`
- **`saillet-agent`**（`0600` JSON 配置文件含 `server_origin`、`server_ca_file`、`client_cert_file`、`client_key_file`、`state_dir`，可选 `cluster_id`、`node_id`、`role`、`architecture`、`os`、`docker_socket`）：
  - `enroll`、`renew`、`recover`、`fingerprint`、`poll-once`、`report-metrics`、`bootstrap-report`、`fetch-join-config`、`serve`、`status`、`version`

---

## 开发与验证命令

所有 Go、Node/npm 与 Python 命令均通过 [`scripts/project-env.sh`](./scripts/project-env.sh) 封装运行，将 Go 模块、编译缓存、npm 缓存及临时目录严格限定在项目 `.cache/` 与 `web/node_modules/` 中，绝不污染宿主机全局环境或项目 `data/saillet.db`。

```sh
# 构建三端二进制与内嵌前端
make web                 # 构建 Vue 3 前端并写入 internal/webassets/dist
make build               # 编译 bin/saillet
make runner              # 编译 bin/saillet-runner
make agent               # 编译 bin/saillet-agent

# 单元测试、竞态检查、静态检查与前端校验
make test                # 执行 go test -race ./...
make check               # 执行 make test 与前端 TypeScript/Vite 生产构建
sh scripts/project-env.sh env GOPROXY=off go test -race -count=1 ./...
sh scripts/project-env.sh env GOPROXY=off go vet ./...
cd web && sh ../scripts/project-env.sh npm run format:check && sh ../scripts/project-env.sh npm run build

# 全量二进制集成 Smoke 测试（tests/integration/ 共 19 组）
make integration
```

---

## 开源许可

Saillet 采用 **Apache License 2.0** 开源协议发布 — 详情请见 [LICENSE](./LICENSE) 与 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
