[简体中文](./OPERATIONS_MANUAL.zh-CN.md) | [English](./OPERATIONS_MANUAL.md)

# Saillet（轻帆）平台详细操作手册

**Saillet（轻帆）** 是一个基于 Go 与 Vue 3 构建的一体化、安全优先 DevSecOps 与应用交付平台，将私有 Git 托管、合并请求、流水线构建、OCI 镜像治理网关、加密机密库、Docker/Kubernetes 应用发布、节点监控告警与可校验备份恢复整合进三个静态编译 Go 二进制文件与内嵌控制台。

> [!NOTE]
> **版本与能力边界说明**：本手册严格基于当前代码库（`cmd/`、`internal/`、`migrations/`、`deploy/`、`web/`）实际实现编写，明确区分 **实时控制台已实现能力（Live Console）** 与 **API-only / 待完善边界**。相关接口参考见 [OpenAPI 接口规范](../api/openapi/openapi.json) 与 [权限矩阵](../api/openapi/permissions.md)。

---

## 目录

- [1. 产品概览、界面导航与登录认证](#1-产品概览界面导航与登录认证)
  - [1.1 三端静态二进制架构](#11-三端静态二进制架构)
  - [1.2 实时控制台、明暗主题切换与上下文持久化](#12-实时控制台明暗主题切换与上下文持久化)
  - [1.3 登录认证与密码安全策略](#13-登录认证与密码安全策略)
  - [1.4 控制台菜单结构与顶栏控件](#14-控制台菜单结构与顶栏控件)
- [2. 安装部署与初始化运维](#2-安装部署与初始化运维)
  - [2.1 方案 A：本机单机快速启动（SQLite WAL）](#21-方案-a本机单机快速启动sqlite-wal)
  - [2.2 方案 B：多主机生产拓扑与安全规范](#22-方案-b多主机生产拓扑与安全规范)
  - [2.3 `saillet` CLI 全部子命令对照表](#23-saillet-cli-全部子命令对照表)
  - [2.4 控制面完整环境变量表](#24-控制面完整环境变量表)
  - [2.5 健康探针与 Nginx 反向代理推荐配置](#25-健康探针与-nginx-反向代理推荐配置)
- [3. 项目、用户、权限与个人凭证管理](#3-项目用户权限与个人凭证管理)
  - [3.1 项目管理（`/projects`）](#31-项目管理projects)
  - [3.2 权限管理（`/permissions`）](#32-权限管理permissions)
  - [3.3 个人访问令牌（PAT）与 SSH 公钥](#33-个人访问令牌pat与-ssh-公钥)
- [4. 代码仓库、代码浏览、合并请求与外部集成](#4-代码仓库代码浏览合并请求与外部集成)
  - [4.1 内置 Git 仓库与传输协议（`/repositories`）](#41-内置-git-仓库与传输协议repositories)
  - [4.2 仓库详情 4 标签页与 `DiffViewer`](#42-仓库详情-4-标签页与-diffviewer)
  - [4.3 外部代码源接入（`/settings → 代码源接入`）](#43-外部代码源接入settings--代码源接入)
  - [4.4 Webhook 事件管理（`/settings → Webhooks 事件`）](#44-webhook-事件管理settings--webhooks-事件)
- [5. 流水线与 12 套标准构建模板](#5-流水线与-12-套标准构建模板)
  - [5.1 流水线工作区与免审批直发模式（`/pipelines`）](#51-流水线工作区与免审批直发模式pipelines)
  - [5.2 可视化 3 步编排与 3 种构建来源](#52-可视化-3-步编排与-3-种构建来源)
  - [5.3 全部 12 套 `@sha256` 固化构建模板参考表](#53-全部-12-套-sha256-固化构建模板参考表)
  - [5.4 版本复用与运行监控抽屉](#54-版本复用与运行监控抽屉)
- [6. 镜像中心、漏洞扫描与 PDF 报告](#6-镜像中心漏洞扫描与-pdf-报告)
  - [6.1 项目逻辑配额与仓库管理（`/registry`）](#61-项目逻辑配额与仓库管理registry)
  - [6.2 标签操作与 BuildKit 推送规范](#62-标签操作与-buildkit-推送规范)
  - [6.3 CVE 安全扫描与双语 PDF 报告导出](#63-cve-安全扫描与双语-pdf-报告导出)
  - [6.4 镜像保护（Pin）、保留策略与 Robot 账号边界](#64-镜像保护pin保留策略与-robot-账号边界)
- [7. 应用发布、K8s 运行态运维与实时容器日志](#7-应用发布k8s-运行态运维与实时容器日志)
  - [7.1 配置版本与加密机密（`/applications`）](#71-配置版本与加密机密applications)
  - [7.2 应用、环境与发起部署](#72-应用环境与发起部署)
  - [7.3 Kubernetes 运行态运维操作](#73-kubernetes-运行态运维操作)
  - [7.4 SSE 实时容器日志与滚动控制](#74-sse-实时容器日志与滚动控制)
  - [7.5 代次回滚与 `unknown_frozen` 冻结恢复](#75-代次回滚与-unknown_frozen-冻结恢复)
- [8. 基础设施：Kubernetes 集群、Docker 主机、监控告警与 Runner/Agent 运维](#8-基础设施kubernetes-集群docker-主机监控告警与-runneragent-运维)
  - [8.1 Kubernetes 集群管理（`/kubernetes`）](#81-kubernetes-集群管理kubernetes)
  - [8.2 Docker 主机与受管容器（`/docker`）](#82-docker-主机与受管容器docker)
  - [8.3 `saillet-agent` CLI 与证书自动续期机制](#83-saillet-agent-cli-与证书自动续期机制)
  - [8.4 Runner 池与 `saillet-runner` CLI（`/settings → Runner 管理`）](#84-runner-池与-saillet-runner-clisettings--runner-管理)
  - [8.5 节点遥测与阈值告警（`/monitoring`）](#85-节点遥测与阈值告警monitoring)
- [9. 审计日志、备份恢复与离线交付](#9-审计日志备份恢复与离线交付)
  - [9.1 审计日志（`/audits`）](#91-审计日志audits)
  - [9.2 平台备份、恢复演练与主密钥轮换](#92-平台备份恢复演练与主密钥轮换)
  - [9.3 离线交付包、兼容性基线与 G0–G4 里程碑](#93-离线交付包兼容性基线与-g0g4-里程碑)
- [10. 端到端实战与常见问题排查（FAQ）](#10-端到端实战与常见问题排查faq)
  - [10.1 端到端实战：从零构建并上线至 K3s 与实时日志排障](#101-端到端实战从零构建并上线至-k3s-与实时日志排障)
  - [10.2 高频故障排查 FAQ](#102-高频故障排查-faq)

---

## 1. 产品概览、界面导航与登录认证

### 1.1 三端静态二进制架构

Saillet 采用全静态编译（或按驱动选项编译）的 Go 控制面与节点客户端体系，职责严格解耦：

| 二进制文件 | 源码入口 | 典型体积 | 核心职责 |
| --- | --- | --- | --- |
| `saillet` | `cmd/server` | 约 45 MB | 控制面 API 网关、内嵌 Vue 3 + Element Plus Web 控制台、Git Smart HTTP / 原生 SSH 服务、OCI `/v2/` 治理网关、K8s 实时发布与状态核对器、Runner/Agent mTLS 监听器 |
| `saillet-runner` | `cmd/runner` | 约 11 MB | 独立构建执行端：通过 TLS 1.3 mTLS 申领构建租约、校验并展开不可变源码归档，在开启执行特性后调用 BuildKit（`buildctl`）与可选 Trivy 完成容器镜像构建及扫描 |
| `saillet-agent` | `cmd/agent` | 约 11 MB | 节点代理：通过 TLS 1.3 mTLS 与 Control Plane 通信，采集中断安全的 Linux `/proc` 与磁盘遥测指标，按白名单执行受管 Docker 容器操作，并自动完成 24 小时证书续期 |

### 1.2 实时控制台、明暗主题切换与上下文持久化

Saillet 全部页面均运行在单一 **实时控制台（Live Console）** 中，所有视图直连控制面真实 API、持久化数据库（SQLite WAL / PostgreSQL 16）、原生 Git 仓库、Zot OCI 网关与真实集群/Agent（不提供独立静态示例预览模式）：

- **直接登录使用**：用户在 `/login` 页面使用本地账号（Argon2id）或已配置 OIDC 登录即可进入完整控制台。
- **浅色 / 深色主题切换（`saillet_theme`）**：点击顶栏右上角主题切换按钮即可在 **浅色（Light）** 与 **深色（Dark）** 界面之间实时切换，选择自动持久化至浏览器 `localStorage`（`saillet_theme`），同步作用于语义化 CSS 变量与 Element Plus 组件。
- **顶栏上下文筛选器跨刷新持久化**：顶栏中的 **`当前项目`**、**`环境范围`** 与 **`资源范围`** 选择器状态跨页面刷新持久化保存，刷新浏览器或切换模块时无需重复选择目标上下文。

### 1.3 登录认证与密码安全策略

控制面实现了基于 **Argon2id** 与双令牌轮换的严格身份安全机制：

1. **首次登录强制改密**：使用 `saillet init-admin` 初始化的管理员或控制台 `新建用户` 默认带有 `must_change_password=true`。首次在登录页输入临时密码登录后，系统自动弹出 **「设置新密码」** 表单，未完成改密前无法访问业务接口；修改后的新密码禁止与原密码相同。
2. **严格密码复杂度要求**：所有新建用户、改密与管理员重置密码请求均强制校验 **12–128 位字符**（不满足即返回 `PASSWORD_POLICY` 错误），后端统一使用 **Argon2id（`$argon2id$v=19$m=65536,t=3,p=2`）** 哈希存储，绝不明文落盘。
3. **双令牌与无感续期**：
   - **访问令牌（Access Token）**：有效期 **15 分钟**；浏览器端配合 `HttpOnly` 或受保护会话携带并附加 `X-CSRF-Token` 及来源 `Origin` 校验。
   - **刷新令牌（Refresh Token）**：有效期 **7 天**，支持安全轮换；当接口返回 HTTP `401` 时，前端客户端自动发起刷新续期并重放请求。
4. **防爆破锁定与会话吊销**：
   - **防爆破限制**：同一 **`(客户端 IP, 用户名)`** 组合连续登录失败 **5 次**，系统触发 `429 LOGIN_RATE_LIMIT`，强制锁定 **15 分钟**。
   - **即时会话吊销**：用户主动修改密码、管理员重置其密码或将其状态设为 `停用` 时，后端立即吊销该用户全部既有刷新令牌与会话。

![Saillet 控制台登录页面](./images/manual/zh-CN/01-login.png)

*图 1：Saillet 控制台登录工作空间页面，右上角支持中英文切换，下方提供「首次启动与管理员初始化」入口；首次使用临时密码登录后系统将自动弹出「设置新密码」强制改密表单。*

### 1.4 控制台菜单结构与顶栏控件

登录实时控制台后，左侧导航分为 **4 大分组、12 个一级菜单**：

| 导航分组 | 中文菜单名 | 路由路径 | 核心功能定位 |
| --- | --- | --- | --- |
| **工作空间** | `工作台` | `/` | 项目总览、交付流水线动态、最近发布与资源健康摘要 |
| **工作空间** | `项目管理` | `/projects` | 创建/编辑/删除项目、维护项目 Slug 与项目成员全权授权 |
| **研发交付** | `代码仓库` | `/repositories` | 内置 Git 仓库托管、在线文件浏览、Commit/Diff 比较、合并请求与分支保护 |
| **研发交付** | `流水线` | `/pipelines` | 3 步可视化构建编排、12 套标准构建模板、不可变版本历史与运行日志 |
| **研发交付** | `镜像中心` | `/registry` | OCI 镜像仓库、配额账本、Tag 详情与 Tar 导出、CVE 扫描与双语 PDF 报告、Pin 与清理策略 |
| **研发交付** | `应用发布` | `/applications` | 明文配置版本、AES-256-GCM 加密机密、环境发布、K8s 运行态、SSE 实时日志与回滚解冻 |
| **基础设施** | `Docker 主机` | `/docker` | Docker 节点池、Agent 接入令牌与脚本、`+ 登记容器`、`+ 预留端口` 与受管容器启停 |
| **基础设施** | `Kubernetes` | `/kubernetes` | Rancher 风格一键建群扩缩（`k3s_native`、`k3s_docker`、`kubeadm`，支持 `cn`/`official` 镜像源）、`Attach Existing Master`（`bootstrap-report`）、`Configure Join Credentials`、加密导入 Kubeconfig 与节点运维 |
| **基础设施** | `监控告警` | `/monitoring` | Linux 节点 CPU/内存/磁盘/离线遥测大盘、告警阈值规则、手工告警评估与事件历史 |
| **平台管理** | `权限管理` | `/permissions` | 用户与项目权限分配矩阵（`system_admin` 可见）、5 维细粒度策略试算与团队管理 |
| **平台管理** | `审计日志` | `/audits` | 全平台关键操作审计追溯、关联 ID 详情与当前可见记录 JSON 导出 |
| **平台管理** | `系统设置` | `/settings` | 代码源接入、Webhooks 事件与重放、Runner 池管理、平台备份/恢复演练、离线包与系统基线 |

**顶栏（Top Bar）与状态指示控件**：
- **当前项目选择器**：在全局切换所操作的目标项目（支持按项目 Slug / 名称过滤，持久化保存在 `saillet_selected_project`）。
- **环境范围过滤**：`全部 / 测试 / 生产` 快速筛选全局交付与环境视图（持久化保存在 `saillet_selected_env`）。
- **资源范围过滤**：`全部 / Docker / K8s` 快速聚焦容器或集群目标（持久化保存在 `saillet_selected_resource`）。
- **页内搜索框（快捷键 `/`）**：任意时刻按键盘 `/` 键即可自动聚焦当前页搜索输入框。
- **应用发布快捷入口**：一键直达 `/applications` 发起或观察发布。
- **浅色 / 深色主题切换按钮**：右上角实时切换浅色与深色 UI 主题（状态持久化保存在 `localStorage` 的 `saillet_theme`）。
- **双语切换按钮（`EN` / `中`）**：右上角实时切换简体中文与英文界面，并决定导出的漏洞扫描 PDF 报告语言。
- **用户头像菜单**：可打开 **「个人访问令牌与 SSH 公钥」** 抽屉、查看当前用户名/角色或退出登录。
- **左下角在线/断网状态指示**：实时反馈浏览器与控制面 `/healthz` 或接口层的连通状态。

![Saillet 工作台与控制台主导航](./images/manual/zh-CN/02-dashboard.png)

*图 2：Saillet 工作台主界面，展示左侧 4 大分组 12 个导航菜单、顶栏持久化上下文筛选器与全局控件、核心 KPI 卡片及「操作记录」列表。*

---

## 2. 安装部署与初始化运维

### 2.1 方案 A：本机单机快速启动（SQLite WAL）

单机模式使用内嵌 SQLite WAL 模式（无需额外安装 PostgreSQL），适合个人开发环境、功能验收或小规模单节点试用。

**前置依赖**：
- **Go**：`1.27+`（参考 [go.mod](../go.mod)）
- **Node.js**：`24 LTS`（构建 Vue 3 前端）
- **Git**：系统命令行 `git` 可用（建议 `2.38+`，支持无副作用 `git merge-tree --write-tree` 合并预检测）
- **C 编译器（如 GCC / Clang）**：**仅 SQLite 模式需要 CGO**；若生产仅编译连接 PostgreSQL 的二进制（`SAILLET_DB_DRIVER=postgres`），无需依赖 SQLite CGO 运行时。

**构建、初始化与启动**：
```sh
# 1. 下载 Go 与前端依赖，构建前端静态资源并执行数据库迁移（001–019）
make setup

# 2. 初始化初始系统管理员（默认用户名 admin；不传 SAILLET_ADMIN_PASSWORD 时自动生成一次性随机密码并打印一次）
SAILLET_ADMIN_PASSWORD="ChangeMe-StrongPass-2026" make init-admin

# 3. 编译单二进制产物（可选：生成 ./bin/saillet、./bin/saillet-runner、./bin/saillet-agent）
make build runner agent

# 4. 启动控制面服务（默认监听 http://127.0.0.1:8688）
make run
```
启动后直接访问并登录实时控制台：`http://127.0.0.1:8688`（由真实控制面 API 驱动；首次登录强制改密）。

**前后端分离热更新联调模式**：
```sh
# 终端 1：启动后端控制面并放行 Vite 开发源站
make dev            # 等价于 SAILLET_PUBLIC_URL=http://localhost:5173 sh scripts/project-env.sh go run ./cmd/server serve

# 终端 2：启动前端 Vite Dev Server（代理后端 API 到 127.0.0.1:8688）
cd web && sh ../scripts/project-env.sh npm run dev
# 访问 http://localhost:5173
```

> [!TIP]
> 本仓库所有 `make` 目标均通过 [`scripts/project-env.sh`](../scripts/project-env.sh) 将 `GOPATH`、`GOCACHE`、npm 缓存及临时目录严格隔离在项目 `.cache/` 与 `web/node_modules/` 中，不污染宿主机全局环境。

### 2.2 方案 B：多主机生产拓扑与安全规范

生产环境推荐使用 **Control Plane + PostgreSQL 16 + Zot OCI 仓库 + HTTPS 反向代理 + 独立 Runner / Agent 节点** 的分离部署拓扑（参考 [deploy/compose.yaml](../deploy/compose.yaml) 与 [deploy/config.example.yaml](../deploy/config.example.yaml)）：

```mermaid
flowchart LR
    User["研发与运维浏览器 / Git CLI / Docker CLI"] -->|"HTTPS / SSE / OCI /v2/"| Proxy["HTTPS 反向代理 (Nginx, TLS 终结)"]
    User -->|"Git SSH (:2222)"| Server["saillet 控制面"]
    Proxy -->|"HTTP + 无缓冲 SSE (:8688)"| Server
    Server -->|"SQL / 事务 (TCP 5432)"| PG["PostgreSQL 16"]
    Server -->|"OCI 上游代理"| Zot["Zot OCI Registry (:5000)"]
    Runner["独立构建节点: saillet-runner + BuildKit + Trivy"] -->|"TLS 1.3 mTLS (SAILLET_RUNNER_ADDR)"| Server
    Runner -->|"buildctl --output type=image,oci-mediatypes=true"| Proxy
    Agent["目标主机/集群: saillet-agent (Docker / K3s / K8s)"] -->|"TLS 1.3 mTLS (SAILLET_AGENT_ADDR)"| Server
    Server -->|"Encrypted Kubeconfig API (:6443)"| K8s["Kubernetes / K3s API Server"]
```

**生产文件系统与密钥安全红线**：
1. **目录与文件权限**：存放主密钥（`master-keyring.json`）、Runner CA、Agent CA、Git SSH 主机密钥及节点 JSON 配置的目录必须设置为 **`0700`**，密钥与敏感配置文件本身必须严格设置为 **`0600`**，且由对应服务用户独占持有。
2. **禁止软链接（Symlink Check）**：`saillet`（含 mTLS 服务端密钥、`master-keyring.json`）、`saillet-runner` 与 `saillet-agent` 均会逐级使用 `os.Lstat` 校验配置、证书、私钥与工作目录路径，**路径中任何层级存在软链接均会被直接拒绝启动**。
3. **密钥与源码/备份隔离**：控制面密钥目录（默认 `./data/keys/` 或生产推荐 `/etc/saillet/keys/`）必须位于 Git 源码仓库之外，**平台自动与手工备份会显式排除 `keys/` 目录**，必须另行通过离线安全介质独立冷备。

> [!WARNING]
> **早期部署样例与当前二进制参数差异提醒**：仓库内 [deploy/compose.yaml](../deploy/compose.yaml) 第 82 行与 `deploy/systemd/saillet-{agent,runner}.service` 模板仍保留早期的 `-config /etc/saillet/...` 启动占位参数，而当前已编译的 `saillet-agent` 与 `saillet-runner` 二进制采用**子命令模式**（例如 `saillet-agent serve --config /etc/saillet-agent/agent.json`、`saillet-runner execute-build --config /etc/saillet/runner.json ...`）。在生产配置 `systemd` 单元时请务必使用具体子命令与 `--config` 参数；K8s/Docker 控制台生成的「一键接入脚本」已包含正确命令。

### 2.3 `saillet` CLI 全部子命令对照表

`saillet` 可执行文件由 `cmd/server/main.go` 提供以下全部子命令：

| 子命令 | 完整语法 | 核心作用与前提约束 |
| --- | --- | --- |
| **`serve`（默认）** | `saillet [serve]` | 校验数据库迁移版本达到最新后启动控制面 HTTP、可选 Runner mTLS、Agent mTLS 与 Git SSH 监听；启动前先执行中断 Git Push / Ref 操作对账（30s 超时） |
| **`migrate`** | `saillet migrate` | 按 `SAILLET_DB_DRIVER`（`sqlite` / `postgres`）顺序执行嵌入式 `001`–`019` SQL 迁移并在 `schema_migrations` 校验 SHA-256 校验和；若历史迁移脚本被篡改则拒绝继续 |
| **`init-admin`** | `saillet init-admin` | 创建首个 `system_admin` 账号（`bootstrap_state` 单行原子锁保护，仅可运行一次）；读取 `SAILLET_ADMIN_USERNAME`（默认 `admin`）与 `SAILLET_ADMIN_PASSWORD`（12–128 位，留空则生成一次性随机密码并打印） |
| **`init-master-key`** | `saillet init-master-key` | 在 `SAILLET_MASTER_KEY_FILE`（默认 `<DATA_DIR>/keys/master-keyring.json`）初始化 AES-256-GCM 主密钥环（`0600`）；已存在密钥时不会覆盖或打印 |
| **`init-runner-ca`** | `saillet init-runner-ca` | 在 `SAILLET_RUNNER_CA_DIR`（默认 `<DATA_DIR>/keys/runner-ca`）初始化 Runner 专用内部签发 CA |
| **`init-agent-ca`** | `saillet init-agent-ca` | 在 `SAILLET_AGENT_CA_DIR`（默认 `<DATA_DIR>/keys/agent-ca`）初始化 Node Agent 专用内部签发 CA |
| **`init-ssh-host-key`** | `saillet init-ssh-host-key` | 在 `SAILLET_GIT_SSH_HOST_KEY`（默认 `<DATA_DIR>/keys/ssh_host_ed25519.pem`）生成 Git SSH Ed25519 主机私钥 |
| **`backup`** | `saillet backup [out-dir]` | 执行平台一致性备份：SQLite 使用 `VACUUM INTO`、打包 `git/repos` / `runner-sources` / `artifacts`，**严格排除 `keys/`**；未传参数时读取 `SAILLET_BACKUP_DIR` 或写至 `<DATA_DIR>/backups/cli-<UTC时间>` |
| **`verify-backup`** | `saillet verify-backup <backup-dir> [target-data-dir]` | 校验备份清单 SHA-256 并向目标目录（省略则使用临时目录自动清理）执行恢复演练，逐项运行 `PRAGMA quick_check`（SQLite）、`migrations.Verify` 与 `git fsck --full` |
| **`reencrypt-secrets`** | `saillet reencrypt-secrets` | 读取 `SAILLET_MASTER_KEY_FILE` 中当前激活版本密钥，在数据库事务内将外部代码源凭证、Webhook 密钥、应用机密及集群 Kubeconfig 重新加密并切换至新密钥版本 |
| **`git-check-hook`** | `saillet git-check-hook` | **内部 Git `pre-receive` 钩子入口**（由内置 Git HTTP/SSH 传输层调用校验分支保护策略），禁止运维手工直接执行 |

### 2.4 控制面完整环境变量表

以下列出控制面二进制 `saillet` 读取的所有已验证 `SAILLET_*` 环境变量：

#### 基础核心与数据库
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_ADDR` | `127.0.0.1:8688` | HTTP 主控制面与 Web 控制台监听地址；生产放开给前置反代时可设 `0.0.0.0:8688` |
| `SAILLET_PUBLIC_URL` | `http://localhost:8688` | 控制面外部访问基准 URL（不得带末尾 `/`）；**用于 CSRF Origin 校验及回调/命令拼接，非回环（非 `localhost`/`127.0.0.1`）地址必须使用 `https://`** |
| `SAILLET_DATA_DIR` | `./data` | 平台持久化数据根目录（含内置 Git 仓库、SQLite DB、构建制品、缓存与默认 `keys/`） |
| `SAILLET_DB_DRIVER` | `sqlite` | 数据库驱动：`sqlite` 或 `postgres` |
| `SAILLET_DB_DSN` | `<DATA_DIR>/saillet.db` | 数据库连接串；PostgreSQL 示例：`postgres://user:pass@host:5432/saillet?sslmode=disable` |

#### 管理员与主密钥
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_ADMIN_USERNAME` | `admin` | `saillet init-admin` 创建的初始系统管理员用户名 |
| `SAILLET_ADMIN_PASSWORD` | 空（自动生成） | 可选初始管理员密码（**必须 12–128 位字符**）；留空时由程序生成随机强密码并在 stdout 仅打印一次 |
| `SAILLET_MASTER_KEY_FILE` | `<DATA_DIR>/keys/master-keyring.json` | AES-256-GCM 主密钥环路径；必须是普通文件、权限 `0600` 且路径中不能包含软链接 |

#### OCI 镜像中心与 Kubernetes 实时发布
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_OCI_UPSTREAM_URL` | 空（不启用网关代理） | 上游 Zot OCI 仓库地址（如 `http://127.0.0.1:5000`）；配置后启用 `/v2/` OCI 治理网关与 `/api/v1/registry/token` EdDSA JWT 签发 |
| `SAILLET_OCI_PULL_HOST` | 空 | 当 `SAILLET_REAL_PUBLISHER=1` 生成 K8s Deployment 容器镜像地址时，前置到 `<repoPath>@<digest>` 的拉取镜像主机前缀（如 `registry.example.com`） |
| `SAILLET_REAL_PUBLISHER` | `0` | 设为 `1` 时启用真实 Kubernetes Deployment/Service 下发、状态核对、Pod/事件拉取与容器日志流（仅对非空且真实可用的已导入/托管 K8s 集群生效） |

#### 原生 Git SSH 服务
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_GIT_SSH_ADDR` | 空（关闭） | Git SSH 服务监听地址（如 `:2222`）；非空时启动内置 Git SSH 服务端 |
| `SAILLET_GIT_SSH_HOST_KEY` | `<DATA_DIR>/keys/ssh_host_ed25519.pem` | Git SSH 服务端 Ed25519 主机密钥路径（需事先运行 `saillet init-ssh-host-key` 或由权限 `0600` 文件提供） |

#### Runner TLS 1.3 mTLS 与特性阶梯开关

> [!IMPORTANT]
> **Runner 特性开关存在严格的前置依赖链**（见 `cmd/server/runner_listener.go`）：若启用下游开关但未启用其前置开关，控制面会在启动时直接报错退出（Fail-Closed）。依赖链顺序为：
> **`SAILLET_RUNNER_ADDR` → `SAILLET_RUNNER_LEASES_ENABLED` → `SAILLET_RUNNER_SOURCES_ENABLED` → `SAILLET_RUNNER_CHECKOUT_ENABLED` → `SAILLET_RUNNER_BUILD_INPUTS_ENABLED` → `SAILLET_RUNNER_EXECUTION_FACTS_ENABLED`**

| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_RUNNER_CA_DIR` | `<DATA_DIR>/keys/runner-ca` | Runner 内部 CA 目录 |
| `SAILLET_RUNNER_ADDR` | 空（关闭） | Runner 专用 TLS 1.3 mTLS 监听地址（如 `127.0.0.1:9443`）；设置后必须同时提供 `SAILLET_RUNNER_TLS_CERT` 与 `SAILLET_RUNNER_TLS_KEY` |
| `SAILLET_RUNNER_TLS_CERT` | 空 | 控制面 Runner mTLS 服务端证书路径（必须未过期、包含 `serverAuth` EKU 及 DNS 或 IP SAN） |
| `SAILLET_RUNNER_TLS_KEY` | 空 | 对应服务端私钥路径（普通文件、`0600` 权限、路径无软链接） |
| `SAILLET_RUNNER_LEASES_ENABLED` | `0` | 设为 `1` 开启 Runner 构建租约申领与续租（依赖 `SAILLET_RUNNER_ADDR`） |
| `SAILLET_RUNNER_SOURCES_ENABLED` | `0` | 设为 `1` 开启不可变源码归档制备与分块下载（依赖 `LEASES=1`） |
| `SAILLET_RUNNER_CHECKOUT_ENABLED` | `0` | 设为 `1` 开启 Runner Checkout 阶段确认（依赖 `SOURCES=1`） |
| `SAILLET_RUNNER_BUILD_INPUTS_ENABLED` | `0` | 设为 `1` 开启构建输入绑定与准备（依赖 `CHECKOUT=1`） |
| `SAILLET_RUNNER_EXECUTION_FACTS_ENABLED` | `0` | 设为 `1` 开启实际构建执行事实与日志/制品/Trivy 上报（依赖 `BUILD_INPUTS=1`） |

#### Node Agent TLS 1.3 mTLS 与自动接入分发
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_AGENT_CA_DIR` | `<DATA_DIR>/keys/agent-ca` | Node Agent 内部 CA 目录 |
| `SAILLET_AGENT_ADDR` | 空（关闭） | Agent 专用 TLS 1.3 mTLS 监听地址（如 `0.0.0.0:8444`）；设置后必须同时提供 `SAILLET_AGENT_TLS_CERT` 与 `SAILLET_AGENT_TLS_KEY` |
| `SAILLET_AGENT_TLS_CERT` | 空 | 控制面 Agent mTLS 服务端证书路径（未过期、`serverAuth` EKU、带 DNS/IP SAN） |
| `SAILLET_AGENT_TLS_KEY` | 空 | 对应服务端私钥路径（`0600`、无软链接） |
| `SAILLET_AGENT_TLS_CA` | 自动回退 | 内嵌到控制台「一键接入脚本」中的服务端 CA PEM 路径；未设置时按顺序尝试读取证书同目录下的 `ca.pem` 或直接回退为 `SAILLET_AGENT_TLS_CERT` |
| `SAILLET_AGENT_PUBLIC_URL` | 自动推导 | 覆盖控制台生成接入脚本中的控制面 Agent HTTPS 端点；未设置时由 `SAILLET_PUBLIC_URL` 主机名与 `SAILLET_AGENT_ADDR` 端口自动组合（如 `https://saillet.example.com:8444`） |
| `SAILLET_AGENT_BIN_PATH` | 同目录 `saillet-agent` | 供 `GET /downloads/saillet-agent` 接口分发的 `saillet-agent` 二进制路径；未设置时查找运行中的 `saillet` 同目录下的 `saillet-agent` |

#### 离线交付、兼容性状态与备份默认值
| 环境变量 | 默认值 | 说明与约束 |
| --- | --- | --- |
| `SAILLET_OFFLINE_PUBLIC_KEY_FILE` | 空 | 用于校验导入离线交付包数字签名的 Ed25519 公钥 PEM 文件路径 |
| `SAILLET_RELEASE_STATUS_FILE` | `deploy/release-status.json` | 覆盖 `/api/v1/system/compatibility` 读取的发布门禁状态 JSON 文件路径 |
| `SAILLET_BACKUP_DIR` | 空 | `saillet backup` CLI 未传位置参数时的默认输出目录 |
| `SAILLET_RESTORE_DIR` | 空 | `saillet verify-backup` 未传第二参数 `[target-data-dir]` 时的默认目标目录 |

### 2.5 健康探针与 Nginx 反向代理推荐配置

**内置探针端点**：
- **`GET /healthz`（存活探针 / Liveness）**：轻量检查进程 HTTP 服务存活，返回 `200 OK`（`{"status":"ok"}`），用于 Docker/K8s `livenessProbe` 或负载均衡存活探测。
- **`GET /readyz`（就绪探针 / Readiness）**：主动探测数据库连接池连通性并运行 `migrations.Verify` 核对数据库迁移表完整性，异常时返回 `503 Service Unavailable`，用于反向代理摘除与滚动发布就绪门禁。

**推荐 Nginx 反向代理配置**：
```nginx
server {
    listen 443 ssl http2;
    server_name platform.example.com;

    ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    # 允许 Git Smart HTTP 大仓库推送（上限 256 MiB）与 OCI 镜像层分片/整包上传
    client_max_body_size 300m;

    location / {
        proxy_pass http://127.0.0.1:8688;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 关键配置：关闭请求与响应缓冲，确保实时容器日志与大推送行为正常
        proxy_buffering         off;
        proxy_request_buffering off;

        # 长连接超时调大至 600s，匹配控制面 10 分钟读写超时，防止 SSE 日志流或大镜像上传被过早切断
        proxy_read_timeout      600s;
        proxy_send_timeout      600s;
    }
}
```

> [!IMPORTANT]
> **为什么上述 5 项 Nginx 参数缺一不可？**
> 1. `proxy_buffering off;`：Saillet 的 `/environments/:id/logs/stream` 使用 **SSE（Server-Sent Events）** 实时推送 Pod 容器日志。若 Nginx 开启响应缓冲，小块日志会在 proxy 缓冲区内堆积数秒甚至数分钟才整批吐出，导致界面日志卡顿而非逐行实时流出。
> 2. `proxy_request_buffering off;` 与 `client_max_body_size 300m;`：Git Smart HTTP Push（控制面支持高达 256 MiB）和 OCI `/v2/` 大镜像层上传若使用 Nginx 默认 1 MiB 限制或磁盘整包缓冲，会直接触发 `413 Payload Too Large` 或流式超时。
> 3. `proxy_http_version 1.1;` 与 `proxy_read_timeout 600s;`：维持长生命周期 SSE 连接（控制面每 15s 发送心跳，HTTP server `ReadTimeout`/`WriteTimeout` 均为 10 分钟）与长耗时 BuildKit/OCI 传输不被 Nginx 默认 60s 超时中断。

---

## 3. 项目、用户、权限与个人凭证管理

### 3.1 项目管理（`/projects`）

Saillet 以 **项目（Project）** 作为研发交付（代码仓库、流水线、镜像仓库、配额账本、应用发布与团队策略）的核心隔离边界，不同项目之间资源严格隔离。

1. **新建项目**：
   - 进入左侧导航 **「工作空间 → 项目管理」**，点击右上角 **`新建项目`**。
   - 填写 **项目名称** 与 **项目标识（Slug）**：Slug 严格限制为 **2–48 位小写字母、数字及连字符**（格式一旦用于 Git 路径 `/git/<slug>/<repo>.git` 与 OCI 命名空间 `<slug>/<image>` 后应保持稳定）。
   - 创建成功后，系统自动为该项目初始化默认团队与关联逻辑配额账本。
2. **编辑与删除项目**：可在项目卡片/列表操作栏修改项目显示名或描述；删除前请确认下属仓库、应用环境与镜像资源已妥善清理。
3. **项目管理成员（项目内快捷授权）**：
   - 点击项目行的 **`项目成员`** 按钮打开弹窗。
   - 从下拉框选择平台已有用户后点击 **`添加成员（授予项目全部权限）`**，该用户立即获得当前项目的全部研发交付与部署操作权限；也可在成员列表右侧点击 **`移除`** 收回其项目归属。

### 3.2 权限管理（`/permissions`）

平台提供面向日常运维直观易用的 **「两层全权主体模型」**，同时保留面向高级管理员的 **「5 维细粒度资源策略引擎」**：

1. **`用户与权限分配` 标签页（仅 `system_admin` 可见）**：
   - **`新建用户`**：填写用户名、显示名、系统角色（`system_admin` 系统管理员 或普通用户 `user`）以及符合 **12–128 位** 要求的初始密码；新建用户默认标记 `must_change_password=true`，首次登录时强制改密。
   - **`编辑 / 分配权限`**：在抽屉中修改显示名、切换系统全局角色、可选重置密码（重置后立即吊销该用户所有现存刷新令牌与会话），并在底部的 **「项目权限分配矩阵」** 中逐个项目勾选 **`加入项目（全部权限）`** 或 **`无权限`**。
   - **`停用 / 启用`**：点击 **`停用`** 会瞬间吊销该用户的全部既有会话与令牌并禁止继续登录或拉取/推送操作。
2. **`内置角色能力参考` 标签页**：
   - **`系统管理员 (system_admin)`**：拥有全平台控制权（用户管理、系统设置、Runner/集群全局操作、跨项目治理及审计查看）。
   - **`项目创建者/成员 (project_owner)`**：在已加入的指定项目内拥有完整的仓库、流水线、镜像、应用配置与环境发布权限，项目之间彼此完全隔离。
3. **`细粒度资源策略 (5 维)` 与 `项目团队` 标签页**：
   - 策略引擎底层支持 5 维条件模型：**`主体 × 动作 × 资源类型/范围 [cluster, namespace, api_group, subresource, labels] × 允许/显式拒绝优先 × 标签匹配表达式`**。
   - 若出现同级策略冲突，遵循 **显式拒绝（Explicit Deny）优先于允许（Allow）**。
   - 管理员可在 **`策略试算`** 区域输入主体、动作与目标范围参数，通过 `POST /api/v1/policies/evaluate` 实时校验最终授权结果（`allow` / `deny`）及命中规则原因；在 **`项目团队`** 中可将项目成员编组用于多维策略绑定。

![权限管理：用户与项目权限分配矩阵](./images/manual/zh-CN/03-permissions.png)

*图 3：权限管理「用户与权限分配」标签页，展示系统管理员与普通成员的项目全权分配矩阵、待改密状态标识及「编辑 / 分配权限」和「停用」操作入口。*

### 3.3 个人访问令牌（PAT）与 SSH 公钥

点击页面右上角用户头像 → **`个人访问令牌与 SSH 公钥`** 打开凭证管理抽屉：

1. **个人访问令牌（PAT）**：
   - 用于 Git Smart HTTP 克隆/推送，以及以本地 `docker login` / `buildctl` / API 客户端认证访问受权限保护的 OCI 仓库。
   - 点击新建时需选择：**绑定所属项目**、**有效期（1–365 天）** 与 **权限范围**（`git:read` 只读 / `git:write` 读写推送）。
   - 生成的令牌带有固定 **`slt_`** 前缀（总长 47 字符）；**明文令牌仅在创建成功的瞬间展示一次，系统仅存储哈希摘要，请立即复制保存**。
   - 令牌泄露或不再使用时可随时在列表点击 **`撤销`** 立即失效。
2. **SSH 公钥**：
   - 粘贴单行标准 OpenSSH 公钥（严格支持 **Ed25519**、**ECDSA P-256 / P-384 / P-521** 或 **RSA ≥ 2048 位**；弱长度 RSA 或不支持格式将被拒绝）。
   - 保存后自动计算并展示 **SHA256 指纹**、密钥类型与 **最近使用时间**；支持随时点击 **`吊销`** 解除关联。

---

## 4. 代码仓库、代码浏览、合并请求与外部集成

### 4.1 内置 Git 仓库与传输协议（`/repositories`）

1. **创建内置仓库**：进入 **「研发交付 → 代码仓库」**，点击 **`新建内置仓库`**，填入仓库名称与默认分支（如 `main`）。平台返回 HTTP `202` 并启动异步裸仓库初始化，页面显示实时初始化进度条（后端调度器每 2 秒巡检、30 秒超时保护）。
2. **Git Smart HTTP 克隆与推送**：
   - 克隆地址：`http(s)://<域名>/git/<project_slug>/<repo_name>.git`（同样兼容 `/<project_slug>/<repo_name>.git`）。
   - 认证凭据：用户名填写您的控制面账号用户名，密码填写具备该项目对应权限（`git:read` / `git:write`）的 **`slt_...` 个人访问令牌（PAT）**。
   - 传输保护：单次 Push 请求上限 **256 MiB**（压缩/解压态双重限额保护）、响应上限 512 MiB、单次请求最长 5 分钟、最大并发推流保护为 8。
3. **原生 Git SSH 克隆与推送**：
   - 当控制面已设置 `SAILLET_GIT_SSH_ADDR`（如 `:2222`）并初始化主机密钥后，可使用 `ssh://git@<控制面主机>:2222/<project_slug>/<repo_name>.git` 进行认证推送（需提前在个人凭证抽屉绑定 SSH 公钥）。

### 4.2 仓库详情 4 标签页与 `DiffViewer`

在仓库列表点击 **`查看`** 打开仓库详情抽屉，包含 4 个功能完备的标签页：

1. **`代码` 标签页**：
   - 支持顶部切换 **分支 / Tag**，支持多级目录面包屑与树形文件列表跳转。
   - 在线查看文件带行号高亮阅读：大于 **256 KiB（`GitBlobPreviewLimit`）** 的超大文本自动截取 UTF-8 字符安全前缀展示并提示截断；二进制文件自动识别并引导下载。
   - 提供 **`复制内容`** 与 **`下载原文件`**（经 `/raw` 端点直接下载原始字节流，单文件下载上限 **32 MiB**）。
2. **`提交` 标签页**：
   - 按拓扑/时间倒序分页浏览提交快照（每页 30 条，底部提供 **`加载更早提交`**）。
   - 点击任意提交可跳转浏览该提交对应的完整历史文件树，或点击 **`查看差异`** 审阅该次提交相对于父提交的文件变更。
3. **`版本比较` 标签页**：
   - 分组下拉框分别选择 **「基础版本」** 与 **「目标版本」**（分组汇集分支、Tag 与最近提交 SHA），点击中间 **`⇄`** 按钮可一键互换比较方向。
4. **`合并请求 / 规则` 标签页**：
   - **合并请求（MR）完整生命周期**：
     - **`新建合并请求`**：选择源分支与目标分支，填写标题与说明。
     - **`发起检查`**：后台调用无副作用的 **`git merge-tree --write-tree`** 检测目标分支与源分支是否存在冲突，绝不污染裸仓库工作区。
     - **代码评审**：支持评审者提交 **`批准合并`**、**`要求修改`** 或 **`仅评论`** 三类评审结论。
     - **状态检查**：支持绑定与查看 **`构建与状态检查`**（如流水线或外部 CI 上报 `ci/build` 状态）。
     - **`原子合并`**：携带 ETag **`If-Match`** 乐观并发版本锁，最终通过 **`git update-ref --stdin`** 原子更新目标分支引用，彻底防止并发推送覆盖或幻读。
   - **分支保护规则**：可针对特定分支模式（如 `main`、`release/*`）设置规则：要求至少 `N` 名**异人（非作者本人）**审批、强制要求状态检查通过；默认启用禁止向受保护分支直接推送、禁止非 fast-forward 强推（force push）与禁止删除分支。
5. **`DiffViewer` 统一差异查看器**：
   - 顶部汇总展示 **`共 N 个变更文件 · +X / -Y`** 增删行数统计。
   - 支持 **`折叠全部 / 展开全部`** 文件差异块、一键切换 **`双栏对比 (Split)` ↔ `单栏合并 (Unified)`** 视图，并自动标注 **新增 / 删除 / 修改 / 重命名 / 二进制** 文件状态。

![内置代码仓库：版本比较与 DiffViewer 双栏对比](./images/manual/zh-CN/04-repo-diff.png)

*图 4：仓库详情抽屉「版本比较」标签页，顶部展示私有仓库 HTTPS / SSH 克隆地址横幅，下方为支持「双栏对比 / 单栏合并」切换与变更行数统计的 DiffViewer 对比视图。*

### 4.3 外部代码源接入（`/settings → 代码源接入`）

若需直接拉取外部 Git 托管平台源码进行浏览、Commit 解析或触发流水线：

1. 前往 **「平台管理 → 系统设置 → 代码源接入」**（或在代码仓库页点击 **`接入代码源`** 快捷前往）。
2. **三层隔离配置**：
   - **服务地址（由 `system_admin` 配置）**：仅允许注册经过白名单核准的 HTTPS 域名，并结合内网 CIDR 防 SSRF 过滤机制校验，从根源阻断向内网探测服务发起代理请求。
   - **加密凭证**：填写外部平台的访问 Token / Deploy Key，通过 AES-256-GCM 写入后**界面永远不回显明文**，仅支持 **`轮换`** 与 **`吊销`**。
   - **项目连接**：将指定加密凭证绑定至当前项目，支持 **GitHub**、**GitLab** 与 **通用 HTTPS Git**。
3. 支持直接点击测试连通性、在线列出外部仓库分支与 Tag，并自动解析最新 Commit SHA 供流水线消费。

> [!NOTE]
> **当前适配器边界**：`GitHub`、`GitLab` 与 `通用 HTTPS Git` 已完全可用；**Gitee（码云）与阿里云效（Codeup）适配器尚未完成联调**，请勿在生产依赖这两种特定平台的专有字段集成。

### 4.4 Webhook 事件管理（`/settings → Webhooks 事件`）

1. **新建订阅**：在 **「系统设置 → Webhooks 事件」** 选择事件来源类型（`GitHub` / `GitLab` / `通用 HMAC` / `平台内置仓库`），可选配置分支过滤表达式与自定义 HMAC 密钥。
2. **一次性凭据展示**：创建完成时对话框**仅显示一次「回调接收地址」与「HMAC 签名密钥」**，请立即复制到外部代码托管平台配置中。
3. **事件收件箱与重试**：平台按原始请求体校验 HMAC 签名并写入「事件收件箱」；遇到临时故障或网络波动导致分发失败的记录，可在列表中查看响应详情并直接点击 **`重放事件`** 重新投递。

---

## 5. 流水线与 12 套标准构建模板

### 5.1 流水线工作区与免审批直发模式（`/pipelines`）

进入 **「研发交付 → 流水线」**，界面包含 3 个主标签页：
- **`流水线列表`**：管理流水线配置、编辑 DAG 步骤、保存版本及触发立即运行。
- **`所有运行记录`**：全局查看当前项目所有流水线的触发历史、状态、耗时与制品摘要。
- **`标准构建模板`**：集中阅览控制面内置的 **12 套 `@sha256` 固化多语言构建模板** 参数规范与生成的 Dockerfile。

> [!IMPORTANT]
> **控制台免审批直发说明**：实际控制台 `/pipelines` 与 `/applications` 采用**免人工审批卡点的持续直发模式**（`pipeline_approvals: false` / `require_approval: false`），默认省略人工审批阶段（后端对历史兼容的 `approval` 步骤自动放行），直接执行下述 3 步直发工作流。

### 5.2 可视化 3 步编排与 3 种构建来源

新建或编辑流水线时，通过清晰的 3 步向导完成定义：

- **步骤 1：流程编排**
  - **固定核心阶段**：`拉取代码 (checkout)` → `镜像构建 (build)`。
  - **可选开关阶段**：
    - **`推送仓库`（默认开启）**：构建完成后推入项目对应的 OCI 镜像中心仓库。
    - **`安全扫描 (可选)`（默认关闭）**：推送前/后执行容器漏洞扫描（如 Trivy 或关联扫描流水线）。
    - **`自动部署`（默认关闭）**：开启后自动串接 `应用发布 (deploy)` 与 `健康验证 (verify)`，将新构建镜像不可变 `sha256` Digest 直接更新至指定应用环境。
- **步骤 2：选择 3 种构建来源之一**
  1. **`多语言环境一键配置`**：选择内置 12 套标准模板之一并填写镜像源/编译参数，无需手写 Dockerfile；支持点击 **`预览生成的 Dockerfile`** 实时审阅，也可点击 **`一键转入在线编辑并自由定制`** 转换为内联可改写 Dockerfile。
  2. **`从 Git 项目选择 Dockerfile`**：自动加载目标仓库目录树，直观勾选特定上下文路径（`context`）与相对 `dockerfile` 路径并实时预览文件内容（内联上限 32 KiB）。
  3. **`平台直接编写 Dockerfile`**：在网页内联编辑器直接编写/粘贴 Dockerfile（上限 32 KiB），支持点击一键填充任意标准模板的默认 Dockerfile 作为起点。
- **步骤 3：推送目标、版本固化与触发**
  - 配置目标 OCI 仓库、Tag 命名规则与可选自动部署目标环境及服务端口。
  - 点击 **`保存并发布新版本 (vN)`** 生成不可变版本号 `vN`，或点击 **`保存新版本并立即运行`** 即刻创建 Run。

![流水线可视化编排与 12 套多语言构建模板](./images/manual/zh-CN/05-pipelines-builder.png)

*图 5：流水线 3 步可视化编排界面，展示步骤 1 流程编排（含「安全扫描 (可选)」与「自动部署」开关）及步骤 2 的 12 套标准语言构建模板卡片与 JDK/阿里云 Maven 国内加速源设置。*

### 5.3 全部 12 套 `@sha256` 固化构建模板参考表

控制面 `internal/application/build_templates.go` 内置 12 套构建模板，所有基础构建镜像与运行时镜像均锁定 `@sha256` 不可变摘要（并严格拒绝一切参数中的 Shell 元字符注入）：

| 模板 ID | 界面显示名 | 构建阶段基础镜像（`@sha256` 固化） | 运行阶段基础镜像（`@sha256` 固化） | 关键构建参数 | 默认端口 / 健康探针 |
| --- | --- | --- | --- | --- | --- |
| **`java-jar`** | Java Executable JAR | `maven:3.9.9-eclipse-temurin-21-alpine@sha256:6b2f6c1a2e4d8f9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b` | `eclipse-temurin:21-jre-alpine@sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b` | `jdk_version` (`21`/`17`/`11`/`8`), `maven_mirror` (`aliyun`/`huawei`/`tencent`/`official` 或自定义 URL，自动注入 `/root/.m2/settings.xml`), `build_command`, `artifact_path` (`target/*.jar`), `jvm_opts`, `app_args` | `8080` / `/actuator/health` |
| **`java-gradle`** | Java Gradle / Spring Boot | `gradle:8.10-jdk21-alpine@sha256:8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c` | `eclipse-temurin:21-jre-alpine@sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b` | `jdk_version`, `gradle_task` (`bootJar`), `build_command`, `artifact_path` (`build/libs/*.jar`), `jvm_opts` | `8080` / `/actuator/health` |
| **`java-war`** | Java WAR (Tomcat Servlet) | `maven:3.9.9-eclipse-temurin-21-alpine@sha256:6b2f6c1a2e4d8f9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b` | `tomcat:10.1-jre21-temurin-jammy@sha256:2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c` | `jdk_version`, `maven_mirror`（界面可选；当前底层仅 `java-jar` 自动写入 `settings.xml`，`java-war` 如需换源建议在 `build_command` 传入 `-s`）, `build_command`, `artifact_path` (`target/*.war`) | `8080` / `/healthz` |
| **`node-static`** | Node Static Frontend | `node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d` | `nginxinc/nginx-unprivileged:1.27-alpine@sha256:4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e` | `package_manager` (`npm`/`pnpm`/`yarn`), `dist_dir` (`dist`), `npm_registry`, `build_command` | `8080` / `/` |
| **`node-server`** | Node.js Backend / SSR | `node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d` | `node:22-alpine@sha256:3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d` | `package_manager` (`npm`/`pnpm`/`yarn`), `start_command` (`node server.js`), `npm_registry`（注入 `ENV NPM_CONFIG_REGISTRY`）, `build_command` | `3000` / `/healthz` |
| **`go`** | Go Service | `golang:1.23-alpine@sha256:5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f` | `alpine:3.21@sha256:6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a` | `main_package` (`.`), `binary_name` (`app`), `goarch` (`amd64`/`arm64`), `go_proxy`（前端默认 `https://goproxy.cn,direct`）, `cgo_enabled` (`0`), `build_command` | `8080` / `/healthz` |
| **`python`** | Python WSGI/ASGI Service | `python:3.12-slim@sha256:7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b` | `python:3.12-slim@sha256:7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b` | `package_manager` (`pip`/`uv`), `server_kind` (`uvicorn`/`gunicorn`), `entrypoint_module` (`app.main:app`), `pip_index_url`, `build_command` | `8000` / `/healthz` |
| **`dotnet`** | .NET / C# ASP.NET Core | `mcr.microsoft.com/dotnet/sdk:8.0-alpine@sha256:9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d` | `mcr.microsoft.com/dotnet/aspnet:8.0-alpine@sha256:0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e` | `project_file` (`.`), `binary_name` (`App.dll`), `build_command` | `8080` / `/healthz` |
| **`rust`** | Rust Cargo Service | `rust:1.83-alpine@sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90` | `alpine:3.21@sha256:6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a` | `binary_name` (`app`), `build_command` | `8080` / `/healthz` |
| **`php`** | PHP Web / Laravel | `composer:2.8@sha256:b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1` | `php:8.3-apache-bookworm@sha256:c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2` | `web_root` (`public`), `build_command` | `8080` / `/healthz` |
| **`cpp`** | C / C++ CMake Service | `gcc:14.2-bookworm@sha256:d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3` | `debian:bookworm-slim@sha256:e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4` | `binary_name` (`app`), `build_command` | `8080` / `/healthz`（注：`cpp` 默认生成 Dockerfile 不含 `HEALTHCHECK` 指令） |
| **`ruby`** | Ruby / Rails Service | `ruby:3.3-alpine@sha256:f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5` | `ruby:3.3-alpine@sha256:f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5` | `start_command`（默认 `bundle exec rails server -b 0.0.0.0 -p <port>`）, `build_command` | `3000` / `/healthz` |

### 5.4 版本复用与运行监控抽屉

1. **`不可变版本历史`**：每次发布均按内容哈希生成 **`Input Hash`** 与递增值 `vN`。点击任意历史版本旁的 **`加载到编辑器`**，即可一键回填当时完整的参数与 Dockerfile 并派生新版本。
2. **820px 运行详情抽屉**：
   - 点击任意运行记录打开右侧 `820px` 抽屉，查看各阶段步骤状态（每步支持配置 **60–1800 秒** 执行超时，超出自动终止）。
   - 日志视图自动对内置凭据关键字脱敏，支持开启 **`3秒自动刷新`** 与 **关键字过滤**（底层日志按 32 KiB 分段上报汇总）。
   - 可下载/查看 **构建制品摘要**（归档 `tar` 上限 32 MiB），或对运行中的流水线点击 **`取消运行`**，对失败记录点击 **`重试`**。

---

## 6. 镜像中心、漏洞扫描与 PDF 报告

### 6.1 项目逻辑配额与仓库管理（`/registry`）

1. **配额账本**：顶部 KPI 卡片实时显示当前项目制品库概览与 **「项目逻辑配额账本」** 进度条（含**预留占用**、**实际已用**与**总配额**）。占用达到 **≥ 75%** 时呈现警告态，达到 **≥ 90%** 时呈现危险态并拦截新增超额占用。
2. **仓库生命周期**：在 **`镜像仓库`** 标签页点击新建仓库，支持选择 **`私有 (Private)`**、**`内部可见 (Internal)`** 或 **`公开 (Public)`**；支持随时编辑可见性或删除空仓库（删除受 Pin 保护标签的仓库前需先解除保护）。

![镜像中心：项目逻辑配额账本与仓库列表](./images/manual/zh-CN/06-registry.png)

*图 6：镜像中心工作区，展示「项目逻辑配额账本」进度条、4 项制品库概览卡片及私有镜像仓库列表。*

### 6.2 标签操作与 BuildKit 推送规范

选中仓库展开标签列表后，每个标签支持以下 5 项操作：
- **`详情 (Inspect)`**：解析镜像 Config JSON 与 Manifest，显示目标架构、层数、`WorkDir`、暴露端口、`Cmd` / `Entrypoint`，以及**经过自动脱敏处理的环境变量**。
- **`下载 Tar`**：经由控制面流式导出标准的 OCI / Docker `.tar` 离线压缩包。
- **`扫描`**：立即触发针对当前 `sha256` 镜像层的漏洞扫描。
- **`保护 (Pin)`**：手动加锁标记，防止被清理策略或手工误删。
- **`删除`**：删除当前标签与未引用清单（若受 Pin 保护则直接阻止删除）。

> [!WARNING]
> **BuildKit (`buildctl`) 推送至 Saillet / Zot 必须指定 `oci-mediatypes=true`**：
> Saillet OCI `/v2/` 治理网关严格校验 Manifest `Content-Type` 与结构。使用 `buildctl build --output` 推送镜像时**务必附加 `,oci-mediatypes=true`**，否则 Zot 或控制面网关会拒绝不兼容的 Manifest 类型并返回 **`HTTP 415 Unsupported Media Type`**：
> ```sh
> buildctl build \
>   --frontend dockerfile.v0 \
>   --local context=. \
>   --local dockerfile=. \
>   --output "type=image,name=<控制面域名>/<project_slug>/<repo>:<tag>,push=true,oci-mediatypes=true"
> ```

### 6.3 CVE 安全扫描与双语 PDF 报告导出

进入 **`安全扫描与 PDF 报告`** 标签页：
1. **独立手动扫描**：无需重启构建流水线，随时选择任意项目内已入库镜像手动发起漏洞扫描（内部扫描器标识 `saillet-cve-scanner/1.0`）。
2. **两种扫描模式选择**：
   - **`智能联动 OSV.dev + CVE.org + 内置规则库`**：联网交叉查询实时开源漏洞库并结合内置基线，适合联网或可控出口环境。
   - **`仅离线内置 CVE 规则库`**：完全断网纯本地执行，适合涉密隔离机房或离线环境。
3. **漏洞明细与双语 PDF 导出**：
   - 点击扫描记录打开漏洞明细抽屉，按 `严重 / 高危 / 中危 / 低危` 查看影响包名、已安装版本、修复版本、可直达 `cve.org` 的外部参考链接与中英文修复建议。
   - 点击导出 PDF，系统生成**根据当前右上角 `EN` / `中` 界面语言动态适配的中/英文版 A4 排版漏洞扫描 PDF 报告**。

### 6.4 镜像保护（Pin）、保留策略与 Robot 账号边界

1. **`镜像保护 (Pin)` 标签页**：区分展示 **`手动锁定 (Manual Pin)`** 与系统为正在线上服役的环境变量代次自动创建的 **`_platform_release_*`（`发布自动锁定 (Release Auto-Pin)`）**；人工创建的锁可在此处点击 **`解除保护`**，线上在用锁定需先在「应用发布」回滚或切换新代次才会释放。
2. **`保留策略` 标签页**：配置项目全局默认或单仓库级保留规则（例如：保留最近 `N` 个标签、最晚保留 `D` 天）；点击 **`清理预览`** 可无副作用查看将被回收的候选标签及预期释放空间，点击 **`立即执行`** 正式清理（**所有带 Pin 标记及 `_platform_release_*` 镜像均会被自动跳过**）。
3. **Robot 只读拉取账号边界（API-only）**：
   - 控制面后端已完整实现项目级只读拉取 Robot 账号接口：`GET/POST /api/v1/projects/:id/robots`、`POST /api/v1/robots/:id/rotate`、`POST /api/v1/robots/:id/revoke`。
   - 账号名格式为 **`robot$<project_slug>+<name>`**，密钥前缀 **`srr_`**，权限严格收敛为 **`pull` 只读**，默认有效期 30 天（允许 1–365 天），轮换支持 **24 小时新旧密钥平滑重叠期**。
   - **重要边界说明**：当前 Web 控制台 `/registry` 界面暂未提供独立的 Robot 账号管理标签页，需要通过调用上述 REST API 签发与轮换。

---

## 7. 应用发布、K8s 运行态运维与实时容器日志

### 7.1 配置版本与加密机密（`/applications`）

为保证部署代次完全可追溯，Saillet 将环境变量配置与敏感密钥独立版本化：
- **`配置版本`**：存储不可变 JSON 明文键值对（例如应用级别、JVM 参数、外部非敏端点），发布时作为环境变量注入 Pod/容器，支持新建与删除未引用版本。
- **`加密机密`**：使用控制面主密钥（AES-256-GCM 结合 AAD 上下文绑定加密）加密落盘。**写入提交后界面与 API 永久不回显明文**，仅在调度下发时动态解密挂载至对应容器。

### 7.2 应用、环境与发起部署

1. **`新建应用`**：在弹出抽屉中一步填写应用名称、绑定默认镜像仓库与默认 Tag，并创建首个交付环境：
   - **Kubernetes 目标**：选择集群后，平台实时拉取并填充集群内可用的**命名空间（Namespace）下拉列表**。
   - **Docker 目标**：填入已纳入管控的 Docker 节点 ID。
   - 采用 **`require_approval: false` 免审批直发模型**，支持随后按需追加多套环境（如 `dev` / `staging` / `prod`），并可在环境编辑页切换发布策略（**`滚动更新`** 或 **`重建发布`**）。
2. **`发起发布`**：
   - **不可变 Digest 锁定**：界面自动解析所选仓库 Tag 的 **`sha256:...` Digest** 并锁定发布，防止 Tag 漂移导致生产环境节点拉到不同版本镜像。
   - **运行时资源与暴露**：设置期望副本数、内存限额（如 `256Mi`）、容器端口，以及可选 **`NodePort`（`30000–32767`）**——填写 `NodePort` 时控制面自动创建或更新受管 Kubernetes Service（`type: NodePort`）暴露服务。
   - **配置绑定**：可选勾选对应的「配置版本」与「加密机密」后点击确认下发。

### 7.3 Kubernetes 运行态运维操作

当服务部署于已导入的 Kubernetes 集群且控制面启用 `SAILLET_REAL_PUBLISHER=1` 时，进入环境 **运行态** 面板可直接执行：
- **Deployment 概览条**：实时展示就绪副本数（如 `2/2 Ready`）及当前运行镜像 Digest。
- **`扩缩容`**：在线调整期望副本数（支持 **0–20 副本**，设为 `0` 即一键缩容停服但保留配置与 Service）。
- **`滚动重启`**：触发无停机滚动重建当前 Pod。
- **`刷新运行态`**：即时调用 K8s API 同步最新 Deployment、Pod 列表（含 Ready 状态与阶段 Badge）及**最近 Kubernetes 事件（最多 6 条）**，快速定位 `ImagePullBackOff`、`CrashLoopBackOff` 或调度失败原因。

### 7.4 SSE 实时容器日志与滚动控制

点击进入运行态日志视图后，控制台自动向控制面 `GET /api/v1/environments/:id/logs/stream` 建立长连接 SSE 流（支持控制面 15 秒保活心跳，事件类型包括 `meta`、`log`、`end`、`error`）：

1. **4 种连接与滚动状态胶囊**：
   - **`实时滚动中`**（绿色脉动圆点）：正常接收实时日志并自动跟随滚动到底部。
   - **`已暂停滚动`**（琥珀色圆点）：自动滚动已冻结，保留当前视口阅读位置，**后台依然持续接收日志并计入内存缓冲（单窗口上限 20000 行）**。
   - **`连接中...`**：正在握手或拉取初始 tail 行数。
   - **`已断开`**：Pod 退出、网络中断或手工断开连接。
2. **自然交互的暂停与恢复滚动操作**：
   - **触发暂停**：主动点击工具栏 **`暂停滚动`** 按钮，或者直接用鼠标滚轮向上翻看历史日志（当滚动位置**距离底部 > 32px** 时系统自动暂停，防止新日志强行把页面扯回底部）。
   - **实时累计未读行数**：暂停期间，工具栏提示变为 **`继续滚动 (+N)`**，且右下角出现悬浮按钮 **`↓ 继续滚动 · N 条新日志`**。
   - **恢复跟随**：点击 **`继续滚动 (+N)`**、右下角悬浮按钮 **`↓ 继续滚动 · N 条新日志`**，或手动滚轮拖回至窗口底部（**距离底部 ≤ 16px**）即可瞬间恢复到底部实时跟踪。
3. **辅助排查工具栏**：支持多 **Pod / 多容器** 切换下拉框、**50–1000 行** 初始 Tail 选择、前端关键字瞬时过滤、**`重连`**、**`清屏`**、**`复制`** 与 **`下载`**（导出 `.log` 纯文本文件）。

![应用发布运行态与 SSE 实时滚动容器日志](./images/manual/zh-CN/07-releases-live-logs.png)

*图 7：应用发布运行态与 SSE 实时容器日志面板，展示 Deployment 就绪状态、扩缩容/滚动重启按钮、Pod 列表、最近 Kubernetes 事件，以及带「实时滚动中」状态胶囊与「暂停滚动」按钮的实时日志流。*

### 7.5 代次回滚与 `unknown_frozen` 冻结恢复

1. **`发布代次与回滚` 标签页**：保留每一次发布的完整快照（镜像 Digest、副本数、端口、绑定配置版本与加密机密引用）。当新版上线出现业务缺陷时，在任意历史健康代次点击 **`回滚到此代次`** 即可一键重新下发回退。
2. **`unknown_frozen`（状态不明冻结）安全保护与解除**：
   - 若执行发布下发或状态核对时 K8s API 发生网络超时或返回不明错误，为防止盲目并发发布造成生产状态撕裂，平台会主动将该环境置为 **`unknown_frozen`** 并锁定所有新发布按钮。
   - 运维人员应先在运行态或集群终端核实真实 Pod/Deployment 状态，确认无误后在黄色警告提示栏中选择：
     - **`确认线上健康并解冻`**：确认线上确实健康运行后解除冻结恢复正常运维。
     - **`标记异常并解冻`**：确认线上处于异常状态，解冻以便立即发起修复部署或回滚操作。

---

## 8. 基础设施：Kubernetes 集群、Docker 主机、监控告警与 Runner/Agent 运维

### 三端组件分工与选型说明（`saillet` / `saillet-runner` / `saillet-agent`）

| 组件 | 镜像 / 二进制 | 核心作用与部署位置 |
| :--- | :--- | :--- |
| **`saillet`** | `jamesshuai/saillet:v0.1.1`（或 `./bin/saillet`） | **必装控制面**：提供 Web 控制台、API、原生 Git、流水线、OCI `/v2/` 网关、机密库与 K8s 发布（默认端口 `8688`，可选 Git SSH `2222`）。个人体验或小团队只跑这一个服务即可。 |
| **`saillet-runner`** | `jamesshuai/saillet-runner:v0.1.1`（或 `./bin/saillet-runner`） | **可选独立构建端**：部署在专门的高配构建机上，配合 BuildKit（`buildkitd`）与可选 Trivy 扫描，通过 TLS 1.3 mTLS（`SAILLET_RUNNER_ADDR`）从控制面领取源码并执行容器镜像构建。 |
| **`saillet-agent`** | `jamesshuai/saillet-agent:v0.1.1`（或 `./bin/saillet-agent`） | **可选节点代理**：部署在需要纳管的 Docker 宿主机或 K3s/Kubernetes 节点上，通过 TLS 1.3 mTLS（`SAILLET_AGENT_ADDR`）上报 Linux 真实 `/proc` CPU/内存/磁盘监控与既有集群引导凭据（`bootstrap-report`），并执行带 `saillet.managed=true` 隔离的 Docker/节点动作。 |

### 8.1 Kubernetes 集群管理（`/kubernetes`）

Saillet 原生提供 **Rancher 风格一键集群与节点编排** 以及加密 `kubeconfig` 导入，全面覆盖 **K3s 轻量集群** 与 **标准 Kubernetes（`kubeadm` / 云托管 K8s）**。

#### A. Rancher 风格一键建群与节点扩缩（`POST /api/v1/clusters/{id}/bootstrap-command`）

在 **「基础设施 → Kubernetes → 新建托管集群」** 创建或选中一个集群，指定 **`Bootstrap Method`（`bootstrap_method`）** 并选择下载源（**`cn` 国内镜像源** 或 **`official` 官方源**），即可一键生成在目标节点复制执行的 Shell 命令（`POST /api/v1/clusters/{id}/bootstrap-command`）：

1. **方案 A — `k3s_native`（原生 K3s 二进制）**：
   - **Master 初始化**：生成单条命令完成 K3s Control Plane 安装（支持 `cn` / `official` 镜像源切换）、注册 `saillet-agent` mTLS 通道，并将 `kubeconfig` 与节点加入凭据自动上报回控制面。
   - **Worker 节点加入**：当控制面已记录加入凭据（`has_join_config: true`）后，选择 **`Worker`** 即可生成一键加入命令，自动对接 `<MASTER_IP>:6443` 并同步注册 `saillet-agent`。
2. **方案 B — `k3s_docker`（容器化 K3s，`rancher/k3s`）**：
   - **Master 与 Worker 部署**：基于 `rancher/k3s` 容器镜像运行 K3s Server 与 Agent（支持 `cn` / `official` 镜像源），**目标宿主机仅需安装 Docker**，无需改动宿主机 systemd 服务即可快速拉起单节点或多节点集群。
3. **方案 C — `kubeadm`（标准 Kubernetes + Flannel CNI）**：
   - **Master 初始化与 Worker 加入**：生成单条命令完成 `kubeadm init --pod-network-cidr=10.244.0.0/16` + Flannel 网络插件安装，以及后续 Worker 节点的 `kubeadm join` 与 `saillet-agent` 接入（支持 `cn` / `official` 镜像源）。

#### B. 已有集群接入支持（免重装关联 Master 与手动配置加入凭据）

若集群已在生产运行、不希望重装或重建 Master 节点：

1. **关联已有 Master（`Attach Existing Master` -> mTLS `saillet-agent bootstrap-report`）**：
   - 选中集群并生成 **`Attach Existing Master`** 命令（`POST /api/v1/clusters/{id}/bootstrap-command`，`existing_cluster: true`）。
   - 在已有 K3s 或 `kubeadm` Master 节点执行该命令，会自动安装/注册 `saillet-agent`（如未部署）并调用 **`saillet-agent bootstrap-report`** 通过 TLS 1.3 mTLS 将现有集群的 API 端点、内联 `kubeconfig` 与 Worker 加入凭据加密上报至控制面（`has_join_config: true`），全程不重装集群、不中断业务容器。
2. **配置节点加入凭据（`Configure Join Credentials` -> `POST /api/v1/clusters/{id}/join-config`）**：
   - 对于通过 **`加密导入集群`**（仅提交 `kubeconfig`）接入的已有集群，可点击 **`Configure Join Credentials`**（`POST /api/v1/clusters/{id}/join-config`）手动填写并加密保存加入凭据（`method`、`master_url`、`join_token`、`ca_cert_hash` 或完整 `join_command`）。
   - 保存后（`has_join_config: true`），该导入集群同样支持通过 **`bootstrap-command`**（Worker 脚本通过 mTLS `saillet-agent fetch-join-config` 获取加入凭据）一键生成新 Worker 节点的加入脚本。

#### C. 手工建群参考命令（K3s 与 `kubeadm`）

如需手工执行建群步骤而非使用一键命令生成器，可参考以下标准流程：

1. **K3s 手工建群与导入**：
   - **初始化控制节点（Master）**（放行工作节点与控制面到本机 `6443/tcp`）：
     ```sh
     curl -sfL https://get.k3s.io | sh -
     sudo systemctl status k3s --no-pager
     sudo cat /var/lib/rancher/k3s/server/node-token
     ```
   - **加入工作节点**：
     ```sh
     curl -sfL https://get.k3s.io | K3S_URL=https://<MASTER_IP>:6443 K3S_TOKEN=<NODE_TOKEN> sh -
     sudo k3s kubectl get nodes -o wide
     ```
   - **导出并加密导入 `kubeconfig`**：
     ```sh
     sudo sed "s/127.0.0.1/<MASTER_IP>/g" /etc/rancher/k3s/k3s.yaml > saillet-k3s.kubeconfig
     ```
     在 **「基础设施 → Kubernetes → 加密导入集群」** 粘贴提交并点击 **`探测实时状态`**，也可随后通过 **`Configure Join Credentials`** 补录 `node-token` 以便后续一键扩充 Worker。
2. **标准 Kubernetes（`kubeadm`）手工建群与导入**：
   - **节点前置准备**：配置 `containerd`（`SystemdCgroup = true`）、关闭 Swap（`sudo swapoff -a`）、开启 `br_netfilter` 与 IPv4 转发，安装 `kubelet`/`kubeadm`/`kubectl` 并放行 `6443/tcp`。
   - **初始化控制平面与安装 Flannel**：
     ```sh
     sudo kubeadm init --pod-network-cidr=10.244.0.0/16 --apiserver-advertise-address=<MASTER_IP>
     mkdir -p $HOME/.kube
     sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
     sudo chown $(id -u):$(id -g) $HOME/.kube/config
     kubectl apply -f https://github.com/flannel-io/flannel/releases/latest/download/kube-flannel.yml
     ```
   - **加入工作节点并导出 `kubeconfig`**：
     ```sh
     kubeadm token create --print-join-command
     # 在每台 Worker 节点执行输出的 kubeadm join ... 命令
     kubectl get nodes -o wide
     kubectl config view --raw --flatten > saillet-k8s.kubeconfig
     ```
     确认含内联 Base64 证书字段（`*-data`）后在控制台导入并点击 **`探测实时状态`**。

#### D. 集群导入安全校验与托管状态机说明

1. **`加密导入集群`（接入现有 K3s / Kubernetes）**：
   - 粘贴或上传标准 YAML/JSON 格式 `kubeconfig`（体积上限 **128 KiB**），平台通过主密钥 AES-256-GCM 加密入库；Worker 加入凭据（`join-config`）同样使用主密钥加密保存，提交后绝不回显明文。
   - **安全拒绝策略**：控制面严格拒绝包含 **`exec`、`auth-provider`、`cmd-path`、`cmd-args`、`client-certificate`、`client-key`、`certificate-authority`、`tokenfile`、`token-file`** 字段的 kubeconfig（请改用标准内联 `*-data` Base64 字段与静态 Bearer Token / 客户端证书数据）。
   - 导入后点击 **`探测实时状态`**，控制面即刻读取并在界面展示集群 Kubernetes 版本、全部节点状态列表及命名空间总数。
2. **`新建托管集群`**：
   - 支持 **K3s 轻量集群**、**标准 Kubernetes (`kubeadm`)** 或 **自定义类型**，支持选择 **`单节点`**、**`多节点`** 或 **`高可用 (HA)`** 拓扑及引导方式（`k3s_native` / `k3s_docker` / `kubeadm`）。
   - 托管集群内置 **8 阶段严格推进状态机**（仅限逐步前向流转或进入 `failed` 终态）：
     `planned (待初始化)` → `preflight (环境预检)` → `downloading (下载组件)` → `verifying (校验完整性)` → `installing (安装部署)` → `joining (节点入群)` → `validating (集群验收)` → `succeeded (部署完成)`。

![Kubernetes 集群管理与实时集群探测结果](./images/manual/zh-CN/08-kubernetes.png)

*图 8：Kubernetes 集群管理页面，展示已加密导入的外部 K3s 集群（prod-k3s）及点击「探测实时状态」后返回的集群版本、节点就绪状态与命名空间列表。*

### 8.2 Docker 主机与受管容器（`/docker`）

1. **`新建主机池`与`签发注册令牌`**：
   - 创建逻辑 Docker 主机池后，点击 **`签发注册令牌`** 生成有效期仅 **15 分钟** 的单次引导令牌（固定前缀 **`sab_`**）。
   - 控制面同时生成可一键复制的完整目标主机接入 Shell 脚本，该脚本依次执行：写入服务端 CA 证书 → 从控制面 `GET /downloads/saillet-agent` 下载二进制 → 生成权限 `0600` 的 `/etc/saillet-agent/agent.json` → 执行 `saillet-agent enroll` 换取 mTLS 证书 → 注册并启动 `systemd` 守护进程。
   - **使用容器运行 `saillet-agent`（systemd 二进制之外的备选方式）**：
     也可以直接使用预编译镜像 `jamesshuai/saillet-agent:v0.1.1`（或 `ghcr.io/james-shuai/saillet-agent:v0.1.1`），挂载配置目录（`0600` 权限、无软链接）、状态目录与宿主机 Docker Socket：
     ```sh
     # 1. 使用一次性令牌完成节点注册
     docker run --rm -v /etc/saillet-agent:/etc/saillet-agent -v /var/lib/saillet-agent:/var/lib/saillet-agent \
       jamesshuai/saillet-agent:v0.1.1 enroll --config /etc/saillet-agent/agent.json --token '<sab_...>'

     # 2. 常驻启动节点代理
     docker run -d --name saillet-agent --restart unless-stopped \
       -v /etc/saillet-agent:/etc/saillet-agent -v /var/lib/saillet-agent:/var/lib/saillet-agent \
       -v /var/run/docker.sock:/var/run/docker.sock \
       jamesshuai/saillet-agent:v0.1.1 serve --config /etc/saillet-agent/agent.json
     ```
2. **受管容器登记、端口预留与启停**：
   - 点击 **`+ 登记容器`** 登记目标容器镜像、名称与端口，点击 **`+ 预留端口`** 登记主机端口占用防冲突。
   - 对已登记容器触发 **`启动 / 更新 (docker_apply)`** 或 **`停止 (docker_stop)`** 后，命令经安全队列派发给对应主机上的 `saillet-agent` 执行。
   - **安全护栏**：`saillet-agent` 与后端强约束所有受管容器均带有 **`saillet.managed=true`** 标签（防止误操作宿主系统或非平台容器）、默认强制施加上限或基准 **`128 MiB`** 内存限额保护，并严格拦截挂载危险系统路径（`/`、`docker.sock`、`/etc`、`/proc`、`/sys`、`/dev`、`/boot`、`/root`、`/bin`、`/sbin`、`/usr`、`/lib`、`/lib64`、`/var/run`、`/run`）。

### 8.3 `saillet-agent` CLI 与证书自动续期机制

`saillet-agent`（源码 `cmd/agent/main.go`）采用 TLS 1.3 + 双向 mTLS 及基于 `flock` 保护的本地日志（Journal）管理，支持以下全部子命令：

| 子命令 | 常用参数 | 作用说明 |
| --- | --- | --- |
| `enroll` | `--config <path>` (`--token <tok>` \| `--token-file <path>`) `--timeout 30s` | 使用 15 分钟单次 `sab_` 注册令牌提交本地生成的 Ed25519 CSR 完成首次接入，写入初始 24 小时客户端证书 |
| `recover` | `--config <path>` (`--token <tok>` \| `--token-file <path>`) `--timeout 30s` | 当旧证书过期或节点离线失联时，使用管理员在控制台重新签发的恢复令牌重新签发证书恢复心跳 |
| `renew` | `--config <path> --timeout 30s` | 手工触发一次同钥证书续期（需距当前证书签发已满 12 小时） |
| `poll-once` | `--config <path> --timeout 30s` | 单次向控制面拉取一条或多条待执行命令，校验指令重放/时间窗并在本地 Journal 落盘执行结果 |
| `report-metrics` | `--config <path> --timeout 30s` | 单次采集节点 CPU/内存/磁盘遥测数据并上报 |
| `bootstrap-report` | `--config <path> --method <mode> [--api-endpoint <url>] [--kubeconfig-file <path>] [--join-token <tok>] [--ca-cert-hash <hash>] [--join-command <cmd>] [--k8s-version <ver>] [--cni <cni>] --timeout 30s` | 通过 mTLS 将已有 K3s/kubeadm Master 的 API 端点、`kubeconfig` 与 Worker 加入凭据免重装上报至控制面（`Attach Existing Master`） |
| `fetch-join-config` | `--config <path> --field <master_url\|join_token\|ca_cert_hash\|join_command> --timeout 30s` | Worker 节点一键加入脚本执行期间通过 mTLS 从控制面拉取加密保存的集群加入凭据 |
| `serve` | `--config <path> --interval 10s --timeout 25s` | 生产常驻守护循环：每 10 秒轮询执行指标上报、指令拉取与证书自动续期检查 |
| `status` | `--config <path>` | 离线检查本地私钥、证书有效期、Node ID 与本地操作 Journal 状态 |
| `fingerprint` | `--key /etc/saillet-agent/agent.key` | 生成（若缺失）Ed25519 私钥并输出公钥指纹 |
| `version` | — | 打印 `saillet-agent` 版本与 TLS 能力标识 |

**`0600` JSON 配置文件核心字段**（路径及每一级父目录严禁包含软链接，且**禁止未知 JSON 字段**）：
- 必填字段：`server_origin`（HTTPS 端点）、`server_ca_file`、`client_cert_file`、`client_key_file`、`state_dir`
- 可选字段：`cluster_id`、`node_id`、`role`（`control_plane`/`worker`/`docker_host`）、`architecture`、`os`、`docker_socket`

**证书全自动无感续期机制**：
- 每次 `enroll` / `renew` 签发的 Agent 客户端证书有效期为 **24 小时**，服务端策略规定至少在签发满 **12 小时** 后才允许提交续期。
- `saillet-agent serve` 在每次 tick 巡检证书剩余有效期，当**剩余时间 ≤ 11 小时** 时自动发起同私钥 CSR 续期：先将新证书写入 `agent.crt.pending`（失败时按 **5 分钟** 最小退避间隔自动重试），随后使用新证书建立第二条 mTLS 连接调用 `POST /agent/v1/confirm` 在 **15 分钟双证重叠期** 内完成确认，最后原子重命名覆盖原 `agent.crt`，实现零断流无缝证书轮换。

### 8.4 Runner 池与 `saillet-runner` CLI（`/settings → Runner 管理`）

1. **控制台池管理**：管理员可在 **「系统设置 → Runner 管理」** 按项目创建受信任 Runner 池（**每并发构建槽位最低推荐资源配置：`4 vCPU / 8 GiB RAM / 40 GiB` 临时工作磁盘**），点击签发 **15 分钟** 一次性注册令牌并生成一键 OpenSSL CSR 请求及兑换脚本。
2. **使用容器镜像运行 `saillet-runner`**：除直接运行二进制外，也可使用多架构容器镜像 `jamesshuai/saillet-runner:v0.1.1`（或 `ghcr.io/james-shuai/saillet-runner:v0.1.1`），确保将 `0600` 配置文件与 TLS 密钥目录（`/etc/saillet-runner`）挂载在工作目录（`/var/lib/saillet-runner`）之外：
   ```sh
   docker run --rm \
     -v /etc/saillet-runner:/etc/saillet-runner:ro \
     -v /var/lib/saillet-runner:/var/lib/saillet-runner \
     jamesshuai/saillet-runner:v0.1.1 check --config /etc/saillet-runner/runner.json
   ```
3. **`saillet-runner` 全部命令对照**：

| 子命令 | 关键参数 | 作用与输出 |
| --- | --- | --- |
| `preflight` | `--work-dir <dir> --architecture <amd64\|arm64> --min-disk-gib 40` | 离线检查宿主机目录存在性、无软链接、架构匹配与可用磁盘空间（默认最低 40 GiB） |
| `check` | `--config <path> --timeout ...` | 验证 mTLS 客户端证书并从控制面查询自身 `runner_id`、`project_id`、`pool_id` 与在线状态 |
| `prepare-source` | `--config <path> --timeout ...` | 申领租约、分块（1 MiB）下载不可变源码归档、校验 SHA-256 与安全路径后展开至 `work_dir` |
| `prepare-build-input` | `--config <path> --timeout ...` | 拉取已确认 checkout 的不可变构建输入并核验 `context`、`dockerfile` 规范相对路径及忽略文件摘要 |
| `execute-build` | `--config <path> --run-id <id> --job-id <id> --context-dir <dir> --dockerfile Dockerfile` 及可选 `--buildkit-addr`、`--buildkit-container`、`--container-context-dir`、`--buildctl-bin`、`--image-ref`、`--insecure-registry`、`--trivy-bin`、`--trivy-container`、`--timeout 10m` | 启动实际容器镜像构建（`buildctl ... oci-mediatypes=true`），实时分段（32 KiB）回传脱敏构建日志、可选调用 Trivy 扫描并上报 `execution_facts` |
| `status` | `--work-dir <dir>` | 离线核验 `work_dir` 内 `.saillet-runner` 标记文件与 `journal.json` 完整性 |
| `version` | — | 打印 `saillet-runner` 版本 |

> [!CAUTION]
> **Runner 安全隔离与运行红线**：
> - **`runner.json` 配置文件与所有 CA / TLS 证书及私钥严禁放在 `work_dir` 目录内**（违反即触发 `CREDENTIALS_IN_WORK_DIR` 拒绝执行，防止构建脚本或容器挂载上下文窃取证书）。
> - `runner.json`（及父目录）不得包含任何软链接，文件权限必须严格为 **`0600`**，且使用 `DisallowUnknownFields` 严格解析（不能出现未知字段）。
> - 安全工作区限制：最大支持源码 tar **64 MiB**、单文件 **16 MiB**、最多 **10000 个文件**、路径深度 **128 层**、`work_dir` 总展开配额 **256 MiB**，并通过 `flock` 文件锁防止并发损坏。

### 8.5 节点遥测与阈值告警（`/monitoring`）

进入 **「基础设施 → 监控告警」**：
1. **诚实遥测展示**：控制面接收来自 `saillet-agent` 实采的 Linux `/proc/stat`、`/proc/meminfo` 与文件系统容量指标。**当节点离线或尚未产生真实采样时，界面诚实显示 `未知 (Unknown)`，绝不会伪造 `0%` 误导运维人员**。
2. **告警规则引擎**：支持针对 **`CPU 使用率 (%)`、`内存使用率 (%)`、`磁盘使用率 (%)`、`节点离线`** 新增、修改、启停及删除告警规则（设定比较运算符、阈值及持续评估窗口）。
3. **手动触发与事件追踪**：点击 **`触发告警评估`** 可立即驱动后端全量比对一次当前遥测与规则状态；在告警事件列表追踪每次状态跃迁（`告警中 (Firing)` ↔ `已恢复 (Resolved)`）。

![监控告警：节点实时遥测与阈值规则](./images/manual/zh-CN/09-monitoring.png)

*图 9：监控与告警工作区，展示节点遥测 KPI 卡片、「节点实时指标」中实采的 CPU/内存/磁盘使用率以及阈值告警规则与事件历史面板。*

---

## 9. 审计日志、备份恢复与离线交付

### 9.1 审计日志（`/audits`）

在 **「平台管理 → 审计日志」** 查看跨模块安全事件（包括登录、改密、权限变更、仓库推送、镜像删改、应用发布与节点注册）：
- **语义化动作显示**：默认展示语义化中文动作标签（如「用户登录」、「应用发布」），鼠标悬停即可查看原始审计事件代码（如 `auth.login`）。
- **完整上下文追溯**：支持展开任意审计条目的完整 JSON 元数据、操作人（Actor）、目标资源 ID、结果状态及链路关联 ID（Correlation ID）。
- **合规导出**：支持按条件筛选并分页加载历史记录，随时点击 **`导出当前可见记录`** 下载结构化 JSON 文件留档。

![审计日志与操作追踪列表](./images/manual/zh-CN/10-audits.png)

*图 10：审计日志操作记录列表，展示语义化中文动作标签、操作者、目标资源 ID、结果状态与链路关联 ID。*

### 9.2 平台备份、恢复演练与主密钥轮换

控制台路径为 **「平台管理 → 系统设置 → 备份与离线包」**，同时配套 `saillet` 命令行工具用于无人值守定时备份（推荐 `cron` 或 `systemd timer` 调度）：

1. **创建平台一致性备份（点击 `创建平台备份` 或运行 `saillet backup [out-dir]`）**：
   - SQLite 模式下通过 **`VACUUM INTO`** 生成事务一致的完整数据库快照（PostgreSQL 模式可导出逻辑一致性归档），同时归档 `git/repos`、`runner-sources` 与 `artifacts` 目录并生成带全部文件清单及 SHA-256 的 `manifest.json`。
   - **安全隔离**：备份过程**严格跳过并排除 `keys/` 私钥目录**，确保备份文件本身无法直接解密业务敏感密文。
2. **备份校验与恢复演练（点击 `校验并演练恢复` 或运行 `saillet verify-backup <backup-dir> [target-data-dir]`）**：
   - 无需停机覆盖线上数据，直接对备份包执行逐文件 SHA-256 核对、向隔离目录展开数据库与仓库、运行 SQLite `PRAGMA quick_check`、核对 `migrations.Verify` 迁移版本一致性，并对每个 Git 裸仓库执行 **`git fsck --full`** 完整对象库完整性检查。
3. **主密钥轮换（CLI：`saillet reencrypt-secrets`）**：
   - 在 `master-keyring.json` 追加新版本密钥并标记为激活后，在控制面执行 `saillet reencrypt-secrets`，在单一数据库事务内将全部加密存储的外部代码源凭据、Webhook 密钥、应用机密与 Kubeconfig 重新加密切换至最新密钥版本。

### 9.3 离线交付包、兼容性基线与 G0–G4 里程碑

在 **「平台管理 → 系统设置 → 备份与离线包」** 下半区提供面向内网/空气隔离环境的交付治理能力：
- **离线交付包验签登记**：管理员在配置 `SAILLET_OFFLINE_PUBLIC_KEY_FILE` 后，可在此导入并登记离线安装包清单，后端严格验证 **Ed25519 数字签名**、目标 **OS 与 CPU 架构匹配性**，防止损坏或跨架构包流入生产。
- **版本与兼容性基线**：动态展示控制面与各外部依赖组件锁定版本清单（来自 [`deploy/versions.lock.yaml`](../deploy/versions.lock.yaml)），包括 Go、Node.js、PostgreSQL、Zot、BuildKit 与 Trivy 等基线兼容状态（`仅开发验证` / `锁文件已固定` / `待联调验证`）。
- **交付门禁里程碑状态**：直接读取 [`deploy/release-status.json`](../deploy/release-status.json)（可通过 `SAILLET_RELEASE_STATUS_FILE` 覆盖），如实反馈当前环境处于哪一阶段门禁（`G0_frozen`、`G1_complete`、`F01_to_F12_complete`、`A01_to_A21_verified`、`external_digests_verified`、`offline_verified`、`restore_verified`），确保交付团队清晰掌握生产上线前置核验进度。

---

## 10. 端到端实战与常见问题排查（FAQ）

### 10.1 端到端实战：从零构建并上线至 K3s 与实时日志排障

以下串接一条在 **实际控制台** 中从代码托管到 K3s 部署及运行态排障的完整路径：

```mermaid
flowchart LR
    S1["1. 新建项目与 PAT/SSH 凭证"] --> S2["2. 新建内置仓库并推代码"]
    S2 --> S3["3. 新建镜像仓库与 BuildKit 推包 (oci-mediatypes=true)"]
    S3 --> S4["4. 加密导入 K3s 集群并探测状态"]
    S4 --> S5["5. 创建配置/机密与 K8s 应用环境"]
    S5 --> S6["6. 锁定 sha256 Digest 发起发布 (配 NodePort)"]
    S6 --> S7["7. SSE 实时容器日志排查与健康回滚"]
```

1. **创建项目与个人访问令牌**：
   - 登录实时控制台（确保完成 `首次登录强制改密`），进入 **「工作空间 → 项目管理」** 点击 **`新建项目`**，建立项目 Slug 如 `order-center`。
   - 点击右上角头像 → **`个人访问令牌与 SSH 公钥`**，签发绑定 `order-center`、范围选择 `git:write` 的 PAT（妥善保存生成的 `slt_...` 字符串）。
2. **创建内置 Git 仓库并推送业务源码**：
   - 进入 **「研发交付 → 代码仓库」** 点击 **`新建内置仓库`**（如 `order-svc`），等待进度条初始化完成。
   - 在本机使用 `git clone http://127.0.0.1:8688/git/order-center/order-svc.git`（输入用户名与 `slt_...` PAT）并提交包含 `Dockerfile`（监听 `8080` 端口及 `/healthz`）的业务代码后推送至 `main`。
3. **建立镜像仓库并推送受治理镜像**：
   - 确认控制面已配置 `SAILLET_OCI_UPSTREAM_URL`（如 `http://127.0.0.1:5000`）。在 **「研发交付 → 镜像中心」** 点击 **`新建仓库`**（名称 `order-svc`）。
   - 使用 Saillet **「研发交付 → 流水线」** 配置 Runner 自动构建（或在本地使用 BuildKit 构建推送时**务必带上 `,oci-mediatypes=true`**）：
     ```sh
     buildctl build --frontend dockerfile.v0 --local context=. --local dockerfile=. \
       --output "type=image,name=platform.example.com/order-center/order-svc:v1.0.0,push=true,oci-mediatypes=true"
     ```
   - 推送完成后，在镜像中心点击标签 **`扫描`** 验证无高危阻断 CVE 并按需导出 PDF 报告。
4. **一键建群或加密导入 K3s 集群并确认就绪**：
   - 确保控制面已配置 `SAILLET_REAL_PUBLISHER=1` 及对应 `SAILLET_OCI_PULL_HOST`。
   - 进入 **「基础设施 → Kubernetes」**：可通过 Rancher 风格一键命令新建集群（`k3s_native`、`k3s_docker`、`kubeadm` 支持 `cn`/`official` 镜像源，或通过 `Attach Existing Master` 执行 mTLS `saillet-agent bootstrap-report` 免重装接入），或点击 **`加密导入集群`** 贴入内联证书（`*-data`）的 K3s `kubeconfig` 并可选通过 **`Configure Join Credentials`**（`POST /api/v1/clusters/{id}/join-config`）补录加入凭据；随后点击 **`探测实时状态`**，确认节点 `Ready` 且命名空间列表（如 `default` 或 `mall-prod`）正常读出。
5. **创建配置/机密与应用环境**：
   - 进入 **「研发交付 → 应用发布」**，按需分别在 **`配置版本`**（如 `APP_ENV=prod`）与 **`加密机密`**（如 `DB_DSN=...`）创建初始版本。
   - 点击 **`新建应用`**（名称 `order-svc`），绑定镜像仓库 `order-svc`，选择上述 K3s 集群与命名空间 `mall-prod` 创建 `prod` 环境。
6. **锁定 Digest 并带 NodePort 发起发布**：
   - 在 `prod` 环境点击 **`发起发布`**，选择 `v1.0.0`（界面自动绑定其不可变 `sha256:...` Digest），设副本数为 `2`、内存限额 `256Mi`、容器端口 `8080`、可选 `NodePort` `30080`，关联配置版本与加密机密后确认下发。
   - 控制面即时生成 Deployment 与 Service 并开启健康核对；注意该镜像标签同时会被系统自动以 `_platform_release_*` 锁定保护。
7. **SSE 实时日志观测与故障回滚**：
   - 进入环境运行态面板，观察 Pod 就绪进度条与状态表；若发现某个 Pod 启动日志滚动飞快，**直接向上滚动日志窗或点击 `暂停滚动`** 冻结现场定位报错（观察右下角 `↓ 继续滚动 · N 条新日志` 提示）。
   - 修复代码发布 `v1.0.1` 后若发现业务异常，直接切到 **`发布代次与回滚`** 标签页，对之前的健康代次一键回滚即可恢复线上 `v1.0.0` 服务。

---

### 10.2 高频故障排查 FAQ

#### Q1：新建用户、初次改密或管理员重置密码时报错 `PASSWORD_POLICY`
- **现象与原因**：接口或表单返回 `PASSWORD_POLICY`（HTTP `400`），说明输入密码长度不满足 **12–128 位字符** 的强制安全边界，或修改新密码时与当前正在使用的旧密码完全一致。
- **排查与处理**：使用至少 12 位、不超过 128 位的复杂密码（包含 `init-admin` 通过环境变量 `SAILLET_ADMIN_PASSWORD` 传参时同样受此限制）；改密时确保新旧密码不同。

#### Q2：使用 `buildctl` / BuildKit 推送镜像到 Saillet 时报错 `HTTP 415 Unsupported Media Type`
- **现象与原因**：Zot 上游及 Saillet OCI `/v2/` 治理网关对 Manifest 媒体类型要求严格（仅放行规范 OCI Image Manifest/Index 与 Docker v2 Manifest），若缺少媒体类型参数可能发出非标准媒体类型头引发 415 拦截。
- **排查与处理**：在 `buildctl build --output` 参数中**显式追加 `,oci-mediatypes=true`**，例如：`--output "type=image,name=<host>/<project>/<repo>:<tag>,push=true,oci-mediatypes=true"`；确认使用该用户具备推送权限的 `slt_...` PAT 执行 `docker login` 或凭证注入。

#### Q3：控制台实时容器日志不是逐条实时流出，而是卡顿几秒后整批弹出或经常断开
- **现象与原因**：Saillet 的 `/environments/:id/logs/stream` 通过 SSE 逐条流出，当控制面位于 Nginx 等反向代理之后，默认开启的 `proxy_buffering` 会攒满内存块后再回传，默认 `proxy_read_timeout 60s` 则会导致无日志输出的长连接被提前切断。
- **排查与处理**：核对前置 Nginx 配置中是否同时包含 **`proxy_buffering off;`**、**`proxy_request_buffering off;`**、**`proxy_http_version 1.1;`** 与 **`proxy_read_timeout 600s;`**（详见 [2.5 节](#25-健康探针与-nginx-反向代理推荐配置)）；同时检查前端日志状态胶囊是否因鼠标上滑而进入了 **`已暂停滚动`**，若是，点击 **`继续滚动 (+N)`** 或右下角悬浮按钮恢复。

#### Q4：`saillet-agent` 节点在控制台显示离线或报错证书已过期如何恢复？
- **现象与原因**：`saillet-agent` 默认证书有效期为 **24 小时**，正常应由 `saillet-agent serve` 在剩余 **≤ 11 小时** 时自动同钥续期（每 5 分钟退避重试）。若宿主机长时间关机、断网超过 24 小时或系统时间大幅漂移，旧证书过期后无法再建立 mTLS 连接。
- **排查与处理**：
  1. 在目标宿主机执行 `./saillet-agent status --config /etc/saillet-agent/agent.json` 检查 `certExpiresAt` 与进程状态，查看 `serve` 标准输出中是否存在 `renew_error` / `poll_error`。
  2. 若确认证书已彻底过期或被吊销，在控制面（`/docker` 或 `/kubernetes` 节点详情）为该离线节点签发一次性 **恢复令牌**。
  3. 在目标宿主机使用同一配置执行恢复命令重新签发新证书并重启服务：
     ```sh
     saillet-agent recover --config /etc/saillet-agent/agent.json --token "<恢复令牌>"
     systemctl restart saillet-agent
     ```

#### Q5：应用环境状态卡在 `unknown_frozen`，无法点击 `发起发布` 怎么办？
- **现象与原因**：在下发 Kubernetes Deployment 或状态核对期间，因控制面与 K8s API 通信超时、节点失联或控制面中途重启，系统无法确认此次发布究竟是否已实际落地；为避免盲目重发覆盖线上健康副本，环境进入安全锁定状态 `unknown_frozen`。
- **排查与处理**：
  1. 切勿强行直接修改数据库状态字段；先通过 Kubernetes 运行态面板（**`刷新运行态`**）或目标集群 `kubectl get deploy,pods -n <ns>` 核实集群内真正跑着哪个镜像 Digest 与副本健康度。
  2. 在「应用发布」环境面板的警告横幅中，依据实查结论点击 **`确认线上健康并解冻`** 或 **`标记异常并解冻`**，解冻后即可恢复正常的滚动更新或一键回滚操作。

#### Q6：删除镜像标签、仓库或执行保留策略时提示“受 Pin 保护”或镜像未被清理
- **现象与原因**：存在两类合法锁定保护机制：一是在 `镜像保护 (Pin)` 人工点击加锁的标签；二是由应用发布系统为**当前正在环境（包括处于线上或冻结代次）服役的镜像自动创建的 `_platform_release_*` 锁定保护**，防止生产环境发生副本重启或扩容时因拉不到镜像而雪崩。
- **排查与处理**：
  1. 若属于 **人工锁定（`manual`）**，前往 **「镜像中心 → 镜像保护 (Pin)」** 找到对应记录点击 **`解除保护`** 后再执行删除或清理。
  2. 若属于 **`_platform_release_*`（`release`）** 自动锁定，须先在 **「应用发布」** 将相关环境发布至更新版本或回滚/下线该环境（使旧镜像脱离线上引用），系统释放自动锁后方可删除或由保留策略清理。

#### Q7：`saillet-runner` 报错拒绝启动（如 `INVALID_CONFIG` 或 `CREDENTIALS_IN_WORK_DIR`）
- **现象与原因**：`saillet-runner` 采用零容忍启动自检策略，任何配置文件路径不规范、权限过宽或凭证隔离违例都会立即退出拒绝执行构建。
- **排查与处理**：逐项核查以下 4 条硬性要求：
  1. **权限严格为 `0600`**：运行 `chmod 600 /etc/saillet/runner.json` 以及对应的客户端私钥文件，确保归属运行用户且同组/其他用户无任何读写权限。
  2. **绝对禁止软链接**：从 `/` 到 `runner.json`、证书、私钥及 `work_dir` 的每一级目录均不得为符号链接（macOS 下尤其注意 `/tmp` 指向 `/private/tmp` 或 `/var` 指向 `/private/var`，应使用真实绝对路径）。
  3. **禁止未知 JSON 字段**：核对 `runner.json` 仅包含合法字段（`server_origin`、`server_ca_file`、`client_cert_file`、`client_key_file`、`work_dir`、`architecture`、`free_slots`、`complete_checkout`），不可私自添加注释键或冗余属性。
  4. **证书严禁位于 `work_dir` 内**：必须确保 `client_cert_file`、`client_key_file`、`server_ca_file` 及 `runner.json` 均保存在独立于 `work_dir` 的私有配置目录中。
