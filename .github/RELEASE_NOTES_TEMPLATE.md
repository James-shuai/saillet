## Saillet __VERSION__

***Saillet — A lighter way to ship.***

Unified, security-first DevSecOps & Application Delivery platform in **Go** and **Vue 3** — bringing native Git hosting (Smart HTTP + SSH), Merge Requests, 7-step DAG CI pipelines, an EdDSA OCI `/v2/` governance gateway, AES-256-GCM secrets vault, Rancher-style Kubernetes/Docker delivery with live SSE logs, and TLS 1.3 mTLS Node Agents & Runners into three compact Go binaries.

---

### What's New in __VERSION__

- **Pure-Black Dark Theme & Provider Contrast**: Replaced the cool navy dark palette with a crisp neutral pure-black palette (`#09090b` / `#121214` / `#27272a`) and CSS-variable contrast (`var(--ink)`) so GitHub and provider icons remain sharp in both Light and Dark modes.
- **Unified Top-Bar Account Menu & Streamlined Header**:
  - Consolidated **Theme (`Light` / `Dark`)** and **Language (`中文` / `EN`)** switches alongside **Personal Access Tokens**, **GitHub Repository** link, and **Sign Out** inside the top-right account dropdown (`系 <user> ▾`).
  - Simplified top-bar context selection to a single persistent **Project** switcher (`saillet_selected_project`), and removed the redundant static **Delivery Status** settings tab and **Live Console** breadcrumb badge.
- **Live Dashboard Redesign & Runtime Telemetry**:
  - Upgraded `GET /api/v1/dashboard` and the Dashboard workspace to display live **Recent Pipelines** and **Runtime Environments** (real-time cluster/host/app environment status with node counts, CPU/memory metrics, and live telemetry timestamps).
  - Reorganized the Dashboard into an equal-height 2-column top row (**Recent Pipelines** | **Runtime Environments**) paired with a full-width, zero-clipping **Audit Logs** table below.
  - Added bilingual localization for 23 previously unmapped audit action codes (`cluster.delete`, `cluster.bootstrap_command`, `cluster.join_config.save`, `agent.cluster.bootstrap_report`, and lifecycle events) and fixed the `succeeded` status badge label resolution.
- **Canonical Apache-2.0 License Compliance**: Updated root `LICENSE` to the full 201-line canonical Apache License 2.0 text and declared `"license": "Apache-2.0"` in `web/package.json` for accurate GitHub, SPDX, and SBOM recognition.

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

**Saillet（轻帆）__VERSION__** 围绕工作台体验、深色主题对比度、顶栏交互精简与开源协议合规性进行了全面打磨与统一：

**__VERSION__ 核心更新：**
- **纯黑深色模式与图标高对比优化**：将深色模式调色板升级为更锐利的中性纯黑（`#09090b` / `#121214` / `#27272a`），并通过主题 CSS 变量修正代码源等图标在深色背景下的清晰度。
- **右上角账号菜单与精简顶栏**：
  - 点击右上角个人菜单（`系 <user> ▾`）可直接切换 **浅色/深色主题**、**中文/English 语言**、管理 **个人访问令牌（PAT）**、跳转 **GitHub 仓库** 或 **退出登录**。
  - 顶栏仅保留当前 **项目** 切换（跨刷新持久化），精简冗余下拉框，同时移除系统设置中静态 **交付状态** 页签与多余的 **实际控制台** 徽标。
- **工作台实时数据接入与布局重构**：
  - 打通 `GET /api/v1/dashboard` 与前端工作台，真实展示 **最近流水线** 与 **运行环境**（K3s/Docker/应用环境状态、在线节点数及 CPU/内存实时指标）。
  - 重构工作台为上排 **最近流水线 | 运行环境** 等高双栏 + 下排 **操作记录** 通栏布局，彻底消除窄列挤压截断与左下留白。
  - 补全 `cluster.delete`、`cluster.bootstrap_command` 等 23 个审计动作的中英文映射，并修复操作结果 `succeeded` 状态标签冲突问题。
- **Apache-2.0 开源协议规范化**：补全根目录完整版 Apache License 2.0 正文并在 `web/package.json` 声明协议字段，确保 GitHub、SPDX 与企业合规扫描准确识别 `Apache-2.0`。

**快速体验（Docker Compose）：**
```sh
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/__VERSION__/docker-compose.yml
docker compose up -d
docker compose logs saillet   # 查看首次自动生成的管理员一次性密码
```

访问 `http://localhost:8688` 直接登录实时控制台。

</details>
