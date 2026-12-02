## Saillet __VERSION__

***Saillet · 轻帆 — A lighter way to ship.***

Unified, security-first DevSecOps & Application Delivery platform in **Go** and **Vue 3** — bringing native Git hosting (Smart HTTP + SSH), Merge Requests, 7-step DAG CI pipelines, an EdDSA OCI `/v2/` governance gateway, AES-256-GCM secrets vault, Kubernetes/Docker delivery with live SSE logs, and TLS 1.3 mTLS Node Agents & Runners into three compact Go binaries.

---

### Quick Start (Docker Compose)

```sh
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/__VERSION__/docker-compose.yml
docker compose up -d
docker compose logs saillet   # read the one-time generated admin password
```

Open `http://localhost:8080` (or `http://localhost:8080/demo` for a zero-login preview). Set `SAILLET_IMAGE=ghcr.io/james-shuai/saillet:__VERSION__` to pull from GHCR instead of Docker Hub.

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

**Saillet（轻帆）__VERSION__** 整合了原生 Git 托管（Smart HTTP + SSH）、合并请求（MR）、7 步 DAG 构建流水线、EdDSA OCI `/v2/` 治理网关、AES-256-GCM 机密库、Docker/Kubernetes 发布编排（含副本扩缩容、滚动重启与实时 SSE 容器日志流）以及基于 TLS 1.3 mTLS 的独立 Runner / Agent。

**快速体验（Docker Compose）：**
```sh
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/__VERSION__/docker-compose.yml
docker compose up -d
docker compose logs saillet   # 查看首次自动生成的管理员一次性密码
```

访问 `http://localhost:8080` 登录控制台，或访问 `http://localhost:8080/demo` 免登录体验预览模式。

</details>
