[English](./OPERATIONS_MANUAL.md) | [简体中文](./OPERATIONS_MANUAL.zh-CN.md)

# Saillet Operations & User Manual

> **Product**: Saillet (*"A lighter way to ship."*)  
> **Scope**: Control Plane (`saillet`), Build Runner (`saillet-runner`), Node Agent (`saillet-agent`), and Embedded Web Console (`Vue 3 + Element Plus`)

---

## Table of Contents

1. [Platform Overview, Console Navigation & Authentication](#1-platform-overview-console-navigation--authentication)
2. [Installation, Deployment & Initialization Operations](#2-installation-deployment--initialization-operations)
3. [Projects, Users, Permissions & Personal Credentials](#3-projects-users-permissions--personal-credentials)
4. [Source Repositories, Code Browsing, Merge Requests & External Integrations](#4-source-repositories-code-browsing-merge-requests--external-integrations)
5. [Pipelines & 12 Built-in Standard Build Templates](#5-pipelines--12-built-in-standard-build-templates)
6. [OCI Registry, Vulnerability Scanning & PDF Reports](#6-oci-registry-vulnerability-scanning--pdf-reports)
7. [Releases, Kubernetes Live Ops & Real-Time SSE Container Logs](#7-releases-kubernetes-live-ops--real-time-sse-container-logs)
8. [Infrastructure: Kubernetes, Docker Hosts, Monitoring & Runner/Agent Ops](#8-infrastructure-kubernetes-docker-hosts-monitoring--runneragent-ops)
9. [Audit Logs, Backups, Offline Delivery & Compatibility](#9-audit-logs-backups-offline-delivery--compatibility)
10. [End-to-End Walkthrough & Troubleshooting FAQ](#10-end-to-end-walkthrough--troubleshooting-faq)

---

## 1. Platform Overview, Console Navigation & Authentication

### 1.1 Three-Binary Architecture

Saillet delivers private Git hosting, Merge Requests, DAG CI pipelines, an OCI `/v2/` governance gateway, encrypted configuration/secret management, Kubernetes/Docker application delivery, node telemetry & alerting, and verifiable backup/offline workflows using **three statically compiled Go binaries** with zero external runtime bloat:

| Binary | Entrypoint | Typical Size | Responsibilities & Channels |
| :--- | :--- | :--- | :--- |
| **`saillet`** | `cmd/server` | ~45 MB | Unified Control Plane serving the embedded Vue 3 + Element Plus Web Console, REST API (`/api/v1/*`), Smart HTTP Git (`/git/<project>/<repo>.git`), optional native Git SSH (`SAILLET_GIT_SSH_ADDR`), EdDSA OCI `/v2/` gateway, AES-256-GCM Secret Vault, Kubernetes Live Publisher, and dedicated TLS 1.3 mTLS listeners for Runners and Node Agents. |
| **`saillet-runner`** | `cmd/runner` | ~11 MB | Isolated build execution client connecting exclusively over TLS 1.3 mTLS (`/runner/v1/*`). Handles lease reservations, deterministic `saillet-source-tar-v1` chunked source handoffs, BuildKit (`buildctl`) image builds, optional post-build Trivy scanning, redacted log streaming, and OCI-layout tar uploads. |
| **`saillet-agent`** | `cmd/agent` | ~11 MB | Lightweight runtime node agent connecting exclusively over TLS 1.3 mTLS (`/agent/v1/*`). Collects Linux `/proc` & disk telemetry with an offline `journal.json` buffer, executes allowlisted declarative commands (`cordon`, `drain`, `label`, `taint`, `rotate_cert`, `docker_apply`, `docker_stop`, `install_stage`), and governs local Docker containers via Unix socket. |

### 1.2 Live Console, Theme Switching & Persistent Context

Saillet serves a single unified **Live Console** backed directly by real control-plane APIs, SQLite/PostgreSQL persistence, bare Git repositories, Zot OCI registry, and live Docker/Kubernetes targets—with no static preview or mock mode:

- **Direct Sign-In**: Operators sign in directly at `/login` using local credentials (Argon2id) or configured OIDC providers.
- **Light & Dark Theme Switching (`saillet_theme`)**: Use the top-bar theme toggle button to switch between **Light** and **Dark** modes at any time; your preference is persisted in `localStorage` (`saillet_theme`) and updates all console panels, tables, and Element Plus controls via semantic CSS theme tokens.
- **Persistent Top-Bar Context Filters**: The top-bar **`Project`**, **`Environment`**, and **`Resource`** scope selectors are persisted across browser refreshes, keeping your active working context intact when reloading or switching between workspaces.

### 1.3 Login & Password Security Policy

1. **Mandatory First-Login Password Reset**:
   - The CLI `saillet init-admin` command and the admin **`New User`** dialog both initialize accounts with `must_change_password=true`.
   - On first sign-in at `/login`, Saillet redirects the user to the **`Set New Password`** form (`Current One-Time Password`, `New Password`, `Confirm New Password`).
   - While `must_change_password=true`, all regular console APIs return `403 PASSWORD_CHANGE_REQUIRED`, and PATs, SSH keys, and OIDC logins are rejected until the password is changed.
2. **Password Complexity & Hashing**:
   - Passwords must be strictly **12–128 characters** and cannot match the current password (violations return `422 PASSWORD_POLICY`).
   - All local passwords are hashed with **Argon2id** (`m=65536,t=3,p=2`, 16-byte random salt, 32-byte key).
3. **Session Lifecycle, CSRF, Rate Limiting & Revocation**:
   - **Access & Refresh Tokens**: Signing in (`POST /api/v1/auth/login`) issues a **15-minute** access cookie (`saillet_access`, `HttpOnly`, `SameSite=Strict`, `Secure` when `SAILLET_PUBLIC_URL` uses `https://`) and a **7-day** rotating refresh cookie (`saillet_refresh`, scoped to `/api/v1/auth`). When an API call receives `401`, the frontend automatically calls `POST /api/v1/auth/refresh` once to rotate both tokens before retrying.
   - **CSRF & Origin Guard**: Non-`GET`/`HEAD` requests require matching `X-CSRF-Token` (read from `saillet_csrf` cookie) and `Origin` header validation against `SAILLET_PUBLIC_URL`. Mutating endpoints also require an 8–128 character `Idempotency-Key` header.
   - **Login Rate Limit**: **5 failed attempts** per `(client IP, lowercase username)` over a **15-minute** window return `429 LOGIN_RATE_LIMIT`.
   - **Immediate Revocation**: Changing your own password (`POST /api/v1/auth/password`), having an admin reset your password (`PATCH /api/v1/users/:id`), or disabling an account revokes **all** active access and refresh sessions immediately (disabling a user also revokes all Personal Access Tokens).

![Saillet Console Sign-In Page](./images/manual/en-US/01-login.png)

*Figure 1: Saillet Console sign-in page (`/login`) showing the workspace login form, top-right bilingual switcher, and first-time admin setup guidance.*

### 1.4 Console Navigation Map

The primary left sidebar organizes **12 entries** across **4 groups**:

| Group | Menu Item | Route | Primary Purpose |
| :--- | :--- | :--- | :--- |
| **Workspace** | `Dashboard` | `/` | Project summary KPIs (repositories, environments, runs today, Docker hosts, Kubernetes clusters) and quick navigation. |
| **Workspace** | `Projects` | `/projects` | Create, edit, and delete projects; manage project membership (`Members`). |
| **Delivery** | `Repositories` | `/repositories` | Built-in bare Git repositories, code/commit/diff browser, Merge Requests, Branch Rules, and external Git source connections. |
| **Delivery** | `Pipelines` | `/pipelines` | Visual 3-step pipeline builder, version history, run inspection drawer, and 12 built-in build templates. |
| **Delivery** | `Registry` | `/registry` | Project OCI quota ledger, image repositories/tags, layer inspection, tarball export, CVE scans & PDF reports, Pins, and Retention policies. |
| **Delivery** | `Releases` | `/applications` | Applications, environments, immutable `Config Versions`, encrypted `Secrets`, digest-pinned releases, live K8s runtime ops, SSE logs, and rollbacks. |
| **Infrastructure** | `Docker Hosts` | `/docker` | Docker host pools, `saillet-agent` enrollment, container ownership registration, TCP port reservations, and label-fenced `docker_apply`/`docker_stop`. |
| **Infrastructure** | `Kubernetes` | `/kubernetes` | Rancher-style one-click bootstrap (`k3s_native`, `k3s_docker`, `kubeadm` with `cn`/`official` mirrors), `Attach Existing Master` (`bootstrap-report`), `Configure Join Credentials`, encrypted kubeconfig import, `Inspect Live`, and node enrollment. |
| **Infrastructure** | `Monitoring` | `/monitoring` | Live Linux `/proc` & disk node telemetry (`Unknown` when offline), threshold alert rules, on-demand alert evaluation, and alert event history. |
| **Platform** | `Permissions` | `/permissions` | User & project permission matrix (`system_admin`), 5D Casbin resource policies & dry-run evaluator, project teams, and role capability reference. |
| **Platform** | `Audit Logs` | `/audits` | Authorized audit trail in `Asia/Shanghai` with raw event code tooltips, Request ID JSON modal, and JSON export. |
| **Platform** | `Settings` | `/settings` | `Platform Info`, `External Sources`, `Webhooks`, `Runners`, `Backups & Offline`, `Compatibility`, and `Delivery Status`. |

### 1.5 Topbar & Status Controls

Across the top bar and sidebar footer, operators have constant access to:

- **Project Switcher** (`Current Project` / `Select project`): Scopes Repositories, Pipelines, Registry, Releases, Clusters, Monitoring, 5D Policies, Webhooks, and Runners to the active project (persisted in `localStorage` under `saillet_selected_project`).
- **Environment Scope Filter**: `All Environments` / `Testing` / `Production` (persisted in `localStorage` under `saillet_selected_env`; quick reset banner appears when filtered).
- **Resource Scope Filter**: `All Resources` / `Docker Containers` / `Kubernetes Clusters` (persisted in `localStorage` under `saillet_selected_resource`).
- **Quick Search** (`Search current page`): Press `/` outside text inputs to focus immediately.
- **Releases Shortcut**: Clipboard-check icon jumping directly to `Releases` (`/applications`).
- **Theme Switcher** (`Light` / `Dark`): Toggles the console between Light and Dark UI modes (persisted in `localStorage` under `saillet_theme`).
- **Instant Bilingual Switcher** (`EN` / `ZH` with globe icon): Switches all UI labels, tooltips, and PDF report exports between `en-US` and `zh-CN` (persisted in `localStorage` under `saillet_locale`).
- **User Avatar Menu**: Displays display name and role badge (`System Admin` / `User`), **`Access Tokens & SSH Keys`** drawer trigger, and **`Sign Out`**.
- **Connectivity Indicator** (bottom-left sidebar footer): Displays **`Platform Online`** (green dot) or **`Network Offline`** (red dot + top warning banner reminding operators that background server operations continue running).

![Saillet Dashboard and Sidebar Navigation](./images/manual/en-US/02-dashboard.png)

*Figure 2: Saillet Live Console Dashboard showing the 4-group/12-item navigation sidebar, persistent topbar context filters, Platform Online indicator, KPI summary cards, and recent audit logs.*

---

## 2. Installation, Deployment & Initialization Operations

### 2.1 Option A: Single-Host Evaluation (SQLite WAL)

**Prerequisites**:
- **Go `1.27+`**
- **Node.js `24 LTS`** (for building the embedded web console)
- **Native `git`** (used for bare repository lifecycle, browsing, and `merge-tree` merges)
- **C compiler (`gcc` / `clang`)** — required for `go-sqlite3` CGO compilation (`PostgreSQL` mode requires no CGO).

All repository `Makefile` targets invoke [`scripts/project-env.sh`](../scripts/project-env.sh) so Go module caches, build caches, npm caches, and temp directories stay isolated inside `.cache/` and `web/node_modules/` without altering host-level configuration.

```sh
# 1. Download Go/npm dependencies, build Vue 3 assets, embed them into Go, and apply SQLite migrations
make setup

# 2. Initialize the one-time local administrator account (prints a generated password once)
make init-admin

# 3. Start the Saillet Control Plane (listens on http://127.0.0.1:8688)
make run
```

- Open `http://127.0.0.1:8688` and sign in directly to the live console with the printed one-time password (you will immediately be prompted to set a 12–128 character password).
- **Frontend Hot-Reload Development**:
  ```sh
  # Terminal 1: Control Plane configured for Vite dev origin
  make dev
  # Terminal 2: Vite dev server on http://localhost:5173
  cd web && sh ../scripts/project-env.sh npm run dev
  ```

### 2.2 Option B: Multi-Host Production Topology

For production or staging environments, isolate the Control Plane, state stores, build nodes, and runtime nodes:

```mermaid
flowchart TB
  Users["Users / Git Clients / Webhooks"] -->|"HTTPS / WSS / Git SSH"| Proxy["HTTPS Reverse Proxy (Nginx)"]
  Proxy -->|"HTTP /api/v1, /git, /v2"| CP["Control Plane: saillet"]
  CP <-->|"SQL / WAL"| PG[("PostgreSQL 16")]
  CP <-->|"HTTP Proxy /v2/"| ZOT[("Zot OCI Registry")]
  CP -->|"HTTPS K8s API (Encrypted Kubeconfig)"| K8S["K3s / Kubernetes Clusters"]
  Runner["saillet-runner (BuildKit + Trivy)"] <-->|"TLS 1.3 mTLS · /runner/v1/*"| CP
  Agent["saillet-agent (Docker / Linux /proc)"] <-->|"TLS 1.3 mTLS · /agent/v1/*"| CP
```

Reference deployment templates live in [`deploy/compose.yaml`](../deploy/compose.yaml), [`deploy/config.example.yaml`](../deploy/config.example.yaml), and [`deploy/systemd/`](../deploy/systemd/).

**Step-by-Step Multi-Host Initialization**:

1. **Build all three static binaries**:
   ```sh
   make build runner agent
   # Outputs: bin/saillet (~45 MB), bin/saillet-runner (~11 MB), bin/saillet-agent (~11 MB)
   ```
2. **Enforce strict cryptographic directory & file permissions**:
   - Key directories (e.g., `/etc/saillet/keys`, `runner-ca`, `agent-ca`) must have mode **`0700`** and be owned by the `saillet` service UID.
   - All private key files, `master-keyring.json`, and Runner/Agent JSON config files must be regular files (no symlinks anywhere in the path) with mode **`0600`**, owned by the service UID.
   - Store `/etc/saillet/keys` strictly **outside** source repositories, runner work directories, and platform backup directories.
3. **Initialize PostgreSQL schema, keys, CAs, and initial admin**:
   ```sh
   export SAILLET_DB_DRIVER=postgres
   export SAILLET_DB_DSN='postgres://saillet:<DB_PASSWORD>@postgres.internal:5432/saillet?sslmode=require'
   export SAILLET_DATA_DIR=/var/lib/saillet
   export SAILLET_MASTER_KEY_FILE=/etc/saillet/keys/master-keyring.json
   export SAILLET_RUNNER_CA_DIR=/etc/saillet/keys/runner-ca
   export SAILLET_AGENT_CA_DIR=/etc/saillet/keys/agent-ca
   export SAILLET_GIT_SSH_HOST_KEY=/etc/saillet/keys/ssh_host_ed25519.pem

   ./bin/saillet migrate
   ./bin/saillet init-master-key
   ./bin/saillet init-runner-ca
   ./bin/saillet init-agent-ca
   ./bin/saillet init-ssh-host-key
   ./bin/saillet init-admin
   ```
4. **Start `saillet serve`** behind an HTTPS reverse proxy matching `SAILLET_PUBLIC_URL`, with `SAILLET_OCI_UPSTREAM_URL`, `SAILLET_REAL_PUBLISHER=1`, `SAILLET_GIT_SSH_ADDR`, `SAILLET_RUNNER_ADDR`, and `SAILLET_AGENT_ADDR` configured as required.

### 2.3 Complete `saillet` CLI Subcommands

| Subcommand | Usage | Description & Operational Notes |
| :--- | :--- | :--- |
| **`serve`** *(default)* | `saillet [serve]` | Verifies all compiled DB migrations (`001`–`019`), reconciles interrupted Git pushes/refs, starts background health/alert/lease workers (2s tick), HTTP server (`SAILLET_ADDR`), and optional Runner TLS, Agent TLS, and Git SSH listeners. |
| **`migrate`** | `saillet migrate` | Explicitly applies embedded SQL migrations (`001` through `019` for `sqlite` or `postgres`) and records SHA-256 checksums in `schema_migrations`. Rejects altered historical migration files. |
| **`init-admin`** | `saillet init-admin` | Atomically creates the single initial `system_admin` user via `bootstrap_state`. Refuses to run if already initialized; generates a random 12–128 char password once if `SAILLET_ADMIN_PASSWORD` is unset. |
| **`init-master-key`** | `saillet init-master-key` | Generates the AES-256-GCM master keyring file (`SAILLET_MASTER_KEY_FILE`, default `<data>/keys/master-keyring.json`) with `0600` permissions. Refuses to overwrite existing keys. |
| **`init-runner-ca`** | `saillet init-runner-ca` | Initializes the dedicated Ed25519 CA (`SAILLET_RUNNER_CA_DIR`, default `<data>/keys/runner-ca`) used exclusively for `saillet-runner` client certificates. |
| **`init-agent-ca`** | `saillet init-agent-ca` | Initializes the dedicated Ed25519 CA (`SAILLET_AGENT_CA_DIR`, default `<data>/keys/agent-ca`) used exclusively for `saillet-agent` client certificates. |
| **`init-ssh-host-key`** | `saillet init-ssh-host-key` | Generates an Ed25519 SSH host key (`SAILLET_GIT_SSH_HOST_KEY`, default `<data>/keys/ssh_host_ed25519.pem`) for the native Git SSH server. |
| **`backup`** | `saillet backup [out-dir]` | Creates a consistent snapshot (SQLite `VACUUM INTO` or DB metadata + `git/repos`, `runner-sources`, `artifacts`) with a SHA-256 manifest, strictly **excluding** `<dataDir>/keys`. Uses `[out-dir]`, `SAILLET_BACKUP_DIR`, or `<data>/backups/cli-<UTC>`. |
| **`verify-backup`** | `saillet verify-backup <backup-dir> [target-data-dir]` | Verifies manifest integrity, ensures zero `keys/` leakage, and executes a full restore drill into `[target-data-dir]` (or an isolated temporary directory if omitted). |
| **`reencrypt-secrets`** | `saillet reencrypt-secrets` | Re-encrypts stored secrets, external credentials, and encrypted kubeconfigs to the active key version in `SAILLET_MASTER_KEY_FILE` inside a single DB transaction. |
| **`git-check-hook`** *(internal)* | `saillet git-check-hook` | Internal `pre-receive` hook invoked by Smart HTTP and Git SSH transports using `SAILLET_GIT_HOOK_CONTEXT` to enforce user identity and branch protection rules before updating refs. |

### 2.4 Complete Control Plane Environment Variables

| Category | Variable | Default | Purpose & Validation Rules |
| :--- | :--- | :--- | :--- |
| **Core & DB** | `SAILLET_ADDR` | `127.0.0.1:8688` | HTTP bind address for Web Console, API, Smart HTTP Git, `/downloads/saillet-agent`, and `/v2/` OCI gateway. |
| **Core & DB** | `SAILLET_PUBLIC_URL` | `http://localhost:8688` | External origin without trailing slash. Non-loopback hosts **must** use `https://`. Used for CSRF `Origin` checks and OCI Bearer realm URLs. |
| **Core & DB** | `SAILLET_DATA_DIR` | `./data` | Root directory for SQLite DB, bare Git repos, source snapshots, artifacts, backups, and default `keys/`. |
| **Core & DB** | `SAILLET_DB_DRIVER` | `sqlite` | Database driver: `sqlite` (WAL + CGO) or `postgres` (PostgreSQL 16+). |
| **Core & DB** | `SAILLET_DB_DSN` | `<SAILLET_DATA_DIR>/saillet.db` | SQLite file path or PostgreSQL connection DSN. |
| **Admin & Vault** | `SAILLET_ADMIN_USERNAME` | `admin` | Initial admin username used only by `saillet init-admin`. |
| **Admin & Vault** | `SAILLET_ADMIN_PASSWORD` | *(generated)* | Optional 12–128 char password for automated `init-admin`; random one-time token printed to stdout if unset. |
| **Admin & Vault** | `SAILLET_MASTER_KEY_FILE` | `<SAILLET_DATA_DIR>/keys/master-keyring.json` | AES-256-GCM keyring (`0600`, service UID owned, no symlinks). If unset and absent, external credentials/kubeconfigs return `503`; if explicitly set and missing/invalid, startup fails. |
| **OCI & Publisher** | `SAILLET_OCI_UPSTREAM_URL` | *(disabled)* | Upstream OCI registry URL (e.g., `http://127.0.0.1:5000` for Zot) enabling the `/v2/` proxy gateway. |
| **OCI & Publisher** | `SAILLET_OCI_PULL_HOST` | *(derived)* | Registry host prefix used when resolving live release image references for Kubernetes Pods. |
| **OCI & Publisher** | `SAILLET_REAL_PUBLISHER` | `0` | Set to `1` to enable live Kubernetes API Deployment/NodePort Service apply, readiness polling, and rollback on `AppRelease` creation. |
| **Git SSH** | `SAILLET_GIT_SSH_ADDR` | *(disabled)* | TCP bind address enabling the native Git SSH server (e.g., `:2222`). |
| **Git SSH** | `SAILLET_GIT_SSH_HOST_KEY` | `<SAILLET_DATA_DIR>/keys/ssh_host_ed25519.pem` | Ed25519 SSH host key generated by `init-ssh-host-key`. |
| **Runner mTLS** | `SAILLET_RUNNER_CA_DIR` | `<SAILLET_DATA_DIR>/keys/runner-ca` | Dedicated Ed25519 Runner client CA directory (`init-runner-ca`). |
| **Runner mTLS** | `SAILLET_RUNNER_ADDR` | *(disabled)* | Dedicated TLS 1.3 mTLS listener for `saillet-runner` (e.g., `127.0.0.1:8445` or `:9443`). |
| **Runner mTLS** | `SAILLET_RUNNER_TLS_CERT` | *(unset)* | Unexpired `serverAuth` PEM certificate with DNS/IP SAN for Runner TLS listener. |
| **Runner mTLS** | `SAILLET_RUNNER_TLS_KEY` | *(unset)* | `0600` regular private key file (no symlinks) matching `SAILLET_RUNNER_TLS_CERT`. |
| **Runner Ladder** | `SAILLET_RUNNER_LEASES_ENABLED` | `0` | `1` enables pre-execution job lease claiming/heartbeats. Requires `SAILLET_RUNNER_ADDR`. |
| **Runner Ladder** | `SAILLET_RUNNER_SOURCES_ENABLED` | `0` | `1` enables deterministic chunked source snapshots. Requires `LEASES_ENABLED=1`. |
| **Runner Ladder** | `SAILLET_RUNNER_CHECKOUT_ENABLED` | `0` | `1` enables Runner checkout completion reporting. Requires `SOURCES_ENABLED=1`. |
| **Runner Ladder** | `SAILLET_RUNNER_BUILD_INPUTS_ENABLED` | `0` | `1` enables cross-runner build input handoff. Requires `CHECKOUT_ENABLED=1`. |
| **Runner Ladder** | `SAILLET_RUNNER_EXECUTION_FACTS_ENABLED` | `0` | `1` enables `execute-build` start, redacted logs, artifacts, and completion endpoints. Requires `BUILD_INPUTS_ENABLED=1`. |
| **Agent mTLS** | `SAILLET_AGENT_CA_DIR` | `<SAILLET_DATA_DIR>/keys/agent-ca` | Dedicated Ed25519 Agent client CA directory (`init-agent-ca`). |
| **Agent mTLS** | `SAILLET_AGENT_ADDR` | *(disabled)* | Dedicated TLS 1.3 mTLS listener for `saillet-agent` (e.g., `0.0.0.0:8444` or `127.0.0.1:9444`). |
| **Agent mTLS** | `SAILLET_AGENT_TLS_CERT` | *(unset)* | Unexpired `serverAuth` PEM certificate with DNS/IP SAN for Agent TLS listener. |
| **Agent mTLS** | `SAILLET_AGENT_TLS_KEY` | *(unset)* | `0600` regular private key file (no symlinks) matching `SAILLET_AGENT_TLS_CERT`. |
| **Agent mTLS** | `SAILLET_AGENT_TLS_CA` | *(sibling `ca.pem`)* | Optional CA PEM file embedded in one-click Agent enrollment commands (`server-ca.crt`). |
| **Agent mTLS** | `SAILLET_AGENT_PUBLIC_URL` | *(derived)* | Explicit HTTPS URL returned to nodes as `agent_endpoint` (defaults to `https://<SAILLET_PUBLIC_URL host>:<SAILLET_AGENT_ADDR port>`). |
| **Agent mTLS** | `SAILLET_AGENT_BIN_PATH` | *(executable dir)* | Path to `saillet-agent` binary served by `GET /downloads/saillet-agent` (falls back to `<dir(saillet)>/saillet-agent`). |
| **Offline/Backup** | `SAILLET_OFFLINE_PUBLIC_KEY_FILE` | *(unset)* | Default Ed25519 public key PEM path used to verify offline delivery packages when not pasted in UI/API. |
| **Offline/Backup** | `SAILLET_RELEASE_STATUS_FILE` | `deploy/release-status.json` | Path override for milestone gate flags surfaced by `GET /api/v1/system/compatibility`. |
| **Offline/Backup** | `SAILLET_BACKUP_DIR` | *(CLI arg / auto)* | Default output directory for `saillet backup` or input directory for `saillet verify-backup`. |
| **Offline/Backup** | `SAILLET_RESTORE_DIR` | *(CLI arg / temp)* | Default restore drill target directory for `saillet verify-backup`. |

### 2.5 Health Probes & Nginx Reverse Proxy Configuration

#### Health Endpoints

- **`GET /healthz`**: Process liveness probe returning `200 OK` (`{"status":"alive"}`) as soon as the HTTP router is up.
- **`GET /readyz`**: Readiness probe that pings the database (`conn.PingContext`) and runs `migrations.Verify` across all compiled migrations. Returns `200 OK` (`{"status":"ready"}`), or `503 Service Unavailable` with `DATABASE_UNAVAILABLE` / `MIGRATION_REQUIRED` if the database is unreachable or unmigrated.

#### Production Nginx Reverse Proxy Configuration

When terminating TLS in front of `saillet`, you **must** disable proxy buffering and use HTTP/1.1 with extended read timeouts. Otherwise:
- **Real-time SSE container logs** (`/api/v1/environments/:id/logs/stream`) will stall or arrive in delayed bursts because Nginx buffers upstream responses by default instead of flushing each SSE frame immediately.
- **Large Git pushes and OCI layer uploads** (up to 256 MiB+ payloads) will fail with `413 Request Entity Too Large` or time out prematurely.

```nginx
server {
    listen 443 ssl http2;
    server_name platform.example.com;

    ssl_certificate     /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/privkey.pem;

    # Allow large OCI layer blobs and Git Smart HTTP packfiles
    client_max_body_size 300m;

    location / {
        proxy_pass http://127.0.0.1:8688;

        # Mandatory for real-time SSE pod logs and streaming Git/OCI transfers
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;

        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

> [!IMPORTANT]
> Set `SAILLET_PUBLIC_URL=https://platform.example.com` (matching the exact scheme and host) so browser `Origin` checks and OCI Bearer token `realm` redirects work seamlessly. Keep `SAILLET_RUNNER_ADDR` and `SAILLET_AGENT_ADDR` exposed directly via TCP TLS 1.3 (or L4 TCP passthrough) because `saillet` validates native mTLS client certificates directly and never trusts forwarding headers for Runner/Agent mTLS.

---

## 3. Projects, Users, Permissions & Personal Credentials

### 3.1 Projects (`/projects`)

Projects isolate repositories, pipelines, OCI registries, applications, clusters, monitoring rules, and credentials.

1. **Create Project**: Click **`New Project`**, enter:
   - **Project Name**: Up to 100 characters.
   - **Project Slug**: Immutable 2–48 lowercase slug matching `^[a-z][a-z0-9-]{1,47}$` (e.g., `order-center`).
   - **Description**: Up to 1,000 characters.
   - Saillet automatically grants the creator full project access (`project_owner`) and creates a **Default Team** with a stable ID.
2. **Edit & Delete Project**: From the card's `...` menu, choose **`Edit Project`** (`If-Match` revision locked) or **`Delete Project`**. Deletion is blocked (`409 PROJECT_NOT_EMPTY`) until all Kubernetes clusters / Docker pools, applications, pipelines, OCI repositories, and Git repositories in that project are removed.
3. **Manage Project Members**: Click **`Members`** (`View Members`) to add existing active platform users (`Add Member (Full Access)`) or **`Remove`** members. Removing the last `project_owner` is blocked (`409 LAST_OWNER_REQUIRED`).

### 3.2 Permissions (`/permissions`)

The **Permissions** workspace contains three tabs: **`Users & Permissions`**, **`5D Resource Policies`**, and **`Role Capability Matrix`**.

#### Users & Permissions (`system_admin` only)

- **`New User`** (`New User & Permissions`):
  - Enter **Username** (2–48 char slug), **Display Name**, **Initial Password** (12–128 chars, sets `must_change_password=true`), and **System Role** (`Standard User (user)` or `System Admin (system_admin)`).
  - Use the **Assign Project Permissions** matrix directly inside the modal to grant `Full Project Access` per project at creation time.
- **`Edit / Permissions`** (`Edit User & Permissions`):
  - Update Display Name, System Role (cannot demote your own currently signed-in admin account), optional **Reset Password** (sets `must_change_password=true` and immediately revokes all active sessions), and update the **Project Permission Matrix** (`Full Project Access` or `None (No access)`).
- **`Disable` / `Enable`**:
  - Disabling an account immediately revokes all active sessions **and** all Personal Access Tokens (`git:read` / `git:write`). You cannot disable your own active admin account (`SELF_DISABLE_DENIED`).

![Permissions Workspace: Users and Assigned Project Permissions](./images/manual/en-US/03-permissions.png)

*Figure 3: Permissions workspace (`Users & Permissions` tab) displaying system roles, `Must Reset Pwd` status, per-project `Full Project Access` badges, and account lifecycle actions.*

#### 5D Resource Policies (`PolicyManager`)

Beyond coarse project membership, **5D Resource Policies** use Casbin (`Default Deny · Explicit Deny Wins · Allow Rules Union`) to govern fine-grained boundaries across **5 dimensions**:

1. **Subject**: `Project Role`, `Specific User`, `Project Team`, or `Global Group` (`subject_type` + `subject_id`).
2. **Action**: `read`, `write`, `deploy`, `exec`, `delete`, `approve`, `manage`, or `*`.
3. **Resource Type**: `k8s_pod`, `k8s_deployment`, `k8s_service`, `k8s` / `kubernetes`, `docker` / `container`, `pipeline`, `repository`, `registry`, `environment`, or `*`.
4. **Scope (Cluster / Namespace / API Group / Subresource)**: Target `cluster_id` (`*` or specific cluster), `namespace` (`*` or e.g. `default`), and optional API fields (`api_group`, `subresource`, `resource_id`).
5. **Label Selector**: Optional `match_labels` (key/value pairs such as `app=web`) or `match_expressions`.

- **Effect**: Choose **`Allow`** (`allow`) or **`Explicit Deny (Highest Priority)`** (`deny`). Any matching `deny` policy overrides all `allow` rules.
- **Dry-Run Evaluator**: Click **`Evaluate`** to invoke `POST /api/v1/policies/evaluate` for the current user across a test action, resource type, cluster, namespace, and label pair, returning `Allowed` / `Denied` with an exact evaluation reason (`explicit_deny`, `allowed_by_policy`, `default_deny`, or `system_admin`).
- **Teams Tab**: Switch to **`Teams`** and click **`New Team`** to create named project teams (`project_id`-scoped) whose Team IDs can be used as subjects in 5D policies.

#### Role Capability Matrix

Saillet uses a simplified **two-tier project authorization model** (`system_admin` vs. full-access project member) with strict cross-project isolation (non-members receive `404 NOT_FOUND` so project existence is never leaked):

| Capability & Resource | `system_admin` | Project Creator & Members |
| :--- | :---: | :---: |
| View all projects platform-wide, manage users & system settings (`system_admin`) | Allow | Deny |
| Create own projects (`project:create`, auto-granted full project access) | Allow | Allow |
| Edit owned/joined projects & add/remove project members (`project:edit` / `member:manage`) | Allow | Allow |
| Project Git repos, MRs, pipelines & OCI registry (`repo:*` / `pipeline:*` / `registry:*`) | Allow | Allow |
| App deploy, runtime ops & rollback in project (`deploy` / `rollback`) | Allow | Allow |
| Project Docker hosts, Kubernetes clusters & monitoring (`cluster:*` / `node:*`) | Allow | Allow |

### 3.3 Personal Access Tokens (PAT) & SSH Keys

Open the **`Personal Access Tokens`** drawer from the top-right User Avatar menu (**`Access Tokens & SSH Keys`**) or from any repository's clone banner (**`Manage Tokens & SSH Keys →`**):

1. **Personal Access Tokens (`slt_...`)**:
   - **Token Name**: Descriptive label (e.g., `Workstation Git`).
   - **Project**: Strictly scoped to **one project** (`project_id`).
   - **Validity (Days)**: **1–365 days**.
   - **Scopes**: Includes **`Git Read`** (`git:read`) by default; optionally check **`Allow Push (Git Write)`** (`git:write`) to permit HTTPS pushes and OCI Registry logins.
   - **One-Time Display**: The plaintext `slt_...` secret is displayed **only once** immediately upon creation (only its SHA-256 hash is stored server-side). Click **`Copy Token`** and **`Saved, Dismiss`**. If lost, click **`Revoke`** → **`Confirm Revoke`** and create a new token.
2. **SSH Public Keys (`SSHKeys`)**:
   - Click **`Add SSH Key`**, provide a **Key Title**, and paste a **single-line OpenSSH public key** (`~/.ssh/id_ed25519.pub`).
   - Supported algorithms: **`ssh-ed25519`**, **`ecdsa-sha2-nistp256`**, **`ecdsa-sha2-nistp384`**, **`ecdsa-sha2-nistp521`**, and **`ssh-rsa` (`>=2048`-bit)**.
   - Displays **SHA256 Fingerprint**, **Last Used** timestamp, and **Status** (`Active` / `Revoked`). Click **`Revoke`** to immediately block Git SSH access using that key. Native Git SSH restricts sessions strictly to controlled Git transport commands with zero host shell access.

---

## 4. Source Repositories, Code Browsing, Merge Requests & External Integrations

### 4.1 Built-in Git Repositories (`/repositories`)

- **Create Repository**: Click **`New Built-in Repo`** and provide a 2–48 char lowercase slug. The API returns `202 Accepted` while the background reconciler initializes the bare Git repository on disk (every 2s), displaying an inline progress banner (`Repository init: Pending · Planned` → `Succeeded`).
- **Smart HTTP Transport**: Clone and push at:
  ```text
  <SAILLET_PUBLIC_URL>/git/<project-slug>/<repository-name>.git
  ```
  Authenticate using your Saillet **username** and a single-project **PAT (`slt_...`)** as the password (never embed credentials in the URL).
- **Native Git SSH Transport**: When `SAILLET_GIT_SSH_ADDR` is configured (e.g., `:2222`), push and pull passwordlessly using a registered user SSH key (`git@<host>:<project-slug>/<repository-name>.git` or `ssh://git@<host>:<port>/<project-slug>/<repository-name>.git`).

### 4.2 Repository Browser Drawer (4 Sub-tabs)

Click any ready repository row (or **`View`**) to open the **Repository Browser**, featuring the private clone/protection banner and **4 sub-tabs**:

1. **`Code`**:
   - Switch branches or tags via the top-right ref dropdown (`refs/heads/...` / `refs/tags/...`) and navigate directory breadcrumbs (`repo / dir / file`).
   - Viewing a file displays line-numbered syntax text with **`Copy`** and **`Download Raw`** (`/api/v1/repositories/:id/raw`, up to **32 MiB**).
   - **Large Text & Binary Handling**: Text blobs larger than **256 KiB** display a safe UTF-8 prefix preview of the first 256 KiB with a warning banner prompting raw download; binary blobs display a download notice (`Download File`) instead of garbled text; symlinks and submodules are never expanded server-side.
2. **`Commits`**:
   - Displays paginated commit history (**30 commits per page** with **`Load Older Commits`** anchored to a consistent snapshot SHA).
   - Click any short commit SHA chip to browse the repository tree at that exact commit, or click **`View Diff`** to compare the commit against its first parent.
3. **`Compare`**:
   - Searchable **`Base`** and **`Head`** dropdowns grouped into **`Branches / Tags`** and **`Recent Commits`** (or paste any full SHA/ref), plus a **`⇄`** swap button and **`Compare`** button.
4. **`Merge Requests / Rules`**:
   - **Merge Requests**: Click **`New Merge Request`** (`title`, `source_branch`, `target_branch`, `description`). Inside an MR:
     - **`Check`**: Computes a real non-mutating candidate merge tree via `git merge-tree --write-tree` and reports `Mergeable` or `Conflicted`.
     - **`Code Reviews`**: Submit **`Approve`**, **`Request Changes`**, or **`Comment`** decisions (stale reviews after head updates are marked `Outdated`).
     - **`Build & Status Checks`**: Report or inspect external/CI checks (e.g., `ci/build` as `Passed`, `Pending`, or `Failed`).
     - **`Merge`** / **`Close`**: Enforces `If-Match` revision locking, branch protection checks, and atomic reference update via `git update-ref --stdin`.
   - **Branch Rules**: Switch to **`Branch Rules`** and click **`New Rule`** to add protection rules by pattern (e.g., `release/*`), setting **`Min Peer Approvals`** and **`Require Checks`**. Default branches and protected branches strictly block direct push, non-fast-forward force push, and branch deletion via `saillet git-check-hook`.

#### `DiffViewer` Capabilities

Both **`Compare`** and **`Merge Requests`** render diffs using `DiffViewer`:
- Toolbar showing **`N changed file(s) · +X / -Y`**, **`Collapse All`** / **`Expand All`**, and **`Split`** ↔ **`Unified`** side-by-side/inline toggle.
- Per-file collapsible cards with status pills (**`Added`**, **`Deleted`**, **`Modified`**, **`Renamed`**, **`Binary`**) and per-file `+ / -` line counts.

![Repository Browser: Version Compare and Split DiffViewer](./images/manual/en-US/04-repo-diff.png)

*Figure 4: Repository Details drawer showing the private clone and branch protection banner, the `Compare` branch/commit selector, and the side-by-side Split `DiffViewer`.*

### 4.3 External Code Sources (`Connect Source` / `Settings -> External Sources`)

Click **`Connect Source`** (or switch to **`External`** under `Repositories`, or **`External Sources`** under `Settings`) to manage read-only external repositories across three sub-tabs:

1. **`Endpoints`** (`system_admin` creates via `ProviderEndpoints`): Register trusted **HTTPS** API base URLs (e.g., `https://api.github.com`, `https://gitlab.example.com/api/v4`, or a Generic Git HTTPS prefix) with optional **`Allowed Intranet CIDRs`** for SSRF defense (loopback, link-local, and cloud metadata IPs are always blocked, and redirects are never followed with credentials).
2. **`Credentials`**: Store project-scoped HTTP tokens encrypted at rest via `SAILLET_MASTER_KEY_FILE` (write-only—raw secrets are never returned). Supports **`Rotate`** (`If-Match` revision + automatic marking of linked connections as `Credential Rotated · Retest`) and **`Revoke`**.
3. **`Connections`**: Bind an Endpoint + Credential (plus explicit repository HTTPS URL for `Generic Git`), then run **`Test Connectivity`**, **`Fetch Repositories`**, inspect branches/tags, and resolve commit SHAs.

> [!NOTE]
> **Supported vs. Disabled Adapters**: **GitHub**, **GitLab**, and **Generic HTTPS Git** are active read-only connectors. **Alibaba Codeup** and **Gitee** configurations can be saved in `Endpoints`/`Credentials`, but connectivity tests and repo reads remain explicitly disabled (`external_codeup: false`, `external_gitee: false`) pending verified header authentication contracts.

### 4.4 Webhooks (`Settings -> Webhooks`)

Under **`Settings -> Webhooks`**, manage inbound Git events per project:
- Click **`New Webhook`**, select provider (`GitHub`, `GitLab`, `Generic HMAC Webhook`, or `Internal Repository`), enter branch filter (`target_ref`, e.g., `refs/heads/main`), and optionally provide a secret (or let Saillet generate one).
- The callback URL (`/api/v1/webhooks/:provider/:id`) and HMAC secret are shown once upon creation.
- Inspect incoming deliveries in the **Event Inbox** (`Processed`, `Dispatched`, `Succeeded`, `Replayed`, `Pending`, `Failed`, `Ignored`, `Duplicate`) and click **`Replay`** on failed deliveries.

---

## 5. Pipelines & 12 Built-in Standard Build Templates

### 5.1 Pipelines Workspace (`/pipelines`)

The **`Pipelines`** workspace provides three top-level tabs:
- **`Pipelines`**: Project pipeline list (click any pipeline row or **`Configure`** to enter the Visual Builder; click **`Run`** or **`Delete`**).
- **`All Runs`**: Cross-pipeline run history for the active project.
- **`Build Templates`**: Interactive catalog of all **12 `@sha256`-pinned built-in templates** (`Render Preview` to inspect both the rendered **7-Step Delivery DAG JSON** and **Multi-stage Dockerfile**).

### 5.2 Visual 3-Step Pipeline Builder (No-Approval Streamlined Flow)

> [!NOTE]
> **No-Approval Streamlined Mode**: Saillet's Live Console operates in streamlined no-approval mode (`pipeline_approvals: false` in `/api/v1/system/capabilities`). The Visual Builder intentionally omits manual approval gates for direct CI/CD delivery, and the backend automatically completes any legacy queued `approval` steps once upstream dependencies succeed.

Inside a pipeline's **`Visual Configuration`** tab:

1. **Step 1 — `1. Workflow Steps (Scan Optional)`**:
   - Fixed upstream stages: **`checkout`** → **`build`**.
   - Toggleable downstream stages:
     - **`Push`**: **On** by default (`push` step).
     - **`Scan (Optional)`**: **Off** by default (`scan` step, skipped for faster dev iterations or enabled as a Trivy gate).
     - **`Deploy`**: **Off** by default (appends **`deploy`** → **`verify`** stages targeting an application environment).
2. **Step 2 — `2. Language Packaging & Dockerfile Source`** (3 Build Sources):
   - **Mode 1: `Language Stack Builder`** — Pick any of the **12 `@sha256`-pinned standard templates** below, tune language-specific fields, **`Context Dir`**, and **`Container Port`**, click **`Preview Generated Dockerfile`**, or click **`Customize in Online Dockerfile Editor`** to copy the generated multi-stage Dockerfile into inline editing mode.
   - **Mode 2: `Pick from Git Repo`** — Browse the linked Git repository's live file tree by branch/tag, preview files inline, and click any `Dockerfile` to select its path alongside **`Context Directory`**.
   - **Mode 3: `Online Dockerfile Editor`** — Edit or paste a custom Dockerfile directly inside Saillet (or click **`Fill <template> Template`** to seed from any built-in stack).
3. **Step 3 — `3. Push Registry & Deployment Target`**:
   - Select **`Target OCI Repository`** and **`Push Image Tag`** (when `Push` is enabled), and **`Deploy Environment`** (when `Deploy` is enabled).
   - Click **`Save New Version (vN)`** (`If-Match` optimistic revision lock) or **`Save & Run Now`**.

![Visual Pipeline Builder and 12 Standard Build Templates](./images/manual/en-US/05-pipelines-builder.png)

*Figure 5: Visual 3-step pipeline builder displaying Step 1 workflow toggles (`Push`, optional `Scan`, `Deploy`) and Step 2 `Language Stack Builder` with all 12 built-in templates and JDK/Maven mirror options.*

### 5.3 Complete Reference: 12 Built-in Standard Build Templates

All 12 built-in templates enforce `@sha256` digest-pinned base images (rejecting `:latest`), reject shell metacharacters (`;&|$\`<>(){}\'"`), and configure **non-root runtime execution** (`USER 10001:10001`, `101:101`, `1000:1000`, or `www-data`) with built-in `EXPOSE` and `HEALTHCHECK` directives (`cpp` omits `HEALTHCHECK` in the minimal `debian:bookworm-slim` runtime):

| Template ID | Build Image (`@sha256` pinned) | Runtime Image (`@sha256` pinned) | Key Parameters & Supported Mirrors/Tools | Default Port & Health Path |
| :--- | :--- | :--- | :--- | :--- |
| **`java-jar`** | `maven:3.9.9-eclipse-temurin-21-alpine` `@sha256:6b2f6c...` | `eclipse-temurin:21-jre-alpine` `@sha256:1a2b3c...` | `JDK Version` (`21`/`17`/`11`/`8`), `Maven Mirror` (`aliyun`, `huawei`, `tencent`, `official`, or custom URL), `Build Command` (`mvn -B -DskipTests package`), `Artifact Path` (`target/*.jar`), `JVM Options` (`-Xms256m -Xmx512m`) | `:8080` `/actuator/health` |
| **`java-gradle`** | `gradle:8.10-jdk21-alpine` `@sha256:8b9c0d...` | `eclipse-temurin:21-jre-alpine` `@sha256:1a2b3c...` | `JDK Version` (`21`/`17`/`11`/`8`), `Gradle Task` (`bootJar`), `Build Command` (`gradle --no-daemon -x test bootJar`), `Artifact Path` (`build/libs/*.jar`), `JVM Options` | `:8080` `/actuator/health` |
| **`java-war`** | `maven:3.9.9-eclipse-temurin-21-alpine` `@sha256:6b2f6c...` | `tomcat:10.1-jre21-temurin-jammy` `@sha256:2b3c4d...` | `JDK Version`, `Maven Mirror`, `Build Command`, `Artifact Path` (`target/*.war`), `JVM Options`; deploys to `/usr/local/tomcat/webapps/ROOT.war` | `:8080` `/healthz` |
| **`go`** | `golang:1.23-alpine` `@sha256:5e6f7a...` | `alpine:3.21` `@sha256:6f7a8b...` | `Main Package` (`.`), `Binary Name` (`app`), `GOARCH` (`amd64` \| `arm64`), `GOPROXY` (`https://goproxy.cn,direct`), `CGO_ENABLED` (`0` default) | `:8080` `/healthz` |
| **`node-static`** | `node:22-alpine` `@sha256:3c4d5e...` | `nginxinc/nginx-unprivileged:1.27-alpine` `@sha256:4d5e6f...` | `Package Manager` (`npm` \| `pnpm` \| `yarn`, lockfile-enforced with `--ignore-scripts`), `Dist Dir` (`dist`), `NPM Registry`, `Build Command` | `:8080` `/` |
| **`node-server`** | `node:22-alpine` `@sha256:3c4d5e...` | `node:22-alpine` `@sha256:3c4d5e...` | `Package Manager` (`npm` \| `pnpm` \| `yarn`), `Start Command` (`node server.js`), `NPM Registry`, `Build Command`; sets `NODE_ENV=production` | `:3000` `/healthz` |
| **`python`** | `python:3.12-slim` `@sha256:7a8b9c...` | `python:3.12-slim` `@sha256:7a8b9c...` | `Package Manager` (`pip` \| `uv`), `Server` (`uvicorn` \| `gunicorn`), `Entrypoint Module` (`app.main:app`), `Pip Index URL`; isolated `/opt/venv` | `:8000` `/healthz` |
| **`dotnet`** | `mcr.microsoft.com/dotnet/sdk:8.0-alpine` `@sha256:9c0d1e...` | `mcr.microsoft.com/dotnet/aspnet:8.0-alpine` `@sha256:0d1e2f...` | `Project File` (`.`), `Assembly Name` (`App.dll`); runs `dotnet publish -c Release -o /out --no-self-contained` | `:8080` `/healthz` |
| **`rust`** | `rust:1.83-alpine` `@sha256:a1b2c3...` | `alpine:3.21` `@sha256:6f7a8b...` | `Binary Name` (`app`), `Build Command` (`cargo build --release --locked ...`) | `:8080` `/healthz` |
| **`php`** | `composer:2.8` `@sha256:b2c3d4...` | `php:8.3-apache-bookworm` `@sha256:c3d4e5...` | `Web Root` (`public`), `Build Command` (`composer install --no-dev --optimize-autoloader --no-interaction`) | `:8080` `/healthz` |
| **`cpp`** | `gcc:14.2-bookworm` `@sha256:d4e5f6...` | `debian:bookworm-slim` `@sha256:e5f607...` | `Binary Name` (`app`), `Build Command` (`cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j ...`) | `:8080` (`/healthz` config) |
| **`ruby`** | `ruby:3.3-alpine` `@sha256:f60718...` | `ruby:3.3-alpine` `@sha256:f60718...` | `Start Command` (`bundle exec rails server -b 0.0.0.0 -p 3000`), `Build Command` (`bundle config set without development test && bundle install --jobs 4`) | `:3000` `/healthz` |

### 5.4 Version History & Run Inspection

- **`Version History`**: Displays every immutable pipeline version (`v1`, `v2`, ...), its canonical `Input Hash`, and build mode. Click **`Load into Builder`** to hydrate the Visual Builder from any historical version.
- **`Pipeline Run & Execution Logs` Drawer** (`820px` wide):
  - Shows overall run status, `source_ref @ commit_sha`, and **`Cancel`** (for `queued`/`running`/`waiting_approval` runs, `If-Match` revision locked) or **`Retry`** (for `failed`/`canceled` runs, preserving the original immutable commit/version inputs).
  - **Step Execution Table**: Step ID, Type, Status, and Attempt number (every step enforces a **60–1800s** timeout, defaulting to `1800s`).
  - **Execution Logs (Secrets Redacted)**: Automatically redacts `Bearer` tokens, `slt_`/`sltask_` tokens, and PEM private keys; supports **`Auto 3s`** polling toggle, manual **`Refresh`**, and **`Filter logs…`**.
  - **Artifacts Table**: Lists uploaded build artifacts (`oci-layout`, SHA-256 prefix, byte size).

> [!NOTE]
> **Runner Execution Boundary**: While `saillet-runner execute-build` (`SAILLET_RUNNER_EXECUTION_FACTS_ENABLED=1`) streams live logs and artifacts over mTLS, automated server-side scheduler dispatch of `build` jobs remains gated (`pipeline_execution: false` and `runner_execution: false` in `/api/v1/system/capabilities`).

---

## 6. OCI Registry, Vulnerability Scanning & PDF Reports

### 6.1 Project Logical Quota Ledger & Repositories (`/registry`)

When `SAILLET_OCI_UPSTREAM_URL` is configured (typically pointing to **Zot**), `saillet` exposes an Ed25519 JWT Bearer token service (`/api/v1/registry/token`) and `/v2/` governance gateway:

- **Project Logical Quota Ledger**: Displays `Used Storage`, `Reserved` (in-flight chunked uploads), `Total Quota` (default 10 GiB), and `Available` bytes with color-coded progress thresholds (**warning** at `>= 75%`, **danger** at `>= 90%`).
- **Repositories (`Repositories` tab)**:
  - Click **`New Repository`** to create a repository (`private`, `internal`, or `public`).
  - Click **`Browse`**, **`Edit`** (`visibility` / `description`), or **`Delete`** (deletion is blocked if any tag in the repository holds an active retention Pin).

![OCI Image Registry: Quota Ledger and Repositories](./images/manual/en-US/06-registry.png)

*Figure 6: Image Registry workspace showing KPI cards, the Project Logical Quota Ledger progress bar, and the private OCI Image Repositories table.*

> [!WARNING]
> **BuildKit Push Requirement (`oci-mediatypes=true`)**: When pushing images to Saillet's Zot-backed `/v2/` gateway using `buildctl`, you **must** include `,oci-mediatypes=true` on the `--output` specification:
> ```sh
> buildctl build ... \
>   --output type=image,name=<registry-host>/<project-slug>/<repo>:<tag>,push=true,oci-mediatypes=true
> ```
> Omitting `oci-mediatypes=true` causes BuildKit to emit legacy Docker schema2 media types that Zot / Saillet reject with **HTTP `415 Unsupported Media Type`**.

### 6.2 Tag Inspection & Tarball Export

Inside a repository (**`Browse`**), each tag row shows `Tag`, `Digest` (`sha256:...`, click to copy), `Size`, `Pin` status, `Latest Scan`, and `Updated At` with five actions:

- **`Inspect`**: Opens the **`Image Inspect & Layers`** drawer displaying Repository, Tag, OS/Arch, Total Size, WorkDir, Exposed Ports, full `Digest`, `Entrypoint / Cmd`, ordered Layers table (`#`, Layer Digest, Size, Media Type), and **`Environment Variables (Redacted)`**.
- **`Download Tar`**: Streams a Docker/OCI-compatible `.tar` archive via `GET /api/v1/registry/repositories/:id/images/:ref/export`.
- **`Scan`**: Opens the manual CVE scanner pre-filled with the tag and digest.
- **`Pin`**: Opens the Pin modal pre-filled with the tag's digest.
- **`Delete`**: Deletes the tag (blocked if protected by an active Pin).

### 6.3 Vulnerability Scanning & Bilingual PDF Reports

Under **`Security Scans & PDF`** (or via tag **`Scan`**):

1. Click **`Run Manual Scan`** (`POST /api/v1/projects/:id/registry/scans/run`) using **`saillet-cve-scanner/1.0`**.
2. Choose **Vulnerability Advisory Source**:
   - **`Auto (Online OSV.dev + CVE.org + Built-in CVE Catalog)`** (`auto`): Queries OSV.dev batch/detail APIs, maps aliases to `https://www.cve.org/CVERecord?id=...`, and merges curated built-in CVEs.
   - **`Offline Built-in CVE Catalog Only (Air-gapped safe)`** (`offline_builtin`): Evaluates installed OS/language packages strictly against the embedded offline CVE rule DB with zero outbound internet calls.
3. Click **`Details`** to open the **`Security Vulnerability Report`** drawer showing severity counts (`Critical`, `High`, `Medium`, `Low`), Scanner engine, Intel Source, OS Distro, Packages Found, and the **Detected Vulnerabilities** table with clickable `cve.org` links and localized **Title & Remediation** hints.
4. Click **`PDF Report`** (`PDF (EN)` / `PDF (ZH)`) to download a formatted PDF vulnerability report via:
   ```text
   GET /api/v1/registry/scans/:id/report.pdf?lang=en-US|zh-CN
   ```
   The `lang` query parameter automatically follows the active Console UI locale (`en-US` or `zh-CN`).

### 6.4 Retention Pins & Cleanup Policies

- **`Pins` Tab**:
  - Click **`Add Pin`** to lock any digest manually (`Repository`, `Pin Tag`, `Image Digest`, `Reason`), or **`Release`** to lift a manual pin.
  - **Automatic Release Pins**: Active application deployments automatically create system pins prefixed with **`_platform_release_<releaseID>`** (`source_kind: release`). Users cannot manually forge or delete `_platform_release_*` pins (`RESERVED_PIN_PREFIX`); they are released automatically only when superseded or rolled back.
- **`Retention` Tab**:
  - Click **`Configure Policy`** to set **`Repository Scope`** (blank = project-wide default), **`Keep Last N`** (0–1000, default 15), and **`Max Age (Days)`** (0–3650, default 30).
  - Click **`Preview`** to calculate candidate tags and estimated reclaimed bytes without deleting anything, then **`Execute`** to prune eligible unpinned tags (active pinned digests are always exempt).

> [!NOTE]
> **Registry Robot Accounts**: Pull-only Registry Robot accounts (`srr_...` credentials with 24-hour secret rotation overlap and `registry.robot.*` audit events) are implemented in the backend API (`registry_robots`), though there is currently no standalone Robot management tab in the Live Console UI.

---

## 7. Releases, Kubernetes Live Ops & Real-Time SSE Container Logs

### 7.1 Immutable `Config Versions` & `Secrets`

Before deploying releases (under **`Releases`** / `/applications`):
- **`Config Versions` Tab**: Click **`New Config`** to save a named JSON key-value map (e.g., `{"APP_ENV":"production"}`). Each save creates an immutable version (`v1`, `v2`, ...) injected as container environment variables. Delete is supported when unused.
- **`Secrets` Tab**: Click **`New Secret`** to encrypt a JSON key-value map (e.g., `{"API_KEY":"change-me"}`) using AAD-bound AES-256-GCM (`AEAD`). Plaintext is never returned by any read API; secrets are decrypted only in-memory when applying a release to a target workload.

### 7.2 Applications, Environments & `Deploy Release`

1. **`New App`** (`Applications & Releases` tab):
   - Enter **`App Name`**, **`Slug`** (auto-derived `^[a-z][a-z0-9-]{1,47}$`), optional **`Default OCI Repository`** and **`Default Image Tag`**.
   - Keep **`Create Initial Deployment Environment`** enabled to initialize an environment in the same flow (`Env Name`, `Target Runtime`: `Kubernetes` or `Docker Host`, `Cluster / Pool`, and **`Namespace`** with automatic live dropdown discovery via `GET /api/v1/clusters/:id/namespaces`, or `Docker Node ID`). All environments use streamlined `require_approval: false`.
2. **Multi-Environment Management**: Inside an application (**`Manage`**), switch between environment cards, add environments (**`New Env`**), choose **`Rolling Update`** or **`Recreate`** deployment strategy, **`Edit`**, or **`Delete`**.
3. **`Deploy Release`**:
   - Select **`OCI Repository`** and **`Select Image Tag`**—Saillet automatically resolves and pins the immutable **`sha256:` Image Digest** (expand **`Auto-pinned Image Digest`** only if overriding manually).
   - Configure **`Replicas`** (1–5 in initial deploy modal), **`Memory Limit`** (`128Mi`, `256Mi`, `512Mi`, `1Gi`, or custom), **`Container Port`** (e.g., `8080`), optional **`NodePort (Optional 30000-32767)`** (automatically creates/updates a Saillet-managed `NodePort` Service targeting the Deployment pods), and optional **`Config Version`** / **`Secret Version`** bindings.
   - Click **`Submit Release`**. When `SAILLET_REAL_PUBLISHER=1`, Saillet applies the Kubernetes `apps/v1` Deployment (and optional `NodePort` Service) over HTTPS, verifies `observedGeneration` and `availableReplicas`, and automatically pins the digest with `_platform_release_<releaseID>`.

### 7.3 Kubernetes Live Operations (`Runtime & Live Logs`)

Selecting a Kubernetes environment and clicking **`Runtime & Live Logs`** provides live operational controls backed by the encrypted kubeconfig:

- **Deployment Summary Bar**: Displays `Deployment: <name>`, `ns: <namespace>`, live **`ready/replicas Ready`** badge, and running image digests, plus three live buttons:
  - **`Scale`**: Opens **`Scale Replicas`** modal (**0–20** replicas; setting `0` scales Pods down to zero).
  - **`Restart`**: Triggers a Kubernetes rolling restart (after confirmation) by updating the `saillet.io/restarted-at` Pod template annotation.
  - **`Refresh`**: Re-queries live Deployment, Pods, and Kubernetes Events.
- **Pod Table & Events**: Lists each Pod (`Name`, `Node`, `Phase / Ready`, `Restarts`, `Pod IP`, and **`View Logs`** / **`Viewing Logs`** button) and the latest **6 `Recent Kubernetes Events`** (`Normal` / `Warning`).

#### Real-Time SSE Container Logs (`/api/v1/environments/:id/logs/stream`)

1. **Automatic Live Streaming & Auto-Scroll**:
   - Opening **`Runtime & Live Logs`** for a Kubernetes environment with running Pods automatically establishes an `EventSource`-style `fetch` SSE stream (`Accept: text/event-stream`) to `GET /api/v1/environments/:id/logs/stream` (processing `meta`, `log`, `end`, and `error` frames) and **auto-scrolls** to the bottom as new lines arrive.
   - The toolbar status pill shows the stream state:
     - **`Live`** (pulsing green dot): Stream active and auto-scrolling.
     - **`Scroll Paused`** (amber dot): Stream active, auto-scroll paused while user reads history.
     - **`Connecting...`**: Establishing stream.
     - **`Disconnected`** / **`Idle`**: Stream ended or errored (auto-reconnects after 2.5s when auto-scroll is active).
2. **Pause & Resume Auto-Scroll**:
   - **Pause**: Click **`Pause Scroll`** in the toolbar **or** scroll upward inside the log viewport (`> 32px` above the bottom). Auto-scroll pauses immediately without disturbing your scroll position while incoming log lines continue buffering (buffer cap expands from **5,000 lines** in live mode to **20,000 lines** while paused) and incrementing the unread counter.
   - **Resume**: Click toolbar **`Resume (+N)`**, click the floating bottom-right **`↓ Resume · N new`** button (or **`Jump to bottom & resume`**), or scroll manually back to the bottom (`<= 16px`). The viewport jumps to the latest line, clears the unread counter, and resumes live auto-scrolling.
3. **Log Controls**: Switch **Pod**, switch **Container** (when a Pod has multiple containers), select tail depth (`50`, `200`, `500`, `1000` lines), filter live lines via **`Filter logs`**, **`Reconnect`**, **`Clear`**, **`Copy`**, or **`Download`** (`<pod>.log`).

![Kubernetes Runtime Operations and Live SSE Container Logs](./images/manual/en-US/07-releases-live-logs.png)

*Figure 7: Kubernetes `Runtime & Live Logs` view showing the Deployment summary bar (`Scale`, `Restart`, `Refresh`), Pod table, Recent Kubernetes Events, and real-time SSE `Live Container Logs` with the `Live` status pill and `Pause Scroll` control.*

### 7.4 Generational Rollback & `unknown_frozen` Recovery

- **`Releases & Rollback` Tab**: Displays generational release history (`#1`, `#2`, ...), active badge (`Active`), pinned digest, bound Config/Secret prefixes, and status. For any healthy or previously rolled-back historical generation, click **`Rollback Here`** to trigger an immutable generational rollback.
- **Freeze-on-Uncertain (`unknown_frozen`) Recovery**:
  - If a live Kubernetes apply or readiness verification encounters a network partition, API timeout, or ambiguous outcome, Saillet refuses to blindly retry and locks the environment in **`unknown_frozen`** (`Frozen (Unknown)`), disabling **`Deploy Release`**.
  - **Recovery Procedure**:
    1. Inspect the real cluster/host workload state directly (`kubectl` or **`Runtime & Live Logs`**).
    2. Click **`Confirm Healthy & Unfreeze`** (`target_state_healthy: true`) if the new release actually succeeded on the cluster, **or** **`Mark Failed & Unfreeze`** (`target_state_healthy: false`) to mark the uncertain release failed and unfreeze the environment for a safe rollback or redeploy.

---

## 8. Infrastructure: Kubernetes, Docker Hosts, Monitoring & Runner/Agent Ops

### Component Roles (`saillet`, `saillet-runner`, `saillet-agent`)

| Component | Binary / Image | Role & Deployment Location |
| :--- | :--- | :--- |
| **`saillet`** | `jamesshuai/saillet:v0.1.1` (or `./bin/saillet`) | **Required Control Plane**: Hosts Web Console, REST API, native Git, Pipelines, OCI `/v2/` gateway, secret vault, and Kubernetes publisher (default HTTP port `8688`, optional Git SSH `2222`). Run this alone for evaluation or small teams. |
| **`saillet-runner`** | `jamesshuai/saillet-runner:v0.1.1` (or `./bin/saillet-runner`) | **Optional Build Runner**: Runs on dedicated Linux build machines alongside BuildKit (`buildkitd`) + optional Trivy; connects over TLS 1.3 mTLS (`SAILLET_RUNNER_ADDR`, e.g., `8445` / `9443`) to execute container image builds outside the control plane. |
| **`saillet-agent`** | `jamesshuai/saillet-agent:v0.1.1` (or `./bin/saillet-agent`) | **Optional Node Agent**: Runs on target Docker hosts or K3s/Kubernetes nodes over TLS 1.3 mTLS (`SAILLET_AGENT_ADDR`, e.g., `8444` / `9444`) to stream real Linux `/proc` & disk telemetry, report existing cluster bootstrap credentials (`bootstrap-report`), and perform allowlisted Docker container / node operations. |

### 8.1 Kubernetes Clusters (`/kubernetes`)

Saillet provides **Rancher-style one-click Kubernetes cluster & node provisioning** as well as encrypted `kubeconfig` import for **K3s** and **standard Kubernetes (`kubeadm` / managed K8s)** clusters.

#### A. Rancher-Style One-Click Cluster & Node Bootstrap (`POST /api/v1/clusters/{id}/bootstrap-command`)

Create a cluster in **Infrastructure -> Kubernetes -> `New Cluster`** (or select an existing cluster), choose its **`Bootstrap Method`** (`bootstrap_method`), select a download mirror (**`cn`** for China mirrors or **`official`** for upstream), and generate copy-paste shell commands directly from the console (`POST /api/v1/clusters/{id}/bootstrap-command`):

1. **Plan A — `k3s_native` (K3s Native Binary)**:
   - **Master Initialization**: Generates a single shell command that installs K3s using the selected `cn` or `official` mirror, installs/enrolls `saillet-agent` over TLS 1.3 mTLS, and reports the cluster `kubeconfig` + Worker `node-token` back to Saillet.
   - **Worker Node Join**: Once the Master has reported join credentials (`has_join_config: true`), selecting **`Worker`** generates a one-click shell command that installs K3s Agent against `<MASTER_IP>:6443` and enrolls `saillet-agent` on the new node.
2. **Plan B — `k3s_docker` (Containerized K3s via `rancher/k3s`)**:
   - **Master & Worker Provisioning**: Runs K3s Server and K3s Agent inside `rancher/k3s` Docker containers (with `cn` / `official` mirror support), requiring **only Docker** on the host without modifying host systemd services—ideal for fast evaluation or multi-node VM/container testbeds.
3. **Plan C — `kubeadm` (Standard Kubernetes + Flannel CNI)**:
   - **Master & Worker Provisioning**: Generates single-command `kubeadm init --pod-network-cidr=10.244.0.0/16` + Flannel CNI initialization for control-plane nodes and `kubeadm join` + `saillet-agent` enrollment commands for Worker nodes (with `cn` / `official` mirror selection).

#### B. Existing Cluster Support (`Attach Existing Master` & `Configure Join Credentials`)

If you already have a running K3s or `kubeadm` cluster and do **not** want to reinstall it:

1. **`Attach Existing Master` (`saillet-agent bootstrap-report` via mTLS)**:
   - On an existing cluster record, generate the **`Attach Existing Master`** command (`POST /api/v1/clusters/{id}/bootstrap-command` with `existing_cluster: true`).
   - Running this command on the existing Master node installs/enrolls `saillet-agent` (if not already present) and executes **`saillet-agent bootstrap-report`** over TLS 1.3 mTLS to inspect the local K3s/kubeadm node, seal its `kubeconfig` and API endpoint into Saillet, and save Worker join credentials (`has_join_config: true`) without reinstalling or restarting workloads.
2. **`Configure Join Credentials` (`POST /api/v1/clusters/{id}/join-config`)**:
   - For clusters onboarded via **`Import Cluster`** (`kubeconfig` only), click **`Configure Join Credentials`** to manually enter and encrypt the cluster's Worker join credentials (`method`, `master_url`, `join_token`, `ca_cert_hash`, or `join_command`).
   - Once saved (`has_join_config: true`), you can generate one-click Worker node join commands via **`bootstrap-command`** (which calls `saillet-agent fetch-join-config` over mTLS) to scale out new Worker nodes on imported clusters.

#### C. Manual Setup Reference (K3s & `kubeadm`)

If you prefer running cluster installation steps manually outside the one-click generator:

1. **K3s (Manual Setup & Import)**:
   - **Master node** (allow TCP `6443` from workers and the Saillet control plane):
     ```sh
     curl -sfL https://get.k3s.io | sh -
     sudo systemctl status k3s --no-pager
     sudo cat /var/lib/rancher/k3s/server/node-token
     ```
   - **Worker nodes**:
     ```sh
     curl -sfL https://get.k3s.io | K3S_URL=https://<MASTER_IP>:6443 K3S_TOKEN=<NODE_TOKEN> sh -
     sudo k3s kubectl get nodes -o wide
     ```
   - **Export `kubeconfig` & import**:
     ```sh
     sudo sed "s/127.0.0.1/<MASTER_IP>/g" /etc/rancher/k3s/k3s.yaml > saillet-k3s.kubeconfig
     ```
     Paste `saillet-k3s.kubeconfig` into **Infrastructure -> Kubernetes -> `Import Cluster`**, click **`Inspect Live`**, and optionally click **`Configure Join Credentials`** (`POST /api/v1/clusters/{id}/join-config`) so future Workers can join via one-click commands.
2. **Standard Kubernetes (`kubeadm` — Manual Setup & Import)**:
   - **Prepare nodes**: Configure `containerd` (`SystemdCgroup = true`), disable swap (`sudo swapoff -a`), enable `br_netfilter` + IPv4 forwarding, install `kubelet`/`kubeadm`/`kubectl`, and open TCP `6443`.
   - **Initialize control-plane & install Flannel**:
     ```sh
     sudo kubeadm init --pod-network-cidr=10.244.0.0/16 --apiserver-advertise-address=<MASTER_IP>
     mkdir -p $HOME/.kube
     sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
     sudo chown $(id -u):$(id -g) $HOME/.kube/config
     kubectl apply -f https://github.com/flannel-io/flannel/releases/latest/download/kube-flannel.yml
     ```
   - **Join workers & verify**:
     ```sh
     kubeadm token create --print-join-command
     # On each worker node:
     sudo kubeadm join <MASTER_IP>:6443 --token <TOKEN> --discovery-token-ca-cert-hash sha256:<CA_HASH>
     kubectl get nodes -o wide
     ```
   - **Export inline-cert `kubeconfig` & import**:
     ```sh
     kubectl config view --raw --flatten > saillet-k8s.kubeconfig
     ```
     Import under **Infrastructure -> Kubernetes -> `Import Cluster`** and click **`Inspect Live`**.

#### D. Console Cluster Actions & Security Rules

1. **`Import Cluster`** (`Encrypted Import Kubernetes Cluster`):
   - Enter `Cluster Name`, optional `API Endpoint` (`https://...`), and paste `Kubeconfig (YAML)` (max **128 KiB**).
   - For control-plane security, Saillet strictly **rejects** kubeconfigs containing **`exec`**, **`auth-provider`**, **`cmd-path`**, **`cmd-args`**, **`client-certificate`**, **`client-key`**, **`certificate-authority`**, **`tokenfile`**, or **`token-file`** (embed inline base64 `*-data` fields instead) and forbids loopback/link-local/metadata endpoints.
   - Kubeconfig credentials and Worker join credentials (`POST /api/v1/clusters/{id}/join-config`) are encrypted at rest via `SAILLET_MASTER_KEY_FILE` and never returned in plaintext after submission.
2. **`New Managed Cluster`**:
   - Register a managed cluster (`K3s (k3s)`, `Upstream Kubernetes (upstream)`, or `Other / Custom (other)`) with topology (`single`, `multi`, `ha`) and bootstrap method (`k3s_native`, `k3s_docker`, `kubeadm`), and advance its **8-stage provisioning state machine** via **`Advance Stage`**:
     `planned` → `preflight` → `downloading` → `verifying` → `installing` → `joining` → `validating` → `succeeded`.
3. **Live Inspection & Preflight**:
   - **`Inspect Live`**: Connects to the cluster HTTPS API using the decrypted kubeconfig to display live Reachable status, Kubernetes `server_version`, Nodes table (Ready, Roles, Kubelet version, Internal IP, OS Image), and Namespaces list.
   - **`Run Preflight`**: Verifies target prerequisites and records preflight results.

![Kubernetes Cluster Management and Live Inspection](./images/manual/en-US/08-kubernetes.png)

*Figure 8: Kubernetes Clusters workspace showing an imported K3s cluster (`prod-k3s`) and `Inspect Live` results including cluster reachability, server version, ready nodes, and namespaces.*

### 8.2 Docker Hosts (`/docker`)

1. **`New Host Pool`**: Create a Docker host pool (`single`, `multi`, or `ha` topology) for the current project.
2. **`Issue Enroll Token`**:
   - Enter `Node Name`, select `Docker Host` (`docker_host`), OS/Arch (`amd64` or `arm64`), and optionally pre-pin an Ed25519 key fingerprint (`saillet-agent fingerprint`).
   - Generates a **15-minute single-use `sab_...` bootstrap token** (shown once) and a ready-to-run shell onboarding script that:
     1. Creates `/etc/saillet-agent` and `/var/lib/saillet-agent`.
     2. Writes `/etc/saillet-agent/server-ca.crt` (from `SAILLET_AGENT_TLS_CA` / `SAILLET_AGENT_TLS_CERT`).
     3. Downloads `saillet-agent` from `<origin>/downloads/saillet-agent` (if not already in `$PATH`) and makes it executable.
     4. Writes `0600` `/etc/saillet-agent/agent.json` with `docker_socket: "/var/run/docker.sock"`.
     5. Runs `saillet-agent enroll --config /etc/saillet-agent/agent.json --token '<sab_...>'`.
     6. Installs and starts `/etc/systemd/system/saillet-agent.service` running `saillet-agent serve --config /etc/saillet-agent/agent.json`.
   - **Running `saillet-agent` via Docker container (alternative to systemd binary)**:
     If you prefer running the published image (`jamesshuai/saillet-agent:v0.1.1` or `ghcr.io/james-shuai/saillet-agent:v0.1.1`), mount `/etc/saillet-agent` (mode `0600` files owned by root with zero symlinks), `/var/lib/saillet-agent`, and `/var/run/docker.sock`:
     ```sh
     # 1. One-time enrollment
     docker run --rm -v /etc/saillet-agent:/etc/saillet-agent -v /var/lib/saillet-agent:/var/lib/saillet-agent \
       jamesshuai/saillet-agent:v0.1.1 enroll --config /etc/saillet-agent/agent.json --token '<sab_...>'

     # 2. Long-running agent daemon
     docker run -d --name saillet-agent --restart unless-stopped \
       -v /etc/saillet-agent:/etc/saillet-agent -v /var/lib/saillet-agent:/var/lib/saillet-agent \
       -v /var/run/docker.sock:/var/run/docker.sock \
       jamesshuai/saillet-agent:v0.1.1 serve --config /etc/saillet-agent/agent.json
     ```
3. **Container Ownership & Port Governance**:
   - **`+ Register Container`**: Registers logical container ownership (`Target Node`, `Team`, `Container Name`, optional `Environment ID`).
   - **`+ Allocate Port`**: Reserves a `(host_ip, host_port, protocol=tcp)` slot on a node to prevent port collisions.
   - **`Start / Apply`** (`docker_apply`) & **`Stop`** (`docker_stop`): Dispatched over mTLS to `saillet-agent`. The agent communicates directly with the Docker Engine Unix socket using pure Go stdlib HTTP, **refuses to touch any container lacking the `saillet.managed=true` label**, enforces a default **`128 MiB`** container memory limit (`DefaultMemoryLimitBytes`), and validates control-plane mount grants (blocking `/`, `/var/run/docker.sock`, `/etc`, etc.).

### 8.3 `saillet-agent` CLI & Automatic Certificate Renewal

#### `saillet-agent` `0600` JSON Configuration Schema

Must be a regular file (no symlinks on any path segment), owned by the service UID, mode `0600`, max 16 KiB, with no duplicate or unknown keys:

```json
{
  "server_origin": "https://cp.example.com:8444",
  "server_ca_file": "/etc/saillet-agent/server-ca.crt",
  "client_cert_file": "/etc/saillet-agent/agent.crt",
  "client_key_file": "/etc/saillet-agent/agent.key",
  "state_dir": "/var/lib/saillet-agent",
  "cluster_id": "<cluster-uuid>",
  "node_id": "<node-uuid>",
  "role": "docker_host",
  "architecture": "amd64",
  "os": "linux",
  "docker_socket": "/var/run/docker.sock"
}
```

#### `saillet-agent` CLI Subcommands

| Subcommand | Flags & Defaults | Purpose |
| :--- | :--- | :--- |
| `fingerprint` | `[--key /etc/saillet-agent/agent.key]` | Loads or generates an Ed25519 private key (`0600`) and prints its `sha256:...` SPKI fingerprint for optional pre-registration. |
| `enroll` | `--config FILE (--token TOKEN \| --token-file FILE) [--timeout 30s]` | Exchanges a 15-minute `sab_...` bootstrap token and local CSR for a 24-hour Ed25519 client certificate (`agent.crt`). |
| `recover` | `--config FILE (--token TOKEN \| --token-file FILE) [--timeout 30s]` | Rebinds an existing node identity whose certificate expired using a single-use recovery token (`Recover` in UI). |
| `renew` | `--config FILE [--timeout 30s]` | Explicitly performs same-key mTLS renewal + two-step `/agent/v1/confirm` handshake (server requires >= 12h elapsed on 24h cert). |
| `poll-once` | `--config FILE [--timeout 30s]` | Polls `/agent/v1/commands`, validates monotonic per-environment `MaxGenerationByEnv`, executes allowlisted actions, records in `journal.json`, and reports results. |
| `report-metrics` | `--config FILE [--timeout 30s]` | Samples Linux `/proc/stat`, `/proc/meminfo`, `statfs`, and managed Docker container count; buffers up to `1,000` samples (`24h`) in `flock`-protected `journal.json` and flushes batches of 100. |
| `bootstrap-report` | `--config FILE --method MODE [--api-endpoint URL] [--kubeconfig-file PATH] [--join-token TOKEN] [--ca-cert-hash HASH] [--join-command CMD] [--k8s-version VER] [--cni CNI] [--timeout 30s]` | Reports an existing K3s/kubeadm Master's API endpoint, inline `kubeconfig`, and Worker join credentials to the control plane over mTLS (`Attach Existing Master`) without reinstalling the cluster. |
| `fetch-join-config` | `--config FILE --field (master_url\|join_token\|ca_cert_hash\|join_command) [--timeout 30s]` | Fetches encrypted cluster Worker join fields over mTLS during one-click Worker node onboarding (`bootstrap-command`). |
| `serve` | `--config FILE [--interval 10s] [--timeout 25s]` | Long-running daemon executing certificate auto-renewal, `report-metrics`, and `poll-once` every `--interval` until `SIGINT`/`SIGTERM`. |
| `status` | `--config FILE` | Offline check printing `node_id`, `cert_expires_at`, `last_sequence`, `buffered_metrics`, and `max_generation_by_env`. |
| `version` | *(none)* | Prints `saillet-agent` version info. |

#### How `serve` Automatic Certificate Renewal Works

During every `serve` tick (default `10s`):
1. `saillet-agent` inspects `client_cert_file` (`agent.crt`) and triggers renewal when **remaining certificate validity is `<= 11 hours`** (`certNeedsRenewal` with `11*time.Hour` threshold on a 24h certificate—safely past the control plane's 12-hour minimum age requirement).
2. Failed attempts obey a **5-minute retry backoff** (`lastRenewAttempt`) to avoid hammering the control plane.
3. `runRenew` generates a CSR using the existing `agent.key`, sends `POST /agent/v1/renew` with a unique `operation_id`, and writes the returned certificate atomically to `<client_cert_file>.pending` (`0600`).
4. Before overwriting the active certificate, `saillet-agent` opens a **second mTLS client** loaded with `.pending` and calls `POST /agent/v1/confirm` (within the server's 15-minute overlap window).
5. Only after `/confirm` succeeds does `saillet-agent` atomically swap `.pending` onto `agent.crt` via `os.Rename` (or deletes `.pending` on failure so the previous still-valid cert stays intact).

### 8.4 `saillet-runner` Management (`Settings -> Runners`)

Under **`Settings -> Runners`** (`system_admin` only), manage project-scoped build runner pools:

1. **`New Runner Pool`**: Specify `Pool Name`, `Target Architecture` (`amd64` or `arm64`), `Concurrency Slots` (`1–8`), and total capacity (strict minimum of **4 vCPU**, **8 GiB memory**, and **40 GiB scratch disk** per slot).
2. **`Issue Enroll Token`**: Registers a named Runner identity (`optional pre-registered sha256:... key fingerprint`), minting a 15-minute bootstrap token and displaying an OpenSSL ECDSA P-256 CSR + `0600` `/etc/saillet-runner/runner.json` setup snippet (`POST https://<host>:8445/runner/v1/enroll`).
3. **`Recovery Token`** / **`Revoke`** / **`Revoke Pool`**: Rebind expired runners (`Recovery Token`) or permanently invalidate runners/pools (`Revoke`).
4. **Containerized Runner Image**: You can run either the `saillet-runner` binary or the published multi-arch container image (`jamesshuai/saillet-runner:v0.1.1` / `ghcr.io/james-shuai/saillet-runner:v0.1.1`), mounting `/etc/saillet-runner` (`0600` config & TLS files) separately from `/var/lib/saillet-runner` (`work_dir`):
   ```sh
   docker run --rm \
     -v /etc/saillet-runner:/etc/saillet-runner:ro \
     -v /var/lib/saillet-runner:/var/lib/saillet-runner \
     jamesshuai/saillet-runner:v0.1.1 check --config /etc/saillet-runner/runner.json
   ```

#### `saillet-runner` `0600` Config Rules & CLI Subcommands

`saillet-runner` enforces strict configuration rules matching [`docs/examples/runner-source.example.json`](./examples/runner-source.example.json):
- Config file, CA, cert, and key must be `0600` regular files owned by the runner UID with **zero symlinks** on any path component and **no duplicate or unknown JSON keys**.
- **Credentials-Outside-`work_dir` Rule**: The JSON config file, `server_ca_file`, `client_cert_file`, and `client_key_file` **must never reside inside `work_dir`** (returns `CREDENTIALS_IN_WORK_DIR` otherwise).

| Subcommand | Exact Flags | Purpose |
| :--- | :--- | :--- |
| `check` | `--config FILE [--timeout 5m]` | Verifies mTLS identity against `/runner/v1/identity` and prints `runner_id`, `project_id`, `pool_id`, `status`. |
| `prepare-source` | `--config FILE [--timeout 5m]` | Claims a 60s checkout lease (15s heartbeats, in-memory HMAC `task_ticket`), downloads deterministic `saillet-source-tar-v1` chunks (`<= 1 MiB` each, `64 MiB` archive cap, `256 MiB` workspace cap), verifies SHA-256 and safe tar structure, extracts to `work_dir`, and optionally confirms checkout (`complete_checkout: true`). |
| `prepare-build-input` | `--config FILE [--timeout 5m]` | Cross-runner build input handoff (requires `complete_checkout: false` in config and `SAILLET_RUNNER_BUILD_INPUTS_ENABLED=1` on server). |
| `execute-build` | `--config FILE --run-id ID --job-id ID --context-dir DIR [--dockerfile Dockerfile] [--buildkit-addr unix:///run/buildkit/buildkitd.sock] [--buildkit-container NAME] [--container-context-dir DIR] [--buildctl-bin buildctl] [--image-ref REF] [--insecure-registry] [--trivy-bin PATH] [--trivy-container NAME] [--timeout 10m]` | Invokes BuildKit (`buildctl`) directly or via `docker exec <container>`, automatically injects `,oci-mediatypes=true` when `--image-ref` is set, runs optional post-build Trivy scanning, streams redacted logs (`<= 32 KiB` segments), and uploads OCI-layout tar artifacts (`<= 32 MiB`). |
| `status` | `--work-dir DIR` | Offline inspection of `journal.json` and re-verification of extracted source integrity (`source_integrity: verified`). |
| `preflight` | `--work-dir DIR --architecture (amd64\|arm64) [--min-disk-gib 40]` | Read-only Linux host capability probe (disk free space, user namespaces, cgroup v2, seccomp, AppArmor, FUSE). |
| `version` | *(none)* | Prints `saillet-runner` version info. |

### 8.5 Monitoring & Alerts (`/monitoring`)

- **Node Telemetry**: Displays live Linux `/proc` CPU, Memory, and Disk percentages and write-protect status (`Enabled` / `No`) for every enrolled node. When a node stops heartbeating and transitions across `online` → `suspect` → `offline`, Saillet explicitly marks telemetry as **`Unknown`** rather than fabricating `0%` metrics or triggering false alert recovery.
- **Threshold Alert Rules**: Click **`New Alert Rule`** to configure rules for **`CPU Usage (%)`**, **`Memory Usage (%)`**, **`Disk Usage (%)`**, or **`Node Offline`**, choosing severity (`Warning` / `Critical`), threshold, and sustained duration in seconds (`0` fires immediately). Rules can be toggled on/off, edited, or deleted.
- **On-Demand Evaluation & Alert History**: Click **`Evaluate Alerts`** to run an immediate evaluation against latest telemetry (background evaluator also runs every 2s). View firing and auto-resolved records under **`Alert Event History`**.

![Monitoring & Alerts: Node Telemetry and Threshold Rules](./images/manual/en-US/09-monitoring.png)

*Figure 9: Monitoring & Alerts workspace displaying monitored node KPI cards, real-time CPU/Memory/Disk telemetry bars, threshold alert rules, and alert event history.*

---

## 9. Audit Logs, Backups, Offline Delivery & Compatibility

### 9.1 Audit Logs (`/audits`)

- Displays every security-relevant event scoped to your authorized projects (or platform-wide for `system_admin`).
- **Timestamps**: Displayed in **`Asia/Shanghai`** (`24h` format), stored in **UTC** in the database.
- **Actor & Action**: Hover over an **Action** label (e.g., `Git Push (HTTP)`) to reveal the raw event code (e.g., `git.push`); hover over an **Actor** to see the raw `actor_id`.
- **Correlation / Request ID**: Click any truncated `Request ID` link to open the **`Audit Event Details`** modal containing full JSON metadata (`id`, `actor_id`, `project_id`, `action`, `target_id`, `result`, `request_id`, `created_at`).
- **Export**: Click **`Export Visible`** to download `saillet-audit-visible.json`, or **`Load More`** for keyset pagination.

![Audit Logs Trail](./images/manual/en-US/10-audits.png)

*Figure 10: Audit Logs workspace displaying `Asia/Shanghai` timestamps, actor identities, semantic actions, targets, outcomes, and clickable Request ID correlation links.*

### 9.2 Platform Backups, Restore Drills & Key Rotation (`Settings -> Backups & Offline`)

Under **`Settings -> Backups & Offline`** (`system_admin` only) or via CLI:

1. **Create Consistent Backup**:
   - **UI**: Click **`Create Backup`** (`POST /api/v1/backups`).
   - **CLI**: `saillet backup [out-dir]`.
   - Captures a consistent database snapshot (SQLite `VACUUM INTO` or DB metadata) plus `git/repos`, `runner-sources`, and `artifacts`, generating a SHA-256 manifest.
   - **Strict Key Exclusion**: `<SAILLET_DATA_DIR>/keys` (master keyring, Runner CA, Agent CA, Git SSH host key, idempotency key) is **always excluded** from backup archives (`Keys Excluded` badge). Back up `/etc/saillet/keys` separately through offline HSM/vault procedures.
2. **Verify & Drill Restore**:
   - **UI**: Click **`Verify & Drill Restore`** on any backup row (`POST /api/v1/backups/:id/verify`).
   - **CLI**: `saillet verify-backup <backup-dir> [target-data-dir]`.
   - Validates every file SHA-256 in the manifest, asserts zero `keys/` entries are present, and executes a dry-run restoration into a temporary or target directory.
3. **Zero-Downtime Key Version Re-Encryption**:
   - Add a new key version to `SAILLET_MASTER_KEY_FILE` and mark it active (retaining old key versions in the JSON keyring), then run:
     ```sh
     saillet reencrypt-secrets
     ```
   - Atomically re-encrypts all `SecretVersion`, `ExternalCredentialVersion`, and cluster `Kubeconfig` ciphertexts to the active key version in one transaction.

### 9.3 Offline Package Verification, Compatibility & Delivery Status

- **Offline Packages (`Settings -> Backups & Offline`)**:
  - Click **`Register Package`** with `Package Name`, `Version`, `Target OS` (`linux`/`darwin`), `Target Architecture` (`amd64`/`arm64`), local `package_dir`, and optional `manifest_sha256`.
  - Click **`Verify Signature & Arch`** and provide the trusted **Ed25519 Public Key PEM** (or omit to use `SAILLET_OFFLINE_PUBLIC_KEY_FILE`) to verify the package signature, manifest SHA-256, and target OS/architecture match.
- **Compatibility Matrix (`Settings -> Compatibility`)**:
  - Reflects live Go runtime OS/Arch/version alongside lockfile (`go.sum`, `web/package-lock.json`), local verified (`SQLite`), and pending live-instance acceptance entries (`PostgreSQL 16`, `Zot`, `BuildKit`, `Docker`, `K3s`, `Kubernetes`, `Calico`, `Traefik`, `Longhorn`, `Scanner`) from `deploy/versions.lock.yaml`.
- **Delivery Status (`Settings -> Delivery Status`)**:
  - Dynamically evaluates milestones **`G0`** (Engineering Baseline), **`G1`** (Platform Foundation), **`G2`** (Core Modules), **`G3`** (E2E Integration), and **`G4`** (Delivery Acceptance) from live `/api/v1/system/capabilities` and `deploy/release-status.json`.

---

## 10. End-to-End Walkthrough & Troubleshooting FAQ

### 10.1 End-to-End Live Delivery Walkthrough

Follow this verified path to go from a fresh Saillet instance to a running Kubernetes service with live streaming logs:

1. **Sign In & Change Initial Password**:
   - Start Control Plane (with `SAILLET_OCI_UPSTREAM_URL=http://127.0.0.1:5000` and `SAILLET_REAL_PUBLISHER=1`) and sign in at `/login` with the one-time password printed by `saillet init-admin`.
   - Complete the mandatory **`Set New Password`** form using a 12–128 character password, then sign back in.
2. **Create a Project**:
   - Navigate to **`Projects`** (`/projects`) → **`New Project`**, enter Name `Order Center` and Slug `order-center`, and save. Confirm `Order Center` is selected in the topbar Project Switcher.
3. **Create Credentials & Push Source Code**:
   - Open the top-right User Avatar menu → **`Access Tokens & SSH Keys`**. Create a PAT with **`Allow Push (Git Write)`** (`git:write`) for `Order Center` and copy the `slt_...` token (and/or add your `~/.ssh/id_ed25519.pub` under **SSH Public Keys**).
   - Navigate to **`Repositories`** → **`New Built-in Repo`** → enter `order-api`. Once status becomes `Ready`, click `order-api` to copy the clone URL:
     ```sh
     git clone http://127.0.0.1:8688/git/order-center/order-api.git
     cd order-api
     # Add your service code + Dockerfile, commit, and push using username + PAT
     git push -u origin main
     ```
4. **Create an OCI Repository & Push an Image (`oci-mediatypes=true`)**:
   - Navigate to **`Registry`** → **`New Repository`** → name `order-api` (`private`), creating `order-center/order-api`.
   - Build and push your image using BuildKit with `oci-mediatypes=true` enabled (authenticate with your Saillet username and `git:write` PAT):
     ```sh
     buildctl build \
       --frontend dockerfile.v0 \
       --local context=. \
       --local dockerfile=. \
       --output type=image,name=127.0.0.1:8688/order-center/order-api:v1.0.0,push=true,oci-mediatypes=true
     ```
   - *(Optional)* Under **`Registry -> Security Scans & PDF`**, click **`Run Manual Scan`** on `v1.0.0` (`auto` or `offline_builtin`), inspect CVE findings, and click **`PDF (EN)`** to download the audit PDF report.
5. **Provision or Import a K3s / Kubernetes Cluster & Inspect Live**:
   - Navigate to **`Kubernetes`** (`/kubernetes`) and either provision a cluster using Rancher-style one-click bootstrap (**`New Cluster`** -> `k3s_native`, `k3s_docker`, or `kubeadm` with `cn`/`official` mirrors, or **`Attach Existing Master`** via `saillet-agent bootstrap-report`), or click **`Import Cluster`**, enter Cluster Name `k3s-prod`, paste your K3s `kubeconfig` YAML (inline `*-data` base64 certificates, no `exec`/`auth-provider`), and optionally click **`Configure Join Credentials`** (`POST /api/v1/clusters/{id}/join-config`) to enable one-click Worker scaling.
   - Select `k3s-prod` and click **`Inspect Live`** to confirm `Reachable`, Kubernetes server version, Ready nodes, and namespaces.
6. **Create Application, Environment (`NodePort`) & Deploy Release**:
   - Navigate to **`Releases`** (`/applications`) → **`New App`**: Name `Order API`, Slug `order-api`, Default OCI Repository `order-center/order-api`, Default Tag `v1.0.0`. Leave **`Create Initial Deployment Environment`** enabled with Env Name `prod`, Target `Kubernetes`, Cluster `k3s-prod`, Namespace `default`.
   - Click **`Deploy Release`**, verify the auto-pinned `sha256:...` digest, set `Replicas: 1`, `Memory Limit: 256Mi`, `Container Port: 8080`, and optionally `NodePort: 30080` (`30000–32767`), then click **`Submit Release`**.
7. **Watch Real-Time SSE Container Logs & Test Controls**:
   - Under **`Runtime & Live Logs`**, verify the Deployment summary reads `1/1 Ready` and the **`Live Container Logs`** status pill shows **`Live`** (pulsing green) with lines streaming and auto-scrolling automatically.
   - Scroll up in the log window or click **`Pause Scroll`** to inspect earlier lines while new log counts accumulate on **`Resume (+N)`** and **`↓ Resume · N new`**; click either button to jump back to live tailing.
   - Use **`Scale`** (0–20 replicas) or **`Restart`** as needed; if you ever need to revert, switch to **`Releases & Rollback`** and click **`Rollback Here`** on a previous healthy generation.

---

### 10.2 Troubleshooting FAQ

#### 1. `422 PASSWORD_POLICY` error during first-login password change or user creation
- **Cause**: Password length is outside **12–128 characters**, or the new password matches the current one-time password.
- **Resolution**: Choose a password between **12 and 128 characters** that differs from your current password.

#### 2. BuildKit `buildctl` push fails with `415 Unsupported Media Type`
- **Cause**: Upstream Zot OCI registry enforces strict OCI media types (`application/vnd.oci.image.manifest.v1+json`), whereas `buildctl` defaults to legacy Docker v2 schema2 media types unless instructed otherwise.
- **Resolution**: Always append `,oci-mediatypes=true` to the `--output type=image,...` flag (as `saillet-runner execute-build` does automatically):
  ```sh
  --output type=image,name=<host>/<project>/<repo>:<tag>,push=true,oci-mediatypes=true
  ```

#### 3. Live Pod container logs stall or arrive in large delayed batches behind Nginx
- **Cause**: Nginx enables `proxy_buffering` by default and may downgrade upstream connections to HTTP/1.0 or hit its default 60s `proxy_read_timeout`, holding SSE frames (`text/event-stream`) in memory instead of flushing line-by-line.
- **Resolution**: Update the Nginx server block with `proxy_buffering off;`, `proxy_request_buffering off;`, `proxy_http_version 1.1;`, `proxy_set_header Connection "";`, and `proxy_read_timeout 600s;` (see [Section 2.5](#25-health-probes--nginx-reverse-proxy-configuration)), then reload Nginx.

#### 4. `saillet-agent` node displays `Offline` or certificate expired
- **Diagnostics**: Run on the target Linux host:
  ```sh
  saillet-agent status --config /etc/saillet-agent/agent.json
  journalctl -u saillet-agent -n 100 --no-pager
  ```
- **Cause**: Either the host lost connectivity long enough that its 24h cert passed `NotAfter` before `serve` could auto-renew at `<= 11h` remaining validity (5m retry backoff), or the mTLS endpoint `SAILLET_AGENT_ADDR` is unreachable.
- **Resolution**:
  - Verify network reachability to `server_origin` and confirm `saillet` is running with `SAILLET_AGENT_ADDR`.
  - If `cert_expires_at` has already passed, go to **`Docker Hosts`** or **`Kubernetes`** in the Console, click **`Recover`** on the offline node to mint a 15-minute single-use recovery token, and run on the host:
    ```sh
    saillet-agent recover --config /etc/saillet-agent/agent.json --token '<recovery-token>'
    systemctl restart saillet-agent
    ```

#### 5. Environment is stuck in `unknown_frozen` (`Frozen (Unknown)`) and blocks new deployments
- **Cause**: A live Kubernetes apply or readiness verification timed out or encountered an ambiguous cluster response. Saillet freezes the environment to prevent conflicting blind retries.
- **Resolution**:
  1. Check the actual state of the Deployment and Pods on the cluster (`Runtime & Live Logs` or `kubectl -n <ns> get deploy,pods`).
  2. In **`Releases`** → Environment header, click **`Confirm Healthy & Unfreeze`** if the target rollout actually succeeded, or **`Mark Failed & Unfreeze`** if it failed. Once unfrozen, you can safely deploy or rollback.

#### 6. Cannot delete an OCI Registry tag or repository (`Pin` protection error)
- **Cause**: One or more digests in the repository carry an active retention Pin (`Manual Pin` or automatic `_platform_release_<releaseID>` pin for a live application environment).
- **Resolution**:
  - For manual pins: Go to **`Registry`** → **`Pins`** tab and click **`Release`** on the blocking pin.
  - For `_platform_release_*` pins: The digest is actively protecting a live deployed release generation. Deploy a newer release or roll back the application environment away from that generation first; Saillet will release the system pin automatically once superseded.

#### 7. `saillet-runner` refuses to start with `INVALID_CONFIG` or `CREDENTIALS_IN_WORK_DIR`
- **Cause**: `saillet-runner` performs strict security validation in `loadConfig`:
  1. Config file or any parent directory contains a symlink.
  2. Config file or `client_key_file` does not have exact mode `0600` or is not owned by the running UID.
  3. Config JSON contains duplicate keys, unknown keys, or invalid `architecture` (`amd64`/`arm64`) / `free_slots` (`1–8`).
  4. The config JSON, `server_ca_file`, `client_cert_file`, or `client_key_file` is located **inside `work_dir`**.
- **Resolution**: Place `/etc/saillet-runner/runner.json` and all `.crt`/`.key` files in `/etc/saillet-runner` (strictly outside `/var/lib/saillet-runner`), remove any symlinks along both paths, and run:
  ```sh
  chown -R saillet-runner:saillet-runner /etc/saillet-runner /var/lib/saillet-runner
  chmod 700 /etc/saillet-runner /var/lib/saillet-runner
  chmod 600 /etc/saillet-runner/runner.json /etc/saillet-runner/runner.key
  saillet-runner check --config /etc/saillet-runner/runner.json
  ```

---

## Reference Documents

- [Runner Example Config](./examples/runner-source.example.json)
- [Reference Compose Topology](../deploy/compose.yaml) · [Example Platform Config](../deploy/config.example.yaml) · [Versions Lock](../deploy/versions.lock.yaml) · [Release Status Gates](../deploy/release-status.json)
