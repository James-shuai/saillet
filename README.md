[English](./README.md) | [简体中文](./README.zh-CN.md)

# Saillet

***Saillet — A lighter way to ship.***

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](./go.mod)
[![Vue 3](https://img.shields.io/badge/Vue-3.5%20%2B%20Element%20Plus-4FC08D?logo=vuedotjs&logoColor=white)](./web/package.json)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Bilingual UI](https://img.shields.io/badge/UI-zh--CN%20%7C%20en--US-6366F1)](./web/src/utils/i18n.ts)

**Saillet** (pronounced **Sail-let**) is a unified, security-first DevSecOps and Application Delivery platform built in Go and Vue 3. It brings private Git hosting, Merge Requests, DAG CI pipelines, an OCI `/v2/` governance gateway, encrypted configuration & secret management, Docker/Kubernetes delivery, node telemetry & alerting, and verifiable backup/offline workflows into **three statically compiled Go binaries** with an **embedded web console**.

📖 **[Detailed Documentation & Operations Manual](./docs/OPERATIONS_MANUAL.md)**

---

## Why Saillet?

Most engineering teams lose weeks stitching together and maintaining **GitLab + Jenkins + Harbor + ArgoCD + Prometheus + Vault** just to build, scan, approve, and ship software:

- **High Integration Tax**: Five or six separate services mean duplicated user directories, brittle webhook glue, inconsistent audit trails, and constant upgrade drift.
- **Credential Sprawl**: Static CI runner tokens, shared kubeconfigs, and long-lived registry credentials leak across build scripts and agent nodes.
- **Heavy Baseline Footprint**: Running a full multi-tool stack often demands 8–16+ GB of RAM before shipping a single container.

Saillet solves this with **one cohesive control plane (`saillet`, ~45 MB)**, **isolated build runners (`saillet-runner`, ~11 MB)**, and **lightweight node agents (`saillet-agent`, ~11 MB)**—featuring an **embedded Vue 3 + Element Plus UI** and **zero external runtime bloat**:

- **Local Evaluation in Minutes**: Start a single binary backed by embedded **SQLite (WAL)** and sign in directly to the live console backed by real APIs.
- **Production-Ready Topology**: Scale out with **PostgreSQL 16**, **Zot** (OCI upstream), **BuildKit**, and **Docker / K3s / Kubernetes** targets connected over dedicated **TLS 1.3 mTLS** channels.

---

## Quick Start (Docker Compose)

Launch the prebuilt multi-arch control plane image (**Docker Hub** default: `jamesshuai/saillet:v0.1.1`; **GHCR** mirror supported) with embedded SQLite (WAL) and automatic first-boot initialization in 3 steps:

```sh
# 1. Download docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/James-shuai/saillet/main/docker-compose.yml

# 2. Start Saillet in the background
docker compose up -d

# 3. Inspect startup logs to get the one-time generated admin password
docker compose logs saillet
```

- **Sign in**: Open `http://localhost:8688` with username `admin` and the one-time password printed in the logs to enter the live console directly (first login requires setting a new 12–128 character password).
- **Usage Guide**: See the [Operations & User Manual](./docs/OPERATIONS_MANUAL.md) for projects, Git, pipelines, OCI registry, Kubernetes/Docker delivery, and Runner/Agent enrollment.

### Common Docker Compose Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SAILLET_IMAGE` | `jamesshuai/saillet:v0.1.1` | Control plane image (`ghcr.io/james-shuai/saillet:v0.1.1` to pull from GHCR instead) |
| `SAILLET_HTTP_PORT` | `8688` | Host port mapped to the Web console, REST API, Smart HTTP Git & `/v2/` gateway |
| `SAILLET_SSH_PORT` | `2222` | Host port mapped to the built-in Git SSH server |
| `SAILLET_PUBLIC_URL` | `http://localhost:8688` | External origin URL (set to your `https://...` domain behind a reverse proxy) |
| `SAILLET_ADMIN_USERNAME` | `admin` | Initial administrator username created on first boot |
| `SAILLET_ADMIN_PASSWORD` | *(auto-generated once)* | Optional initial password (12–128 chars); printed once in logs if left empty |

```sh
# Example: pull from GHCR mirror on port 18080 with a preset initial password
SAILLET_IMAGE=ghcr.io/james-shuai/saillet:v0.1.1 SAILLET_HTTP_PORT=18080 SAILLET_ADMIN_PASSWORD='ChangeMeNow123!' docker compose up -d
```

### Official Container Images (`linux/amd64`, `linux/arm64`)

| Component | Docker Hub (Default) | GHCR Mirror | Role |
| :--- | :--- | :--- | :--- |
| **Control Plane (`saillet`)** | `jamesshuai/saillet:v0.1.1` | `ghcr.io/james-shuai/saillet:v0.1.1` | Required core server: Web UI, API, Git, Pipelines, OCI Gateway, Vault, K8s delivery |
| **Build Runner (`saillet-runner`)** | `jamesshuai/saillet-runner:v0.1.1` | `ghcr.io/james-shuai/saillet-runner:v0.1.1` | Optional remote CI builder: connects over TLS 1.3 mTLS, runs BuildKit + Trivy |
| **Node Agent (`saillet-agent`)** | `jamesshuai/saillet-agent:v0.1.1` | `ghcr.io/james-shuai/saillet-agent:v0.1.1` | Optional host agent: streams Linux telemetry and executes label-fenced Docker/node ops |

> For multi-host production deployments with PostgreSQL 16 and Zot, see [`deploy/compose.yaml`](./deploy/compose.yaml).

### Component Roles & Rancher-Style One-Click Cluster Bootstrap (K3s, Kubernetes, Docker)

To evaluate Saillet on a single host, you only need **`saillet`**. To provision Kubernetes clusters, run remote builds, or manage external Docker hosts, use **Rancher-style one-click bootstrap** under **Infrastructure -> Kubernetes** (or connect `saillet-runner`, `saillet-agent`, or an existing `kubeconfig`):

1. **Rancher-Style One-Click Cluster & Node Provisioning (`POST /api/v1/clusters/{id}/bootstrap-command`)**:
   - **Plan A (`k3s_native`)**: Generate a single-command K3s Master setup script and one-click Worker join commands with **`cn` / `official` mirror selection**; automatically installs/enrolls `saillet-agent` over TLS 1.3 mTLS and reports `kubeconfig` + join credentials back to Saillet.
   - **Plan B (`k3s_docker`)**: Containerized K3s (`rancher/k3s`) Master and Worker setup requiring **only Docker** on the host (supports `cn` / `official` mirrors) without altering host systemd units.
   - **Plan C (`kubeadm`)**: Standard Kubernetes (`kubeadm` + Flannel CNI) Master initialization and Worker join command generation (`kubeadm init` / `kubeadm join`) with `cn` / `official` mirror support.
2. **Existing Cluster Support (Attach Without Reinstalling & Join Credentials)**:
   - **`Attach Existing Master`**: Attach an already-running K3s or `kubeadm` Master without reinstalling by running the generated `saillet-agent bootstrap-report` command via mTLS to report its API endpoint, `kubeconfig`, and join credentials.
   - **`Configure Join Credentials`** (`POST /api/v1/clusters/{id}/join-config`): On clusters imported via **Infrastructure -> Kubernetes -> Import Cluster** (inline-cert `kubeconfig`), manually configure encrypted Worker join credentials (API endpoint, K3s `node-token` or `kubeadm` token/CA hash) so new Worker nodes can still join with one-click commands, then verify with **Inspect Live**.
3. **Docker Hosts (`saillet-agent`)**:
   - Open **Infrastructure -> Docker Hosts -> New Host Pool -> Issue Enroll Token** (`sab_...`, 15-minute single-use). Run the generated one-click onboarding script on your Linux Docker host (or run `jamesshuai/saillet-agent:v0.1.1` with `enroll` and `serve`) to stream host metrics and manage `saillet.managed=true` containers over Unix socket + TLS 1.3 mTLS.
4. **Build Runners (`saillet-runner`)**:
   - Open **Settings -> Runners -> New Runner Pool -> Issue Enroll Token**, prepare a `0600` `runner.json` outside `work_dir`, and run `saillet-runner` (binary or `jamesshuai/saillet-runner:v0.1.1`) alongside BuildKit (`buildkitd`).

See [Chapter 8 of the Operations & User Manual](./docs/OPERATIONS_MANUAL.md#8-infrastructure-kubernetes-docker-hosts-monitoring--runneragent-ops) for full commands, firewall ports, and troubleshooting.

---

## Architecture & Core Capabilities

```mermaid
flowchart TB
  User["Browser UI / Git HTTP & SSH / OIDC IdP / Webhooks"] -->|"HTTPS / SSH"| CP

  subgraph CP["Control Plane: saillet (~45 MB, embedded Vue 3 + Element Plus UI)"]
    direction TB
    Auth["Auth · OIDC · PAT · SSH Keys · Casbin 5D Policies · K8s Admission"]
    Git["Native Git (Smart HTTP + SSH + Merge Requests) · Read-Only Providers · Webhook Inbox"]
    CI["Pipelines v2 (7-Step DAG + 12 Templates + Direct Delivery) · Transactional Inbox/Outbox"]
    OCI["EdDSA OCI /v2/ Gateway · Quota Ledger · _platform_release_ Pinning · CVE Scanner & PDF"]
    CD["Release Orchestrator · AES-256-GCM Vault · Health & Alerts · Backup/Offline Verify"]
  end

  CP <-->|"SQLite WAL / PostgreSQL 16"| DB[("Database & Bare Git Repos")]
  CP <-->|"HTTP Proxy /v2/"| ZOT[("Zot OCI Upstream")]
  CP -->|"HTTPS Kubernetes API (Encrypted Kubeconfig)"| K8S["K3s / Standard & Large Kubernetes Clusters"]

  Runner["saillet-runner (~11 MB) · BuildKit (buildctl) + Trivy"] <-->|"TLS 1.3 mTLS · /runner/v1/*"| CP
  Agent["saillet-agent (~11 MB) · Linux /proc Telemetry + Docker Unix Socket"] <-->|"TLS 1.3 mTLS · /agent/v1/*"| CP
```

### 1. Control Plane (`saillet` — [`cmd/server`](./cmd/server))

- **Authentication, OIDC & Credentials**:
  - Argon2id local password hashing, 15-minute access sessions with 7-day rotating refresh tokens, CSRF & `Origin` protection, and mandatory first-login password change.
  - OIDC login (`RS256`, `ES256`, `EdDSA`) with PKCE, single-use `state`/`nonce`, and explicit identity binding.
  - Single-project, scope-bounded Personal Access Tokens (`slt_...`, SHA-256 hashed, shown once at creation) and user SSH public keys.
- **Project Access, Casbin 5D Policies & K8s Admission**:
  - Simplified project-member access (default-deny for non-members; active project members share operational delivery access) alongside Casbin explicit-deny-override **5-dimensional resource policies** (`subject × action × resource_type/scope [cluster, namespace, api_group, subresource, labels] × effect × match_labels/expressions`, project teams, global groups, and `system_admin` scoping).
  - Kubernetes workload admission enforcement ([`internal/application/admission.go`](./internal/application/admission.go)) checking immutable ownership labels, PodSpec security rules, and cross-team resource references.
- **Native Git, Merge Requests & Code Sources**:
  - Bare Git repository lifecycle with Smart HTTP (`/git/<project>/<repo>.git`), cross-process repository write locks, crash-recovery reconciliation (`unknown` state instead of blind ref replays), and pre-receive identity/branch-protection checks.
  - Native Git SSH server (`SAILLET_GIT_SSH_ADDR` / `saillet init-ssh-host-key`) using Ed25519 host keys and registered user SSH keys.
  - Merge Requests powered by `git merge-tree --write-tree` and atomic `git update-ref --stdin`.
  - Line-numbered online code reader, partial UTF-8 preview (`?partial=1`) for large blobs, raw file download (`/raw`, up to 32 MiB), and an interactive **Split / Unified `DiffViewer`** integrated into Compare and Merge Requests.
  - Read-only external code source connectors for **GitHub**, **GitLab**, and **generic HTTPS Git** (with CIDR allowlisting and SSRF/redirect protection; Gitee and Codeup remain explicitly disabled pending verified header auth contracts), plus HMAC/token-verified GitHub/GitLab/generic Webhook inboxes.
- **Pipelines v2 (7-Step DAG & Direct Delivery)**:
  - Immutable versioned pipeline definitions supporting up to 32 steps across **7 typed stages**: `checkout`, `build`, `push`, `scan`, `approval`, `deploy`, and `verify` (60–1800s step timeouts, strict ancestor-only `${{ steps.<id>.outputs.<key> }}` interpolation, and zero arbitrary shell injection).
  - **12 built-in `@sha256`-pinned build templates** (`java-jar`, `java-gradle`, `java-war`, `go`, `node-static`, `node-server`, `python`, `dotnet`, `rust`, `php`, `cpp`, `ruby`) plus **3 build modes** (visual multi-language stack builder, Git repo Dockerfile picker, and online Dockerfile editor).
  - Transactional Inbox/Outbox coordination using a streamlined **no-approval direct-delivery flow** by default (`pipeline_approvals: false` in `/api/v1/system/capabilities`, optional security scan toggle, and auto-completing legacy `approval` steps while retaining control-plane approval endpoints).
- **EdDSA OCI `/v2/` Gateway & Quota Ledger**:
  - Built-in Ed25519 JWT Bearer token service (`/api/v1/registry/token`) and `/v2/` proxy gateway upstreaming to **Zot**, plus image metadata/layer inspection (`/images/:ref/inspect`) and Docker `.tar` export (`/images/:ref/export`).
  - Transactional project quota ledger with reservations, immutable digest resolution, retention policies, automatic release artifact pinning (`_platform_release_*`), and API-managed pull-only Registry Robot accounts (`srr_...` with 24h secret rotation overlap).
  - Standalone on-demand CVE vulnerability scanning (`saillet-cve-scanner/1.0`, supporting `OSV.dev` + offline rule DB) with **bilingual PDF report export** (`/scans/:id/report.pdf?lang=...`), alongside optional Trivy integration in `saillet-runner`.
- **Release Orchestrator & AES-256-GCM Secret Vault**:
  - Versioned AES-256-GCM keyring (`SAILLET_MASTER_KEY_FILE`) binding ciphertext to `(project_id, resource_id, purpose, version)` via AAD, plus `saillet reencrypt-secrets` for zero-downtime key version migration.
  - Immutable `ConfigVersion` and `SecretVersion` snapshots, deterministic `plan_hash` verification, `If-Match` optimistic revision concurrency, generation-ordered no-approval `AppRelease` direct delivery (`require_approval: false`), **freeze-on-uncertain** safety (`unknown_frozen`), and live Kubernetes API rollouts/rollbacks (`SAILLET_REAL_PUBLISHER=1`).
  - Live Kubernetes cluster inspection (`/clusters/:id/inspect`, `/namespaces`), live Deployment/Pod/Events workload inspection (`/workloads`), **replica scaling (0–20)** (`/scale`), **rolling restart** (`/restart`), automatic **`NodePort` Service** management, Pod log snapshots (`/logs`), and **real-time SSE container log streaming (`/logs/stream`)** backed by Kubernetes `follow=true` with auto-scroll & pause/resume in the console.
- **Health & Alert Engine**:
  - Background evaluator transitioning nodes across `online`, `suspect`, and `offline` while preserving honest **`unknown` (`nil`) telemetry** when offline—never fabricating `0%` metrics.
  - Project-scoped threshold alert rules with automatic firing and recovery resolution.
- **Platform Backup & Offline Verification**:
  - Consistent SQLite (`VACUUM INTO`) and data-directory backups (`git/repos`, `runner-sources`, `artifacts`) via CLI (`saillet backup` / `saillet verify-backup`) or admin API, strictly **excluding `<dataDir>/keys`** so private key material never leaves in unencrypted backup archives.
  - Ed25519-signed offline package manifest verification (`SAILLET_OFFLINE_PUBLIC_KEY_FILE`) and platform compatibility reporting.
- **Embedded Live Web Console**:
  - Vue 3 + Element Plus + Pinia + Tailwind CSS SPA embedded directly in `bin/saillet` ([`internal/webassets/embed.go`](./internal/webassets/embed.go)), backed exclusively by live APIs with **Light & Dark theme switching** (`saillet_theme`), **persistent top-bar context filters** (`Project`, `Environment`, `Resource` preserved across page refreshes), and instant `zh-CN` / `en-US` switching.

### 2. Build Execution (`saillet-runner` — [`cmd/runner`](./cmd/runner))

- Connects exclusively over a dedicated **TLS 1.3 mTLS** endpoint (`SAILLET_RUNNER_ADDR`) backed by a dedicated Runner Ed25519 CA (`saillet init-runner-ca`).
- Pre-registered pool enrollment via 15-minute single-use bootstrap tokens; 24-hour client certificates with 12-hour same-key renewal and atomic delivery confirmation.
- **Short-Lived Leases & Deterministic Source Handoff**:
  - 60-second lease reservations with 15-second heartbeats and memory-only HMAC task tickets (never persisted to disk, logs, URLs, or database).
  - Deterministic `saillet-source-tar-v1` archive handoff in bounded `<= 1 MiB` chunks (`64 MiB` archive cap, `256 MiB` local workspace cap enforced via `flock` + atomic `journal.json`), cross-runner `prepare-build-input`, and read-only Linux host `preflight`.
- **BuildKit + Trivy Execution Bridge** ([`internal/runnerexec/executor.go`](./internal/runnerexec/executor.go)):
  - `saillet-runner execute-build` invokes `buildctl` (local `buildkitd` socket or containerized BuildKit via `docker exec`), optionally runs post-build Trivy vulnerability scans, streams redacted log chunks (`<= 32 KiB`, stripping `Bearer`, `slt_`/`sltask_` tokens, and PEM private key blocks), and uploads bounded OCI-layout tar artifacts (`<= 32 MiB`) over mTLS.

### 3. Runtime Nodes (`saillet-agent` — [`cmd/agent`](./cmd/agent))

- Connects exclusively over a dedicated **TLS 1.3 mTLS** endpoint (`SAILLET_AGENT_ADDR`) backed by a dedicated Agent Ed25519 CA (`saillet init-agent-ca`).
- Enrolls via 15-minute single-use `sab_...` bootstrap/recovery tokens bound to `(cluster_id, node_id, role, pubkey_fingerprint)`; issues 24-hour Ed25519 certificates with 12-hour renewal and a 15-minute overlap confirmation window.
- `saillet-agent serve` performs **automatic certificate renewal** (triggers when remaining validity is `<= 11h`, 5-minute retry backoff, atomic `.pending` + `/agent/v1/confirm` swap), and the console generates one-click enrollment scripts (serving `GET /downloads/saillet-agent`).
- **Real Host Telemetry & Offline Buffer**:
  - Reads real Linux `/proc/stat`, `/proc/meminfo`, and `statfs` utilization ([`internal/agentdocker/metrics_linux.go`](./internal/agentdocker/metrics_linux.go)), counts managed containers, and buffers up to `1,000` samples (`24h`) in a `flock`-protected `journal.json` with monotonic sequence deduplication.
- **Allowlisted Actions & Label-Fenced Docker Governance**:
  - Accepts only strictly allowlisted declarative actions (`cordon`, `drain`, `label`, `taint`, `rotate_cert`, `docker_apply`, `docker_stop`, `install_stage`)—never arbitrary shell strings—protected by per-environment **stale-generation anti-replay fencing** (`MaxGenerationByEnv`).
  - Communicates directly with the local Docker Engine Unix socket via pure Go stdlib `net/http` ([`internal/agentdocker/docker.go`](./internal/agentdocker/docker.go)) and **refuses to touch any container lacking `saillet.managed=true`**, enforcing a default `128 MiB` memory limit alongside control-plane mount grants and port collision reservations.

---

## Comparison vs Mainstream Open-Source Platforms

| Dimension | **Saillet** | **GitLab CE** | **Jenkins + Harbor + ArgoCD / Rancher** | **Coolify / 1Panel / Dokploy** | **Woodpecker / Drone / Gitea Actions** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Footprint & Runtime** | 3 Go binaries (`~45 MB` server + `~11 MB` runner/agent); embedded SQLite or PG 16 + Zot | Heavy Ruby/Go monolith (`4–8 GB+` RAM baseline) | 4+ independent control planes to deploy, patch, and scale | Lightweight single-node/small-fleet Docker PaaS | Lightweight CI runner engines; requires external Git/Registry/CD |
| **Native Git + MR + Code Sources** | Built-in Bare Git (Smart HTTP + SSH), MR (`merge-tree`), branch rules, external read-only GitHub/GitLab/HTTPS + Webhooks | Best-in-class integrated Git/MR suite | Requires external Git + webhook wiring | Pulls from external Git; no native Git hosting or MR engine | Relies on external forge (Gitea/GitHub/GitLab) |
| **CI DAG & Build Isolation** | 7-step v2 DAG, 12 `@sha256`-pinned templates + 3 build modes, mTLS leases, deterministic source tar, BuildKit + Trivy | Full GitLab Runner + `.gitlab-ci.yml` | Flexible Groovy pipelines; high plugin/security maintenance | Basic buildpacks / Compose builds; limited DAG governance | Good container-per-step CI; no built-in OCI release pinning |
| **OCI Governance & Digest Pinning** | Built-in EdDSA `/v2/` gateway, transactional project quota ledger, `_platform_release_*` auto-pin, image inspect & `.tar` export, built-in CVE scanner + bilingual PDF | Integrated Registry + basic cleanup policies | Harbor handles OCI/scan separately from CI/CD state | Relies on local Docker cache or external registry | No registry quota ledger or release-pin protection |
| **App Delivery & Target Safety** | Direct no-approval delivery, generation-ordered releases, `If-Match` revision locks, `unknown_frozen` freeze safety, live K8s ops (`scale 0–20`, rolling restart, SSE logs), label-fenced Docker (`saillet.managed=true`) | Environment deployments via CI scripts / Kas | ArgoCD handles K8s GitOps well; separate from Docker/CI | Fast Docker/Compose deploys; minimal multi-team guardrails | CI-driven deploy scripts only; no environment freeze/rollback ledger |
| **RBAC & Secret Vault** | Simplified project-member access + Casbin 5D policies (`subject/cluster/ns/labels`, explicit deny / `system_admin` scoping), K8s Admission checks, built-in AAD-bound AES-256-GCM Vault | Mature project/group RBAC; CI variables | Fragmented across 4+ tools; often requires external Vault | Basic host/team user roles and env-var storage | Repo-level secrets; minimal cluster/namespace RBAC |
| **Zero-Trust Node & Runner Identity** | Separate Runner/Agent Ed25519 CAs, TLS 1.3 mTLS, 24h cert rotation, stale-generation fencing | Runner registration tokens (long-lived without mTLS PKI) | Mix of static tokens, SSH keys, and agent JNLP secrets | SSH keys or single-host daemon socket access | Shared runner secret / agent RPC token |
| **Air-Gapped & Backup Readiness** | Key-excluded snapshots (`keys/` excluded), `verify-backup` dry-run restore, Ed25519 offline package verification | Omnibus backup (manual key separation required) | Independent backup/restore per component | Server/volume snapshots; no signed offline verification | Database backup only; no signed offline delivery workflow |
| **Bilingual UI (`zh-CN` / `en-US`)** | Built-in instant toggle out of the box | Community language packs | English-first across plugins & tools | Mixed / partial translations | English-first or partial community translations |

### Where Saillet Wins: 6 Differentiated Advantages

1. **All-in-One Without Bloat**: Native Git, Merge Requests, 7-step DAG CI, EdDSA OCI proxy gateway, Docker/Kubernetes delivery, host alerting, and verifiable backups ship in one **~45 MB Go binary** (`bin/saillet`) with an embedded Vue 3 console.
2. **Zero-Trust Identity & Execution (`TLS 1.3 mTLS`)**: `saillet-runner` and `saillet-agent` never receive shared static admin tokens or browser session cookies. Every node and runner authenticates via dedicated per-role Ed25519 CAs, 24-hour rotating client certificates, and stale-generation anti-replay fencing.
3. **Optimistic Concurrency & Freeze-on-Uncertain Safety**: Every mutable API enforces `If-Match` revision checks. If a live Kubernetes apply or health check hits a network partition or timeout, Saillet freezes the environment in `unknown_frozen` rather than blindly retrying; on Docker hosts, `saillet-agent` refuses to mutate any container without `saillet.managed=true`.
4. **OCI Digest-Pinned Direct Delivery & Governance**: Environments deploy immutable `sha256` image digests through a streamlined **no-approval direct-delivery flow** by default (`pipeline_approvals: false`, with optional security scan toggles and retained control-plane approval endpoints), protected by automatic `_platform_release_*` artifact pins so registry retention sweeps never prune active production workloads.
5. **Built-in AES-256-GCM Secret Vault + Air-Gapped Readiness**: Versioned secrets use AAD-bound envelope encryption (`SAILLET_MASTER_KEY_FILE`) with `reencrypt-secrets` key rotation. Platform backups automatically exclude `<dataDir>/keys`, support cross-host integrity + restore verification (`saillet verify-backup`), and verify Ed25519-signed offline packages.
6. **Bilingual & Theme-Adaptive UI Out of the Box (`zh-CN` / `en-US` · Light & Dark)**: Built-in reactive locale switcher, Light & Dark UI theme mode (`saillet_theme`), and persistent top-bar context filters across page refreshes—ready for both global open-source contributors and domestic engineering teams.

---

## Deployment Targets Support Matrix

Teams frequently ask: **Does Saillet support Docker hosts, K3s, and large Kubernetes clusters?** Here is the exact, transparent matrix grounded in the current codebase:

| Target Environment | Status | How Saillet Connects & Governs | Current Capabilities & Safety Guardrails |
| :--- | :--- | :--- | :--- |
| **Docker Hosts** | **Supported** (via `saillet-agent` Node Operations) | `saillet-agent` connects over TLS 1.3 mTLS (`/agent/v1/*`) and talks to local Docker Engine over its Unix socket ([`internal/agentdocker/docker.go`](./internal/agentdocker/docker.go)). | Real `/proc` CPU/memory & disk metrics; `docker_apply` / `docker_stop` strictly fenced by `saillet.managed=true`; `128 MiB` default container memory cap; control-plane host mount grants (blocking `/`, `docker.sock`, `/etc`, etc.) & port collision allocation. |
| **K3s Clusters** (Single-Node & Multi-Node) | **Supported** (One-Click Bootstrap + Kubeconfig Import + `saillet-agent`) | Provision via **Plan A (`k3s_native`)** or **Plan B (`k3s_docker`)** with `cn`/`official` mirrors, attach an existing Master (`Attach Existing Master` -> `saillet-agent bootstrap-report`), or import `kubeconfig` + **`Configure Join Credentials`** (`POST /api/v1/clusters/{id}/join-config`). | With `SAILLET_REAL_PUBLISHER=1`, creates/updates `apps/v1` Deployments and automatic **`NodePort` Services** directly via K8s HTTPS API ([`internal/publisher/k8s_live.go`](./internal/publisher/k8s_live.go)), injects `ConfigVersion` / `SecretVersion` env vars, enforces `saillet.managed=true` ownership, polls readiness (`observedGeneration` & `availableReplicas`), and supports one-click rollback, live cluster/namespace inspection (`/clusters/:id/inspect`, `/namespaces`), Deployment/Pod/Events workload inspection (`/workloads`), **replica scaling (0–20)** (`/scale`), **rolling restart** (`/restart`), Pod log snapshots (`/logs`), and **real-time SSE container log streaming (`/logs/stream`)** backed by Kubernetes `follow=true` with console auto-scroll & pause/resume. |
| **Standard & Large Kubernetes Clusters** (`kubeadm`, EKS, GKE, AKS, self-managed HA K8s) | **Supported for Bootstrap, Delivery & Governance** | Provision via **Plan C (`kubeadm` + Flannel)**, attach an existing Master (`saillet-agent bootstrap-report`), or import any cluster's `kubeconfig` (up to 128 KiB, rejecting `exec`/`auth-provider`/local-file fields) and optionally configure Worker join credentials (`POST /api/v1/clusters/{id}/join-config`). | GitOps-free, digest-pinned `apps/v1` Deployment rollouts & rollbacks with namespace creation, automatic **`NodePort` Service** management, `saillet.environment_id` ownership isolation, 5D resource policy & workload admission validation, live cluster/namespace/workload inspection (`/inspect`, `/namespaces`, `/workloads`), **replica scaling (0–20)** (`/scale`), **rolling restart** (`/restart`), Pod log snapshots & **real-time SSE container log streaming** (`/logs`, `/logs/stream` via `follow=true`), and allowlisted node maintenance (`cordon`, `drain`, `label`, `taint`). |

### Current Scope, Verification Status & Roadmap

Saillet is engineered with strict honesty about what is implemented vs. externally verified (see [`deploy/release-status.json`](./deploy/release-status.json) and `GET /api/v1/system/capabilities`):

- **What Is Verified Today**: All Go packages pass `go test -race` and `go vet`; the Vue 3 frontend passes `vue-tsc`, `prettier --check`, and production Vite bundling; and all 3 compiled binaries pass all **19 end-to-end integration smoke suites** (`make integration`) using isolated SQLite databases, native Git, and real TLS 1.3 mTLS fixtures.
- **Explicit Boundaries & Roadmap**:
  1. **External Infrastructure Acceptance**: Live multi-host integration against external **PostgreSQL 16**, **Zot**, **BuildKit**, **Docker Engine**, **K3s**, and **multi-node Kubernetes** instances is not yet signed off in [`deploy/release-status.json`](./deploy/release-status.json) (all gate flags remain `false`, and `scripts/check-release.py` fails closed until verified).
  2. **Automated Pipeline Execution Dispatch**: `saillet-runner execute-build` + BuildKit/Trivy execution facts (`SAILLET_RUNNER_EXECUTION_FACTS_ENABLED=1`) are implemented, while automated server-side scheduler dispatch of `build` jobs into unattended builds remains gated (`pipeline_execution: false` and `runner_execution: false` in `/api/v1/system/capabilities`).
  3. **Rancher-Style & Bare-Metal K8s Bootstrapping**: Saillet generates one-click Master/Worker bootstrap and attach commands (`POST /api/v1/clusters/{id}/bootstrap-command` for `k3s_native`, `k3s_docker`, and `kubeadm`, plus `POST /api/v1/clusters/{id}/join-config` and `saillet-agent bootstrap-report` via mTLS), while `POST /clusters/:id/install-stage` tracks the 8-stage provisioning state machine (`planned -> preflight -> downloading -> verifying -> installing -> joining -> validating -> succeeded`) rather than agentless SSH push provisioning.
  4. **Direct Docker Target in Release Publisher**: Setting `SAILLET_REAL_PUBLISHER=1` currently dispatches live rollouts for `target_kind=kubernetes` environments; Docker host deployments currently run through governed Node Operations (`docker_apply` / `docker_stop`) rather than one-click Release Publisher dispatch.
  5. **Extended K8s Workloads & Connectors**: Helm charts, `StatefulSet` / `Ingress` / CRD manifests, live `traefik_canary` traffic splitting, **Gitee / Codeup** code source adapters, external repo server-side clone/status-writeback, and offline Trivy vulnerability DB mirroring are on the roadmap.

---

## Build from Source & Production Deployment

### Option A: Local Evaluation (Single Binary + Embedded SQLite)

**Prerequisites**: Go `1.27+`, Node.js `24 LTS`, native `git`, and a C compiler (required by `go-sqlite3` CGO; PostgreSQL mode requires no CGO).

```sh
# 1. Install project-local dependencies (cached in .cache/ and web/node_modules/),
#    build the embedded Vue 3 UI, and run SQLite migrations
make setup

# 2. Initialize the one-time local administrator account (prints a one-time password once)
make init-admin

# 3. Start the Saillet control plane (http://127.0.0.1:8688)
make run
```

- Open `http://127.0.0.1:8688` and sign in directly to the live console backed by real APIs (first login requires changing the generated password).
- **Frontend Hot-Reload Development**: Run `make dev` in terminal 1 and `cd web && sh ../scripts/project-env.sh npm run dev` in terminal 2, then open `http://localhost:5173`.

### Option B: Multi-Host Production Topology

A clean multi-host deployment separates the **Control Plane + PostgreSQL 16 + Zot** from isolated **Build Runners** (`saillet-runner` + BuildKit) and **Runtime Nodes** (`saillet-agent` + Docker / K3s / Kubernetes):

1. **Build all three binaries** (or use [`deploy/compose.yaml`](./deploy/compose.yaml), [`deploy/config.example.yaml`](./deploy/config.example.yaml), and [`deploy/systemd/`](./deploy/systemd/)):
   ```sh
   make build runner agent
   # Outputs: bin/saillet (~45 MB), bin/saillet-runner (~11 MB), bin/saillet-agent (~11 MB)
   ```
2. **Initialize PostgreSQL schema & cryptographic material** (store keys outside backups and repository directories with `0600` file / `0700` dir permissions):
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
3. **Start Control Plane behind an HTTPS reverse proxy** matching `SAILLET_PUBLIC_URL` (e.g., `https://platform.example.com`), enabling dedicated TLS 1.3 mTLS listeners for Runners (`SAILLET_RUNNER_ADDR`), Node Agents (`SAILLET_AGENT_ADDR`), Git SSH (`SAILLET_GIT_SSH_ADDR`), OCI Gateway (`SAILLET_OCI_UPSTREAM_URL`), and live K8s releases (`SAILLET_REAL_PUBLISHER=1`).
4. **Enroll `saillet-runner` and `saillet-agent`** using single-use bootstrap tokens minted in the Console or Admin API (`enroll` -> `serve` / `execute-build`), keeping private keys and `0600` JSON configs strictly outside work/state directories. See the [Operations Manual](./docs/OPERATIONS_MANUAL.md) and [`docs/examples/runner-source.example.json`](./docs/examples/runner-source.example.json).

---

## Configuration Reference

### Control Plane (`saillet`) Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SAILLET_ADDR` | `127.0.0.1:8688` | HTTP bind address for Web Console, API, Smart HTTP Git, and `/v2/` OCI Gateway |
| `SAILLET_PUBLIC_URL` | `http://localhost:8688` | External origin (no trailing slash; HTTPS required for non-loopback) |
| `SAILLET_DATA_DIR` | `./data` | Root directory for SQLite DB, bare Git repos, source snapshots, artifacts, and default `keys/` |
| `SAILLET_DB_DRIVER` | `sqlite` | Database driver (`sqlite` or `postgres`) |
| `SAILLET_DB_DSN` | `<SAILLET_DATA_DIR>/saillet.db` | SQLite file path or PostgreSQL DSN (inject via restricted env file) |
| `SAILLET_MASTER_KEY_FILE` | `<SAILLET_DATA_DIR>/keys/master-keyring.json` | AES-256-GCM master keyring (`0600`, owned by service user, no symlinks) |
| `SAILLET_ADMIN_USERNAME` | `admin` | Initial admin username used only by `init-admin` |
| `SAILLET_ADMIN_PASSWORD` | *(generated)* | Optional 12–128 char password for automated `init-admin`; random one-time password if unset |
| `SAILLET_OCI_UPSTREAM_URL` | *(disabled)* | Upstream OCI registry URL (e.g., `http://127.0.0.1:5000` for Zot) enabling `/v2/` gateway |
| `SAILLET_OCI_PULL_HOST` | *(derived)* | Registry host prefix used when resolving live release image references |
| `SAILLET_REAL_PUBLISHER` | `0` | Set to `1` to enable live Kubernetes API Deployment apply/verify on `AppRelease` creation/rollback |
| `SAILLET_GIT_SSH_ADDR` | *(disabled)* | TCP bind address enabling native Git SSH server (e.g., `:2222`) |
| `SAILLET_GIT_SSH_HOST_KEY` | `<SAILLET_DATA_DIR>/keys/ssh_host_ed25519.pem` | Ed25519 SSH host private key generated by `init-ssh-host-key` |
| `SAILLET_RUNNER_CA_DIR` | `<SAILLET_DATA_DIR>/keys/runner-ca` | Dedicated Ed25519 Runner CA directory initialized via `init-runner-ca` |
| `SAILLET_RUNNER_ADDR` | *(disabled)* | Dedicated TLS 1.3 mTLS listener for `saillet-runner` (e.g., `127.0.0.1:9443`) |
| `SAILLET_RUNNER_TLS_CERT` / `SAILLET_RUNNER_TLS_KEY` | *(unset)* | `serverAuth` certificate with DNS/IP SAN and `0600` key for Runner TLS listener |
| `SAILLET_RUNNER_LEASES_ENABLED` | `0` | `1` enables pre-execution job lease claiming/heartbeats (requires `SAILLET_RUNNER_ADDR`) |
| `SAILLET_RUNNER_SOURCES_ENABLED` | `0` | `1` enables deterministic `saillet-source-tar-v1` chunked snapshots (requires leases) |
| `SAILLET_RUNNER_CHECKOUT_ENABLED` | `0` | `1` enables trusted Runner checkout completion reporting (requires sources) |
| `SAILLET_RUNNER_BUILD_INPUTS_ENABLED` | `0` | `1` enables cross-runner build input handoff (requires checkout) |
| `SAILLET_RUNNER_EXECUTION_FACTS_ENABLED` | `0` | `1` enables `execute-build` execution start, redacted logs, artifacts, and completion endpoints |
| `SAILLET_AGENT_CA_DIR` | `<SAILLET_DATA_DIR>/keys/agent-ca` | Dedicated Ed25519 Node Agent CA directory initialized via `init-agent-ca` |
| `SAILLET_AGENT_ADDR` | *(disabled)* | Dedicated TLS 1.3 mTLS listener for `saillet-agent` (e.g., `127.0.0.1:9444`) |
| `SAILLET_AGENT_TLS_CERT` / `SAILLET_AGENT_TLS_KEY` | *(unset)* | `serverAuth` certificate with DNS/IP SAN and `0600` key for Agent TLS listener |
| `SAILLET_AGENT_TLS_CA` | *(unset / derived)* | Server TLS CA certificate PEM embedded into console-generated `saillet-agent` enrollment scripts |
| `SAILLET_AGENT_PUBLIC_URL` | *(derived)* | Explicit external HTTPS mTLS endpoint URL announced for `saillet-agent` enrollment |
| `SAILLET_AGENT_BIN_PATH` | *(unset / `<exe_dir>/saillet-agent`)* | Path to the `saillet-agent` binary served via `GET /downloads/saillet-agent` |
| `SAILLET_OFFLINE_PUBLIC_KEY_FILE` | *(unset)* | Ed25519 public key PEM used to verify signed offline delivery packages |
| `SAILLET_RELEASE_STATUS_FILE` | *(repo default)* | Path override for `release-status.json` in `/api/v1/system/compatibility` |
| `SAILLET_BACKUP_DIR` / `SAILLET_RESTORE_DIR` | *(CLI arg / temp)* | Default paths for `saillet backup` and `saillet verify-backup` CLI commands |

### Control Plane CLI Subcommands

`saillet` supports: `serve` (default), `migrate`, `init-admin`, `init-master-key`, `init-runner-ca`, `init-agent-ca`, `init-ssh-host-key`, `backup`, `verify-backup`, and `reencrypt-secrets`.

### `saillet-runner` & `saillet-agent` CLI

- **`saillet-runner`** (`0600` JSON config with `server_origin`, `server_ca_file`, `client_cert_file`, `client_key_file`, `work_dir`, `architecture`, `free_slots`, `complete_checkout`):
  - `check`, `prepare-source`, `prepare-build-input`, `execute-build`, `status`, `preflight`
- **`saillet-agent`** (`0600` JSON config with `server_origin`, `server_ca_file`, `client_cert_file`, `client_key_file`, `state_dir`, optional `cluster_id`, `node_id`, `role`, `architecture`, `os`, `docker_socket`):
  - `enroll`, `renew`, `recover`, `fingerprint`, `poll-once`, `report-metrics`, `bootstrap-report`, `fetch-join-config`, `serve`, `status`, `version`

---

## Development & Verification Commands

All Go, Node/npm, and Python commands run through [`scripts/project-env.sh`](./scripts/project-env.sh) so module caches, Go build caches, npm caches, and temporary test directories stay isolated inside `.cache/` and `web/node_modules/` without touching host-level tools or `data/saillet.db`.

```sh
# Build binaries & embedded web console
make web                 # Build Vue 3 assets and sync into internal/webassets/dist
make build               # Build bin/saillet
make runner              # Build bin/saillet-runner
make agent               # Build bin/saillet-agent

# Unit tests, race detector, vet & frontend checks
make test                # Run go test -race ./...
make check               # Run make test + web TypeScript/Vite production build
sh scripts/project-env.sh env GOPROXY=off go test -race -count=1 ./...
sh scripts/project-env.sh env GOPROXY=off go vet ./...
cd web && sh ../scripts/project-env.sh npm run format:check && sh ../scripts/project-env.sh npm run build

# End-to-end compiled-binary integration smoke suite (19 suites in tests/integration/)
make integration
```

---

## License

Saillet is licensed under the **Apache License 2.0** — see [LICENSE](./LICENSE) and [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for details.
