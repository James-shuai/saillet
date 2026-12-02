<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { request, post } from "../api/client";
import { isZh, t } from "../utils/i18n";
import { tBackupKind, tCategory, tStatus } from "../utils/labels";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";

const backups = ref<any[]>([]);
const packages = ref<any[]>([]);
const compatibility = ref<any>(null);
const loading = ref(false);
const error = ref("");

const creatingBackup = ref(false);
const verifyingBackupId = ref("");
const submittingPkg = ref(false);
const verifyingPkgLoading = ref(false);

const registerDialogOpen = ref(false);
const verifyDialogOpen = ref(false);
const verifyingPkg = ref<any>(null);

const pkgName = ref("saillet-linux-bundle");
const pkgVersion = ref("0.1.0");
const pkgArch = ref("amd64");
const pkgOs = ref("linux");
const pkgDir = ref("");
const pkgManifestSha = ref("");
const verifyPubKey = ref("");

const verifiedCompatCount = computed(() => {
  const entries = compatibility.value?.entries || [];
  return entries.filter((e: any) => Boolean(e.verified)).length;
});

function toneForVerifyStatus(status: string) {
  if (
    ["verified", "completed", "succeeded", "ready", "ok", "passed"].includes(
      status,
    )
  )
    return "success";
  if (["failed", "error"].includes(status)) return "danger";
  if (["pending", "running", "verifying"].includes(status)) return "warning";
  return "muted";
}

function dbDriverLabel(driver?: string | null) {
  const key = (driver || "").toLowerCase();
  if (key === "sqlite" || key === "sqlite3") {
    return t("SQLite 数据库", "SQLite");
  }
  if (key === "postgres" || key === "postgresql") {
    return t("PostgreSQL 数据库", "PostgreSQL");
  }
  return driver || "—";
}

function osArchLabel(os?: string | null, arch?: string | null) {
  const osKey = (os || "").toLowerCase();
  const osName =
    osKey === "linux"
      ? "Linux"
      : osKey === "darwin"
        ? "macOS (darwin)"
        : osKey === "windows"
          ? "Windows"
          : os || "—";
  const archKey = (arch || "").toLowerCase();
  const archName =
    archKey === "amd64"
      ? "x86_64 (amd64)"
      : archKey === "arm64"
        ? "ARM64 (arm64)"
        : arch || "—";
  return `${osName} / ${archName}`;
}

const COMPAT_COMPONENT_NAMES: Record<string, [string, string]> = {
  go: ["Go 编译工具链", "Go Toolchain"],
  node: ["Node.js 前端工具链", "Node.js Frontend Toolchain"],
  git: ["Git 仓库引擎", "Git Engine"],
  frontend: ["前端依赖锁文件", "Frontend Lockfile"],
  backend: ["后端依赖锁文件", "Backend Lockfile"],
  postgres: ["PostgreSQL 数据库", "PostgreSQL Database"],
  zot: ["Zot 镜像仓库 (OCI)", "Zot OCI Registry"],
  buildkit: ["BuildKit 镜像构建引擎", "BuildKit Engine"],
  docker: ["Docker 容器引擎", "Docker Engine"],
  k3s: ["K3s 轻量 Kubernetes", "K3s"],
  kubernetes: ["Kubernetes 集群", "Kubernetes Cluster"],
  calico: ["Calico 容器网络 (CNI)", "Calico CNI"],
  traefik: ["Traefik 入口网关", "Traefik Ingress"],
  longhorn: ["Longhorn 分布式存储 (CSI)", "Longhorn CSI Storage"],
  scanner: ["镜像漏洞扫描器", "Vulnerability Scanner"],
};

const COMPAT_VERIFICATION_LABELS: Record<string, [string, string]> = {
  local_compilation_and_tests: [
    "本地编译与单元测试验证",
    "Local compilation and unit tests",
  ],
  native_bare_repository_recovery_test: [
    "原生裸仓库恢复与 git fsck 完整性校验",
    "Native bare repository recovery & git fsck",
  ],
  npm_lockfile_per_package_sha512: [
    "npm 锁文件逐包 SHA-512 校验",
    "npm lockfile per-package SHA-512",
  ],
  go_module_h1_checksums: [
    "Go 模块 h1 哈希校验",
    "Go module h1 checksums",
  ],
};

const COMPAT_NOTES_ZH: Record<string, string> = {
  "Verified on local development host only; target Linux release builds require independent verification":
    "仅在本地开发环境完成编译与测试验证；面向生产 Linux 的离线发行包需在目标环境独立验收。",
  "Frontend build toolchain in local development environment":
    "用于本地开发环境构建前端静态资源。",
  "Native bare repository recovery and git fsck tested locally":
    "已在本地完成原生 Git 裸仓库恢复与 git fsck 完整性测试。",
  "web/package-lock.json pinned":
    "前端依赖版本已通过 web/package-lock.json 锁定并校验哈希。",
  "go.sum pinned": "后端 Go 模块依赖已通过 go.sum 锁定并校验哈希。",
  "Requires live PostgreSQL 16 instance verification":
    "待接入真实 PostgreSQL 16 数据库实例完成联调验证。",
  "Requires live Zot OCI registry digest and auth verification":
    "待接入真实 Zot 镜像仓库完成镜像摘要校验与鉴权联调。",
  "Requires live BuildKit verification":
    "待接入真实 BuildKit 构建服务完成镜像构建联调验证。",
  "Requires live Docker daemon verification":
    "待接入真实 Docker 守护进程完成宿主机容器管理联调。",
  "Requires live K3s cluster verification":
    "待接入真实 K3s 集群完成安装与部署联调验证。",
  "Requires live Kubernetes cluster verification":
    "待接入真实 Kubernetes 集群完成工作负载部署联调。",
  "Requires live CNI verification":
    "待在真实集群中完成 Calico 容器网络 (CNI) 连通性验证。",
  "Requires live ingress verification":
    "待在真实集群中完成 Traefik 入口网关路由与 TLS 验证。",
  "Requires live CSI storage verification":
    "待在真实集群中完成 Longhorn 持久化存储卷 (CSI) 验证。",
  "Requires live vulnerability scanner verification":
    "待接入真实镜像漏洞扫描器完成安全门禁联调验证。",
};

function compatComponentLabel(entry: any) {
  const pair = COMPAT_COMPONENT_NAMES[(entry.component || "").toLowerCase()];
  const name = pair
    ? isZh.value
      ? pair[0]
      : pair[1]
    : entry.component || "—";
  const ver = entry.version || entry.initial_baseline || entry.target_major;
  return ver ? `${name} (${ver})` : name;
}

function compatVerificationLabel(v?: string | null) {
  if (!v) return "";
  const pair = COMPAT_VERIFICATION_LABELS[v];
  return pair ? (isZh.value ? pair[0] : pair[1]) : v;
}

function compatNoteLabel(entry: any) {
  const raw = (entry.notes || "").trim();
  if (!raw) return "—";
  if (!isZh.value) return raw;
  if (COMPAT_NOTES_ZH[raw]) return COMPAT_NOTES_ZH[raw];
  const pair = COMPAT_COMPONENT_NAMES[(entry.component || "").toLowerCase()];
  const compName = pair ? pair[0] : entry.component || "该组件";
  if (/^Requires live .+ verification$/i.test(raw)) {
    return `待接入真实 ${compName} 环境完成联调验证。`;
  }
  return raw;
}

async function copySha(sha: string) {
  if (!sha) return;
  try {
    await navigator.clipboard.writeText(sha);
    ElMessage.success(
      t("完整 SHA256 校验和已复制", "Full SHA256 checksum copied"),
    );
  } catch {
    ElMessage.warning(
      t(
        "当前环境不支持自动复制，请手动复制",
        "Clipboard unavailable; please copy manually",
      ),
    );
  }
}

function openVerifyDialog(pkg: any) {
  verifyingPkg.value = pkg;
  verifyDialogOpen.value = true;
}

async function load() {
  loading.value = true;
  error.value = "";
  try {
    const [b, p, c] = await Promise.all([
      request<{ items: any[] }>("/backups"),
      request<{ items: any[] }>("/offline-packages"),
      request<any>("/system/compatibility"),
    ]);
    backups.value = b.items || [];
    packages.value = p.items || [];
    compatibility.value = c;
  } catch (e: any) {
    error.value =
      e.message ||
      t("加载交付与备份状态失败", "Failed to load backup & compatibility status");
  } finally {
    loading.value = false;
  }
}

async function createBackup() {
  creatingBackup.value = true;
  try {
    await post("/backups", { kind: "manual" });
    ElMessage.success(
      t(
        "平台快照备份已创建（密钥目录已按策略排除）",
        "Platform backup snapshot created (keys excluded per policy)",
      ),
    );
    await load();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    creatingBackup.value = false;
  }
}

async function verifyBackup(id: string) {
  verifyingBackupId.value = id;
  try {
    await post(`/backups/${id}/verify`, {});
    ElMessage.success(
      t(
        "备份校验与离线恢复演练通过",
        "Backup verification and recovery drill passed",
      ),
    );
    await load();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    verifyingBackupId.value = "";
  }
}

async function registerPackage() {
  if (!pkgDir.value.trim()) {
    ElMessage.error(
      t("请填写离线包本地目录路径", "Please enter local offline package directory"),
    );
    return;
  }
  submittingPkg.value = true;
  try {
    await post("/offline-packages", {
      name: pkgName.value.trim(),
      version: pkgVersion.value.trim(),
      architecture: pkgArch.value.trim(),
      os: pkgOs.value.trim(),
      package_dir: pkgDir.value.trim(),
      manifest_sha256: pkgManifestSha.value.trim() || undefined,
    });
    ElMessage.success(t("离线包已登记", "Offline package registered"));
    pkgDir.value = "";
    pkgManifestSha.value = "";
    registerDialogOpen.value = false;
    await load();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submittingPkg.value = false;
  }
}

async function verifyPackage(id: string) {
  verifyingPkgLoading.value = true;
  try {
    await post(`/offline-packages/${id}/verify`, {
      public_key_pem: verifyPubKey.value.trim(),
    });
    ElMessage.success(
      t(
        "离线包 Ed25519 签名与清单校验通过",
        "Offline package Ed25519 signature & manifest verified",
      ),
    );
    verifyDialogOpen.value = false;
    await load();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    verifyingPkgLoading.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div v-if="error" class="notice danger mb">
    <Icon name="TriangleAlert" :size="15" />
    <span>{{ error }}</span>
  </div>

  <!-- 1. Platform Backups & Recovery Drill -->
  <section class="panel detail-body mb">
    <div class="ui-toolbar">
      <div>
        <h2>{{ t("平台备份与恢复演练", "Platform Backups & Recovery Drill") }}</h2>
        <p class="form-hint" style="margin: 4px 0 0">
          {{
            t(
              "生成一致性平台快照并在线校验清单完整性与恢复演练。",
              "Generate consistent platform snapshots and verify manifest integrity & restore drills.",
            )
          }}
        </p>
      </div>
      <div class="actions">
        <el-tooltip
          :content="
            t(
              '重新拉取备份记录、离线交付包与服务端兼容矩阵状态',
              'Reload backup records, offline packages, and compatibility matrix',
            )
          "
          placement="top"
        >
          <button
            type="button"
            class="btn small"
            @click="load"
            :disabled="loading"
          >
            <Icon name="RefreshCw" :size="13" />
            {{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '导出一致性数据库与配置数据快照（按安全策略严格排除主密钥与 CA 私钥）',
              'Export consistent DB & data snapshot (master key & CA private keys excluded per policy)',
            )
          "
          placement="top"
        >
          <button
            type="button"
            class="btn primary small"
            @click="createBackup"
            :disabled="creatingBackup"
          >
            <Icon name="Database" :size="13" />
            {{
              creatingBackup
                ? t("备份中...", "Backing up...")
                : t("创建平台备份", "Create Backup")
            }}
          </button>
        </el-tooltip>
      </div>
    </div>

    <div class="notice info mb">
      <Icon name="Info" :size="15" />
      <span>
        {{
          t(
            "备份快照包含一致性数据库与数据目录，故意排除主密钥与 CA 私钥；支持直接通过",
            "Snapshots include consistent database & data directories while intentionally excluding master & CA keys; verify via",
          )
        }}
        <code>saillet verify-backup</code>
        {{
          t(
            "和本页恢复演练校验。",
            "or the restore drill below.",
          )
        }}
      </span>
    </div>

    <div v-if="backups.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{{ t("类型", "Kind") }}</th>
            <th>{{ t("数据库", "Database") }}</th>
            <th>{{ t("状态", "Status") }}</th>
            <th>{{ t("密钥排除", "Keys Excluded") }}</th>
            <th>{{ t("清单 SHA256", "Manifest SHA256") }}</th>
            <th>{{ t("操作", "Action") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="b in backups" :key="b.id">
            <td>
              <b>{{ tBackupKind(b.kind) }}</b>
            </td>
            <td>
              <span class="code-chip">{{ dbDriverLabel(b.db_driver) }}</span>
            </td>
            <td>
              <Badge
                :text="tStatus(b.status)"
                :tone="toneForVerifyStatus(b.status)"
              />
            </td>
            <td>
              <Badge
                :text="
                  b.keys_excluded
                    ? t('已排除', 'Excluded')
                    : t('异常', 'Warning')
                "
                :tone="b.keys_excluded ? 'success' : 'danger'"
              />
            </td>
            <td>
              <div v-if="b.manifest_sha256" class="inline">
                <el-tooltip :content="b.manifest_sha256" placement="top">
                  <code>{{ b.manifest_sha256.slice(0, 16) }}</code>
                </el-tooltip>
                <el-tooltip
                  :content="
                    t('复制完整 SHA256 校验和到剪贴板', 'Copy full SHA256')
                  "
                  placement="top"
                >
                  <button
                    type="button"
                    class="link"
                    :aria-label="t('复制完整 SHA256', 'Copy full SHA256')"
                    @click="copySha(b.manifest_sha256)"
                  >
                    <Icon name="ClipboardCheck" :size="13" />
                  </button>
                </el-tooltip>
              </div>
              <span v-else class="muted">—</span>
            </td>
            <td>
              <el-tooltip
                :content="
                  t(
                    '在隔离临时目录模拟还原该备份快照，并核验清单内所有文件的 SHA256 完整性',
                    'Simulate restoring this snapshot in an isolated temp dir and verify all file SHA256 checksums',
                  )
                "
                placement="top"
              >
                <button
                  type="button"
                  class="link"
                  :disabled="verifyingBackupId === b.id"
                  @click="verifyBackup(b.id)"
                >
                  {{
                    verifyingBackupId === b.id
                      ? t("演练校验中...", "Verifying...")
                      : t("校验并演练恢复", "Verify & Drill Restore")
                  }}
                </button>
              </el-tooltip>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <Empty
      v-else
      icon="Database"
      :title="t('暂无备份记录', 'No backups yet')"
      :description="
        t(
          '点击“创建平台备份”生成一致性快照，随后可执行离线恢复演练。',
          'Click Create Backup to take a consistent snapshot, then run an offline restore drill.',
        )
      "
    />
  </section>

  <!-- 2. Offline Packages & Ed25519 Verification -->
  <section class="panel detail-body mb">
    <div class="ui-toolbar">
      <div>
        <h2>
          {{
            t(
              "离线包登记与 Ed25519 验签",
              "Offline Packages & Ed25519 Verification",
            )
          }}
        </h2>
        <p class="form-hint" style="margin: 4px 0 0">
          {{
            t(
              "登记空气隔离交付包并校验 Ed25519 数字签名、清单哈希与目标架构。",
              "Register air-gapped delivery packages and verify Ed25519 signatures, manifest hashes, and target architecture.",
            )
          }}
        </p>
      </div>
      <div class="actions">
        <el-tooltip
          :content="
            t(
              '登记本地离线安装包目录及版本元数据，登记后可执行 Ed25519 数字签名与架构校验',
              'Register local offline package directory & metadata, then verify Ed25519 signature & arch',
            )
          "
          placement="top"
        >
          <button
            type="button"
            class="btn primary small"
            @click="registerDialogOpen = true"
          >
            <Icon name="Plus" :size="13" />
            {{ t("登记离线包", "Register Package") }}
          </button>
        </el-tooltip>
      </div>
    </div>

    <div v-if="packages.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{{ t("名称 / 版本", "Name / Version") }}</th>
            <th>{{ t("目标平台与架构", "Target OS / Arch") }}</th>
            <th>{{ t("状态", "Status") }}</th>
            <th>{{ t("清单 SHA256", "Manifest SHA256") }}</th>
            <th>{{ t("操作", "Action") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in packages" :key="p.id">
            <td>
              <b>{{ p.name }}</b>
              <small class="block muted">{{ p.version }}</small>
            </td>
            <td>
              <span class="code-chip">{{
                osArchLabel(p.os, p.architecture)
              }}</span>
            </td>
            <td>
              <Badge
                :text="tStatus(p.status)"
                :tone="toneForVerifyStatus(p.status)"
              />
            </td>
            <td>
              <div v-if="p.manifest_sha256" class="inline">
                <el-tooltip :content="p.manifest_sha256" placement="top">
                  <code>{{ p.manifest_sha256.slice(0, 16) }}</code>
                </el-tooltip>
                <el-tooltip
                  :content="
                    t('复制完整 SHA256 校验和到剪贴板', 'Copy full SHA256')
                  "
                  placement="top"
                >
                  <button
                    type="button"
                    class="link"
                    :aria-label="t('复制完整 SHA256', 'Copy full SHA256')"
                    @click="copySha(p.manifest_sha256)"
                  >
                    <Icon name="ClipboardCheck" :size="13" />
                  </button>
                </el-tooltip>
              </div>
              <span v-else class="muted">—</span>
            </td>
            <td>
              <el-tooltip
                :content="
                  t(
                    '使用 Ed25519 公钥校验离线包签名文件、清单哈希与目标系统/架构是否匹配',
                    'Verify package signature, manifest hash, and OS/arch using an Ed25519 public key',
                  )
                "
                placement="top"
              >
                <button type="button" class="link" @click="openVerifyDialog(p)">
                  <Icon name="ShieldCheck" :size="13" />
                  {{ t("校验签名与架构", "Verify Signature & Arch") }}
                </button>
              </el-tooltip>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <Empty
      v-else
      icon="Package"
      :title="t('暂无已登记离线包', 'No offline packages registered')"
      :description="
        t(
          '登记本地离线交付包目录后，可在此使用 Ed25519 公钥执行完整性验签。',
          'Register a local offline package directory to verify its Ed25519 signature here.',
        )
      "
    >
      <button
        type="button"
        class="btn primary small"
        @click="registerDialogOpen = true"
      >
        <Icon name="Plus" :size="13" />
        {{ t("登记离线包", "Register Package") }}
      </button>
    </Empty>
  </section>

  <!-- 3. Compatibility & Delivery Baseline -->
  <section class="panel detail-body">
    <div class="ui-toolbar">
      <div>
        <h2>{{ t("兼容性与交付基线", "Compatibility & Delivery Baseline") }}</h2>
        <p class="form-hint" style="margin: 4px 0 0">
          {{
            t(
              "当前服务端运行时环境与平台组件兼容矩阵校验状态。",
              "Current server runtime environment and platform component compatibility matrix.",
            )
          }}
        </p>
      </div>
      <Badge
        v-if="compatibility"
        :text="tStatus(compatibility.release_status || 'development_only')"
        :tone="compatibility.release_status === 'ready' ? 'success' : 'warning'"
      />
    </div>

    <template v-if="compatibility">
      <div class="form-grid cols-3 mb">
        <div class="ui-subcard">
          <span class="form-hint">{{
            t("当前运行时平台", "Runtime Platform")
          }}</span>
          <div style="font-size: 15px; font-weight: 650; margin-top: 6px">
            {{
              osArchLabel(
                compatibility.runtime?.os,
                compatibility.runtime?.arch,
              )
            }}
          </div>
          <small class="muted">{{
            t("宿主机操作系统与 CPU 架构", "Host OS & CPU architecture")
          }}</small>
        </div>
        <div class="ui-subcard">
          <span class="form-hint">{{ t("Go 运行时版本", "Go Runtime") }}</span>
          <div style="font-size: 15px; font-weight: 650; margin-top: 6px">
            <code>{{ compatibility.runtime?.go_version || "—" }}</code>
          </div>
          <small class="muted">{{
            t("服务端构建基线", "Server build baseline")
          }}</small>
        </div>
        <div class="ui-subcard">
          <span class="form-hint">{{
            t("交付矩阵校验", "Matrix Verification")
          }}</span>
          <div
            class="inline"
            style="font-size: 15px; font-weight: 650; margin-top: 6px"
          >
            <span>
              {{ verifiedCompatCount }} /
              {{ compatibility.entries?.length || 0 }}
            </span>
            <Badge
              :text="
                tStatus(compatibility.release_status || 'development_only')
              "
              :tone="
                compatibility.release_status === 'ready' ? 'success' : 'warning'
              "
            />
          </div>
          <small class="muted">{{
            t("已验证组件条目数", "Verified components")
          }}</small>
        </div>
      </div>

      <div v-if="compatibility.entries?.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t("组件", "Component") }}</th>
              <th>{{ t("分类", "Category") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("验证说明", "Notes") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in compatibility.entries" :key="e.component">
              <td>
                <b>{{ compatComponentLabel(e) }}</b>
                <small v-if="e.verification" class="block muted">
                  {{ t("校验方式：", "Verification: ")
                  }}{{ compatVerificationLabel(e.verification) }}
                </small>
              </td>
              <td>
                <span class="code-chip">{{ tCategory(e.category) }}</span>
              </td>
              <td>
                <Badge
                  :text="tStatus(e.status)"
                  :tone="e.verified ? 'success' : 'muted'"
                />
              </td>
              <td>{{ compatNoteLabel(e) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty
        v-else
        icon="ShieldCheck"
        :title="t('暂无兼容性条目', 'No compatibility entries')"
        :description="
          t(
            '服务端未返回组件兼容矩阵条目。',
            'Server did not return compatibility matrix entries.',
          )
        "
      />
    </template>
    <Empty
      v-else
      icon="ShieldCheck"
      :title="t('尚未加载交付基线', 'Delivery baseline not loaded')"
      :description="
        t(
          '点击上方刷新按钮重新获取服务端运行时与兼容性信息。',
          'Click Refresh above to reload server runtime and compatibility info.',
        )
      "
    />
  </section>

  <!-- Register Offline Package Dialog -->
  <el-dialog
    v-model="registerDialogOpen"
    :title="t('登记离线交付包', 'Register Offline Package')"
    width="560px"
  >
    <form @submit.prevent="registerPackage">
      <div class="form-grid">
        <div class="form-field">
          <label>{{ t("包名称", "Package Name") }}</label>
          <el-input v-model="pkgName" placeholder="saillet-linux-bundle" />
        </div>
        <div class="form-field">
          <label>{{ t("版本", "Version") }}</label>
          <el-input v-model="pkgVersion" placeholder="0.1.0" />
        </div>
        <div class="form-field">
          <label>{{ t("目标操作系统", "Target OS") }}</label>
          <el-select
            v-model="pkgOs"
            filterable
            allow-create
            default-first-option
          >
            <el-option label="Linux (linux)" value="linux" />
            <el-option label="macOS (darwin)" value="darwin" />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("目标 CPU 架构", "Target Architecture") }}</label>
          <el-select
            v-model="pkgArch"
            filterable
            allow-create
            default-first-option
          >
            <el-option label="x86_64 (amd64)" value="amd64" />
            <el-option label="ARM64 (arm64)" value="arm64" />
          </el-select>
        </div>
        <div class="form-field span-2">
          <label>{{ t("离线包本地目录", "Local Package Directory") }}</label>
          <el-input
            v-model="pkgDir"
            class="mono-input"
            placeholder="/opt/saillet/offline-pkg"
          />
        </div>
        <div class="form-field span-2">
          <label>{{ t("清单 SHA256 (可选)", "Manifest SHA256 (optional)") }}</label>
          <el-input
            v-model="pkgManifestSha"
            class="mono-input"
            :placeholder="
              t(
                '留空则从离线包清单文件读取',
                'Leave empty to read from package manifest',
              )
            "
          />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button
          type="button"
          class="btn"
          @click="registerDialogOpen = false"
        >
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submittingPkg">
          {{
            submittingPkg
              ? t("登记中...", "Registering...")
              : t("登记离线包", "Register Package")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Verify Offline Package Signature Dialog -->
  <el-dialog
    v-model="verifyDialogOpen"
    :title="
      t(
        '校验离线包 Ed25519 签名与架构',
        'Verify Offline Package Signature & Arch',
      )
    "
    width="560px"
  >
    <form v-if="verifyingPkg" @submit.prevent="verifyPackage(verifyingPkg.id)">
      <div class="ui-subcard mb">
        <div class="ui-item-row">
          <strong>{{ verifyingPkg.name }} {{ verifyingPkg.version }}</strong>
          <span class="code-chip">
            {{ osArchLabel(verifyingPkg.os, verifyingPkg.architecture) }}
          </span>
        </div>
        <div
          v-if="verifyingPkg.package_dir"
          class="ui-item-meta"
          style="margin-top: 6px"
        >
          <span
            >{{ t("目录:", "Directory:") }}
            <code>{{ verifyingPkg.package_dir }}</code></span
          >
        </div>
      </div>

      <div class="form-grid cols-1">
        <div class="form-field">
          <label>{{
            t("Ed25519 验签公钥 (PEM)", "Ed25519 Public Key (PEM)")
          }}</label>
          <el-input
            v-model="verifyPubKey"
            type="textarea"
            :rows="5"
            class="mono-input"
            placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
          />
          <span class="form-hint">
            {{
              t(
                "将验证离线包签名文件、manifest SHA256 以及目标 OS/架构一致性。",
                "Verifies the package signature file, manifest SHA256, and target OS/architecture.",
              )
            }}
          </span>
        </div>
      </div>

      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="verifyDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button
          type="submit"
          class="btn primary"
          :disabled="verifyingPkgLoading"
        >
          {{
            verifyingPkgLoading
              ? t("验签中...", "Verifying...")
              : t("执行签名与架构校验", "Verify Signature & Arch")
          }}
        </button>
      </div>
    </form>
  </el-dialog>
</template>
