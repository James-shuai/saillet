<script setup lang="ts">
import { ref, computed, onMounted, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, patch, del, downloadFile } from "../api/client";
import { useSession } from "../stores/session";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tPinSource, tStatus, tVisibility } from "../utils/labels";
import { isZh, locale, t } from "../utils/i18n";

const s = useSession();
const tab = ref<"repos" | "pins" | "retention" | "scans">("repos");
const usage = ref<any>(null);
const repos = ref<any[]>([]);
const selectedRepo = ref<any>(null);
const inRepoDetail = ref(false);
const tags = ref<any[]>([]);
const tagSummaries = ref<Record<string, any>>({});
const pins = ref<any[]>([]);
const policies = ref<any[]>([]);
const scans = ref<any[]>([]);
const preview = ref<any>(null);
const previewPolicyId = ref("");
const repoQuery = ref("");

const showCreateRepoDialog = ref(false);
const showEditRepoDialog = ref(false);
const showCreatePinDialog = ref(false);
const showCreatePolicyDialog = ref(false);
const showManualScanDialog = ref(false);
const showInspectDrawer = ref(false);
const showScanDrawer = ref(false);

const newRepoName = ref("");
const newRepoVisibility = ref("private");
const newRepoDesc = ref("");
const editRepoTarget = ref<any>(null);
const editRepoVisibility = ref("private");
const editRepoDesc = ref("");

const newPinRepoId = ref("");
const newPinDigest = ref("");
const newPinTag = ref("");
const newPinReason = ref("");

const newPolicyRepoId = ref("");
const keepLastN = ref(15);
const maxAgeDays = ref(30);

const scanRepoId = ref("");
const scanTag = ref("");
const scanDigest = ref("");
const scanSourceMode = ref("auto");
const scanRepoTags = ref<any[]>([]);
const scanRunning = ref(false);

const inspectLoading = ref(false);
const inspectData = ref<any>(null);
const activeScanDetail = ref<any>(null);
const scanDetailLoading = ref(false);
const exportingTag = ref("");

const error = ref("");
const loading = ref(false);
const tagsLoading = ref(false);
const submitting = ref(false);

const activePinCount = computed(() => {
  if (typeof usage.value?.active_pins === "number") {
    return usage.value.active_pins;
  }
  return pins.value.filter((p) => p.active).length;
});

const quotaUsedPercent = computed(() => {
  const ns = usage.value?.namespace;
  if (!ns || !ns.quota_bytes || ns.quota_bytes <= 0) return 0;
  const occupied = (ns.used_bytes || 0) + (ns.reserved_bytes || 0);
  return Math.min(100, Math.round((occupied / ns.quota_bytes) * 100));
});

const quotaMeterClass = computed(() => {
  if (quotaUsedPercent.value >= 90) return "danger";
  if (quotaUsedPercent.value >= 75) return "warn";
  return "";
});

const filteredRepos = computed(() => {
  const q = repoQuery.value.trim().toLowerCase();
  if (!q) return repos.value;
  return repos.value.filter(
    (r) =>
      (r.name || "").toLowerCase().includes(q) ||
      (r.full_path || "").toLowerCase().includes(q) ||
      (r.description || "").toLowerCase().includes(q),
  );
});

const activeScanSummary = computed(() => {
  if (!activeScanDetail.value) return null;
  if (activeScanDetail.value.summary) return activeScanDetail.value.summary;
  try {
    const parsed = JSON.parse(activeScanDetail.value.summary_json || "{}");
    return parsed?.engine ? parsed : null;
  } catch {
    return null;
  }
});

function repoNameById(id?: string) {
  if (!id) return t("项目级默认", "Project Default");
  const match = repos.value.find((r) => r.id === id);
  return match ? match.full_path || match.name : id.slice(0, 8);
}

function formatBytes(n: number) {
  if (!n || n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

function shortDigest(digest?: string) {
  if (!digest) return "—";
  return digest.length > 22 ? `${digest.slice(0, 20)}…` : digest;
}

function formatDateTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

function copyText(text: string) {
  if (!text) return;
  navigator.clipboard?.writeText(text);
  ElMessage.success(t("已复制到剪贴板", "Copied to clipboard"));
}

function sevTone(sev?: string) {
  const u = (sev || "").toUpperCase();
  if (u === "CRITICAL" || u === "HIGH") return "danger";
  if (u === "MEDIUM") return "warning";
  return "muted";
}

function openCreateRepoDialog() {
  newRepoName.value = "";
  newRepoVisibility.value = "private";
  newRepoDesc.value = "";
  showCreateRepoDialog.value = true;
}

function openEditRepoDialog(repo: any) {
  editRepoTarget.value = repo;
  editRepoVisibility.value = repo.visibility || "private";
  editRepoDesc.value = repo.description || "";
  showEditRepoDialog.value = true;
}

function openCreatePinDialog(prefill?: { repoId?: string; digest?: string }) {
  newPinRepoId.value =
    prefill?.repoId || selectedRepo.value?.id || repos.value[0]?.id || "";
  newPinDigest.value = prefill?.digest || "";
  newPinTag.value = "";
  newPinReason.value = "";
  showCreatePinDialog.value = true;
}

function openCreatePolicyDialog() {
  newPolicyRepoId.value = "";
  keepLastN.value = 15;
  maxAgeDays.value = 30;
  showCreatePolicyDialog.value = true;
}

async function loadScanRepoTags(repoId: string) {
  scanRepoTags.value = [];
  if (!repoId) return;
  try {
    const res = await request<{ items: any[] }>(
      `/registry/repositories/${encodeURIComponent(repoId)}/tags`,
    );
    scanRepoTags.value = res.items || [];
    if (!scanTag.value && scanRepoTags.value[0]) {
      scanTag.value = scanRepoTags.value[0].tag;
      scanDigest.value = scanRepoTags.value[0].digest;
    }
  } catch {
    scanRepoTags.value = [];
  }
}

async function openManualScanDialog(prefill?: {
  repoId?: string;
  tag?: string;
  digest?: string;
}) {
  scanRepoId.value =
    prefill?.repoId || selectedRepo.value?.id || repos.value[0]?.id || "";
  scanTag.value = prefill?.tag || "";
  scanDigest.value = prefill?.digest || "";
  scanSourceMode.value = "auto";
  showManualScanDialog.value = true;
  if (scanRepoId.value) {
    await loadScanRepoTags(scanRepoId.value);
    if (prefill?.tag) scanTag.value = prefill.tag;
    if (prefill?.digest) scanDigest.value = prefill.digest;
  }
}

watch(scanRepoId, async (val) => {
  if (!showManualScanDialog.value) return;
  scanTag.value = "";
  scanDigest.value = "";
  await loadScanRepoTags(val);
});

watch(scanTag, (val) => {
  const found = scanRepoTags.value.find((t) => t.tag === val);
  if (found) {
    scanDigest.value = found.digest;
  }
});

async function load() {
  if (!s.projectId) return;
  loading.value = true;
  error.value = "";
  try {
    const pid = encodeURIComponent(s.projectId);
    const [u, r, p, pol, sc] = await Promise.all([
      request(`/registry/projects/${pid}/usage`),
      request<{ items: any[] }>(`/projects/${pid}/registry/repositories`),
      request<{ items: any[] }>(`/projects/${pid}/registry/pins`),
      request<{ items: any[] }>(`/projects/${pid}/registry/retention-policies`),
      request<{ items: any[] }>(`/projects/${pid}/registry/scans`),
    ]);
    usage.value = u;
    repos.value = r.items || [];
    pins.value = p.items || [];
    policies.value = pol.items || [];
    scans.value = sc.items || [];
    if (selectedRepo.value) {
      const match = repos.value.find((x) => x.id === selectedRepo.value.id);
      if (match) {
        selectedRepo.value = match;
        if (inRepoDetail.value) await fetchRepoTags(match.id);
      } else {
        selectedRepo.value = null;
        inRepoDetail.value = false;
        tags.value = [];
      }
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function fetchRepoTags(repoId: string) {
  tagsLoading.value = true;
  try {
    const res = await request<{ items: any[]; tag_summaries?: any[] }>(
      `/registry/repositories/${encodeURIComponent(repoId)}/tags`,
    );
    tags.value = res.items || [];
    const map: Record<string, any> = {};
    for (const sItem of res.tag_summaries || []) {
      map[sItem.id || sItem.tag] = sItem;
    }
    tagSummaries.value = map;
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    tagsLoading.value = false;
  }
}

async function openRepo(repo: any) {
  selectedRepo.value = repo;
  inRepoDetail.value = true;
  tab.value = "repos";
  await fetchRepoTags(repo.id);
}

async function createRepo() {
  if (!s.projectId || !newRepoName.value.trim()) {
    ElMessage.warning(t("请填写镜像仓库名称", "Please enter a repository name"));
    return;
  }
  submitting.value = true;
  try {
    await post<any>(
      `/projects/${encodeURIComponent(s.projectId)}/registry/repositories`,
      {
        name: newRepoName.value.trim(),
        visibility: newRepoVisibility.value || "private",
        description: newRepoDesc.value.trim(),
      },
    );
    showCreateRepoDialog.value = false;
    ElMessage.success(t("镜像仓库已创建", "OCI repository created"));
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    submitting.value = false;
  }
}

async function saveRepoEdit() {
  if (!editRepoTarget.value) return;
  submitting.value = true;
  try {
    const updated = await patch<any>(
      `/registry/repositories/${encodeURIComponent(editRepoTarget.value.id)}`,
      {
        visibility: editRepoVisibility.value,
        description: editRepoDesc.value.trim(),
      },
    );
    showEditRepoDialog.value = false;
    ElMessage.success(t("镜像仓库已更新", "Repository updated"));
    if (selectedRepo.value?.id === updated?.id) {
      selectedRepo.value = updated;
    }
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    submitting.value = false;
  }
}

async function removeRepo(repo: any) {
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除镜像仓库「${repo.full_path || repo.name}」及其所有未锁定标签吗？存在活跃 Pin 保护时将被拒绝。`,
        `Delete repository "${repo.full_path || repo.name}" and all unpinned tags? Repositories with active pins are blocked.`,
      ),
      t("删除镜像仓库", "Delete Repository"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/registry/repositories/${encodeURIComponent(repo.id)}`);
    ElMessage.success(t("镜像仓库已删除", "Repository deleted"));
    if (selectedRepo.value?.id === repo.id) {
      selectedRepo.value = null;
      inRepoDetail.value = false;
      tags.value = [];
    }
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

async function inspectImage(row: any) {
  if (!selectedRepo.value) return;
  showInspectDrawer.value = true;
  inspectLoading.value = true;
  inspectData.value = null;
  try {
    const ref = row.tag || row.digest;
    inspectData.value = await request(
      `/registry/repositories/${encodeURIComponent(selectedRepo.value.id)}/images/${encodeURIComponent(ref)}/inspect`,
    );
  } catch (e) {
    ElMessage.error((e as Error).message);
    showInspectDrawer.value = false;
  } finally {
    inspectLoading.value = false;
  }
}

async function downloadImageTar(row: any) {
  if (!selectedRepo.value) return;
  const ref = row.tag || row.digest;
  exportingTag.value = ref;
  try {
    await downloadFile(
      `/registry/repositories/${encodeURIComponent(selectedRepo.value.id)}/images/${encodeURIComponent(ref)}/export`,
      `${selectedRepo.value.name}-${row.tag || "image"}.tar`,
    );
    ElMessage.success(t("镜像 Tar 包已开始下载", "Image tar archive download started"));
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    exportingTag.value = "";
  }
}

async function deleteTag(tag: string) {
  if (!selectedRepo.value) return;
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除镜像标签 ${selectedRepo.value.full_path}:${tag} 吗？若镜像处于 Pin 保护中将无法删除。`,
        `Delete image tag ${selectedRepo.value.full_path}:${tag}? Protected pinned digests cannot be deleted.`,
      ),
      t("删除镜像标签", "Delete Image Tag"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(
      `/registry/repositories/${encodeURIComponent(selectedRepo.value.id)}/tags/${encodeURIComponent(tag)}`,
    );
    ElMessage.success(t("镜像标签已删除", "Image tag deleted"));
    await fetchRepoTags(selectedRepo.value.id);
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

async function runManualScan() {
  if (!s.projectId || !scanRepoId.value || (!scanTag.value.trim() && !scanDigest.value.trim())) {
    ElMessage.warning(t("请选择镜像仓库与镜像标签", "Select repository and image tag"));
    return;
  }
  scanRunning.value = true;
  try {
    const res = await post<any>(
      `/projects/${encodeURIComponent(s.projectId)}/registry/scans/run`,
      {
        repository_id: scanRepoId.value,
        tag: scanTag.value.trim() || undefined,
        digest: scanDigest.value.trim() || undefined,
        source_mode: scanSourceMode.value,
      },
    );
    showManualScanDialog.value = false;
    ElMessage.success(t("安全漏洞扫描完成，已生成报告", "Security scan finished and report saved"));
    await load();
    if (!inRepoDetail.value) {
      tab.value = "scans";
    } else if (selectedRepo.value?.id) {
      await fetchRepoTags(selectedRepo.value.id);
    }
    if (res?.id) {
      await openScanReport(res.id);
    }
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    scanRunning.value = false;
  }
}

async function openScanReport(scanId: string) {
  showScanDrawer.value = true;
  scanDetailLoading.value = true;
  activeScanDetail.value = null;
  try {
    activeScanDetail.value = await request(`/registry/scans/${encodeURIComponent(scanId)}`);
  } catch (e) {
    ElMessage.error((e as Error).message);
    showScanDrawer.value = false;
  } finally {
    scanDetailLoading.value = false;
  }
}

async function downloadScanPDF(scanId: string) {
  try {
    await downloadFile(
      `/registry/scans/${encodeURIComponent(scanId)}/report.pdf?lang=${encodeURIComponent(locale.value)}`,
      `saillet-cve-report-${scanId.slice(0, 8)}-${locale.value}.pdf`,
    );
    ElMessage.success(
      t(
        "已下载当前语言版 PDF 漏洞报告",
        "Downloaded PDF vulnerability report in current UI language",
      ),
    );
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

async function createPin() {
  const repoId = (newPinRepoId.value || "").trim() || selectedRepo.value?.id;
  if (!s.projectId || !repoId || !newPinDigest.value.trim() || !newPinTag.value.trim()) {
    ElMessage.warning(t("请填写仓库、Digest 与保护标签", "Please fill repository, digest, and pin tag"));
    return;
  }
  submitting.value = true;
  try {
    await post(`/projects/${encodeURIComponent(s.projectId)}/registry/pins`, {
      repository_id: repoId,
      digest: newPinDigest.value.trim(),
      pin_tag: newPinTag.value.trim(),
      reason: newPinReason.value.trim() || t("手动保护保留", "Manual retention protection"),
    });
    showCreatePinDialog.value = false;
    ElMessage.success(t("保留保护已添加", "Retention pin added"));
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    submitting.value = false;
  }
}

async function releasePin(pinId: string) {
  try {
    await del(`/registry/pins/${encodeURIComponent(pinId)}`);
    ElMessage.success(t("镜像保护已解除", "Image pin released"));
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

async function savePolicy() {
  if (!s.projectId) return;
  submitting.value = true;
  try {
    await post(
      `/projects/${encodeURIComponent(s.projectId)}/registry/retention-policies`,
      {
        repository_id: (newPolicyRepoId.value || "").trim() || undefined,
        keep_last_n: Number(keepLastN.value),
        max_age_days: Number(maxAgeDays.value),
      },
    );
    showCreatePolicyDialog.value = false;
    ElMessage.success(t("保留策略已保存", "Retention policy saved"));
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    submitting.value = false;
  }
}

async function runPreview(id: string) {
  try {
    preview.value = await post(
      `/registry/retention-policies/${encodeURIComponent(id)}/preview`,
      {},
    );
    previewPolicyId.value = id;
    ElMessage.success(t("已生成清理预览", "Cleanup preview generated"));
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

async function executePolicy(id: string) {
  try {
    await post(
      `/registry/retention-policies/${encodeURIComponent(id)}/execute`,
      {},
    );
    ElMessage.success(t("保留策略已执行", "Retention policy executed"));
    preview.value = null;
    previewPolicyId.value = "";
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

watch(
  () => s.projectId,
  () => {
    selectedRepo.value = null;
    inRepoDetail.value = false;
    tags.value = [];
    preview.value = null;
    previewPolicyId.value = "";
    load();
  },
);
onMounted(load);
defineExpose({
  openCreateRepoDialog: () => {
    tab.value = "repos";
    openCreateRepoDialog();
  },
  openPinsTab: () => {
    tab.value = "pins";
    openCreatePinDialog();
  },
  openRetentionTab: () => {
    tab.value = "retention";
    openCreatePolicyDialog();
  },
});
</script>

<template>
  <div class="registry-workspace">
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <section v-if="!s.projectId" class="panel detail-body">
      <Empty
        :title="t('请先选择项目', 'Select a Project First')"
        :description="
          t(
            '请选择一个项目以管理 OCI 镜像仓库、导出镜像 Tar 包、执行 CVE 安全扫描与下载多语言 PDF 漏洞报告。',
            'Select a project to manage OCI repositories, export image tarballs, run CVE scans, and download PDF reports.',
          )
        "
        icon="Container"
      />
    </section>

    <template v-else>
      <template v-if="!inRepoDetail || !selectedRepo">
        <div class="kpi-strip">
          <div class="kpi-card">
            <span>{{ t("已用空间", "Used Storage") }}</span>
            <strong>{{ formatBytes(usage?.namespace?.used_bytes || 0) }}</strong>
            <small>{{ t("上传预留", "Reserved") }} {{ formatBytes(usage?.namespace?.reserved_bytes || 0) }}</small>
          </div>
          <div class="kpi-card">
            <span>{{ t("总配额", "Total Quota") }}</span>
            <strong>{{ formatBytes(usage?.namespace?.quota_bytes || 0) }}</strong>
            <small>{{ t("可用", "Available") }} {{ formatBytes(usage?.available_bytes || 0) }}</small>
          </div>
          <div class="kpi-card">
            <span>{{ t("镜像仓库", "Repositories") }}</span>
            <strong>{{ repos.length }}</strong>
            <small>{{ t("支持编辑/删除/Tar导出", "Edit / Delete / Tar Export") }}</small>
          </div>
          <div class="kpi-card">
            <span>{{ t("安全扫描与保护", "Scans & Pins") }}</span>
            <strong>{{ scans.length }} / {{ activePinCount }}</strong>
            <small>{{ t("支持按需扫描与 PDF 报告", "Standalone Scans & PDF") }}</small>
          </div>
        </div>

        <div v-if="usage?.namespace" class="ui-subcard mb">
          <div class="quota-header">
            <div class="quota-title">
              <Icon name="Database" :size="15" />
              <b>{{ t("项目逻辑配额账本", "Project Logical Quota Ledger") }}</b>
              <span class="form-hint">
                {{ formatBytes(usage.namespace.used_bytes) }} / {{ formatBytes(usage.namespace.quota_bytes) }}
              </span>
            </div>
            <Badge
              :text="t(`已占 ${quotaUsedPercent}%`, `${quotaUsedPercent}% Used`)"
              :tone="quotaUsedPercent >= 90 ? 'danger' : quotaUsedPercent >= 75 ? 'warning' : 'primary'"
            />
          </div>
          <div class="meter-row quota-meter-row">
            <div class="meter">
              <i :class="quotaMeterClass" :style="{ width: `${quotaUsedPercent}%` }" />
            </div>
            <span>{{ t("可用", "Available") }} {{ formatBytes(usage.available_bytes) }}</span>
          </div>
        </div>

        <div class="workspace-tabs-bar mb">
          <div class="tabs">
            <button :class="{ active: tab === 'repos' }" @click="tab = 'repos'">
              {{ t("镜像仓库", "Repositories") }} ({{ repos.length }})
            </button>
            <button :class="{ active: tab === 'scans' }" @click="tab = 'scans'">
              {{ t("安全扫描与 PDF 报告", "Security Scans & PDF") }} ({{ scans.length }})
            </button>
            <button :class="{ active: tab === 'pins' }" @click="tab = 'pins'">
              {{ t("镜像保护", "Pins") }} ({{ pins.length }})
            </button>
            <button :class="{ active: tab === 'retention' }" @click="tab = 'retention'">
              {{ t("保留策略", "Retention") }} ({{ policies.length }})
            </button>
          </div>
          <div class="row-actions">
            <button class="btn small" @click="load" :disabled="loading">
              <Icon name="RefreshCw" :size="13" />
              {{ t("刷新", "Refresh") }}
            </button>
          </div>
        </div>
      </template>

      <!-- TAB 1: REPOSITORIES LIST -> DETAIL -->
      <section v-if="tab === 'repos'" class="panel detail-body">
        <template v-if="!inRepoDetail || !selectedRepo">
          <div class="ui-toolbar">
            <div>
              <h2>{{ t("镜像仓库列表", "OCI Image Repositories") }}</h2>
              <p class="form-hint">
                {{ t("点击「进入仓库」可浏览标签、查看层结构与环境变量、导出 Docker Tar 包、删除或安全扫描。", "Open any repository to browse tags, inspect layers, download Docker tarballs, delete images, or trigger CVE scans.") }}
              </p>
            </div>
            <div class="row-actions">
              <el-input
                v-model="repoQuery"
                clearable
                :placeholder="t('搜索仓库名称或说明…', 'Search repositories…')"
                style="width: 220px"
              />
              <button class="btn primary small" @click="openCreateRepoDialog">
                <Icon name="Plus" :size="13" />
                {{ t("新建镜像仓库", "New Repository") }}
              </button>
            </div>
          </div>

          <Empty
            v-if="!repos.length"
            :title="t('暂无镜像仓库', 'No OCI Repositories')"
            :description="t('创建镜像仓库即可推送 Docker/OCI 镜像、导出 Tar 包并执行漏洞扫描。', 'Create an OCI repository to push images, export tarballs, and run CVE scans.')"
            icon="Container"
          />

          <div v-else class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t("仓库名称", "Repository") }}</th>
                  <th>{{ t("完整 OCI 路径", "Full OCI Path") }}</th>
                  <th>{{ t("可见性", "Visibility") }}</th>
                  <th>{{ t("描述", "Description") }}</th>
                  <th>{{ t("创建时间", "Created At") }}</th>
                  <th>{{ t("操作", "Actions") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in filteredRepos" :key="r.id">
                  <td>
                    <button class="text-button repo-link" @click="openRepo(r)">
                      <Icon name="Container" :size="14" />
                      <b>{{ r.name }}</b>
                    </button>
                  </td>
                  <td><code class="code-chip">{{ r.full_path }}</code></td>
                  <td>
                    <Badge
                      :text="tVisibility(r.visibility)"
                      :tone="r.visibility === 'public' ? 'success' : r.visibility === 'internal' ? 'primary' : 'muted'"
                    />
                  </td>
                  <td class="muted desc-cell">{{ r.description || "—" }}</td>
                  <td class="muted">{{ formatDateTime(r.created_at) }}</td>
                  <td>
                    <div class="row-actions">
                      <button class="text-button" @click="openRepo(r)">
                        <Icon name="Eye" :size="13" />
                        {{ t("进入仓库", "Browse") }}
                      </button>
                      <button class="text-button" @click="openEditRepoDialog(r)">
                        <Icon name="Pencil" :size="13" />
                        {{ t("编辑", "Edit") }}
                      </button>
                      <button class="text-button danger-text" @click="removeRepo(r)">
                        <Icon name="Trash2" :size="13" />
                        {{ t("删除", "Delete") }}
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>

        <!-- REPOSITORY DETAIL VIEW -->
        <template v-else>
          <div class="crumb-bar mb">
            <button class="btn small" @click="inRepoDetail = false">
              <Icon name="ArrowLeft" :size="13" />
              {{ t("返回镜像仓库列表", "Back to Repositories") }}
            </button>
            <div class="crumb-title">
              <h2>{{ selectedRepo.full_path }}</h2>
              <Badge
                :text="tVisibility(selectedRepo.visibility)"
                :tone="selectedRepo.visibility === 'public' ? 'success' : selectedRepo.visibility === 'internal' ? 'primary' : 'muted'"
              />
            </div>
            <div class="row-actions" style="margin-left: auto">
              <button class="btn small" @click="fetchRepoTags(selectedRepo.id)" :disabled="tagsLoading">
                <Icon name="RefreshCw" :size="13" />
                {{ t("刷新标签", "Refresh Tags") }}
              </button>
            </div>
          </div>

          <div class="ui-subcard mb repo-meta-banner">
            <div>
              <p v-if="selectedRepo.description" class="repo-desc-text">{{ selectedRepo.description }}</p>
              <div class="pull-cmd-line">
                <span class="muted">{{ t("推送 / 拉取地址：", "OCI Address:") }}</span>
                <code class="code-chip">{{ selectedRepo.full_path }}</code>
                <button class="text-button" @click="copyText(selectedRepo.full_path)">
                  {{ t("复制", "Copy") }}
                </button>
              </div>
            </div>
          </div>

          <Empty
            v-if="!tags.length"
            :title="t('该仓库暂无镜像标签', 'No Image Tags Found')"
            :description="t('通过 Saillet 流水线构建或 docker push 推送镜像后，即可在这里查看详情、下载 Tar 包或执行漏洞扫描。', 'Push an image via Saillet pipeline or docker push to inspect layers, download tarballs, or run CVE scans.')"
            icon="Package"
          />

          <div v-else class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t("镜像标签", "Tag") }}</th>
                  <th>Digest</th>
                  <th>{{ t("大小", "Size") }}</th>
                  <th>{{ t("保护状态", "Pin") }}</th>
                  <th>{{ t("最近安全扫描", "Latest Scan") }}</th>
                  <th>{{ t("更新时间", "Updated At") }}</th>
                  <th>{{ t("操作", "Actions") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="tg in tags" :key="tg.id">
                  <td><code class="code-chip">{{ tg.tag }}</code></td>
                  <td>
                    <button class="code-chip copy-btn" @click="copyText(tg.digest)" :title="tg.digest">
                      {{ shortDigest(tg.digest) }}
                    </button>
                  </td>
                  <td class="muted">
                    {{ tagSummaries[tg.id]?.size_bytes ? formatBytes(tagSummaries[tg.id].size_bytes) : "—" }}
                  </td>
                  <td>
                    <Badge
                      v-if="tagSummaries[tg.id]?.pinned"
                      :text="t('已锁定 Pin', 'Pinned')"
                      tone="primary"
                    />
                    <span v-else class="muted">{{ t("未锁定", "Unpinned") }}</span>
                  </td>
                  <td>
                    <button
                      v-if="tagSummaries[tg.id]?.latest_scan_id"
                      class="text-button"
                      @click="openScanReport(tagSummaries[tg.id].latest_scan_id)"
                    >
                      <Badge
                        :text="`${tStatus(tagSummaries[tg.id].scan_status)} (C:${tagSummaries[tg.id].critical_count} H:${tagSummaries[tg.id].high_count})`"
                        :tone="tagSummaries[tg.id].scan_status === 'passed' ? 'success' : 'danger'"
                      />
                    </button>
                    <span v-else class="muted">{{ t("未扫描（可选）", "Not scanned") }}</span>
                  </td>
                  <td class="muted">{{ formatDateTime(tg.updated_at) }}</td>
                  <td>
                    <div class="row-actions">
                      <button class="text-button" @click="inspectImage(tg)">
                        <Icon name="Eye" :size="13" />
                        {{ t("详情", "Inspect") }}
                      </button>
                      <button
                        class="text-button"
                        :disabled="exportingTag === tg.tag"
                        @click="downloadImageTar(tg)"
                      >
                        <Icon name="Download" :size="13" />
                        {{ exportingTag === tg.tag ? t("导出中…", "Exporting…") : t("下载 Tar", "Download Tar") }}
                      </button>
                      <button
                        class="text-button"
                        @click="openManualScanDialog({ repoId: selectedRepo.id, tag: tg.tag, digest: tg.digest })"
                      >
                        <Icon name="ShieldCheck" :size="13" />
                        {{ t("扫描", "Scan") }}
                      </button>
                      <button
                        class="text-button"
                        @click="openCreatePinDialog({ repoId: selectedRepo.id, digest: tg.digest })"
                      >
                        {{ t("保护", "Pin") }}
                      </button>
                      <button class="text-button danger-text" @click="deleteTag(tg.tag)">
                        <Icon name="Trash2" :size="13" />
                        {{ t("删除", "Delete") }}
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>
      </section>

      <!-- TAB 2: STANDALONE SECURITY SCANS & BILINGUAL PDF REPORTS -->
      <section v-else-if="tab === 'scans'" class="panel detail-body">
        <div class="ui-toolbar">
          <div>
            <h2>{{ t("镜像安全漏洞扫描与报告", "Image Vulnerability Scans & PDF Reports") }}</h2>
            <p class="form-hint">
              {{
                t(
                  "支持在流水线构建时扫描，也可随时手动选择仓库镜像独立扫描；构建流水线支持关闭扫描步骤以加快验证。支持 OSV.dev + CVE.org（https://www.cve.org/）联网查询及离线内置 CVE 规则库，导出 PDF 报告自动跟随当前页面语言。",
                  "Run scans during builds or standalone against any stored image (build-time scanning is optional). Queries OSV.dev + CVE.org online with built-in offline CVE advisory fallback, and exports PDF reports matching your active UI language.",
                )
              }}
            </p>
          </div>
          <button class="btn primary small" @click="openManualScanDialog()">
            <Icon name="ShieldCheck" :size="13" />
            {{ t("手动选择镜像扫描", "Run Manual Scan") }}
          </button>
        </div>

        <Empty
          v-if="!scans.length"
          :title="t('暂无安全扫描记录', 'No Security Scan Reports')"
          :description="t('点击右上角「手动选择镜像扫描」，对仓库内任意镜像执行软件成分分析与 CVE 漏洞检查并导出 PDF 报告。', 'Click Run Manual Scan to analyze image packages against CVE/OSV advisories and export PDF reports.')"
          icon="ShieldCheck"
        />

        <div v-else class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("镜像仓库", "Repository") }}</th>
                <th>Digest</th>
                <th>{{ t("扫描器与版本", "Scanner") }}</th>
                <th>{{ t("漏洞分布", "Findings") }}</th>
                <th>{{ t("结论", "Result") }}</th>
                <th>{{ t("扫描时间", "Scanned At") }}</th>
                <th>{{ t("报告与下载", "Reports") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="sc in scans" :key="sc.id">
                <td>{{ repoNameById(sc.repository_id) }}</td>
                <td>
                  <button class="code-chip copy-btn" @click="copyText(sc.digest)">
                    {{ shortDigest(sc.digest) }}
                  </button>
                </td>
                <td class="muted">{{ sc.scanner_version }} · {{ sc.architecture }}</td>
                <td>
                  <div v-if="sc.counts_valid" class="vuln-counts">
                    <span class="vuln-chip crit">{{ t("严重", "C") }} {{ sc.critical_count }}</span>
                    <span class="vuln-chip high">{{ t("高危", "H") }} {{ sc.high_count }}</span>
                    <span class="vuln-chip med">{{ t("中危", "M") }} {{ sc.medium_count }}</span>
                    <span class="vuln-chip low">{{ t("低危", "L") }} {{ sc.low_count }}</span>
                  </div>
                  <span v-else class="muted">{{ t("无有效计数", "N/A") }}</span>
                </td>
                <td>
                  <Badge
                    :text="tStatus(sc.status)"
                    :tone="sc.status === 'passed' ? 'success' : sc.status === 'failed' ? 'danger' : 'warning'"
                  />
                </td>
                <td class="muted">{{ formatDateTime(sc.scanned_at) }}</td>
                <td>
                  <div class="row-actions">
                    <button class="text-button" @click="openScanReport(sc.id)">
                      <Icon name="FileText" :size="13" />
                      {{ t("查看详情", "Details") }}
                    </button>
                    <button class="text-button" @click="downloadScanPDF(sc.id)">
                      <Icon name="Download" :size="13" />
                      {{ isZh ? t("PDF 报告 (中文)", "PDF Report") : t("PDF 报告", "PDF (EN)") }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- TAB 3: PINS -->
      <section v-else-if="tab === 'pins'" class="panel detail-body">
        <div class="ui-toolbar">
          <h2>{{ t("镜像防清理保护列表 (Pin)", "Artifact Retention Pins") }}</h2>
          <button class="btn primary small" @click="openCreatePinDialog()">
            <Icon name="LockKeyhole" :size="13" />
            {{ t("新增 Pin", "Add Pin") }}
          </button>
        </div>
        <Empty
          v-if="!pins.length"
          :title="t('暂无 Pin 记录', 'No Pins Configured')"
          :description="t('为关键版本添加 Pin 锁定，防止被保留策略或误删操作清除。', 'Pin critical digests to block accidental deletion or retention cleanup.')"
          icon="LockKeyhole"
        />
        <div v-else class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("镜像仓库", "Repository") }}</th>
                <th>{{ t("保护标签", "Pin Tag") }}</th>
                <th>Digest</th>
                <th>{{ t("来源", "Source") }}</th>
                <th>{{ t("原因", "Reason") }}</th>
                <th>{{ t("状态", "Status") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in pins" :key="p.id">
                <td>{{ repoNameById(p.repository_id) }}</td>
                <td><code class="code-chip">{{ p.pin_tag }}</code></td>
                <td><span class="code-chip">{{ shortDigest(p.digest) }}</span></td>
                <td>{{ tPinSource(p.source_kind) }}</td>
                <td class="muted">{{ p.reason || "—" }}</td>
                <td>
                  <Badge
                    :text="p.active ? t('保护中', 'Active') : t('已释放', 'Released')"
                    :tone="p.active ? 'success' : 'muted'"
                  />
                </td>
                <td>
                  <button v-if="p.active" class="text-button" @click="releasePin(p.id)">
                    {{ t("解除保护", "Release") }}
                  </button>
                  <span v-else class="muted">—</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- TAB 4: RETENTION POLICIES -->
      <section v-else class="panel detail-body">
        <div class="ui-toolbar">
          <h2>{{ t("自动保留与清理策略", "Retention Policies") }}</h2>
          <button class="btn primary small" @click="openCreatePolicyDialog">
            <Icon name="Plus" :size="13" />
            {{ t("配置策略", "Configure Policy") }}
          </button>
        </div>
        <Empty
          v-if="!policies.length"
          :title="t('暂无保留策略', 'No Retention Policies')"
          :description="t('配置按最近标签数或保留天数自动清理旧镜像，活跃 Pin 自动免疫。', 'Configure retention rules by tag count and age while keeping pinned images exempt.')"
          icon="BrushCleaning"
        />
        <div v-else class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("作用范围", "Scope") }}</th>
                <th>{{ t("保留最近 N 个", "Keep Last N") }}</th>
                <th>{{ t("最大保留天数", "Max Age (Days)") }}</th>
                <th>{{ t("修订", "Revision") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="pol in policies" :key="pol.id">
                <td>{{ repoNameById(pol.repository_id) }}</td>
                <td>{{ pol.keep_last_n }}</td>
                <td>{{ pol.max_age_days }}</td>
                <td>r{{ pol.revision }}</td>
                <td>
                  <div class="row-actions">
                    <button class="text-button" @click="runPreview(pol.id)">{{ t("清理预览", "Preview") }}</button>
                    <button class="text-button" @click="executePolicy(pol.id)">{{ t("立即执行", "Execute") }}</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="preview" class="ui-subcard preview-box mt">
          <b>{{ t("清理预览结果", "Cleanup Preview") }} ({{ previewPolicyId.slice(0, 8) }})</b>
          <span class="form-hint">
            {{ t(`候选清理标签 ${(preview.candidate_tags || []).length} 个，预估释放 ${formatBytes(preview.estimated_reclaim_bytes || 0)}`, `${(preview.candidate_tags || []).length} candidate tags, est. ${formatBytes(preview.estimated_reclaim_bytes || 0)}`) }}
          </span>
        </div>
      </section>

      <!-- CREATE REPO DIALOG -->
      <el-dialog
        v-model="showCreateRepoDialog"
        :title="t('新建 OCI 镜像仓库', 'New OCI Repository')"
        width="500px"
        destroy-on-close
      >
        <div class="form-grid cols-1">
          <div class="form-field">
            <span>{{ t("仓库名称", "Repository Name") }}</span>
            <el-input v-model="newRepoName" :placeholder="t('例如 java-web 或 order-api', 'e.g. java-web or order-api')" />
          </div>
          <div class="form-field">
            <span>{{ t("可见性", "Visibility") }}</span>
            <el-select v-model="newRepoVisibility">
              <el-option :label="t('私有（仅项目授权成员）', 'Private (Project members only)')" value="private" />
              <el-option :label="t('内部（已登录平台用户可读）', 'Internal (Platform read-only)')" value="internal" />
              <el-option :label="t('公开（允许匿名只读拉取）', 'Public (Anonymous pull)')" value="public" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("仓库描述（可选）", "Description (Optional)") }}</span>
            <el-input v-model="newRepoDesc" type="textarea" :rows="2" :placeholder="t('说明镜像用途、基础运行时或负责人', 'Describe purpose or runtime stack')" />
          </div>
        </div>
        <div class="dialog-footer-bar">
          <button class="btn" @click="showCreateRepoDialog = false">{{ t("取消", "Cancel") }}</button>
          <button class="btn primary" :disabled="submitting || !newRepoName.trim()" @click="createRepo">{{ t("创建仓库", "Create") }}</button>
        </div>
      </el-dialog>

      <!-- EDIT REPO DIALOG -->
      <el-dialog
        v-model="showEditRepoDialog"
        :title="t(`编辑镜像仓库 · ${editRepoTarget?.name || ''}`, `Edit Repository · ${editRepoTarget?.name || ''}`)"
        width="500px"
        destroy-on-close
      >
        <div class="form-grid cols-1">
          <div class="form-field">
            <span>{{ t("可见性", "Visibility") }}</span>
            <el-select v-model="editRepoVisibility">
              <el-option :label="t('私有（仅项目授权成员）', 'Private (Project members only)')" value="private" />
              <el-option :label="t('内部（已登录平台用户可读）', 'Internal (Platform read-only)')" value="internal" />
              <el-option :label="t('公开（允许匿名只读拉取）', 'Public (Anonymous pull)')" value="public" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("仓库描述", "Description") }}</span>
            <el-input v-model="editRepoDesc" type="textarea" :rows="3" />
          </div>
        </div>
        <div class="dialog-footer-bar">
          <button class="btn" @click="showEditRepoDialog = false">{{ t("取消", "Cancel") }}</button>
          <button class="btn primary" :disabled="submitting" @click="saveRepoEdit">{{ t("保存修改", "Save Changes") }}</button>
        </div>
      </el-dialog>

      <!-- MANUAL SECURITY SCAN DIALOG -->
      <el-dialog
        v-model="showManualScanDialog"
        :title="t('手动执行镜像 CVE 安全扫描', 'Run Standalone Image CVE Scan')"
        width="560px"
        destroy-on-close
      >
        <div class="form-grid cols-1">
          <div class="form-field">
            <span>{{ t("目标镜像仓库", "Target Repository") }}</span>
            <el-select v-model="scanRepoId" :placeholder="t('选择镜像仓库', 'Select repository')">
              <el-option v-for="r in repos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("选择镜像标签（Tag）", "Select Image Tag") }}</span>
            <el-select v-model="scanTag" filterable allow-create :placeholder="t('选择或输入 Tag，如 v1.0.0', 'Select or type tag, e.g. v1.0.0')">
              <el-option v-for="tg in scanRepoTags" :key="tg.id" :label="`${tg.tag} (${shortDigest(tg.digest)})`" :value="tg.tag" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("镜像 Digest（自动填充）", "Image Digest") }}</span>
            <el-input v-model="scanDigest" class="mono-input" placeholder="sha256:..." />
          </div>
          <div class="form-field">
            <span>{{ t("漏洞情报数据源", "Vulnerability Advisory Source") }}</span>
            <el-select v-model="scanSourceMode">
              <el-option
                :label="t('智能联动（联网查询 OSV.dev + CVE.org，自动合并内置 CVE 库）', 'Auto (Online OSV.dev + CVE.org + Built-in CVE Catalog)')"
                value="auto"
              />
              <el-option
                :label="t('仅离线内置 CVE 规则库（适合内网/无外网环境）', 'Offline Built-in CVE Catalog Only (Air-gapped safe)')"
                value="offline_builtin"
              />
            </el-select>
          </div>
        </div>
        <div class="dialog-footer-bar">
          <button class="btn" @click="showManualScanDialog = false">{{ t("取消", "Cancel") }}</button>
          <button class="btn primary" :disabled="scanRunning || !scanRepoId || (!scanTag && !scanDigest)" @click="runManualScan">
            <Icon name="ShieldCheck" :size="14" />
            {{ scanRunning ? t("正在解包分析层与匹配 CVE…", "Scanning layers & CVEs…") : t("开始安全扫描", "Run Scan") }}
          </button>
        </div>
      </el-dialog>

      <!-- IMAGE INSPECT DRAWER -->
      <el-drawer
        v-model="showInspectDrawer"
        :title="t('镜像详细信息与层结构', 'Image Inspect & Layers')"
        size="min(760px, 100vw)"
        destroy-on-close
      >
        <div v-if="inspectLoading" class="muted">{{ t("正在解析镜像清单与配置…", "Loading manifest & config…") }}</div>
        <template v-else-if="inspectData?.inspect">
          <div class="ui-subcard mb">
            <div class="inspect-grid">
              <div><small class="muted">{{ t("镜像路径", "Repository") }}</small><b>{{ inspectData.inspect.repository_full_path }}</b></div>
              <div><small class="muted">{{ t("标签", "Tag") }}</small><code>{{ inspectData.inspect.tag || "—" }}</code></div>
              <div><small class="muted">{{ t("系统 / 架构", "OS / Arch") }}</small><b>{{ inspectData.inspect.os }} / {{ inspectData.inspect.architecture }}</b></div>
              <div><small class="muted">{{ t("总大小", "Total Size") }}</small><b>{{ formatBytes(inspectData.inspect.total_size_bytes) }}</b></div>
              <div><small class="muted">{{ t("工作目录", "WorkDir") }}</small><code>{{ inspectData.inspect.working_dir || "/" }}</code></div>
              <div><small class="muted">{{ t("暴露端口", "Exposed Ports") }}</small><code>{{ (inspectData.inspect.exposed_ports || []).join(", ") || "—" }}</code></div>
            </div>
            <div style="margin-top:10px">
              <small class="muted">Digest:</small>
              <code class="code-chip" style="margin-left:6px">{{ inspectData.inspect.digest }}</code>
            </div>
            <div v-if="(inspectData.inspect.entrypoint || []).length || (inspectData.inspect.cmd || []).length" style="margin-top:8px">
              <small class="muted">{{ t("启动指令：", "Entrypoint / Cmd:") }}</small>
              <code class="code-chip">{{ [...(inspectData.inspect.entrypoint || []), ...(inspectData.inspect.cmd || [])].join(" ") }}</code>
            </div>
          </div>

          <h3 class="drawer-subhead">{{ t("镜像层列表", "Layers") }} ({{ (inspectData.inspect.layers || []).length }})</h3>
          <div class="table-wrap mb">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>{{ t("层 Digest", "Layer Digest") }}</th>
                  <th>{{ t("大小", "Size") }}</th>
                  <th>Media Type</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(l, idx) in inspectData.inspect.layers || []" :key="l.digest + idx">
                  <td>L{{ Number(idx) + 1 }}</td>
                  <td><code class="code-chip">{{ shortDigest(l.digest) }}</code></td>
                  <td>{{ formatBytes(l.size_bytes) }}</td>
                  <td class="muted">{{ l.media_type }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <h3 class="drawer-subhead">{{ t("环境变量（已自动脱敏）", "Environment Variables (Redacted)") }}</h3>
          <pre class="code-preview-block">{{ (inspectData.inspect.env || []).join("\n") || t("无环境变量", "None") }}</pre>
        </template>
      </el-drawer>

      <!-- SCAN REPORT DETAIL DRAWER -->
      <el-drawer
        v-model="showScanDrawer"
        :title="t('安全漏洞扫描报告详情', 'Security Vulnerability Report')"
        size="min(880px, 100vw)"
        destroy-on-close
      >
        <div v-if="scanDetailLoading" class="muted">{{ t("正在加载漏洞报告…", "Loading report…") }}</div>
        <template v-else-if="activeScanDetail">
          <div class="ui-toolbar mb">
            <div>
              <b>{{ repoNameById(activeScanDetail.repository_id) }}</b>
              <div class="form-hint mono-input">{{ activeScanDetail.digest }}</div>
            </div>
            <button class="btn primary small" @click="downloadScanPDF(activeScanDetail.id)">
              <Icon name="Download" :size="14" />
              {{ t("下载当前语言 PDF 报告", "Download PDF Report") }}
            </button>
          </div>

          <div class="kpi-strip mb">
            <div class="kpi-card"><span>{{ t("严重 Critical", "Critical") }}</span><strong class="danger-num">{{ activeScanDetail.critical_count ?? 0 }}</strong></div>
            <div class="kpi-card"><span>{{ t("高危 High", "High") }}</span><strong class="warn-num">{{ activeScanDetail.high_count ?? 0 }}</strong></div>
            <div class="kpi-card"><span>{{ t("中危 Medium", "Medium") }}</span><strong>{{ activeScanDetail.medium_count ?? 0 }}</strong></div>
            <div class="kpi-card"><span>{{ t("低危 Low", "Low") }}</span><strong>{{ activeScanDetail.low_count ?? 0 }}</strong></div>
          </div>

          <div v-if="activeScanSummary" class="ui-subcard mb">
            <div class="inspect-grid">
              <div><small class="muted">{{ t("扫描引擎", "Scanner") }}</small><b>{{ activeScanSummary.engine }}</b></div>
              <div><small class="muted">{{ t("情报源", "Intel Source") }}</small><b>{{ activeScanSummary.intel_source }}</b></div>
              <div><small class="muted">{{ t("基础系统", "OS Distro") }}</small><b>{{ activeScanSummary.os_distro || "unknown" }}</b></div>
              <div><small class="muted">{{ t("识别软件包数", "Packages Found") }}</small><b>{{ activeScanSummary.package_count || 0 }}</b></div>
            </div>
          </div>

          <h3 class="drawer-subhead">{{ t("检出漏洞清单（点击 CVE 可直达 cve.org）", "Detected Vulnerabilities (CVE.org Links)") }}</h3>
          <Empty
            v-if="!activeScanSummary?.vulnerabilities?.length"
            :title="t('未检出已知高危 CVE 漏洞', 'No Known Vulnerabilities Detected')"
            :description="t('可点击上方按钮导出完整 PDF 扫描证明报告。', 'Click Download PDF Report above to export compliance evidence.')"
            icon="ShieldCheck"
          />
          <div v-else class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>CVE / {{ t("等级", "Severity") }}</th>
                  <th>{{ t("受影响组件", "Package") }}</th>
                  <th>{{ t("版本（当前 → 修复）", "Version") }}</th>
                  <th>{{ t("漏洞描述与修复建议", "Title & Remediation") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(v, idx) in activeScanSummary.vulnerabilities" :key="v.cve_id + idx">
                  <td>
                    <div>
                      <a :href="v.cve_url" target="_blank" rel="noopener noreferrer" class="cve-link">
                        {{ v.cve_id }}
                        <Icon name="ArrowUpRight" :size="12" />
                      </a>
                    </div>
                    <Badge :text="v.severity" :tone="sevTone(v.severity)" />
                  </td>
                  <td>
                    <b>{{ v.package_name }}</b>
                    <div class="muted" style="font-size:11px">{{ v.ecosystem }}</div>
                  </td>
                  <td>
                    <code class="code-chip">{{ v.installed_version }}</code>
                    <div class="form-hint" v-if="v.fixed_version">→ {{ v.fixed_version }}</div>
                  </td>
                  <td>
                    <div><b>{{ isZh ? (v.title_zh || v.title_en) : (v.title_en || v.title_zh) }}</b></div>
                    <div class="form-hint">{{ isZh ? (v.remediation_zh || v.remediation_en) : (v.remediation_en || v.remediation_zh) }}</div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>
      </el-drawer>

      <!-- PIN & POLICY DIALOGS -->
      <el-dialog v-model="showCreatePinDialog" :title="t('新增镜像防清理保护 (Pin)', 'Add Image Retention Pin')" width="520px" destroy-on-close>
        <div class="form-grid">
          <div class="form-field">
            <span>{{ t("所属镜像仓库", "Repository") }}</span>
            <el-select v-model="newPinRepoId">
              <el-option v-for="r in repos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("保护标签", "Pin Tag") }}</span>
            <el-input v-model="newPinTag" :placeholder="t('如 prod-lts', 'e.g. prod-lts')" />
          </div>
          <div class="form-field span-2">
            <span>{{ t("镜像 Digest", "Image Digest") }}</span>
            <el-input v-model="newPinDigest" class="mono-input" placeholder="sha256:..." />
          </div>
          <div class="form-field span-2">
            <span>{{ t("保护原因", "Reason") }}</span>
            <el-input v-model="newPinReason" />
          </div>
        </div>
        <div class="dialog-footer-bar">
          <button class="btn" @click="showCreatePinDialog = false">{{ t("取消", "Cancel") }}</button>
          <button class="btn primary" :disabled="submitting" @click="createPin">{{ t("添加锁定保护", "Add Pin") }}</button>
        </div>
      </el-dialog>

      <el-dialog v-model="showCreatePolicyDialog" :title="t('新建 / 更新保留策略', 'Create / Update Retention Policy')" width="500px" destroy-on-close>
        <div class="form-grid">
          <div class="form-field span-2">
            <span>{{ t("作用仓库（留空表示项目默认）", "Repository Scope (blank = project default)") }}</span>
            <el-select v-model="newPolicyRepoId" clearable>
              <el-option v-for="r in repos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("保留最近 N 个标签", "Keep Last N") }}</span>
            <el-input-number v-model="keepLastN" :min="0" :max="1000" />
          </div>
          <div class="form-field">
            <span>{{ t("最大保留天数", "Max Age (Days)") }}</span>
            <el-input-number v-model="maxAgeDays" :min="0" :max="3650" />
          </div>
        </div>
        <div class="dialog-footer-bar">
          <button class="btn" @click="showCreatePolicyDialog = false">{{ t("取消", "Cancel") }}</button>
          <button class="btn primary" :disabled="submitting" @click="savePolicy">{{ t("保存策略", "Save") }}</button>
        </div>
      </el-dialog>
    </template>
  </div>
</template>

<style scoped>
.workspace-tabs-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-bottom: 1px solid var(--line);
  padding-right: 4px;
}
.workspace-tabs-bar .tabs {
  border-bottom: 0;
  padding-left: 4px;
}
.quota-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}
.quota-title {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.quota-meter-row {
  gap: 12px;
}
.crumb-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--line);
}
.crumb-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.crumb-title h2 {
  margin: 0;
  font-size: 16px;
}
.repo-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--primary);
}
.repo-meta-banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.repo-desc-text {
  margin: 0 0 6px;
  font-size: 13px;
}
.pull-cmd-line {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.desc-cell {
  max-width: 220px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.copy-btn {
  cursor: pointer;
}
.danger-text {
  color: #c84b4b;
}
.inspect-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 16px;
}
.inspect-grid > div {
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.drawer-subhead {
  font-size: 13px;
  font-weight: 600;
  margin: 14px 0 8px;
}
.code-preview-block {
  background: #141824;
  color: #e6ebf5;
  padding: 12px;
  border-radius: 8px;
  font-size: 12px;
  overflow-x: auto;
  max-height: 280px;
}
.cve-link {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  font-weight: 600;
  color: var(--primary);
  text-decoration: none;
  margin-bottom: 4px;
}
.cve-link:hover {
  text-decoration: underline;
}
.danger-num {
  color: #c84b4b;
}
.warn-num {
  color: #c67c1f;
}
.vuln-counts {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 5px;
}
.vuln-chip {
  display: inline-flex;
  align-items: center;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 600;
}
.vuln-chip.crit {
  background: #fff0ed;
  color: #c84b4b;
}
.vuln-chip.high {
  background: #fff6e0;
  color: #b7771a;
}
.vuln-chip.med {
  background: #edf1ff;
  color: #495ad8;
}
.vuln-chip.low {
  background: #f1f3f7;
  color: #6b7589;
}
</style>
