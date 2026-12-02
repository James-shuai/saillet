<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { post, request } from "../api/client";
import Badge from "./Badge.vue";
import DiffViewer from "./DiffViewer.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tStatus } from "../utils/labels";
import { locale, t } from "../utils/i18n";

const props = defineProps<{
  repositoryId: string;
  defaultBranch?: string;
}>();

type MergeRequest = {
  id: string;
  mr_number: number;
  title: string;
  description: string;
  source_branch: string;
  target_branch: string;
  source_head_sha: string;
  target_base_sha: string;
  candidate_sha: string;
  status: string;
  revision: number;
  created_at?: string;
  updated_at?: string;
};

type MRReview = {
  id: string;
  mr_id: string;
  reviewer_id: string;
  decision: string;
  comment: string;
  valid: boolean;
  created_at?: string;
};

type MRCheck = {
  id: string;
  mr_id: string;
  name: string;
  status: string;
  valid: boolean;
  updated_at?: string;
};

type MRDetail = {
  merge_request: MergeRequest;
  reviews: MRReview[];
  checks: MRCheck[];
};

type BranchRule = {
  id: string;
  branch_pattern: string;
  protect_push?: boolean;
  required_approvals: number;
  require_checks: boolean;
  allow_force_push: boolean;
  allow_delete: boolean;
};

const tab = ref<"mrs" | "rules">("mrs");
const mrs = ref<MergeRequest[]>([]);
const rules = ref<BranchRule[]>([]);
const selected = ref<MRDetail | null>(null);
const loading = ref(false);
const detailLoading = ref(false);
const actionBusy = ref(false);
const error = ref("");
const mrDiffPatch = ref("");
const mrDiffLoading = ref(false);
const mrDiffError = ref("");
let mrGeneration = 0;

// Create MR dialog state
const createMROpen = ref(false);
const createMRBusy = ref(false);
const createMRError = ref("");
const title = ref("");
const sourceBranch = ref("");
const targetBranch = ref(props.defaultBranch || "main");
const description = ref("");

// Create Branch Rule dialog state
const createRuleOpen = ref(false);
const createRuleBusy = ref(false);
const createRuleError = ref("");
const rulePattern = ref("release/*");
const requiredApprovals = ref(0);
const requireChecks = ref(true);

// Review & Check inline form state
const reviewComment = ref("");
const checkName = ref("ci/build");
const checkStatus = ref<"passed" | "pending" | "failed">("passed");

const activeMR = computed(() => selected.value?.merge_request || null);
const activeReviews = computed(() => selected.value?.reviews || []);
const activeChecks = computed(() => selected.value?.checks || []);
const activeTerminal = computed(
  () =>
    activeMR.value?.status === "merged" || activeMR.value?.status === "closed",
);

function mrStatusMeta(status: string): { text: string; tone: string } {
  switch (status) {
    case "mergeable":
      return { text: t("可合并", "Mergeable"), tone: "success" };
    case "merged":
      return { text: t("已合并", "Merged"), tone: "success" };
    case "conflicted":
      return { text: t("存在冲突", "Conflicted"), tone: "danger" };
    case "closed":
      return { text: t("已关闭", "Closed"), tone: "muted" };
    case "open":
      return { text: t("进行中", "Open"), tone: "primary" };
    default:
      return { text: tStatus(status), tone: "muted" };
  }
}

function reviewMeta(decision: string): { text: string; tone: string } {
  switch (decision) {
    case "approved":
      return { text: t("批准合并", "Approved"), tone: "success" };
    case "changes_requested":
      return { text: t("要求修改", "Changes Requested"), tone: "warning" };
    case "commented":
      return { text: t("仅评论", "Commented"), tone: "primary" };
    default:
      return { text: tStatus(decision), tone: "muted" };
  }
}

function checkMeta(status: string): { text: string; tone: string } {
  switch (status) {
    case "passed":
      return { text: t("已通过", "Passed"), tone: "success" };
    case "pending":
      return { text: t("等待中", "Pending"), tone: "warning" };
    case "failed":
      return { text: t("未通过", "Failed"), tone: "danger" };
    default:
      return { text: tStatus(status), tone: "muted" };
  }
}

function shortSHA(sha?: string): string {
  return sha ? sha.slice(0, 10) : "—";
}

function formatTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(locale.value, {
    timeZone: "Asia/Shanghai",
    hour12: false,
  });
}

function openCreateMRDialog() {
  createMRError.value = "";
  title.value = "";
  sourceBranch.value = "";
  targetBranch.value = props.defaultBranch || "main";
  description.value = "";
  createMROpen.value = true;
}

function openCreateRuleDialog() {
  createRuleError.value = "";
  rulePattern.value = "release/*";
  requiredApprovals.value = 0;
  requireChecks.value = true;
  createRuleOpen.value = true;
}

async function loadAll() {
  loading.value = true;
  error.value = "";
  try {
    const [mrRes, ruleRes] = await Promise.all([
      request<{ items: MergeRequest[] }>(
        `/repositories/${encodeURIComponent(props.repositoryId)}/merge-requests`,
      ),
      request<{ items: BranchRule[] }>(
        `/repositories/${encodeURIComponent(props.repositoryId)}/branch-rules`,
      ),
    ]);
    mrs.value = mrRes.items || [];
    rules.value = ruleRes.items || [];
    if (selected.value?.merge_request) {
      const stillExists = mrs.value.some(
        (m) => m.id === selected.value?.merge_request.id,
      );
      if (!stillExists) {
        selected.value = null;
        mrDiffPatch.value = "";
        mrDiffError.value = "";
        mrDiffLoading.value = false;
      }
    }
    if (!selected.value && mrs.value.length > 0) {
      await openMR(mrs.value[0].id);
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function loadMRDiff(mr: MergeRequest, gen = mrGeneration) {
  const baseRef = (mr.target_base_sha || mr.target_branch || "").trim();
  const headRef = (mr.source_head_sha || mr.source_branch || "").trim();
  if (!baseRef || !headRef || baseRef === headRef) {
    if (gen === mrGeneration) {
      mrDiffPatch.value = "";
      mrDiffError.value = "";
      mrDiffLoading.value = false;
    }
    return;
  }
  mrDiffLoading.value = true;
  mrDiffError.value = "";
  try {
    const query = new URLSearchParams({
      base: baseRef,
      head: headRef,
    }).toString();
    const res = await request<{ base: string; head: string; patch: string }>(
      `/repositories/${encodeURIComponent(props.repositoryId)}/diff?${query}`,
    );
    if (gen !== mrGeneration) return;
    mrDiffPatch.value = res.patch || "";
  } catch (e) {
    if (gen === mrGeneration) {
      mrDiffPatch.value = "";
      mrDiffError.value = (e as Error).message;
    }
  } finally {
    if (gen === mrGeneration) {
      mrDiffLoading.value = false;
    }
  }
}

async function openMR(id: string) {
  const currentGen = ++mrGeneration;
  detailLoading.value = true;
  error.value = "";
  mrDiffPatch.value = "";
  mrDiffError.value = "";
  mrDiffLoading.value = false;
  try {
    const detail = await request<MRDetail>(
      `/merge-requests/${encodeURIComponent(id)}`,
    );
    if (currentGen !== mrGeneration) return;
    selected.value = detail;
    if (detail?.merge_request) {
      void loadMRDiff(detail.merge_request, currentGen);
    }
  } catch (e) {
    if (currentGen === mrGeneration) {
      error.value = (e as Error).message;
    }
  } finally {
    if (currentGen === mrGeneration) {
      detailLoading.value = false;
    }
  }
}

async function createMR() {
  if (
    !title.value.trim() ||
    !sourceBranch.value.trim() ||
    !targetBranch.value.trim()
  ) {
    createMRError.value = t(
      "请完整填写标题、源分支与目标分支。",
      "Please fill in title, source branch, and target branch.",
    );
    return;
  }
  createMRBusy.value = true;
  createMRError.value = "";
  error.value = "";
  try {
    const created = await post<MergeRequest>(
      `/repositories/${encodeURIComponent(props.repositoryId)}/merge-requests`,
      {
        title: title.value,
        description: description.value,
        source_branch: sourceBranch.value,
        target_branch: targetBranch.value,
      },
    );
    title.value = "";
    description.value = "";
    createMROpen.value = false;
    ElMessage.success(t("合并请求已创建", "Merge request created"));
    await loadAll();
    if (created?.id) {
      await openMR(created.id);
    }
  } catch (e) {
    createMRError.value = (e as Error).message;
  } finally {
    createMRBusy.value = false;
  }
}

async function checkMR(mr: MergeRequest) {
  actionBusy.value = true;
  error.value = "";
  try {
    await post(`/merge-requests/${encodeURIComponent(mr.id)}/check`, {});
    await loadAll();
    if (selected.value?.merge_request?.id === mr.id) await openMR(mr.id);
    ElMessage.success(t("合并检查已完成", "Merge check completed"));
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    actionBusy.value = false;
  }
}

async function submitReview(mr: MergeRequest, decision: string) {
  actionBusy.value = true;
  error.value = "";
  try {
    const comment =
      reviewComment.value.trim() ||
      (decision === "approved"
        ? t("批准合并", "Approved")
        : decision === "changes_requested"
          ? t("要求修改", "Changes requested")
          : t("已阅", "Reviewed"));
    await post(`/merge-requests/${encodeURIComponent(mr.id)}/reviews`, {
      decision,
      comment,
    });
    reviewComment.value = "";
    await openMR(mr.id);
    ElMessage.success(t("评审意见已提交", "Review submitted"));
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    actionBusy.value = false;
  }
}

async function submitCheck(mr: MergeRequest) {
  if (!checkName.value.trim()) {
    error.value = t("请填写检查项名称。", "Please enter a check name.");
    return;
  }
  actionBusy.value = true;
  error.value = "";
  try {
    await post(`/merge-requests/${encodeURIComponent(mr.id)}/checks`, {
      name: checkName.value,
      status: checkStatus.value,
    });
    await openMR(mr.id);
    ElMessage.success(t("检查状态已更新", "Check status updated"));
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    actionBusy.value = false;
  }
}

async function mergeMR(mr: MergeRequest) {
  actionBusy.value = true;
  error.value = "";
  try {
    await request(`/merge-requests/${encodeURIComponent(mr.id)}/merge`, {
      method: "POST",
      headers: { "If-Match": String(mr.revision) },
      body: JSON.stringify({}),
    });
    await loadAll();
    await openMR(mr.id);
    ElMessage.success(t("合并已完成", "Merge completed"));
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    actionBusy.value = false;
  }
}

async function closeMR(mr: MergeRequest) {
  actionBusy.value = true;
  error.value = "";
  try {
    await request(`/merge-requests/${encodeURIComponent(mr.id)}/close`, {
      method: "POST",
      headers: { "If-Match": String(mr.revision) },
      body: JSON.stringify({}),
    });
    await loadAll();
    await openMR(mr.id);
    ElMessage.success(t("合并请求已关闭", "Merge request closed"));
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    actionBusy.value = false;
  }
}

async function createRule() {
  if (!rulePattern.value.trim()) {
    createRuleError.value = t("请填写分支匹配模式。", "Please enter a branch pattern.");
    return;
  }
  createRuleBusy.value = true;
  createRuleError.value = "";
  error.value = "";
  try {
    await post(
      `/repositories/${encodeURIComponent(props.repositoryId)}/branch-rules`,
      {
        branch_pattern: rulePattern.value,
        protect_push: true,
        allow_force_push: false,
        allow_delete: false,
        required_approvals: Number(requiredApprovals.value),
        require_checks: requireChecks.value,
      },
    );
    createRuleOpen.value = false;
    ElMessage.success(t("保护规则已保存", "Protection rule saved"));
    await loadAll();
  } catch (e) {
    createRuleError.value = (e as Error).message;
  } finally {
    createRuleBusy.value = false;
  }
}

watch(
  () => props.defaultBranch,
  (branch) => {
    if (branch) targetBranch.value = branch;
  },
);

watch(
  () => props.repositoryId,
  () => {
    mrGeneration++;
    selected.value = null;
    mrDiffPatch.value = "";
    mrDiffError.value = "";
    mrDiffLoading.value = false;
    loadAll();
  },
);

onMounted(loadAll);
</script>

<template>
  <div class="mr-panel">
    <div class="mr-topbar">
      <div class="tabs mr-tabs">
        <button :class="{ active: tab === 'mrs' }" @click="tab = 'mrs'">
          {{ t("合并请求", "Merge Requests") }}
          <span class="tab-count">{{ mrs.length }}</span>
        </button>
        <button :class="{ active: tab === 'rules' }" @click="tab = 'rules'">
          {{ t("分支保护规则", "Branch Rules") }}
          <span class="tab-count">{{ rules.length }}</span>
        </button>
      </div>
      <div class="actions">
        <el-tooltip
          :content="t('重新拉取合并请求列表与分支保护规则', 'Reload merge requests and branch protection rules')"
          placement="top"
        >
          <button class="btn small" :disabled="loading" @click="loadAll">
            <Icon name="RefreshCw" :size="14" />{{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
        <el-tooltip
          v-if="tab === 'mrs'"
          :content="
            t(
              '从源分支向目标分支发起合并请求，进行冲突预检、异人评审与检查门禁校验',
              'Create a merge request from source to target branch with conflict precheck, peer review, and status gates',
            )
          "
          placement="top"
        >
          <button class="btn primary small" @click="openCreateMRDialog">
            <Icon name="Plus" :size="14" />{{ t("新建合并请求", "New Merge Request") }}
          </button>
        </el-tooltip>
        <el-tooltip
          v-else
          :content="
            t(
              '新增分支保护规则：禁止向受保护分支强推、删除或未经评审直接推送',
              'Add branch protection rule to block direct push, deletion, and force-push',
            )
          "
          placement="top"
        >
          <button class="btn primary small" @click="openCreateRuleDialog">
            <Icon name="Plus" :size="14" />{{ t("新增保护规则", "New Rule") }}
          </button>
        </el-tooltip>
      </div>
    </div>

    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <template v-if="tab === 'mrs'">
      <div v-if="mrs.length" class="workspace-split">
        <div class="ui-item-list">
          <button
            v-for="mr in mrs"
            :key="mr.id"
            type="button"
            class="ui-item-card"
            :class="{ selected: activeMR?.id === mr.id }"
            @click="openMR(mr.id)"
          >
            <div class="ui-item-row">
              <strong class="mr-card-title">
                <span class="mr-num">!{{ mr.mr_number }}</span>
                {{ mr.title }}
              </strong>
              <Badge
                :text="mrStatusMeta(mr.status).text"
                :tone="mrStatusMeta(mr.status).tone"
              />
            </div>
            <div class="branch-pill">
              <Icon name="GitBranch" :size="12" />
              <code>{{ mr.source_branch }}</code>
              <Icon name="ArrowRight" :size="12" />
              <code>{{ mr.target_branch }}</code>
            </div>
            <div class="ui-item-meta">
              <span>{{ t("修订", "Rev") }} v{{ mr.revision }}</span>
              <span v-if="mr.source_head_sha">
                {{ t("提交", "Commit") }} {{ shortSHA(mr.source_head_sha) }}
              </span>
            </div>
          </button>
        </div>

        <section v-if="activeMR" class="panel detail-body mr-detail-card">
          <div class="mr-detail-head">
            <div class="mr-detail-heading">
              <div class="mr-title-row">
                <span class="mr-num large">!{{ activeMR.mr_number }}</span>
                <h3>{{ activeMR.title }}</h3>
                <Badge
                  :text="mrStatusMeta(activeMR.status).text"
                  :tone="mrStatusMeta(activeMR.status).tone"
                />
                <span class="code-chip">{{ t("修订", "Rev") }} v{{ activeMR.revision }}</span>
              </div>
              <div class="branch-pill large">
                <Icon name="GitBranch" :size="13" />
                <code>{{ activeMR.source_branch }}</code>
                <Icon name="ArrowRight" :size="13" />
                <code>{{ activeMR.target_branch }}</code>
              </div>
            </div>
            <div class="actions">
              <el-tooltip
                :content="
                  t(
                    '发起检查：重新计算源分支与目标分支的差异、冲突状态及候选合并提交',
                    'Run Check: recompute diff, conflict status, and candidate merge commit between branches',
                  )
                "
                placement="top"
              >
                <button
                  class="btn small"
                  :disabled="actionBusy || detailLoading"
                  @click="checkMR(activeMR)"
                >
                  <Icon name="RefreshCw" :size="14" />{{ t("发起检查", "Check") }}
                </button>
              </el-tooltip>
              <el-tooltip
                v-if="!activeTerminal"
                :content="
                  t(
                    '原子合并：校验修订版本、异人审批与状态检查均满足分支保护规则后，将代码原子合入目标分支',
                    'Atomic Merge: merge into target branch after verifying revision, peer approvals, and required checks',
                  )
                "
                placement="top"
              >
                <button
                  class="btn primary small"
                  :disabled="actionBusy || detailLoading"
                  @click="mergeMR(activeMR)"
                >
                  <Icon name="GitCompareArrows" :size="14" />{{ t("原子合并", "Merge") }}
                </button>
              </el-tooltip>
              <el-tooltip
                v-if="!activeTerminal"
                :content="t('关闭当前合并请求且不合入代码，不会修改目标分支历史', 'Close this merge request without merging')"
                placement="top"
              >
                <button
                  class="btn danger-outline small"
                  :disabled="actionBusy || detailLoading"
                  @click="closeMR(activeMR)"
                >
                  {{ t("关闭", "Close") }}
                </button>
              </el-tooltip>
            </div>
          </div>

          <p v-if="activeMR.description" class="mr-desc">
            {{ activeMR.description }}
          </p>

          <div class="sha-strip">
            <span>
              {{ t("源分支提交", "Source Head") }}
              <code class="code-chip">{{
                shortSHA(activeMR.source_head_sha)
              }}</code>
            </span>
            <span>
              {{ t("目标基线提交", "Target Base") }}
              <code class="code-chip">{{
                shortSHA(activeMR.target_base_sha)
              }}</code>
            </span>
            <span v-if="activeMR.candidate_sha">
              {{ t("候选合并提交", "Candidate Merge") }}
              <code class="code-chip">{{
                shortSHA(activeMR.candidate_sha)
              }}</code>
            </span>
          </div>

          <div class="ui-subcard mr-diff-card">
            <div class="subcard-head">
              <h4>
                <Icon name="GitCompareArrows" :size="15" />
                {{ t("代码改动对比", "Code Changes") }}
              </h4>
              <button
                type="button"
                class="text-button"
                :disabled="mrDiffLoading"
                @click="loadMRDiff(activeMR)"
              >
                <Icon name="RefreshCw" :size="13" />{{ t("刷新对比", "Refresh Diff") }}
              </button>
            </div>
            <div v-if="mrDiffError" class="notice danger">
              <span>{{ mrDiffError }}</span>
              <button type="button" class="text-button" @click="loadMRDiff(activeMR)">
                {{ t("重试", "Retry") }}
              </button>
            </div>
            <DiffViewer
              v-else
              :patch="mrDiffPatch"
              :loading="mrDiffLoading"
              :empty-text="t('暂无可显示的代码改动', 'No Code Changes')"
            />
          </div>

          <div class="mr-subcards">
            <div class="ui-subcard">
              <div class="subcard-head">
                <h4>
                  <Icon name="ClipboardCheck" :size="15" />
                  {{ t("代码评审", "Code Reviews") }}
                </h4>
                <Badge
                  :text="t(`${activeReviews.length} 条记录`, `${activeReviews.length} reviews`)"
                  :tone="activeReviews.length ? 'primary' : 'muted'"
                />
              </div>

              <div v-if="activeReviews.length" class="record-list">
                <div
                  v-for="rev in activeReviews"
                  :key="rev.id"
                  class="record-row"
                >
                  <div class="record-main">
                    <Badge
                      :text="reviewMeta(rev.decision).text"
                      :tone="reviewMeta(rev.decision).tone"
                    />
                    <span class="record-text">{{ rev.comment || "—" }}</span>
                  </div>
                  <div class="record-meta">
                    <span class="code-chip">{{
                      rev.reviewer_id.slice(0, 10)
                    }}</span>
                    <Badge
                      v-if="rev.valid === false"
                      :text="t('已失效', 'Outdated')"
                      tone="muted"
                    />
                    <span v-if="rev.created_at">{{
                      formatTime(rev.created_at)
                    }}</span>
                  </div>
                </div>
              </div>
              <p v-else class="form-hint subcard-empty">
                {{
                  t(
                    "暂无评审记录。保护分支通常要求至少一位异人审批通过后才允许合并。",
                    "No reviews yet. Protected branches typically require at least one peer approval before merging.",
                  )
                }}
              </p>

              <div v-if="!activeTerminal" class="subcard-form">
                <el-input
                  v-model="reviewComment"
                  :placeholder="t('可选：填写代码评审意见（留空将使用对应决策默认文案）', 'Optional review comment')"
                />
                <div class="actions">
                  <el-tooltip
                    :content="
                      t(
                        '提交评审（批准合并）：同意合入目标分支，并计入保护分支要求的异人审批人数',
                        'Approve: approve merging into target branch and count toward required approvals',
                      )
                    "
                    placement="top"
                  >
                    <button
                      class="btn small"
                      :disabled="actionBusy"
                      @click="submitReview(activeMR, 'approved')"
                    >
                      <Icon name="Check" :size="14" />{{ t("批准合并", "Approve") }}
                    </button>
                  </el-tooltip>
                  <el-tooltip
                    :content="t('提交评审（要求修改）：指出需改进项并在作者修订前阻断合并', 'Request Changes: block merge until author addresses feedback')"
                    placement="top"
                  >
                    <button
                      class="btn small"
                      :disabled="actionBusy"
                      @click="submitReview(activeMR, 'changes_requested')"
                    >
                      {{ t("要求修改", "Request Changes") }}
                    </button>
                  </el-tooltip>
                  <el-tooltip
                    :content="t('提交评审（仅评论）：发表讨论建议，不影响审批通过计数', 'Comment: add discussion note without affecting approval count')"
                    placement="top"
                  >
                    <button
                      class="btn small"
                      :disabled="actionBusy"
                      @click="submitReview(activeMR, 'commented')"
                    >
                      {{ t("仅评论", "Comment") }}
                    </button>
                  </el-tooltip>
                </div>
              </div>
            </div>

            <div class="ui-subcard">
              <div class="subcard-head">
                <h4>
                  <Icon name="CircleCheck" :size="15" />
                  {{ t("构建与状态检查", "Build & Status Checks") }}
                </h4>
                <Badge
                  :text="t(`${activeChecks.length} 项检查`, `${activeChecks.length} checks`)"
                  :tone="activeChecks.length ? 'primary' : 'muted'"
                />
              </div>

              <div v-if="activeChecks.length" class="record-list">
                <div
                  v-for="chk in activeChecks"
                  :key="chk.id"
                  class="record-row"
                >
                  <div class="record-main">
                    <code class="code-chip">{{ chk.name }}</code>
                    <Badge
                      :text="checkMeta(chk.status).text"
                      :tone="checkMeta(chk.status).tone"
                    />
                  </div>
                  <div class="record-meta">
                    <Badge
                      v-if="chk.valid === false"
                      :text="t('已过时', 'Stale')"
                      tone="muted"
                    />
                    <span v-if="chk.updated_at">{{
                      formatTime(chk.updated_at)
                    }}</span>
                  </div>
                </div>
              </div>
              <p v-else class="form-hint subcard-empty">
                {{ t("暂无检查状态记录。可手动上报外部 CI 或流水线检查结果。", "No status checks yet. Report external CI or pipeline check results below.") }}
              </p>

              <div v-if="!activeTerminal" class="subcard-form check-form">
                <el-input
                  v-model="checkName"
                  :placeholder="t('检查项名称，例如 ci/build', 'Check name, e.g. ci/build')"
                />
                <el-select v-model="checkStatus" :placeholder="t('选择检查状态', 'Select status')">
                  <el-option :label="t('已通过', 'Passed')" value="passed" />
                  <el-option :label="t('等待中', 'Pending')" value="pending" />
                  <el-option :label="t('未通过', 'Failed')" value="failed" />
                </el-select>
                <el-tooltip
                  :content="t('上报检查结果：记录外部 CI、单测或安全扫描的状态，作为保护分支合并门禁依据', 'Report external CI, test, or security scan status for branch merge gates')"
                  placement="top"
                >
                  <button
                    class="btn small"
                    :disabled="actionBusy"
                    @click="submitCheck(activeMR)"
                  >
                    {{ t("上报检查结果", "Report Check") }}
                  </button>
                </el-tooltip>
              </div>
            </div>
          </div>
        </section>

        <section v-else class="panel detail-body">
          <Empty
            :title="t('选择合并请求查看详情', 'Select a Merge Request')"
            :description="t('在左侧列表中点击任意合并请求，即可查看分支差异检查、评审记录并执行条件合并。', 'Click any merge request on the left to view checks, reviews, and conditional merge actions.')"
            icon="GitCompareArrows"
          />
        </section>
      </div>

      <Empty
        v-else-if="!loading"
        :title="t('暂无合并请求', 'No Merge Requests')"
        :description="t('创建合并请求以在合并至保护分支前完成冲突预检、异人评审与 CI 状态校验。', 'Create a merge request to run conflict checks, peer reviews, and CI gates before merging.')"
        icon="GitCompareArrows"
      >
        <button class="btn primary small mt-cta" @click="openCreateMRDialog">
          <Icon name="Plus" :size="14" />{{ t("新建合并请求", "New Merge Request") }}
        </button>
      </Empty>
    </template>

    <template v-else>
      <p class="form-hint mb">
        {{
          t(
            "分支保护规则用于禁止向主分支或发布分支强推、删除或未经评审直接推送，确保所有变更经过合并请求、异人审批与状态检查门禁。",
            "Branch rules block direct push, deletion, and force-push on protected branches so changes pass peer review and status checks.",
          )
        }}
      </p>
      <div v-if="rules.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t("分支模式", "Branch Pattern") }}</th>
              <th>{{ t("最少异人审批", "Min Peer Approvals") }}</th>
              <th>{{ t("要求状态检查", "Require Checks") }}</th>
              <th>{{ t("强制推送", "Force Push") }}</th>
              <th>{{ t("删除分支", "Delete Branch") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rules" :key="r.id">
              <td>
                <code class="code-chip">{{ r.branch_pattern }}</code>
              </td>
              <td>
                <b>{{ r.required_approvals }}</b> {{ t("人", "") }}
              </td>
              <td>
                <Badge
                  :text="r.require_checks ? t('必须通过', 'Required') : t('不强制', 'Optional')"
                  :tone="r.require_checks ? 'primary' : 'muted'"
                />
              </td>
              <td>
                <Badge
                  :text="r.allow_force_push ? t('允许', 'Allowed') : t('禁止', 'Blocked')"
                  :tone="r.allow_force_push ? 'warning' : 'success'"
                />
              </td>
              <td>
                <Badge
                  :text="r.allow_delete ? t('允许', 'Allowed') : t('禁止', 'Blocked')"
                  :tone="r.allow_delete ? 'danger' : 'success'"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty
        v-else-if="!loading"
        :title="t('暂无自定义分支保护规则', 'No Custom Branch Rules')"
        :description="t('默认分支始终受系统保护；您可以为 release/* 等重要分支新增审批与检查门禁。', 'Default branches are always protected; add rules for release/* or other critical branches.')"
        icon="ShieldCheck"
      >
        <button class="btn primary small mt-cta" @click="openCreateRuleDialog">
          <Icon name="Plus" :size="14" />{{ t("新增保护规则", "New Rule") }}
        </button>
      </Empty>
    </template>

    <el-dialog
      v-model="createMROpen"
      :title="t('新建合并请求', 'New Merge Request')"
      width="560px"
      destroy-on-close
    >
      <div v-if="createMRError" class="notice danger mb">
        {{ createMRError }}
      </div>
      <form class="form-grid" @submit.prevent="createMR">
        <div class="form-field span-2">
          <span>{{ t("合并请求标题", "Title") }}</span>
          <el-input
            v-model="title"
            :placeholder="t('简明描述本次变更内容，例如 feat: 支持灰度发布', 'Briefly describe changes, e.g. feat: canary deploy')"
            maxlength="200"
          />
        </div>
        <div class="form-field">
          <span>{{ t("源分支", "Source Branch") }}</span>
          <el-input v-model="sourceBranch" :placeholder="t('例如 feat/demo', 'e.g. feat/demo')" />
        </div>
        <div class="form-field">
          <span>{{ t("目标分支", "Target Branch") }}</span>
          <el-input v-model="targetBranch" :placeholder="t('例如 main', 'e.g. main')" />
        </div>
        <div class="form-field span-2">
          <span>{{ t("变更说明（可选）", "Description (Optional)") }}</span>
          <el-input
            v-model="description"
            type="textarea"
            :rows="3"
            :placeholder="t('补充背景、测试验证结果或回滚注意事项', 'Context, test results, or rollback notes')"
          />
        </div>
        <div class="dialog-footer-bar span-2">
          <button
            type="button"
            class="btn"
            :disabled="createMRBusy"
            @click="createMROpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="createMRBusy">
            {{ createMRBusy ? t("创建中…", "Creating…") : t("创建合并请求", "Create Merge Request") }}
          </button>
        </div>
      </form>
    </el-dialog>

    <el-dialog
      v-model="createRuleOpen"
      :title="t('新增分支保护规则', 'New Branch Protection Rule')"
      width="520px"
      destroy-on-close
    >
      <div v-if="createRuleError" class="notice danger mb">
        {{ createRuleError }}
      </div>
      <form class="form-grid" @submit.prevent="createRule">
        <div class="form-field span-2">
          <span>{{ t("分支匹配模式", "Branch Pattern") }}</span>
          <el-input
            v-model="rulePattern"
            :placeholder="t('例如 main 或 release/*', 'e.g. main or release/*')"
          />
          <span class="form-hint">
            {{ t("支持精确分支名或通配符前缀匹配；受保护分支默认禁止直推、强制推送与删除。", "Supports exact branch names or wildcard prefixes; protected branches block direct push, force-push, and deletion.") }}
          </span>
        </div>
        <div class="form-field">
          <span>{{ t("最少异人审批人数", "Min Peer Approvals") }}</span>
          <el-input-number
            v-model="requiredApprovals"
            :min="0"
            :max="10"
            controls-position="right"
          />
        </div>
        <div class="form-field">
          <span>{{ t("要求构建与状态检查", "Require Status Checks") }}</span>
          <div class="switch-row">
            <el-switch v-model="requireChecks" />
            <span class="form-hint">
              {{
                requireChecks
                  ? t("合并前必须全部检查通过", "All checks must pass before merge")
                  : t("不强制要求状态检查", "Checks not required")
              }}
            </span>
          </div>
        </div>
        <div class="dialog-footer-bar span-2">
          <button
            type="button"
            class="btn"
            :disabled="createRuleBusy"
            @click="createRuleOpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="createRuleBusy">
            {{ createRuleBusy ? t("保存中…", "Saving…") : t("保存规则", "Save Rule") }}
          </button>
        </div>
      </form>
    </el-dialog>
  </div>
</template>

<style scoped>
.mr-panel {
  min-width: 0;
}
.mr-topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 16px;
  padding-bottom: 4px;
}
.mr-tabs {
  border-bottom: 0;
  padding: 0;
  min-height: 36px;
}
.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-left: 5px;
  padding: 0 6px;
  min-width: 18px;
  height: 17px;
  border-radius: 999px;
  background: #eef0f7;
  color: #6b7489;
  font-size: 10px;
  font-weight: 600;
}
.mr-tabs > button.active .tab-count {
  background: #e5e7ff;
  color: var(--primary);
}
.mr-card-title {
  font-size: 13px;
  font-weight: 600;
  color: #242b3d;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.mr-num {
  color: var(--primary);
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace;
  font-size: 12px;
  font-weight: 600;
  margin-right: 4px;
}
.mr-num.large {
  font-size: 14px;
}
.branch-pill {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
  padding: 3px 8px;
  border-radius: 6px;
  background: #f3f5fb;
  border: 1px solid #e5e9f4;
  color: #556078;
  font-size: 11px;
  width: fit-content;
  max-width: 100%;
}
.branch-pill.large {
  padding: 4px 10px;
  font-size: 12px;
}
.branch-pill code {
  font-size: 11px;
  color: #2e374d;
  font-weight: 500;
}
.mr-detail-card {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}
.mr-diff-card {
  min-width: 0;
}
.mr-detail-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--line);
}
.mr-detail-heading {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
}
.mr-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.mr-title-row h3 {
  margin: 0;
  font-size: 15px;
  color: #202636;
}
.mr-desc {
  margin: 0;
  font-size: 12px;
  color: #535d73;
  line-height: 1.65;
  white-space: pre-wrap;
}
.sha-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 12px 18px;
  font-size: 11px;
  color: #7d869b;
}
.sha-strip > span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.mr-subcards {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.subcard-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}
.subcard-head h4 {
  margin: 0;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  font-weight: 600;
  color: #283044;
}
.subcard-empty {
  margin: 0 0 12px;
}
.record-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-bottom: 12px;
}
.record-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 8px 10px;
  border-radius: 6px;
  background: #fff;
  border: 1px solid #e9edf6;
}
.record-main {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.record-text {
  font-size: 12px;
  color: #3a4358;
}
.record-meta {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  color: #8992a6;
}
.subcard-form {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding-top: 10px;
  border-top: 1px dashed #dde3f0;
}
.subcard-form > :first-child {
  flex: 1 1 200px;
  min-width: 160px;
}
.check-form > .el-select {
  width: 155px;
  flex: 0 0 155px;
}
.switch-row {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 36px;
}
.mt-cta {
  margin-top: 12px;
}
</style>
