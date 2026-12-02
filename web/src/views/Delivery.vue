<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, del } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "../components/Icon.vue";
import Badge from "../components/Badge.vue";
import Empty from "../components/Empty.vue";
import RepositoryBrowser from "../components/RepositoryBrowser.vue";
import ExternalIntegrations from "../components/ExternalIntegrations.vue";
import PipelineWorkspace from "../components/PipelineWorkspace.vue";
import RegistryWorkspace from "../components/RegistryWorkspace.vue";
import ApplicationsWorkspace from "../components/ApplicationsWorkspace.vue";
import { providers, tone, type Row } from "../data";
import { tStatus, tInstallStage } from "../utils/labels";
import { t } from "../utils/i18n";
const props = defineProps<{
  page: string;
  search: string;
  environment?: string;
}>();
const emit = defineEmits<{ navigate: [page: string]; tokens: [] }>();
const s = useSession();
const repoRows = ref<Row[]>([]),
  selectedProvider = ref("all"),
  tab = ref("all"),
  drawer = ref(""),
  externalOpen = ref(false),
  drawerClosing = ref(false),
  pendingTokenPanel = ref(false),
  selected = ref<Row>({}),
  modal = ref(""),
  name = ref(""),
  formError = ref(""),
  loading = ref(false),
  error = ref(""),
  idempotency = ref(""),
  operation = ref<Row | null>(null),
  formKey = ref(crypto.randomUUID());
let timer: ReturnType<typeof setTimeout> | undefined,
  disposed = false;
const drawerOpen = computed({
    get: () => !!drawer.value && !drawerClosing.value,
    set: (v) => {
      if (!v) drawerClosing.value = true;
    },
  }),
  dialogOpen = computed({
    get: () => !!modal.value,
    set: (v) => {
      if (!v) modal.value = "";
    },
  });
const filteredRepos = computed(() =>
  repoRows.value.filter(
    (r) =>
      (r.name || "").toLowerCase().includes(props.search.toLowerCase()) &&
      (selectedProvider.value === "all" ||
        r.provider === selectedProvider.value) &&
      (tab.value === "all" ||
        (tab.value === "internal"
          ? r.provider === "internal"
          : r.provider !== "internal")),
  ),
);
const title = computed(
  () =>
    (
      {
        repositories: t("代码仓库", "Repositories"),
        pipelines: t("流水线", "Pipelines"),
        registry: t("镜像中心", "Image Registry"),
        applications: t("应用发布", "Applications"),
      } as Record<string, string>
    )[props.page],
);
const subtitle = computed(
  () =>
    (
      {
        repositories: t(
          "统一托管项目私有内置 Git 仓库，并接入阿里云效、GitLab、Gitee、GitHub 等外部代码源",
          "Manage project private built-in Git repositories and connect external sources like Codeup, GitLab, Gitee, and GitHub",
        ),
        pipelines: t(
          "以不可变版本编排代码检出、构建、扫描与直接部署流程，每次运行全程可追溯",
          "Orchestrate checkout, build, scan, and direct deploy with immutable pipeline versions and full run traceability",
        ),
        registry: t(
          "管理项目私有 OCI 镜像仓库、存储配额、防清理保护 (Pin)、自动保留清理与漏洞扫描门禁",
          "Manage project private OCI repositories, quota ledger, retention pins, cleanup policies, and vulnerability scan gates",
        ),
        applications: t(
          "集中管理应用服务、运行环境、不可变配置/加密密钥与按镜像 Digest 固定的发布和回滚",
          "Centrally manage applications, environments, immutable configs/secrets, and digest-pinned releases & rollbacks",
        ),
      } as Record<string, string>
    )[props.page],
);
const repoTabs = computed(() => [
  ["all", t("全部仓库", "All")],
  ["internal", t("内置仓库", "Built-in")],
  ["external", t("外部仓库", "External")],
]);
function provider(id: string) {
  return providers.find((p) => p.id === id) || providers[0];
}
function displayProviderName(id: string) {
  if (id === "internal") return t("内置 Git", "Built-in Git");
  if (id === "codeup") return t("阿里云效", "Alibaba Codeup");
  if (id === "generic") return t("通用 Git", "Generic Git");
  return provider(id).name;
}
async function load() {
  if (props.page !== "repositories") return;
  loading.value = true;
  error.value = "";
  try {
    if (s.projectId) {
      const result = await request(
        "/projects/" + s.projectId + "/repositories",
      );
      repoRows.value = result.items.map((r: Row) => ({
        ...r,
        branch: r.default_branch,
        commit: "—",
      }));
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
function openTokens() {
  pendingTokenPanel.value = true;
  drawerClosing.value = true;
}
function drawerClosed() {
  drawer.value = "";
  drawerClosing.value = false;
  if (pendingTokenPanel.value) {
    pendingTokenPanel.value = false;
    emit("tokens");
  }
}
function open(kind: string, row: Row = {}) {
  drawerClosing.value = false;
  pendingTokenPanel.value = false;
  selected.value = row;
  drawer.value = kind;
}
function openModal(kind: string) {
  modal.value = kind;
  name.value = "";
  formError.value = "";
  formKey.value = crypto.randomUUID();
}
async function createRepo() {
  formError.value = "";
  if (!/^[a-z][a-z0-9-]{1,47}$/.test(name.value)) {
    formError.value = t(
      "名称须为 2–48 位小写字母、数字或连字符",
      "Name must be 2–48 lowercase letters, digits, or hyphens",
    );
    return;
  }
  loading.value = true;
  try {
    if (!s.projectId)
      throw Error(
        t("请先创建或选择项目", "Please create or select a project first"),
      );
    const r = await post(
      "/projects/" + s.projectId + "/repositories",
      { name: name.value },
      formKey.value,
    );
    idempotency.value = r.operation_id;
    operation.value = { status: "pending", stage: "planned" };
    poll(r.operation_id);
    await load();
    modal.value = "";
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
async function deleteRepo(row: Row) {
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除代码仓库「${row.name}」及其裸 Git 目录吗？（若仍被流水线引用，须先解除或删除对应流水线）`,
        `Delete repository "${row.name}" and its bare Git storage? Remove referencing pipelines first if any exist.`,
      ),
      t("删除代码仓库", "Delete Repository"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/repositories/${encodeURIComponent(row.id)}`);
    if (selected.value?.id === row.id) {
      drawer.value = "";
      selected.value = {};
    }
    ElMessage.success(t("代码仓库已删除", "Repository deleted"));
    await load();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
async function poll(id: string) {
  if (disposed) return;
  try {
    operation.value = await request("/operations/" + id);
    if (disposed) return;
    if (["succeeded", "failed", "canceled"].includes(operation.value!.status)) {
      await load();
      return;
    }
    timer = setTimeout(() => poll(id), 2000);
  } catch (e) {
    error.value = (e as Error).message;
  }
}
onMounted(load);
onUnmounted(() => {
  disposed = true;
  if (timer) clearTimeout(timer);
});
</script>
<template>
  <div class="page-heading">
    <div>
      <h1>{{ title }}</h1>
      <p>{{ subtitle }}</p>
    </div>
    <div class="actions">
      <template v-if="page === 'repositories'">
        <el-tooltip
          :content="
            t(
              '在当前项目下创建一个受权限与分支保护规则管控的私有 Git 裸仓库',
              'Create a private bare Git repository under this project with permissions and branch protection',
            )
          "
          placement="bottom"
        >
          <button class="btn" @click="openModal('repository')">
            <Icon name="Plus" :size="16" />{{ t("新建内置仓库", "New Built-in Repo") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '绑定外部 Git 平台（阿里云效、GitLab、Gitee、GitHub 或通用 Git）作为代码源',
              'Connect external Git platforms (Codeup, GitLab, Gitee, GitHub, or Generic Git) as code sources',
            )
          "
          placement="bottom"
        >
          <button
            class="btn primary"
            @click="externalOpen = true"
          >
            <Icon name="Link" :size="16" />{{ t("接入代码源", "Connect Source") }}
          </button>
        </el-tooltip>
      </template>
    </div>
  </div>
  <div v-if="error" class="notice danger">
    {{ error }} <button class="text-button" @click="load">{{ t("重试", "Retry") }}</button>
  </div>
  <div
    v-if="operation"
    class="notice"
    :class="operation.status === 'failed' ? 'danger' : 'info'"
  >
    {{ t("仓库初始化：", "Repository init: ") }}{{ tStatus(operation.status) }} · {{ tInstallStage(operation.stage) }}
    <span>{{ operation.error }}</span
    ><button class="text-button" @click="poll(idempotency)">{{ t("查询进度", "Check Progress") }}</button>
  </div>
  <template v-if="page === 'repositories'"
    ><div class="provider-grid">
      <button
        v-for="p in providers"
        :key="p.id"
        :class="['provider-card', { selected: selectedProvider === p.id }]"
        @click="selectedProvider = selectedProvider === p.id ? 'all' : p.id"
      >
        <Icon :name="p.icon" :size="23" :style="{ color: p.color }" />{{
          displayProviderName(p.id)
        }}<Icon v-if="selectedProvider === p.id" name="Check" :size="14" />
      </button>
    </div>
    <section class="panel">
      <div class="table-toolbar">
        <div class="tabs">
          <button
            v-for="item in repoTabs"
            :key="item[0]"
            :class="{ active: tab === item[0] }"
            @click="tab = item[0]"
          >
            {{ item[1] }}
          </button>
        </div>
        <button class="icon-button" :aria-label="t('刷新仓库', 'Refresh repositories')" @click="load">
          <Icon name="RefreshCw" :size="16" />
        </button>
      </div>
      <div v-if="tab === 'external'" class="detail-body">
        <ExternalIntegrations :provider-filter="selectedProvider" />
      </div>
      <div v-else class="table-wrap">
        <table v-if="filteredRepos.length">
          <thead>
            <tr>
              <th>{{ t("仓库", "Repository") }}</th>
              <th>{{ t("来源", "Source") }}</th>
              <th>{{ t("默认分支", "Default Branch") }}</th>
              <th>{{ t("最近提交", "Latest Commit") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in filteredRepos"
              :key="r.id"
              :class="{ selected: selected.id === r.id }"
            >
              <td>
                <button
                  class="link inline"
                  @click="open('repository', r)"
                >
                  <Icon name="PanelsTopLeft" :size="16" />{{ r.name }}
                </button>
              </td>
              <td>
                <span class="provider"
                  ><Icon
                    :name="provider(r.provider).icon"
                    :style="{ color: provider(r.provider).color }"
                    :size="17"
                  />{{ displayProviderName(r.provider) }}</span
                >
              </td>
              <td>
                <span class="inline"
                  ><Icon name="GitBranch" :size="14" /><code>{{
                    r.branch
                  }}</code></span
                >
              </td>
              <td>
                <code class="code-chip">{{ r.commit }}</code>
              </td>
              <td><Badge :text="tStatus(r.status)" :tone="tone(r.status)" /></td>
              <td>
                <div class="row-actions">
                  <button
                    class="link"
                    @click="open('repository', r)"
                  >
                    {{ t("查看", "View") }}
                  </button>
                  <button
                    class="link danger-text"
                    @click="deleteRepo(r)"
                  >
                    {{ t("删除", "Delete") }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            search || selectedProvider !== 'all'
              ? t('未找到匹配仓库', 'No Matching Repositories')
              : t('你的代码，从这里出发', 'Your Code Starts Here')
          "
          :description="t('新建项目内的私有 Git 仓库，或连接已有的外部代码源。', 'Create a private Git repository in this project or connect an external code source.')"
          icon="GitBranch"
          ><button
            v-if="selectedProvider === 'all' || selectedProvider === 'internal'"
            class="btn primary"
            @click="openModal('repository')"
          >
            {{ t("新建内置仓库", "New Built-in Repo") }}
          </button></Empty
        >
      </div>
      <div v-if="tab !== 'external'" class="table-footer">
        {{ t(`${filteredRepos.length} 条记录`, `${filteredRepos.length} records`)
        }}<span v-if="loading">{{ t("加载中…", "Loading…") }}</span>
      </div>
    </section>
  </template>
  <template v-else-if="page === 'pipelines'">
    <PipelineWorkspace :search="search" />
  </template>
  <template v-else-if="page === 'registry'">
    <RegistryWorkspace />
  </template>
  <template v-else-if="page === 'applications'">
    <ApplicationsWorkspace />
  </template>
  <el-drawer
    v-model="externalOpen"
    :title="t('接入外部代码源', 'Connect External Source')"
    size="min(1100px, 100vw)"
    destroy-on-close
    ><ExternalIntegrations v-if="externalOpen"
  /></el-drawer>
  <el-drawer
    v-model="drawerOpen"
    :title="t('仓库详情', 'Repository Details')"
    size="min(1100px, 100vw)"
    :close-on-click-modal="true"
    @closed="drawerClosed"
  >
    <RepositoryBrowser
      v-if="drawer === 'repository'"
      :key="selected.id"
      :repository="{
        id: selected.id,
        name: selected.name,
        status: selected.status,
        default_branch: selected.default_branch,
      }"
      @tokens="openTokens"
    />
  </el-drawer>
  <el-dialog
    v-model="dialogOpen"
    :title="t('新建内置仓库', 'New Built-in Repository')"
    width="600px"
    destroy-on-close
    ><form v-if="modal === 'repository'" @submit.prevent="createRepo">
      <p class="muted">
        {{
          t(
            `在${s.projects.find((p) => p.id === s.projectId)?.name || "当前项目"}中创建私有 Git 仓库。`,
            `Create a private Git repository in ${s.projects.find((p) => p.id === s.projectId)?.name || "current project"}.`,
          )
        }}
      </p>
      <label class="form-label"
        >{{ t("仓库名称", "Repository Name") }}<input
          v-model="name"
          :placeholder="t('例如 order-api', 'e.g. order-api')"
          autofocus
          maxlength="48"
          required
      /></label>
      <div class="notice info">
        {{ t("使用原生 Git 裸仓库；名称仅用于显示，数据目录使用稳定 UUID。", "Backed by native bare Git repositories; directory paths use stable UUIDs.") }}
      </div>
      <p v-if="formError" class="notice danger">{{ formError }}</p>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="modal = ''">{{ t("取消", "Cancel") }}</button
        ><button
          class="btn primary"
          :disabled="loading || !s.projectId"
        >
          {{ loading ? t("提交中…", "Creating…") : t("创建仓库", "Create Repository") }}
        </button>
      </div>
    </form>
  </el-dialog>
</template>
