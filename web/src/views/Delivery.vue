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
import { repositories, runs, images, providers, tone, type Row } from "../data";
import { tStatus, tInstallStage, tStepType } from "../utils/labels";
import { isZh, t } from "../utils/i18n";
const props = defineProps<{
  page: string;
  demo: boolean;
  search: string;
  environment: string;
}>();
const emit = defineEmits<{ navigate: [page: string]; tokens: [] }>();
const s = useSession();
const repoRows = ref<Row[]>(props.demo ? structuredClone(repositories) : []),
  runRows = ref<Row[]>(props.demo ? structuredClone(runs) : []),
  imageRows = ref<Row[]>(props.demo ? structuredClone(images) : []),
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
  approvalStatus = ref<"waiting_approval" | "passed" | "rejected">("waiting_approval"),
  reason = ref(""),
  imageQuery = ref(""),
  architecture = ref("all"),
  pipelineName = ref(""),
  preserve = ref(15),
  days = ref(14),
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
const filteredRuns = computed(() =>
  runRows.value.filter((r) => r.name.includes(props.search)),
);
const filteredImages = computed(() =>
  imageRows.value.filter(
    (r) =>
      (r.tag + " " + r.digest).includes(props.search || imageQuery.value) &&
      (architecture.value === "all" || r.arch.includes(architecture.value)),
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
const quickLinks = computed(() => [
  { key: "code", label: t("代码", "Code") },
  { key: "commits", label: t("提交", "Commits") },
  { key: "refs", label: t("分支 / Tag", "Branches / Tags") },
  { key: "mr", label: t("合并请求  2", "Merge Requests  2") },
  { key: "rules", label: t("保护规则", "Protection Rules") },
]);
const demoTemplates = computed(() => [
  { icon: "Coffee", slug: "java-jar", title: "Java JAR", desc: t("多阶段编译与运行", "Multi-stage compile & run") },
  { icon: "Package", slug: "java-war", title: "Java WAR", desc: t("Servlet 运行环境", "Servlet runtime") },
  { icon: "Globe", slug: "node-static", title: t("Node 静态站点", "Node Static Site"), desc: t("锁文件与静态产物", "Lockfile & static assets") },
  { icon: "Binary", slug: "go", title: "Go", desc: t("原生架构构建", "Native architecture build") },
  { icon: "FileCode2", slug: "python", title: "Python", desc: t("WSGI / ASGI 服务", "WSGI / ASGI service") },
]);
const demoRegistryTabs = computed(() => [
  ["all", t("镜像版本", "Image Tags")],
  ["scans", t("扫描记录", "Scan History")],
  ["pins", t("保留保护", "Retention Pins")],
  ["access", t("访问权限", "Access Control")],
]);
const demoPipelineSteps = computed(() => [
  { code: "checkout", title: t("代码检出", "Checkout") },
  { code: "build", title: t("构建制品", "Build Artifact") },
  { code: "push", title: t("推送镜像", "Push Image") },
  { code: "scan", title: t("漏洞扫描", "Vulnerability Scan") },
  { code: "approval", title: t("生产审批", "Prod Approval") },
  { code: "deploy", title: t("应用部署", "Deploy App") },
  { code: "verify", title: t("健康验证", "Health Verify") },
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
function demoLabel(val?: string | null) {
  if (!val) return "—";
  const map: Record<string, [string, string]> = {
    "已连接": ["已连接", "Connected"],
    "正常": ["正常", "Healthy"],
    "轮询中": ["轮询中", "Polling"],
    "待审批": ["待审批", "Waiting Approval"],
    "waiting_approval": ["待审批", "Waiting Approval"],
    "等待执行": ["等待执行", "Queued"],
    "queued": ["等待执行", "Queued"],
    "成功": ["成功", "Succeeded"],
    "已通过": ["已通过", "Passed"],
    "passed": ["已通过", "Passed"],
    "已拒绝": ["已拒绝", "Rejected"],
    "rejected": ["已拒绝", "Rejected"],
    "失败": ["失败", "Failed"],
    "failed": ["失败", "Failed"],
    "策略通过": ["策略通过", "Policy Passed"],
    "扫描失败": ["扫描失败", "Scan Failed"],
    "数据库过期": ["数据库过期", "DB Outdated"],
    "发布待审批": ["发布待审批", "Pending Approval"],
    "生产使用中": ["生产使用中", "In Production"],
    "回滚保留": ["回滚保留", "Rollback Retained"],
    "未引用": ["未引用", "Unreferenced"],
  };
  const pair = map[val];
  if (pair) return t(pair[0], pair[1]);
  return tStatus(val);
}
function demoTone(val?: string | null) {
  if (!val) return "muted";
  if (["ok", "passed", "approved", "已通过", "正常"].includes(val)) return "success";
  if (["rejected", "failed", "已拒绝", "失败"].includes(val)) return "danger";
  if (["waiting_approval", "queued", "待审批", "等待执行"].includes(val)) return "warning";
  return tone(val);
}
function demoActor(val?: string) {
  const map: Record<string, [string, string]> = {
    "张明": ["张明", "Zhang Ming"],
    "李然": ["李然", "Li Ran"],
    "预览用户": ["预览用户", "Preview User"],
  };
  const pair = val ? map[val] : undefined;
  return pair ? t(pair[0], pair[1]) : val || "—";
}
function demoDuration(val?: string) {
  if (!val || isZh.value) return val || "—";
  return val.replace(/(\d+)分(\d+)秒/, "$1m $2s").replace(/(\d+)分/, "$1m").replace(/(\d+)秒/, "$1s");
}
function quickLinkLabel(key?: string) {
  return quickLinks.value.find((q) => q.key === key)?.label || key || "";
}
async function load() {
  if (props.demo) return;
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
  if (kind === "image") tab.value = "versions";
}
function openModal(kind: string) {
  modal.value = kind;
  name.value = "";
  reason.value = "";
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
    if (props.demo) {
      repoRows.value.push({
        id: crypto.randomUUID(),
        name: name.value,
        provider: "internal",
        branch: "main",
        commit: "—",
        status: "正常",
      });
      ElMessage.success(t("示例仓库已添加", "Sample repository added"));
    } else {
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
    }
    modal.value = "";
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
async function deleteRepo(row: Row) {
  if (props.demo) {
    repoRows.value = repoRows.value.filter((x) => x.id !== row.id);
    ElMessage.success(t("示例仓库已删除", "Sample repository deleted"));
    return;
  }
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
function demoSave(zh: string, en: string) {
  if (!props.demo) {
    ElMessage.info(
      t(
        "此能力尚未接入执行器",
        "This capability is not yet connected to an executor",
      ),
    );
    return;
  }
  ElMessage.success(
    t(`${zh}（仅设计预览）`, `${en} (design preview only)`),
  );
  modal.value = "";
  drawer.value = "";
}
function createPipeline() {
  if (!pipelineName.value.trim()) {
    formError.value = t("请输入流水线名称", "Please enter a pipeline name");
    return;
  }
  runRows.value.unshift({
    id: 129,
    name: pipelineName.value,
    provider: "internal",
    branch: "main",
    commit: "a3f8c21",
    status: "waiting_approval",
    duration: "—",
    actor: "预览用户",
  });
  demoSave("已添加示例流水线", "Sample pipeline added");
}
function decide(approved: boolean) {
  if (!reason.value.trim()) {
    formError.value = t("请填写审批意见", "Please enter approval comments");
    return;
  }
  approvalStatus.value = approved ? "passed" : "rejected";
  runRows.value[0].status = approved ? "queued" : "failed";
  demoSave(
    approved ? "示例审批已通过，尚未执行发布" : "示例审批已拒绝",
    approved
      ? "Sample approval passed; release not executed yet"
      : "Sample approval rejected",
  );
}
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    ElMessage.success(t("已复制", "Copied"));
  } catch {
    ElMessage.info(text);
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
            @click="
              props.demo
                ? open('integration', repositories[0])
                : (externalOpen = true)
            "
          >
            <Icon name="Link" :size="16" />{{ t("接入代码源", "Connect Source") }}
          </button>
        </el-tooltip>
      </template>
      <el-tooltip
        v-if="demo && page === 'pipelines'"
        :content="
          t(
            '新建交付流水线，关联内置代码仓库并保存首个不可变定义版本 v1',
            'Create a delivery pipeline linked to a built-in repository and save its first immutable v1 definition',
          )
        "
        placement="bottom"
      >
        <button
          class="btn primary"
          @click="openModal('pipeline')"
        >
          <Icon name="Plus" :size="16" />{{ t("新建流水线", "New Pipeline") }}
        </button>
      </el-tooltip>
      <template v-if="demo && page === 'registry'">
        <el-tooltip
          :content="t('查看拉取当前示例镜像的命令', 'View the pull command for this sample image')"
          placement="bottom"
        >
          <button
            class="btn"
            @click="openModal('pull')"
          >
            <Icon name="Terminal" :size="16" />{{ t("拉取指令", "Pull Command") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '按保留最近 N 个版本或最大天数自动清理旧镜像，支持先预览再执行',
              'Automatically clean old images by keeping last N tags or max days, with dry-run preview',
            )
          "
          placement="bottom"
        >
          <button
            class="btn"
            @click="openModal('retention')"
          >
            <Icon name="Settings" :size="16" />{{ t("保留策略", "Retention") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="t('预览符合保留清理规则的候选镜像，不会实际删除', 'Preview candidate images for retention cleanup without deleting')"
          placement="bottom"
        >
          <button
            class="btn primary"
            @click="openModal('cleanup')"
          >
            <Icon name="BrushCleaning" :size="16" />{{ t("清理预览", "Cleanup Preview") }}
          </button>
        </el-tooltip>
      </template>
      <template v-if="demo && page === 'applications'">
        <el-tooltip
          :content="
            t(
              '按固定镜像 Digest、配置与加密密钥版本向目标环境发起一次不可变发布',
              'Trigger an immutable release to a target environment pinned by image digest, config, and secret version',
            )
          "
          placement="bottom"
        >
          <button
            class="btn primary"
            @click="openModal('release')"
          >
            <Icon name="Rocket" :size="16" />{{ t("发布应用", "Release App") }}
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
      <div v-if="!demo && tab === 'external'" class="detail-body">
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
                  @click="open(demo ? 'integration' : 'repository', r)"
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
              <td><Badge :text="demoLabel(r.status)" :tone="demoTone(r.status)" /></td>
              <td>
                <div class="row-actions">
                  <button
                    class="link"
                    @click="open(demo ? 'integration' : 'repository', r)"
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
      <div v-if="demo || tab !== 'external'" class="table-footer">
        {{ t(`${filteredRepos.length} 条记录`, `${filteredRepos.length} records`)
        }}<span v-if="loading">{{ t("加载中…", "Loading…") }}</span>
      </div>
    </section>
    <section v-if="demo" class="panel mt">
      <div class="panel-title"><h2>{{ t("内置仓库快捷入口", "Built-in Repository Quick Links") }}</h2></div>
      <div class="repo-quick">
        <div class="inline">
          <Icon name="PanelsTopLeft" /><strong class="link"
            >payment-service</strong
          ><Badge :text="t('私有', 'Private')" /><span class="divider" /><Icon
            name="GitBranch"
            :size="14"
          /><code>main</code><Badge :text="t('受保护', 'Protected')" tone="success" />
        </div>
        <div class="quick-links">
          <button
            v-for="item in quickLinks"
            :key="item.key"
            class="link"
            @click="open('git', { name: 'payment-service', section: item.key })"
          >
            {{ item.label }}
          </button>
        </div>
      </div>
    </section></template
  >
  <template v-else-if="page === 'pipelines'"
    ><PipelineWorkspace v-if="!demo" :search="search" />
    <template v-else
      ><div class="summary-strip panel">
        <div><span>{{ t("今日运行", "Runs Today") }}</span><b>24</b></div>
        <div>
          <span>{{ t("构建成功率", "Success Rate") }}</span><b class="green-text">91.7<small>%</small></b>
        </div>
        <div>
          <span>{{ t("平均耗时", "Avg Duration") }}</span><b v-if="isZh">2<small>分</small>32<small>秒</small></b><b v-else>2<small>m</small>32<small>s</small></b>
        </div>
        <div><span>{{ t("等待审批", "Pending Approval") }}</span><b class="amber-text">2</b></div>
      </div>
      <section class="panel">
        <div class="table-toolbar">
          <div class="tabs">
            <button :class="{ active: tab === 'all' }" @click="tab = 'all'">
              {{ t("全部流水线", "All Pipelines") }}</button
            ><button
              :class="{ active: tab === 'waiting' }"
              @click="tab = 'waiting'"
            >
              {{ t("待审批", "Pending Approval") }} <span class="number-badge">{{ demo ? 2 : 0 }}</span>
            </button>
          </div>
        </div>
        <table v-if="filteredRuns.length">
          <thead>
            <tr>
              <th>{{ t("流水线 / 最近运行", "Pipeline / Latest Run") }}</th>
              <th>{{ t("来源与提交", "Source & Commit") }}</th>
              <th>{{ t("触发人", "Actor") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("耗时", "Duration") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in filteredRuns.filter(
                (r) =>
                  tab !== 'waiting' ||
                  r.status === '待审批' ||
                  r.status === 'waiting_approval',
              )"
              :key="r.id"
            >
              <td>
                <button class="link" @click="open('pipeline', r)">
                  {{ r.name }}</button
                ><span class="muted"> #{{ r.id }}</span
                ><small class="block muted">{{ r.time }}</small>
              </td>
              <td>
                <span class="inline"
                  ><Icon name="GitBranch" :size="14" />{{ r.branch
                  }}<code class="code-chip">{{ r.commit }}</code></span
                >
              </td>
              <td>{{ demoActor(r.actor) }}</td>
              <td><Badge :text="demoLabel(r.status)" :tone="demoTone(r.status)" /></td>
              <td>{{ demoDuration(r.duration) }}</td>
              <td>
                <button class="link" @click="open('pipeline', r)">
                  {{ t("查看运行", "View Run") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="t('编排你的第一次交付', 'Orchestrate Your First Delivery')"
          :description="t('代码检出、构建、推送、扫描与直接部署，全程可追踪。', 'Checkout, build, push, scan, and direct deploy—fully traceable end to end.')"
          icon="Workflow"
        />
      </section>
      <section class="panel mt">
        <div class="panel-title">
          <h2>{{ t("标准构建模板", "Standard Build Templates") }}</h2>
          <small>{{ t("每个步骤独立，制品持久交接", "Isolated steps with persistent artifact handoff") }}</small>
        </div>
        <div class="template-grid">
          <button
            v-for="tpl in demoTemplates"
            :key="tpl.slug"
            class="template-card"
            @click="
              pipelineName = tpl.slug;
              openModal(demo ? 'pipeline' : 'unavailable');
            "
          >
            <Icon :name="tpl.icon" :size="25" /><strong>{{ tpl.title }}</strong
            ><small>{{ tpl.desc }}</small>
          </button>
        </div>
      </section></template
    ></template
  >
  <template v-else-if="page === 'registry'"
    ><template v-if="demo"
      ><h2 class="resource-title">order/order-api <Badge :text="t('私有仓库', 'Private Repo')" /></h2>
      <div class="quota-card panel">
        <div class="stat-icon"><Icon name="Database" :size="26" /></div>
        <b>{{ t("项目逻辑容量", "Project Logical Quota") }}</b>
        <div class="quota-main">
          <p>
            {{ t("已用", "Used") }} <b>12.4 GiB</b> + {{ t("上传预留", "Reserved") }}
            <b>0.8 GiB</b> / 50 GiB
          </p>
          <div class="quota-track">
            <span style="width: 24.8%" /><i style="width: 1.6%" />
          </div>
        </div>
        <div class="quota-legend">
          <span><i />{{ t("已用 12.4 GiB", "Used 12.4 GiB") }}</span
          ><span><i />{{ t("预留 0.8 GiB", "Reserved 0.8 GiB") }}</span
          ><span><i />{{ t("可用 36.8 GiB", "Available 36.8 GiB") }}</span>
        </div>
        <small>{{ t("按项目逻辑引用计费", "Metered by logical project references") }} <Icon name="Info" :size="13" /></small>
      </div>
      <div class="tabs standalone">
        <button
          v-for="item in demoRegistryTabs"
          :key="item[0]"
          :class="{
            active: tab === item[0] || (tab === 'versions' && item[0] === 'all'),
          }"
          @click="tab = item[0]"
        >
          {{ item[1] }}
        </button>
      </div>
      <div class="content-aside">
        <section class="panel">
          <div v-if="tab === 'all' || tab === 'versions'" class="table-toolbar">
            <div class="search-field">
              <Icon name="Search" :size="16" /><input
                v-model="imageQuery"
                :placeholder="t('搜索标签或 Digest（支持模糊匹配）', 'Search tag or digest')"
                :aria-label="t('搜索镜像版本', 'Search image tags')"
              />
            </div>
            <select v-model="architecture" :aria-label="t('镜像架构', 'Image architecture')">
              <option value="all">{{ t("架构：全部架构", "Arch: All") }}</option>
              <option value="amd64">amd64</option>
              <option value="arm64">arm64</option>
            </select>
          </div>
          <table v-if="tab === 'all' || tab === 'versions'">
            <thead>
              <tr>
                <th>{{ t("标签", "Tag") }}</th>
                <th>Digest</th>
                <th>{{ t("架构", "Arch") }}</th>
                <th>{{ t("大小", "Size") }}</th>
                <th>{{ t("扫描", "Scan") }}</th>
                <th>{{ t("引用状态", "Reference") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="r in filteredImages"
                :key="r.tag"
                :class="{ selected: selected.tag === r.tag }"
                @click="selected = r"
              >
                <td>
                  <button class="link" @click.stop="selected = r">
                    {{ r.tag }}
                  </button>
                </td>
                <td>
                  <code class="code-chip">{{ r.digest }}</code>
                </td>
                <td>{{ r.arch }}</td>
                <td>{{ r.size }}</td>
                <td><Badge :text="demoLabel(r.scan)" :tone="tone(r.scan)" /></td>
                <td><Badge :text="demoLabel(r.reference)" :tone="tone(r.reference)" /></td>
              </tr>
            </tbody>
          </table>
          <div v-else-if="tab === 'scans'" class="detail-body">
            <h3>{{ t("扫描记录", "Scan Records") }}</h3>
            <div v-for="r in images" :key="r.tag" class="detail-line">
              <b>{{ r.tag }}</b
              ><Badge :text="demoLabel(r.scan)" :tone="tone(r.scan)" /><span
                >{{ t("Trivy · 数据库 2026-11-12 08:00", "Trivy · DB 2026-11-12 08:00") }}</span
              >
            </div>
          </div>
          <div v-else-if="tab === 'pins'" class="detail-body">
            <h3>{{ t("受保护的内容", "Protected Artifacts") }}</h3>
            <p>
              {{
                t(
                  `运行中版本、最近 ${preserve} 个可回滚版本与进行中的发布自动加入保护集合。`,
                  `Running releases, the last ${preserve} rollback versions, and in-flight deployments are automatically protected.`,
                )
              }}
            </p>
            <div
              v-for="r in images.slice(0, 3)"
              :key="r.tag"
              class="detail-line"
            >
              <b>{{ r.tag }}</b
              ><Badge :text="demoLabel(r.reference)" tone="primary" /><Icon
                name="ShieldCheck"
              />
            </div>
          </div>
          <div v-else class="detail-body">
            <h3>{{ t("项目访问权限", "Project Access") }}</h3>
            <p>{{ t("私有镜像仓库仅对项目成员与固定用途的机器人身份开放。", "Private repositories are restricted to project members and dedicated robot identities.") }}</p>
            <div class="detail-line">
              <b>{{ t("环境拉取机器人 (environment_robot)", "Environment Pull Robot (environment_robot)") }}</b
              ><Badge :text="t('只读拉取', 'Read-only Pull')" tone="primary" /><span
                >{{ t("生产 / k8s-prod", "Production / k8s-prod") }}</span
              >
            </div>
          </div>
        </section>
        <aside class="stack">
          <section class="panel detail-body">
            <h2>{{ t("版本详情", "Tag Details") }}</h2>
            <h2 class="tag-title">
              {{ selected.tag || "v1.8.1" }}
              <Badge
                :text="selected.reference ? demoLabel(selected.reference) : t('生产使用中', 'In Production')"
                tone="primary"
              />
            </h2>
            <dl>
              <dt>{{ t("来源提交", "Source Commit") }}</dt>
              <dd><code>5d9b721</code></dd>
              <dt>{{ t("流水线", "Pipeline") }}</dt>
              <dd>
                <button class="link" @click="emit('navigate', 'pipelines')">
                  order-api #127
                </button>
              </dd>
              <dt>{{ t("构建模板", "Build Template") }}</dt>
              <dd>Java JAR</dd>
              <dt>{{ t("运行环境", "Environment") }}</dt>
              <dd>{{ t("生产 / k8s-prod", "Production / k8s-prod") }}</dd>
              <dt>{{ t("平台", "Platform") }}</dt>
              <dd>linux/amd64, linux/arm64</dd>
            </dl>
          </section>
          <section class="panel detail-body">
            <h2>{{ t("最近扫描", "Latest Scan") }}</h2>
            <p
              class="scan-heading"
              :class="
                selected.scan && selected.scan !== '策略通过'
                  ? 'amber-text'
                  : 'green-text'
              "
            >
              <Icon name="ShieldCheck" />{{
                selected.scan ? demoLabel(selected.scan) : t("策略通过", "Policy Passed")
              }}
            </p>
            <div
              v-if="!selected.scan || selected.scan === '策略通过'"
              class="severity-grid"
            >
              <span>{{ t("严重", "Critical") }} <b>0</b></span
              ><span>{{ t("高危", "High") }} <b>0</b></span
              ><span>{{ t("中危", "Medium") }} <b>2</b></span>
            </div>
            <p v-else class="muted">
              {{ t("扫描结果不可用，不能作为生产放行依据。", "Scan result unavailable; cannot pass production gate.") }}
            </p>
            <p class="inline">
              <Icon name="Database" :size="15" />{{ t("漏洞库更新", "Vuln DB") }}
              <code>2026-11-12 08:00</code>
            </p>
            <hr />
            <button class="btn" disabled>
              <Icon name="LockKeyhole" :size="15" />{{ t("删除镜像", "Delete Image") }}</button
            ><small class="muted">{{ t("受引用与保留策略保护", "Protected by references & retention") }}</small>
          </section>
        </aside>
      </div>
      <section class="panel mt">
        <div class="panel-title">
          <h2>{{ t("保留策略活动", "Retention Activity") }}</h2>
          <button class="link" @click="openModal('cleanup')">{{ t("清理预览", "Cleanup Preview") }}</button>
        </div>
        <table>
          <thead>
            <tr>
              <th>{{ t("执行时间", "Executed At") }}</th>
              <th>{{ t("版本", "Tag") }}</th>
              <th>{{ t("策略动作", "Policy Action") }}</th>
              <th>{{ t("结果", "Result") }}</th>
              <th>{{ t("说明", "Notes") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>2026-11-12 10:20</td>
              <td>v1.8.0</td>
              <td>{{ t("标记回滚保留", "Mark Rollback Retained") }}</td>
              <td><Badge :text="t('成功', 'Succeeded')" tone="success" /></td>
              <td>{{ t("按保留策略保留最近稳定版本", "Retained latest stable version per retention policy") }}</td>
            </tr>
          </tbody>
        </table>
      </section></template
    >
    <RegistryWorkspace v-else />
  </template>
  <template v-else-if="page === 'applications'"
    ><template v-if="demo"
      ><div class="summary-strip panel">
        <div><span>{{ t("应用", "Applications") }}</span><b>6</b></div>
        <div><span>{{ t("应用环境", "Environments") }}</span><b>12</b></div>
        <div><span>{{ t("健康", "Healthy") }}</span><b class="green-text">11</b></div>
        <div><span>{{ t("等待目标确认", "Awaiting Target Confirm") }}</span><b class="amber-text">1</b></div>
      </div>
      <div class="tabs standalone">
        <button :class="{ active: tab === 'all' }" @click="tab = 'all'">
          {{ t("应用环境", "Environments") }}</button
        ><button
          :class="{ active: tab === 'approvals' }"
          @click="tab = 'approvals'"
        >
          {{ t("生产审批", "Approvals") }} <span class="number-badge">2</span></button
        ><button
          :class="{ active: tab === 'history' }"
          @click="tab = 'history'"
        >
          {{ t("发布历史", "Release History") }}
        </button>
      </div>
      <section class="panel" v-if="tab === 'all'">
        <table>
          <thead>
            <tr>
              <th>{{ t("应用 / 环境", "Application / Env") }}</th>
              <th>{{ t("目标", "Target") }}</th>
              <th>{{ t("当前版本", "Current Version") }}</th>
              <th>{{ t("配置版本", "Config Version") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(r, i) in [
                'order-api',
                'payment-service',
                'web-console',
              ].filter((n) => n.includes(search))"
              :key="r"
            >
              <td>
                <b>{{ r }}</b
                ><small class="block muted"
                  >{{ environment === "test" ? t("测试", "Test") : t("生产", "Production") }} /
                  {{ t("订单中心", "Order Center") }}</small
                >
              </td>
              <td>
                {{ environment === "test" ? "k3s-test" : "k8s-prod"
                }}<small class="block muted">{{ t("命名空间：order", "Namespace: order") }}</small>
              </td>
              <td>
                <code>{{
                  i === 0 ? "v1.8.1" : i === 1 ? "v2.3.0" : "v1.2.0"
                }}</code>
              </td>
              <td><code>config-v7</code></td>
              <td>
                <Badge
                  :text="i === 2 ? t('等待目标状态确认', 'Awaiting Target Confirm') : 'healthy'"
                  :tone="i === 2 ? 'warning' : 'success'"
                />
              </td>
              <td>
                <button class="link" @click="open('release', { name: r })">
                  {{ t("发布详情", "Release Details") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>
      <section v-else-if="tab === 'approvals'" class="panel">
        <table>
          <thead>
            <tr>
              <th>{{ t("发布申请", "Release Request") }}</th>
              <th>{{ t("目标", "Target") }}</th>
              <th>{{ t("镜像版本", "Image Version") }}</th>
              <th>{{ t("申请人", "Requester") }}</th>
              <th>{{ t("审批状态", "Approval Status") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><b>order-api #128</b></td>
              <td>{{ t("生产 / k8s-prod", "Production / k8s-prod") }}</td>
              <td>v1.8.2</td>
              <td>{{ demoActor("张明") }}</td>
              <td>
                <Badge :text="demoLabel(approvalStatus)" :tone="demoTone(approvalStatus)" />
              </td>
              <td>
                <button
                  class="link"
                  @click="open('approval', { name: 'order-api' })"
                >
                  {{ t("查看审批", "View Approval") }}
                </button>
              </td>
            </tr>
            <tr>
              <td>payment-service #94</td>
              <td>{{ t("生产 / k8s-prod", "Production / k8s-prod") }}</td>
              <td>v2.3.1</td>
              <td>{{ demoActor("李然") }}</td>
              <td><Badge :text="demoLabel('waiting_approval')" tone="warning" /></td>
              <td>
                <button
                  class="link"
                  @click="open('approval', { name: 'payment-service' })"
                >
                  {{ t("查看审批", "View Approval") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>
      <section v-else class="panel">
        <table>
          <thead>
            <tr>
              <th>{{ t("代次", "Generation") }}</th>
              <th>{{ t("应用版本", "App Version") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("发布人", "Deployed By") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(v, i) in ['v1.8.1', 'v1.8.0', 'v1.7.9']" :key="v">
              <td>#{{ 127 - i }}</td>
              <td>order-api / {{ v }}</td>
              <td><Badge text="healthy" tone="success" /></td>
              <td>{{ demoActor("张明") }}</td>
              <td>
                <button class="link" @click="openModal('rollback')">
                  {{ t("发起回滚", "Rollback") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>
      <div class="notice info mt">
        <Icon
          name="Info"
          :size="16"
        />{{ t("回滚会创建新的发布代次，重新预检和审批。卷和数据库内容需单独恢复。", "Rollback creates a new release generation with fresh preflight and approval. Volumes and databases require separate recovery.") }}
      </div></template
    >
    <ApplicationsWorkspace v-else
  /></template>
  <el-drawer
    v-if="!demo"
    v-model="externalOpen"
    :title="t('接入外部代码源', 'Connect External Source')"
    size="min(1100px, 100vw)"
    destroy-on-close
    ><ExternalIntegrations v-if="externalOpen"
  /></el-drawer>
  <el-drawer
    v-model="drawerOpen"
    :title="
      drawer === 'integration'
        ? displayProviderName(selected.provider) + t('接入详情', ' Integration Details')
        : drawer === 'pipeline'
          ? selected.name + ' #' + selected.id + t(' 运行详情', ' Run Details')
          : drawer === 'approval'
            ? t('生产发布审批', 'Production Release Approval')
            : drawer === 'git'
              ? 'payment-service · ' + quickLinkLabel(selected.section)
              : drawer === 'repository'
                ? t('仓库详情', 'Repository Details')
                : t('发布详情', 'Release Details')
    "
    :size="drawer === 'repository' ? 'min(1100px, 100vw)' : 'min(590px, 100vw)'"
    :close-on-click-modal="true"
    @closed="drawerClosed"
    ><template v-if="drawer === 'integration'"
      ><h3 class="drawer-subtitle">{{ selected.name }}</h3>
      <dl>
        <dt>{{ t("连接名称", "Connection Name") }}</dt>
        <dd>{{ t("云效研发团队", "Codeup R&D Team") }}</dd>
        <dt>{{ t("提供方", "Provider") }}</dt>
        <dd>
          {{ displayProviderName(selected.provider) }}
          {{ selected.provider === "codeup" ? "Codeup" : "" }}
        </dd>
        <dt>{{ t("仓库", "Repository") }}</dt>
        <dd>
          <code>order/{{ selected.name }}</code>
        </dd>
        <dt>{{ t("分支", "Branch") }}</dt>
        <dd>
          <code>{{ selected.branch }}</code>
        </dd>
        <dt>{{ t("访问凭证", "Credential") }}</dt>
        <dd><code>token_••••••••</code><Icon name="EyeOff" :size="15" /></dd>
      </dl>
      <div class="notice success">
        <Icon name="CircleCheck" :size="16" />{{ t("连接测试通过（示例）", "Connection test passed (demo)") }}
      </div>
      <dl>
        <dt>{{ t("触发方式", "Trigger") }}</dt>
        <dd>
          {{ selected.provider === "generic" ? t("轮询", "Polling") : "Webhook" }}
          <Badge :text="t('已启用', 'Enabled')" tone="success" />
        </dd>
        <dt>{{ t("最近事件", "Latest Event") }}</dt>
        <dd>{{ t("代码推送", "Code Push") }} · {{ selected.branch }} · {{ selected.commit }}</dd>
      </dl>
      <p class="muted inline">
        <Icon name="Info" :size="14" />{{ t("凭证按项目授权，列表隐藏原值", "Credentials are project-scoped; raw secrets are hidden") }}
      </p>
      <div class="actions">
        <button class="btn" @click="demoSave('连接检查示例已完成', 'Sample connection check completed')">
          {{ t("重新测试", "Retest") }}</button
        ><button
          class="btn"
          @click="
            drawer = '';
            emit('navigate', 'settings');
          "
        >
          {{ t("管理凭证", "Manage Credentials") }}
        </button>
      </div>
      <h3 class="section-heading">{{ t("接入能力", "Capabilities") }}</h3>
      <div class="capability-list">
        <span
          v-for="item in selected.provider === 'generic'
            ? [
                t('读取已知仓库', 'Read known repository'),
                t('分支读取', 'Read refs'),
                t('手动 / 轮询触发', 'Manual / Poll trigger'),
              ]
            : [
                t('仓库发现', 'Repository discovery'),
                t('分支读取', 'Read refs'),
                t('事件触发', 'Event trigger'),
              ]"
          :key="item"
          ><Icon name="SquareCheck" :size="17" />{{ item }}</span
        >
      </div>
      <small class="muted">{{ t("其他能力以连接检测为准", "Other capabilities depend on connection test results") }}</small>
      <div class="drawer-bottom">
        <button class="btn primary" @click="demoSave('示例连接已保存', 'Sample connection saved')">
          {{ t("保存配置", "Save") }}</button
        ><button class="btn" @click="drawer = ''">{{ t("取消", "Cancel") }}</button>
      </div></template
    >
    <template v-else-if="drawer === 'repository'">
      <RepositoryBrowser
        :key="selected.id"
        :repository="{
          id: selected.id,
          name: selected.name,
          status: selected.status,
          default_branch: selected.default_branch,
        }"
        @tokens="openTokens"
      />
    </template>
    <template v-else-if="drawer === 'pipeline'"
      ><div class="inline mb">
        <Badge :text="demoLabel(selected.status)" :tone="demoTone(selected.status)" /><span
          >{{ selected.branch }} · <code>{{ selected.commit }}</code></span
        ><span class="muted">{{ demoDuration(selected.duration) }}</span>
      </div>
      <h3>{{ t("交付流程", "Delivery Flow") }}</h3>
      <div class="dag">
        <div
          v-for="(step, i) in demoPipelineSteps"
          :key="step.code"
          :class="['dag-node', { done: i < 4, waiting: i === 4 }]"
        >
          <span class="dag-icon"
            ><Icon
              :name="i < 4 ? 'Check' : i === 4 ? 'Clock3' : 'Circle'"
              :size="17"
          /></span>
          <div>
            <b>{{ step.title }}</b
            ><small>{{
              i < 4
                ? t("已完成", "Completed")
                : i === 4
                  ? t("等待授权审批人处理", "Awaiting authorized approver")
                  : t("等待上游步骤", "Waiting for upstream")
            }}</small>
          </div>
          <el-tooltip
            :content="t('步骤类型代码: ', 'Step type code: ') + step.code"
            placement="top"
          >
            <code>{{ tStepType(step.code) }}</code>
          </el-tooltip>
        </div>
      </div>
      <div class="notice warning">
        {{ t("审批绑定精确镜像 digest、配置版本和目标。变更后需重新审批。", "Approval binds exact image digest, config version, and target. Any change invalidates approval.") }}
      </div>
      <button
        class="btn primary"
        @click="
          drawer = 'approval';
          selected = { name: 'order-api' };
        "
      >
        {{ t("查看生产审批", "View Prod Approval") }}
      </button>
      <h3 class="section-heading">{{ t("构建日志", "Build Logs") }}</h3>
      <pre class="terminal">
{{ t("[示例日志 · 非实时执行输出]", "[Sample log · non-realtime execution output]") }}
10:20:01  checkout a3f8c21
10:20:03  build → OCI layout artifact
10:23:12  push → sha256:7b6a…92d1
10:23:42  scan → policy passed
10:23:43  approval → waiting</pre
      >
    </template>
    <template v-else-if="drawer === 'approval' || drawer === 'release'"
      ><div class="inline mb">
        <h3>{{ selected.name || "order-api" }}</h3>
        <Badge
          :text="drawer === 'approval' ? demoLabel(approvalStatus) : 'healthy'"
          :tone="drawer === 'approval' ? demoTone(approvalStatus) : 'success'"
        />
      </div>
      <dl>
        <dt>{{ t("目标环境", "Target Environment") }}</dt>
        <dd>{{ t("生产 / k8s-prod / order", "Production / k8s-prod / order") }}</dd>
        <dt>{{ t("镜像版本", "Image Digest") }}</dt>
        <dd><code>order/order-api@sha256:7b6a…92d1</code></dd>
        <dt>{{ t("配置版本", "Config Version") }}</dt>
        <dd><code>config-v7</code></dd>
        <dt>{{ t("发布策略", "Deploy Strategy") }}</dt>
        <dd>{{ t("滚动更新", "Rolling Update") }}</dd>
        <dt>{{ t("申请人", "Requester") }}</dt>
        <dd>{{ demoActor("张明") }}</dd>
        <dt>{{ t("审批人", "Approver") }}</dt>
        <dd>{{ t("李然（示例）", "Li Ran (Demo)") }}</dd>
        <dt>{{ t("计划标识", "Plan ID") }}</dt>
        <dd><code>plan_4f82…b917</code></dd>
      </dl>
      <h3 class="section-heading">{{ t("资源变更", "Resource Diff") }}</h3>
      <pre class="diff">
  kind: Deployment
  metadata.name: order-api
- image: order/order-api@sha256:3ac8…f642
+ image: order/order-api@sha256:7b6a…92d1
  replicas: 3
  configVersion: config-v7</pre
      >
      <div class="check-list">
        <span><Icon name="CircleCheck" />{{ t("目标准入检查通过", "Target admission passed") }}</span
        ><span><Icon name="CircleCheck" />{{ t("镜像扫描策略通过", "Image scan policy passed") }}</span
        ><span><Icon name="CircleCheck" />{{ t("保留保护已建立", "Retention pin established") }}</span>
      </div>
      <div v-if="drawer === 'approval'" class="notice warning">
        {{ t("生产审批人必须与申请人不同。审批通过后仍需执行发布与健康验证。", "Approver must differ from requester. Deployment and health verification still run after approval.") }}
      </div>
      <template v-if="drawer === 'approval' && approvalStatus === 'waiting_approval'"
        ><label class="form-label"
          >{{ t("审批意见", "Comments") }}<textarea
            v-model="reason"
            :placeholder="t('填写审批理由（仅示例）', 'Enter approval comments (demo only)')"
            rows="3"
          />
        </label>
        <div v-if="formError" class="notice danger">{{ formError }}</div>
        <div class="drawer-bottom">
          <button class="btn primary" @click="decide(true)">{{ t("通过审批", "Approve") }}</button
          ><button class="btn danger-outline" @click="decide(false)">
            {{ t("拒绝", "Reject") }}
          </button>
        </div></template
      ><template v-else-if="drawer === 'release'"
        ><div class="drawer-bottom">
          <button
            class="btn"
            @click="
              drawer = '';
              openModal('rollback');
            "
          >
            {{ t("发起回滚", "Rollback") }}</button
          ><button
            class="btn"
            @click="
              drawer = '';
              tab = 'history';
            "
          >
            {{ t("发布历史", "Release History") }}
          </button>
        </div></template
      ></template
    >
    <template v-else-if="drawer === 'git'"
      ><div class="notice info">{{ t("内置 Git 设计预览 · ", "Built-in Git Design Preview · ") }}{{ quickLinkLabel(selected.section) }}</div>
      <div v-if="selected.section === 'code'" class="file-list">
        <div
          v-for="f in ['src/', 'pom.xml', 'Dockerfile', 'README.md']"
          :key="f"
        >
          <Icon :name="f.endsWith('/') ? 'Folder' : 'FileCode2'" :size="17" />{{
            f
          }}<small>chore: update build configuration</small>
        </div>
      </div>
      <div
        v-else-if="selected.section === 'mr'"
        class="detail-body"
      >
        <h3>{{ t("合并请求 !12", "Merge Request !12") }}</h3>
        <p>feature/payment-retry → main</p>
        <Badge :text="t('等待非作者审批', 'Awaiting Non-author Approval')" tone="warning" />
        <p>{{ t("检查与审批绑定 source / target SHA。", "Checks and approvals are bound to source / target SHAs.") }}</p>
      </div>
      <div v-else class="detail-body">
        <h3>{{ quickLinkLabel(selected.section) }}</h3>
        <p><code>main</code> · <code>5d9b721</code></p>
        <p>{{ t("保护分支：禁止开发者直接推送、删除与强推。", "Protected branch: direct push, deletion, and force-push are disabled.") }}</p>
        <Badge :text="t('必需检查与异人审批', 'Required Checks & Peer Approval')" tone="primary" /></div></template
  ></el-drawer>
  <el-dialog
    v-model="dialogOpen"
    :title="
      (
        {
          repository: t('新建内置仓库', 'New Built-in Repository'),
          pipeline: t('新建流水线', 'New Pipeline'),
          retention: t('逻辑配额与版本保留策略', 'Logical Quota & Retention Policy'),
          cleanup: t('镜像清理预览', 'Image Cleanup Preview'),
          pull: t('拉取镜像', 'Pull Image'),
          rollback: t('发起回滚', 'Rollback Release'),
          release: t('创建发布计划', 'Create Release Plan'),
          unavailable: t('能力尚未接入', 'Capability Not Connected'),
        } as Record<string, string>
      )[modal]
    "
    width="600px"
    destroy-on-close
    ><form v-if="modal === 'repository'" @submit.prevent="createRepo">
      <p class="muted">
        {{
          t(
            `在${demo ? "订单中心" : s.projects.find((p) => p.id === s.projectId)?.name || "当前项目"}中创建私有 Git 仓库。`,
            `Create a private Git repository in ${demo ? "Order Center" : s.projects.find((p) => p.id === s.projectId)?.name || "current project"}.`,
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
          :disabled="loading || (!demo && !s.projectId)"
        >
          {{ loading ? t("提交中…", "Creating…") : t("创建仓库", "Create Repository") }}
        </button>
      </div>
    </form>
    <template v-else-if="modal === 'unavailable'"
      ><Empty
        :title="t('此能力尚未接入', 'Capability Not Connected')"
        :description="t('当前实际控制台已接通登录、项目、成员、审计和内置仓库初始化。此模块需要后续服务集成。', 'The live console currently connects auth, projects, members, audits, and built-in repo init. This module requires further backend integration.')"
        icon="Cable"
      />
      <div class="dialog-actions">
        <button class="btn primary" @click="modal = ''">{{ t("知道了", "Got it") }}</button>
      </div></template
    >
    <form v-else-if="modal === 'pipeline'" @submit.prevent="createPipeline">
      <label class="form-label"
        >{{ t("流水线名称", "Pipeline Name") }}<input
          v-model="pipelineName"
          placeholder="order-api"
          required /></label
      ><label class="form-label"
        >{{ t("代码源", "Code Source") }}<select>
          <option>order/order-api · main</option>
          <option>order/payment-service · main</option>
        </select></label
      ><label class="form-label"
        >{{ t("构建模板", "Build Template") }}<select>
          <option>Java JAR</option>
          <option>Java WAR</option>
          <option>{{ t("Node 静态站点", "Node Static Site") }}</option>
          <option>Go</option>
          <option>Python</option>
        </select></label
      >
      <div class="notice info">
        {{ t("检出 → 构建 → 推送 → 扫描 → 审批 → 部署 → 验证", "Checkout → Build → Push → Scan → Approval → Deploy → Verify") }}
      </div>
      <p v-if="formError" class="notice danger">{{ formError }}</p>
      <div class="dialog-actions">
        <button class="btn primary">{{ t("创建示例流水线", "Create Sample Pipeline") }}</button>
      </div>
    </form>
    <template v-else-if="modal === 'retention'"
      ><label class="form-label"
        >{{ t("项目逻辑容量配额", "Project Logical Storage Quota") }}
        <div class="input-unit">
          <input value="50" type="number" min="14" /><span>GiB</span>
        </div></label
      ><label class="form-label"
        >{{ t("保留最近成功版本", "Keep Last Successful Versions") }}
        <div class="input-unit">
          <input
            v-model.number="preserve"
            type="number"
            min="1"
            max="100"
          /><span>{{ t("个", "tags") }}</span>
        </div></label
      ><label class="form-label"
        >{{ t("未引用版本保留期", "Unreferenced Tag Retention") }}
        <div class="input-unit">
          <input v-model.number="days" type="number" min="2" max="365" /><span
            >{{ t("天", "days") }}</span
          >
        </div></label
      >
      <div class="notice info">
        {{ t("运行中、回滚保留、进行中的发布和手动锁定 (Pin) 均受到保护。逻辑释放量不等于磁盘回收量。", "Running, rollback-retained, in-flight releases and manual pins are protected. Logical reclaim does not equal physical disk GC.") }}
      </div>
      <div class="dialog-actions">
        <button class="btn primary" @click="demoSave('保留策略已更新', 'Retention policy updated')">
          {{ t("保存示例策略", "Save Sample Policy") }}
        </button>
      </div></template
    ><template v-else-if="modal === 'cleanup'"
      ><div class="notice warning">
        {{ t("预览不会删除内容；执行前将再次检查保护集合。", "Preview does not delete data; protected sets are re-evaluated before execution.") }}
      </div>
      <table>
        <thead>
          <tr>
            <th>{{ t("版本", "Tag") }}</th>
            <th>{{ t("处理", "Action") }}</th>
            <th>{{ t("原因", "Reason") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in images" :key="r.tag">
            <td>{{ r.tag }}</td>
            <td>
              <Badge
                :text="r.reference === '未引用' ? t('候选清理', 'Candidate') : t('保留', 'Retain')"
                :tone="r.reference === '未引用' ? 'warning' : 'primary'"
              />
            </td>
            <td>
              {{
                r.reference === "未引用"
                  ? t("尚需核对保留期", "Pending retention age check")
                  : demoLabel(r.reference)
              }}
            </td>
          </tr>
        </tbody>
      </table>
      <p class="muted">{{ t("示例未满足完整清理条件，仅展示策略预览。", "Demo does not meet full cleanup criteria; showing preview only.") }}</p>
      <div class="dialog-actions">
        <button class="btn" @click="modal = ''">{{ t("关闭预览", "Close Preview") }}</button>
      </div></template
    ><template v-else-if="modal === 'pull'"
      ><p>{{ t("示例拉取命令（请使用实际 Registry 地址与完整 digest）", "Sample pull command (use actual Registry host and full digest)") }}</p>
      <pre class="terminal">
docker pull registry.example.com/order/order-api:v1.8.1</pre
      >
      <button
        class="btn primary"
        @click="copy('docker pull registry.example.com/order/order-api:v1.8.1')"
      >
        {{ t("复制示例命令", "Copy Sample Command") }}
      </button></template
    ><template v-else-if="modal === 'rollback' || modal === 'release'"
      ><div class="notice warning">
        {{
          modal === "rollback"
            ? t("回滚会创建新的发布代次，重新校验权限、镜像和配置。", "Rollback creates a new release generation and re-validates permissions, image, and config.")
            : t("生产发布需通过异人审批与健康检查。", "Production releases require peer approval and health checks.")
        }}
      </div>
      <dl>
        <dt>{{ t("应用", "Application") }}</dt>
        <dd>order-api</dd>
        <dt>{{ t("目标", "Target") }}</dt>
        <dd>{{ t("生产 / k8s-prod / order", "Production / k8s-prod / order") }}</dd>
        <dt>{{ t("版本", "Version") }}</dt>
        <dd>{{ modal === "rollback" ? "v1.8.0" : "v1.8.2" }}</dd>
        <dt>{{ t("策略", "Strategy") }}</dt>
        <dd>{{ t("滚动更新", "Rolling Update") }}</dd>
      </dl>
      <p class="muted">{{ t("此操作仅展示设计流程，不连接真实集群。", "This demo previews the workflow without connecting to a live cluster.") }}</p>
      <div class="dialog-actions">
        <button
          class="btn primary"
          @click="
            modal = '';
            open('approval', { name: 'order-api' });
          "
        >
          {{ t("预览发布计划", "Preview Release Plan") }}
        </button>
      </div></template
    ></el-dialog
  >
</template>
