<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { request } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "../components/Icon.vue";
import Badge from "../components/Badge.vue";
import Empty from "../components/Empty.vue";
import { runs, environments, activities, providers, tone } from "../data";
import { isZh, t } from "../utils/i18n";
import { tAuditAction, tRuntime, tStatus } from "../utils/labels";
const props = defineProps<{
  demo: boolean;
  stats: any;
  search: string;
  environment: string;
  resource: string;
}>();
const emit = defineEmits<{ navigate: [page: string] }>();
const s = useSession();
const liveAudits = ref<any[]>([]);
const auditsLoading = ref(false);
const userMap = ref<Record<string, string>>({});

async function loadLiveAudits() {
  if (props.demo) return;
  auditsLoading.value = true;
  if (s.user?.id && s.user?.username) {
    userMap.value = { ...userMap.value, [s.user.id]: s.user.username };
  }
  try {
    const [auditsRes, usersRes] = await Promise.allSettled([
      request<{ items: any[] }>("/audits?limit=12"),
      request<{ items: Array<{ id: string; username: string }> }>("/users"),
    ]);
    if (usersRes.status === "fulfilled" && Array.isArray(usersRes.value?.items)) {
      const next: Record<string, string> = { ...userMap.value };
      for (const u of usersRes.value.items) {
        if (u?.id && u?.username) next[u.id] = u.username;
      }
      userMap.value = next;
    }
    if (auditsRes.status === "fulfilled") {
      liveAudits.value = auditsRes.value?.items || [];
    }
  } catch {
    // 忽略首页审计摘要加载异常，不影响工作台主视图
  } finally {
    auditsLoading.value = false;
  }
}

function actorLabel(actorId?: string, action?: string) {
  if (!actorId) return t("系统 / 未认证", "System / Unauthenticated");
  const mapped = userMap.value[actorId];
  if (mapped) return mapped;
  if (s.user?.id === actorId && s.user?.username) return s.user.username;
  const short = actorId.slice(0, 8);
  if (action?.startsWith("runner.")) {
    return t(`执行器 (${short})`, `Runner (${short})`);
  }
  if (action?.startsWith("agent.") || action?.startsWith("node.")) {
    return t(`节点 Agent (${short})`, `Node Agent (${short})`);
  }
  return t(`系统 / 节点 (${short})`, `System / Node (${short})`);
}

function isKnownUser(actorId?: string) {
  if (!actorId) return false;
  return Boolean(
    userMap.value[actorId] || (s.user?.id === actorId && s.user?.username),
  );
}

function formatAuditTime(value?: string) {
  if (!value) return "—";
  return new Date(value).toLocaleString(isZh.value ? "zh-CN" : "en-US", {
    timeZone: "Asia/Shanghai",
    hour12: false,
  });
}

function traceIdOf(row: any) {
  return (row?.request_id || row?.correlation_id || "").trim();
}

async function copyTraceId(id: string) {
  if (!id) return;
  try {
    await navigator.clipboard.writeText(id);
    ElMessage.success(t("关联 ID 已复制", "Correlation ID copied"));
  } catch {
    ElMessage.info(id);
  }
}

const filteredLiveAudits = computed(() => {
  const q = (props.search || "").trim().toLowerCase();
  if (!q) return liveAudits.value;
  return liveAudits.value.filter((a) =>
    [
      tAuditAction(a.action),
      a.action,
      actorLabel(a.actor_id, a.action),
      a.target_id,
      traceIdOf(a),
      tStatus(a.result),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q),
  );
});

onMounted(loadLiveAudits);
watch(() => [props.demo, s.projectId, s.user?.id], loadLiveAudits);

const cards = computed(() => [
  {
    title: t("应用环境", "Environments"),
    value: props.demo ? 12 : props.stats.environments,
    icon: "Box",
    note: props.demo
      ? t("11 健康", "11 healthy")
      : props.stats.environments != null
        ? t("当前已登记的应用环境", "Registered environments")
        : t("尚未接入", "Not connected"),
    extra: props.demo ? t("1 待确认", "1 unverified") : "",
    target: "applications",
  },
  {
    title: t("今日流水线", "Pipelines Today"),
    value: props.demo ? 24 : props.stats.runs_today,
    icon: "Workflow",
    note: props.demo
      ? t("22 成功", "22 passed")
      : props.stats.runs_today != null
        ? t("今日累计运行次数", "Runs today")
        : t("尚未接入", "Not connected"),
    extra: props.demo ? t("2 运行中", "2 running") : "",
    target: "pipelines",
  },
  {
    title: t("Docker 主机", "Docker Hosts"),
    value: props.demo ? 3 : props.stats.docker_hosts,
    icon: "Server",
    note: props.demo
      ? t("3 在线", "3 online")
      : props.stats.docker_hosts != null
        ? t("已接入的 Docker 宿主机", "Connected Docker hosts")
        : t("尚未接入", "Not connected"),
    extra: "",
    target: "docker",
  },
  {
    title: t("Kubernetes 集群", "Kubernetes Clusters"),
    value: props.demo ? 2 : props.stats.clusters,
    icon: "Network",
    note: props.demo
      ? t("2 就绪", "2 ready")
      : props.stats.clusters != null
        ? t("已接入的 Kubernetes 集群", "Connected Kubernetes clusters")
        : t("尚未接入", "Not connected"),
    extra: "",
    target: "kubernetes",
  },
]);
const filteredRuns = computed(() =>
  props.demo ? runs.filter((r) => r.name.includes(props.search)) : [],
);
const targets = computed(() =>
  props.demo
    ? environments.filter(
        (e) =>
          e.name.includes(props.search) &&
          (props.resource === "all" ||
            (props.resource === "docker"
              ? e.type === "Docker"
              : e.type !== "Docker")) &&
          (props.environment === "all" ||
            (props.environment === "production"
              ? e.project === "生产"
              : e.project === "测试")),
      )
    : [],
);
function provider(id: string) {
  return providers.find((p) => p.id === id)!;
}
function providerLabel(id: string) {
  if (id === "internal") return t("内置 Git", "Built-in Git");
  if (id === "codeup") return t("阿里云效", "Aliyun Codeup");
  if (id === "generic") return t("通用 Git", "Generic Git");
  return provider(id).short;
}
function demoStatusLabel(status: string) {
  if (status === "待审批") return t("排队中", "Queued");
  if (status === "成功") return t("成功", "Succeeded");
  if (status === "在线") return t("在线", "Online");
  if (status === "就绪") return t("就绪", "Ready");
  return tStatus(status);
}
function demoDurationLabel(duration: string) {
  if (isZh.value) return duration;
  return duration.replace("分", "m ").replace("秒", "s");
}
function demoProjectLabel(project: string) {
  if (project === "订单中心") return t("订单中心", "Order Center");
  if (project === "测试") return t("测试", "Testing");
  if (project === "生产") return t("生产", "Production");
  return project;
}
function demoEnvTypeLabel(typeStr: string) {
  if (typeStr === "Docker") return tRuntime("Docker");
  if (typeStr === "K3s · 平台安装") {
    return t("K3s · 平台安装", "K3s · Managed");
  }
  if (typeStr === "Kubernetes · 已有集群") {
    return t("Kubernetes · 已有集群", "Kubernetes · Imported");
  }
  return tRuntime(typeStr);
}
const DEMO_ACTIVITY_EN: Record<string, { title: string; detail: string; time: string }> = {
  "order-api 产物推送完成": {
    title: "order-api artifact pushed",
    detail: "Pipeline order-api #128 finished pushing artifact",
    time: "9m ago",
  },
  "k8s-prod 健康检查通过": {
    title: "k8s-prod health check passed",
    detail: "All critical cluster components are healthy",
    time: "21m ago",
  },
  "镜像保留策略执行完成": {
    title: "Image retention policy completed",
    detail: "Cleaned up 5 expired images, reclaimed 3.2 GiB",
    time: "37m ago",
  },
};
function demoActivity(a: { title: string; detail: string; time: string }) {
  if (isZh.value) return a;
  return DEMO_ACTIVITY_EN[a.title] || a;
}
</script>
<template>
  <div class="page-heading">
    <div>
      <h1>{{ t("工作台", "Dashboard") }}</h1>
      <p>{{ t("代码、构建与运行状态，一处掌握", "Code, builds, and runtime status in one place") }}</p>
    </div>
    <div class="actions">
      <el-tooltip
        :content="
          t(
            '前往流水线工作区，编排代码检出、镜像构建与交付流程',
            'Open Pipelines to orchestrate checkout, image builds, and delivery',
          )
        "
        placement="bottom"
      >
        <button class="btn primary" @click="emit('navigate', 'pipelines')">
          <Icon name="Workflow" :size="16" />{{ t("新建流水线", "New Pipeline") }}
        </button>
      </el-tooltip>
      <el-tooltip
        :content="
          t(
            '前往应用发布工作区，按固定镜像 Digest 发起部署或回滚',
            'Open Releases to deploy or roll back by pinned image digest',
          )
        "
        placement="bottom"
      >
        <button class="btn" @click="emit('navigate', 'applications')">
          <Icon name="Rocket" :size="16" />{{ t("发布应用", "Deploy App") }}
        </button>
      </el-tooltip>
    </div>
  </div>
  <div class="stat-grid">
    <button
      v-for="(card, i) in cards"
      :key="card.target"
      class="stat-card panel"
      @click="emit('navigate', card.target)"
    >
      <div class="stat-icon"><Icon :name="card.icon" :size="25" /></div>
      <div>
        <h3>{{ card.title }}</h3>
        <strong class="stat-number">{{ card.value ?? "—" }}</strong>
        <div class="stat-meta">
          <span :class="{ 'live-dot': demo }">{{ card.note }}</span
          ><span v-if="card.extra" class="amber-dot">{{ card.extra }}</span>
        </div>
      </div>
      <svg v-if="demo" class="sparkline" viewBox="0 0 76 34" aria-hidden="true">
        <defs>
          <linearGradient :id="'linefill' + i" x1="0" y1="0" x2="0" y2="1">
            <stop
              offset="0%"
              :stop-color="i % 2 ? '#57b55a' : '#5264ed'"
              stop-opacity=".16"
            />
            <stop offset="100%" stop-color="white" stop-opacity="0" />
          </linearGradient>
        </defs>
        <path
          d="M0 30 L10 26 L19 27 L29 19 L39 20 L49 23 L60 17 L75 8 V34 H0Z"
          :fill="'url(#linefill' + i + ')'"
        />
        <path
          d="M0 30 L10 26 L19 27 L29 19 L39 20 L49 23 L60 17 L75 8"
          fill="none"
          :stroke="i % 2 ? '#57b55a' : '#5264ed'"
          stroke-width="1.8"
        />
      </svg>
    </button>
  </div>
  <div class="dashboard-grid">
    <section class="panel">
      <div class="panel-title">
        <h2>{{ t("最近流水线", "Recent Pipelines") }}</h2>
        <button
          class="icon-button"
          :aria-label="t('查看流水线', 'View pipelines')"
          @click="emit('navigate', 'pipelines')"
        >
          <Icon name="ArrowUpRight" :size="16" />
        </button>
      </div>
      <div class="table-wrap">
        <table v-if="filteredRuns.length">
          <thead>
            <tr>
              <th>{{ t("流水线", "Pipeline") }}</th>
              <th>{{ t("代码源", "Source") }}</th>
              <th>{{ t("分支 · 提交", "Branch · Commit") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("耗时", "Duration") }}</th>
              <th>{{ t("操作", "Action") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in filteredRuns" :key="r.id">
              <td>
                <button class="link" @click="emit('navigate', 'pipelines')">
                  {{ r.name }}
                </button>
              </td>
              <td>
                <span class="provider"
                  ><Icon
                    :name="provider(r.provider).icon"
                    :style="{ color: provider(r.provider).color }"
                    :size="16"
                  />{{ providerLabel(r.provider) }}</span
                >
              </td>
              <td>
                <span class="inline"
                  ><Icon name="GitBranch" :size="13" /><code>{{
                    r.branch
                  }}</code
                  ><span class="separator">·</span
                  ><code class="code-chip">{{ r.commit }}</code></span
                >
              </td>
              <td>
                <Badge :text="demoStatusLabel(r.status)" :tone="tone(r.status)" />
              </td>
              <td class="nowrap">{{ demoDurationLabel(r.duration) }}</td>
              <td>
                <button class="link" @click="emit('navigate', 'pipelines')">
                  {{ t("查看", "View") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            demo
              ? t('未找到匹配的流水线', 'No matching pipelines')
              : t('还没有流水线运行记录', 'No pipeline runs yet')
          "
          :description="
            t(
              '接入代码仓库并配置独立 Runner 后，在这里追踪构建。',
              'Connect a repository and configure a Runner to track builds here.',
            )
          "
          icon="Workflow"
        />
      </div>
      <button class="panel-link" @click="emit('navigate', 'pipelines')">
        {{ t("查看全部流水线", "View all pipelines")
        }}<Icon name="ChevronRight" :size="15" />
      </button>
    </section>
    <section class="panel todo">
      <div class="panel-title">
        <h2>{{ t("运行提醒", "Runtime Alerts") }}</h2>
      </div>
      <template v-if="demo"
        ><button class="todo-heading" @click="emit('navigate', 'applications')">
          <Icon name="Rocket" :size="18" /><b>{{
            t("应用直接发布", "Direct App Releases")
          }}</b
          ><Icon class="push-right" name="ChevronRight" :size="14" /></button
        ><button
          class="warning-strip"
          @click="emit('navigate', 'applications')"
        >
          <Icon name="TriangleAlert" :size="16" /><span
            >{{
              t(
                "1 个环境等待目标状态确认",
                "1 environment awaiting target status verification",
              )
            }}</span
          ><Icon name="ChevronRight" :size="14" /></button></template
      ><Empty
        v-else
        :title="t('运行状态正常', 'All Clear')"
        :description="
          t(
            '需要人工确认的环境状态冻结提醒将在这里展示。',
            'Unverified frozen environment alerts will appear here.',
          )
        "
        icon="CircleCheck"
      />
    </section>
    <section class="panel">
      <div class="panel-title">
        <h2>{{ t("运行环境", "Environments") }}</h2>
        <small>{{
          demo
            ? t("指标更新于 10:24:30", "Metrics updated at 10:24:30")
            : t("尚未连接指标采集源", "No telemetry source connected")
        }}</small>
      </div>
      <div class="table-wrap">
        <table v-if="targets.length">
          <thead>
            <tr>
              <th>{{ t("名称", "Name") }}</th>
              <th>{{ t("类型", "Type") }}</th>
              <th>{{ t("所属项目", "Project") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("资源使用 / 规模", "Usage / Scale") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in targets" :key="e.id">
              <td>
                <button
                  class="link"
                  @click="
                    emit(
                      'navigate',
                      e.type === 'Docker' ? 'docker' : 'kubernetes',
                    )
                  "
                >
                  {{ e.name }}
                </button>
              </td>
              <td>
                <span class="inline"
                  ><Icon
                    :name="e.type === 'Docker' ? 'Container' : 'Network'"
                    :size="15"
                    :style="{
                      color: e.type === 'Docker' ? '#2695cd' : '#466ce8',
                    }"
                  />{{ demoEnvTypeLabel(e.type) }}</span
                >
              </td>
              <td>{{ demoProjectLabel(e.project) }}</td>
              <td>
                <span class="live-dot">{{ demoStatusLabel(e.status) }}</span>
              </td>
              <td>
                <div v-if="e.cpu !== undefined" class="usage-inline">
                  <span>CPU {{ e.cpu }}%</span>
                  <div class="mini-progress">
                    <i :style="{ width: e.cpu + '%' }" />
                  </div>
                  <span>{{ t("内存", "Mem") }} {{ e.memory }}%</span>
                  <div class="mini-progress">
                    <i :style="{ width: e.memory + '%' }" />
                  </div>
                </div>
                <span v-else
                  >{{ e.nodes }} {{ t("节点", "nodes") }} / {{ e.workloads }}
                  {{ t("工作负载", "workloads") }}</span
                >
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            demo
              ? t('当前范围暂无运行环境', 'No environments in current scope')
              : t('连接你的第一个运行环境', 'Connect your first environment')
          "
          :description="
            t(
              '统一管理 Docker 主机、K3s 和已有 Kubernetes 集群。',
              'Manage Docker hosts, K3s, and imported Kubernetes clusters in one place.',
            )
          "
          icon="Server"
        />
      </div>
    </section>
    <section class="panel">
      <div class="panel-title">
        <div class="inline">
          <h2>{{ demo ? t("交付动态", "Delivery Activity") : t("操作记录", "Audit Logs") }}</h2>
          <el-tooltip
            v-if="!demo"
            :content="
              t(
                '汇总系统内发布、配置、镜像、集群及执行器等关键变更记录，鼠标悬停可查看原始事件码',
                'Summary of key release, config, registry, cluster, and runner events; hover for raw action codes',
              )
            "
            placement="top"
          >
            <Icon name="Info" :size="14" class="muted" />
          </el-tooltip>
        </div>
        <div v-if="!demo" class="inline">
          <el-tooltip
            :content="t('刷新最近操作记录', 'Refresh recent audit logs')"
            placement="top"
          >
            <button
              class="icon-button"
              :aria-label="t('刷新操作记录', 'Refresh audit logs')"
              :disabled="auditsLoading"
              @click="loadLiveAudits"
            >
              <Icon name="RefreshCw" :size="15" />
            </button>
          </el-tooltip>
          <button class="link" @click="emit('navigate', 'audits')">
            {{ t("查看全部", "View all") }}
          </button>
        </div>
      </div>
      <div v-if="demo" class="timeline">
        <div v-for="a in activities" :key="a.title" class="timeline-item">
          <Icon name="CircleCheck" :size="17" />
          <div>
            <strong>{{ demoActivity(a).title }}</strong>
            <p>{{ demoActivity(a).detail }}</p>
          </div>
          <small>{{ demoActivity(a).time }}</small>
        </div>
      </div>
      <div v-else class="table-wrap">
        <table v-if="filteredLiveAudits.length">
          <thead>
            <tr>
              <th>{{ t("时间", "Time") }}</th>
              <th>{{ t("操作者", "Actor") }}</th>
              <th>{{ t("操作", "Action") }}</th>
              <th>{{ t("结果", "Result") }}</th>
              <th>{{ t("关联 ID", "Trace ID") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in filteredLiveAudits" :key="a.id">
              <td class="nowrap">{{ formatAuditTime(a.created_at) }}</td>
              <td>
                <el-tooltip
                  :content="
                    a.actor_id
                      ? t('操作者 ID: ', 'Actor ID: ') + a.actor_id
                      : t('系统内部或未认证事件', 'Internal or unauthenticated system event')
                  "
                  placement="top"
                >
                  <Badge
                    v-if="!isKnownUser(a.actor_id)"
                    :text="actorLabel(a.actor_id, a.action)"
                    tone="muted"
                  />
                  <strong v-else>{{ actorLabel(a.actor_id, a.action) }}</strong>
                </el-tooltip>
              </td>
              <td>
                <el-tooltip
                  :content="t('原始事件码: ', 'Raw event code: ') + a.action"
                  placement="top"
                >
                  <span>{{ tAuditAction(a.action) }}</span>
                </el-tooltip>
              </td>
              <td>
                <Badge :text="a.result" :tone="tone(a.result)" />
              </td>
              <td>
                <el-tooltip
                  v-if="traceIdOf(a)"
                  :content="
                    t(
                      '用于排查问题时的全链路请求追踪编号（点击复制）',
                      'Request correlation ID for troubleshooting (click to copy)',
                    )
                  "
                  placement="top"
                >
                  <button class="link" @click="copyTraceId(traceIdOf(a))">
                    <code>{{ traceIdOf(a).slice(0, 12) }}…</code>
                  </button>
                </el-tooltip>
                <span v-else class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            search
              ? t('未找到匹配的操作记录', 'No matching audit logs')
              : t('等待第一次交付', 'Waiting for first delivery')
          "
          :description="
            t(
              '构建、发布、配置变更和运维事件将汇聚于此。',
              'Builds, releases, config changes, and ops events will appear here.',
            )
          "
          icon="Activity"
        />
      </div>
    </section>
  </div>
</template>
