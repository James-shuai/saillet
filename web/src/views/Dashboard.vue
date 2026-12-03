<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { request } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "../components/Icon.vue";
import Badge from "../components/Badge.vue";
import Empty from "../components/Empty.vue";
import { tone } from "../data";
import { isZh, t } from "../utils/i18n";
import { tAuditAction, tDistro, tRuntime, tStatus } from "../utils/labels";
const props = defineProps<{
  stats: any;
  search: string;
}>();
const emit = defineEmits<{ navigate: [page: string] }>();
const s = useSession();
const liveAudits = ref<any[]>([]);
const auditsLoading = ref(false);
const userMap = ref<Record<string, string>>({});

async function loadLiveAudits() {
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
    // ignore dashboard audit summary fetch errors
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

function formatShortTime(value?: string) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(isZh.value ? "zh-CN" : "en-US", {
    timeZone: "Asia/Shanghai",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function shortRef(ref?: string, commitSha?: string) {
  const clean = (ref || "").replace(/^refs\/heads\//, "").replace(/^refs\/tags\//, "").trim();
  if (!clean) return commitSha ? commitSha.slice(0, 7) : "main";
  if (/^[0-9a-f]{40}$/i.test(clean)) return clean.slice(0, 7);
  return clean;
}

function showSeparateSha(ref?: string, commitSha?: string) {
  const sha = (commitSha || "").trim();
  if (!sha) return false;
  const clean = (ref || "").replace(/^refs\/heads\//, "").replace(/^refs\/tags\//, "").trim();
  if (!clean || clean === sha || clean.startsWith(sha.slice(0, 7))) return false;
  return true;
}

function formatMetricSummary(item: any) {
  const parts: string[] = [];
  if (item?.nodes_total > 0) {
    parts.push(
      t(
        `节点 ${item.nodes_online ?? 0}/${item.nodes_total}`,
        `Nodes ${item.nodes_online ?? 0}/${item.nodes_total}`,
      ),
    );
  }
  if (typeof item?.cpu_percent === "number") {
    parts.push(`CPU ${item.cpu_percent.toFixed(1)}%`);
  }
  if (typeof item?.memory_percent === "number") {
    parts.push(
      `${t("内存", "Mem")} ${item.memory_percent.toFixed(1)}%`,
    );
  }
  return parts.length ? parts.join(" · ") : "—";
}

function runtimeTypeLabel(item: any) {
  if (item?.kind === "environment") {
    if (item?.runtime_kind === "docker") return t("应用 · Docker", "App · Docker");
    if (item?.runtime_kind === "kubernetes" || item?.runtime_kind === "k8s") return t("应用 · K8s", "App · K8s");
    return t("应用环境", "App Env");
  }
  if (item?.distribution === "k3s") return t("K3s 集群", "K3s");
  if (item?.distribution === "kubeadm" || item?.distribution === "upstream") return t("K8s 集群", "K8s");
  if (item?.distribution === "docker" || item?.distribution === "other" || item?.runtime_kind === "docker") {
    return t("Docker 主机", "Docker");
  }
  return tDistro(item?.distribution) || tRuntime(item?.runtime_kind) || "—";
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

const recentPipelines = computed(() => {
  const items: any[] = Array.isArray(props.stats?.recent_pipelines)
    ? props.stats.recent_pipelines
    : [];
  const q = (props.search || "").trim().toLowerCase();
  if (!q) return items;
  return items.filter((r) =>
    [r.pipeline_name, r.source_ref, r.commit_sha, r.status, tStatus(r.status)]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q),
  );
});

const runtimeEnvironments = computed(() => {
  const items: any[] = Array.isArray(props.stats?.runtime_environments)
    ? props.stats.runtime_environments
    : [];
  const q = (props.search || "").trim().toLowerCase();
  if (!q) return items;
  return items.filter((item) =>
    [
      item.name,
      item.subtitle,
      item.runtime_kind,
      item.distribution,
      item.status,
      tStatus(item.status),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
      .includes(q),
  );
});

const telemetryNote = computed(() => {
  if (props.stats?.telemetry_connected) {
    return props.stats?.telemetry_last_sampled_at
      ? t(
          `指标实时采集中 · ${formatShortTime(props.stats.telemetry_last_sampled_at)}`,
          `Live telemetry · ${formatShortTime(props.stats.telemetry_last_sampled_at)}`,
        )
      : t("指标实时采集中", "Live Telemetry Active");
  }
  if (runtimeEnvironments.value.length > 0) {
    return t("已接入运行目标", "Targets Connected");
  }
  return t("尚未连接指标采集源", "No telemetry source connected");
});

const filteredLiveAudits = computed(() => {
  const sorted = [...liveAudits.value].sort(
    (a, b) =>
      new Date(b.created_at || 0).getTime() -
      new Date(a.created_at || 0).getTime(),
  );
  const q = (props.search || "").trim().toLowerCase();
  const list = !q
    ? sorted
    : sorted.filter((a) =>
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
  return list.slice(0, 10);
});

onMounted(loadLiveAudits);
watch(() => [s.projectId, s.user?.id], loadLiveAudits);

const cards = computed(() => [
  {
    title: t("应用环境", "Environments"),
    value: props.stats.environments,
    icon: "Box",
    note:
      props.stats.environments != null
        ? t("当前已登记的应用环境", "Registered environments")
        : t("尚未接入", "Not connected"),
    target: "applications",
  },
  {
    title: t("今日流水线", "Pipelines Today"),
    value: props.stats.runs_today,
    icon: "Workflow",
    note:
      props.stats.runs_today != null
        ? t("今日累计运行次数", "Runs today")
        : t("尚未接入", "Not connected"),
    target: "pipelines",
  },
  {
    title: t("Docker 主机", "Docker Hosts"),
    value: props.stats.docker_hosts,
    icon: "Server",
    note:
      props.stats.docker_hosts != null
        ? t("已接入的 Docker 宿主机", "Connected Docker hosts")
        : t("尚未接入", "Not connected"),
    target: "docker",
  },
  {
    title: t("Kubernetes 集群", "Kubernetes Clusters"),
    value: props.stats.clusters,
    icon: "Network",
    note:
      props.stats.clusters != null
        ? t("已接入的 Kubernetes 集群", "Connected Kubernetes clusters")
        : t("尚未接入", "Not connected"),
    target: "kubernetes",
  },
]);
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
      v-for="card in cards"
      :key="card.target"
      class="stat-card panel"
      @click="emit('navigate', card.target)"
    >
      <div class="stat-icon"><Icon :name="card.icon" :size="25" /></div>
      <div>
        <h3>{{ card.title }}</h3>
        <strong class="stat-number">{{ card.value ?? "—" }}</strong>
        <div class="stat-meta">
          <span>{{ card.note }}</span>
        </div>
      </div>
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
        <table v-if="recentPipelines.length" class="dashboard-top-table">
          <colgroup>
            <col />
            <col style="width: 108px" />
            <col style="width: 92px" />
            <col style="width: 96px" />
          </colgroup>
          <thead>
            <tr>
              <th>{{ t("流水线", "Pipeline") }}</th>
              <th>{{ t("分支 / 提交", "Ref / Commit") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("时间", "Time") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="r in recentPipelines"
              :key="r.id"
              style="cursor: pointer"
              @click="emit('navigate', 'pipelines')"
            >
              <td>
                <strong class="dashboard-ellipsis" :title="r.pipeline_name || r.pipeline_id">{{
                  r.pipeline_name || r.pipeline_id
                }}</strong>
              </td>
              <td>
                <span class="inline" style="gap: 6px; flex-wrap: wrap">
                  <code class="code-chip">{{ shortRef(r.source_ref, r.commit_sha) }}</code>
                  <span v-if="showSeparateSha(r.source_ref, r.commit_sha)" class="muted">{{
                    r.commit_sha.slice(0, 7)
                  }}</span>
                </span>
              </td>
              <td>
                <Badge :text="tStatus(r.status)" :tone="tone(r.status)" />
              </td>
              <td class="nowrap muted">{{ formatShortTime(r.created_at) }}</td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            search
              ? t('未找到匹配的流水线运行记录', 'No matching pipeline runs')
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
    <section class="panel">
      <div class="panel-title">
        <h2>{{ t("运行环境", "Environments") }}</h2>
        <small>{{ telemetryNote }}</small>
      </div>
      <div class="table-wrap">
        <table v-if="runtimeEnvironments.length" class="dashboard-top-table">
          <colgroup>
            <col />
            <col style="width: 88px" />
            <col style="width: 124px" />
          </colgroup>
          <thead>
            <tr>
              <th>{{ t("运行目标", "Target") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("节点 / 指标", "Nodes / Metrics") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in runtimeEnvironments"
              :key="item.kind + ':' + item.id"
              style="cursor: pointer"
              @click="emit('navigate', item.target_page || 'kubernetes')"
            >
              <td>
                <div class="dashboard-target-head">
                  <strong class="dashboard-ellipsis" :title="item.name">{{ item.name }}</strong>
                  <span class="dashboard-kind-pill">{{ runtimeTypeLabel(item) }}</span>
                </div>
                <div
                  v-if="item.subtitle"
                  class="muted dashboard-sub"
                  :title="item.subtitle"
                >
                  {{ item.subtitle }}
                </div>
              </td>
              <td>
                <Badge :text="tStatus(item.status)" :tone="tone(item.status)" />
              </td>
              <td>
                <span v-if="item.kind === 'cluster'">{{
                  formatMetricSummary(item)
                }}</span>
                <code v-else-if="item.namespace" class="code-chip">{{
                  item.namespace
                }}</code>
                <span v-else class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            search
              ? t('未找到匹配的运行环境', 'No matching runtime environments')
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
    <section class="panel dashboard-audits">
      <div class="panel-title">
        <div class="inline">
          <h2>{{ t("操作记录", "Audit Logs") }}</h2>
          <el-tooltip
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
        <div class="inline">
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
      <div class="table-wrap">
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
                <Badge :text="tStatus(a.result)" :tone="tone(a.result)" />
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
