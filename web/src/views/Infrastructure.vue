<script setup lang="ts">
import { ref, computed } from "vue";
import { ElMessage } from "element-plus";
import Icon from "../components/Icon.vue";
import Badge from "../components/Badge.vue";
import Empty from "../components/Empty.vue";
import ClustersWorkspace from "../components/ClustersWorkspace.vue";
import MonitoringWorkspace from "../components/MonitoringWorkspace.vue";
import { isZh, t } from "../utils/i18n";
import { tRole, tStatus } from "../utils/labels";
import { environments, nodes, containers, tone, type Row } from "../data";
const props = defineProps<{
  page: string;
  demo: boolean;
  search: string;
  resource: string;
}>();
const emit = defineEmits<{ navigate: [page: string] }>();
type OperationKind =
  | "add-docker"
  | "import-cluster"
  | "create-cluster"
  | "stop-container"
  | "start-container"
  | "drain-node"
  | "onboarding-k3s"
  | "onboarding-kubeadm"
  | "onboarding-existing";
const selected = ref<Row>({}),
  tab = ref("overview"),
  drawer = ref(false),
  modal = ref(false),
  host = ref("docker-a"),
  containerRows = ref<Row[]>(structuredClone(containers)),
  logSearch = ref(""),
  logPaused = ref(false),
  range = ref("1h"),
  operationKind = ref<OperationKind>("add-docker"),
  namespace = ref("all"),
  clustersRef = ref<InstanceType<typeof ClustersWorkspace> | null>(null),
  monitoringRef = ref<InstanceType<typeof MonitoringWorkspace> | null>(null);
const operationTitle = computed(() => {
  switch (operationKind.value) {
    case "add-docker":
      return t("接入 Docker 主机", "Connect Docker Host");
    case "import-cluster":
      return t("导入已有集群", "Import Existing Cluster");
    case "create-cluster":
      return t("创建集群", "Create Cluster");
    case "stop-container":
      return t("停止容器", "Stop Container");
    case "start-container":
      return t("启动容器", "Start Container");
    case "drain-node":
      return t("节点隔离与驱逐预检", "Node Cordon & Drain Preflight");
    case "onboarding-k3s":
      return t("K3s 接入", "K3s Onboarding");
    case "onboarding-kubeadm":
      return t("Kubeadm 接入", "Kubeadm Onboarding");
    case "onboarding-existing":
      return t("已有集群接入", "Existing Cluster Onboarding");
  }
});
const hosts = computed(() =>
  props.demo && props.resource !== "kubernetes"
    ? environments.filter(
        (e) => e.type === "Docker" && e.name.includes(props.search),
      )
    : [],
);
const clusters = computed(() =>
  props.demo && props.resource !== "docker"
    ? environments.filter(
        (e) => e.type !== "Docker" && e.name.includes(props.search),
      )
    : [],
);
const title = computed(() =>
  props.page === "docker"
    ? t("Docker 主机", "Docker Hosts")
    : props.page === "kubernetes"
      ? t("Kubernetes 集群", "Kubernetes Clusters")
      : t("监控与告警", "Monitoring & Alerts"),
);
const onboardingMethods = computed<
  Array<[string, string, string, string, OperationKind]>
>(() => [
  [
    "Leaf",
    "K3s",
    t("轻量运行底座", "Lightweight runtime"),
    t("单节点与高可用拓扑", "Single-node & HA topologies"),
    "onboarding-k3s",
  ],
  [
    "Network",
    "Kubeadm",
    t("标准 Kubernetes", "Standard Kubernetes"),
    t("实验与生产高可用配置", "Lab and production HA setups"),
    "onboarding-kubeadm",
  ],
  [
    "Cable",
    t("已有集群", "Existing Cluster"),
    t("保留现有运行底座", "Keep existing runtime"),
    t("检测权限、网络与存储能力", "Detect RBAC, network & storage capabilities"),
    "onboarding-existing",
  ],
]);
const demoMetrics = computed(() => [
  [t("节点在线率", "Node Uptime"), "100", "%", "Activity"],
  [t("CPU 平均使用", "Avg CPU Usage"), "28.4", "%", "Cpu"],
  [t("内存平均使用", "Avg Memory Usage"), "48.2", "%", "MemoryStick"],
  [t("待处理告警", "Active Alerts"), "1", t("项", ""), "Bell"],
]);
const demoChartMetrics = computed(() => [
  t("CPU 使用率", "CPU Usage"),
  t("内存使用率", "Memory Usage"),
]);
const drawerTabs = computed(() =>
  props.page === "docker"
    ? [
        ["overview", t("容器", "Containers")],
        ["volumes", t("数据卷", "Volumes")],
        ["networks", t("网络", "Networks")],
        ["logs", t("实时日志", "Live Logs")],
      ]
    : [
        ["overview", t("集群概览", "Overview")],
        ["nodes", t("节点", "Nodes")],
        ["workloads", t("工作负载", "Workloads")],
        ["capabilities", t("接入能力", "Capabilities")],
      ],
);
const clusterCapabilities = computed(() => [
  t("API 可达 / TLS 验证", "API reachable / TLS verified"),
  t("授权范围内的资源管理", "Scoped resource management"),
  t("CNI 与入口已检测", "CNI & ingress detected"),
  t("存储能力已检测", "Storage capabilities detected"),
]);
const preflightChecks = computed(() => [
  t(
    "准备可信平台证书与目标地址",
    "Prepare trusted platform CA & target endpoint",
  ),
  t(
    "创建绑定角色的 15 分钟引导身份",
    "Issue role-bound 15m bootstrap identity",
  ),
  t(
    "确认目标主机与现有资源归属",
    "Confirm target hosts & existing resource ownership",
  ),
  t(
    "核对 CNI、入口、存储和版本兼容性",
    "Verify CNI, ingress, storage & version compatibility",
  ),
]);
const logs = [
  "10:24:30.184  INFO  Starting order-api v1.8.1",
  "10:24:31.021  INFO  Connected to database pool",
  "10:24:31.347  INFO  HTTP server listening on :8080",
  "10:24:31.362  INFO  Readiness probe passed",
  "10:24:32.018  INFO  GET /api/orders 200 12ms",
  "10:24:33.105  INFO  GET /health 200 1ms",
];
const filteredLogs = computed(() =>
  logs.filter((l) => l.toLowerCase().includes(logSearch.value.toLowerCase())),
);
function demoProjectLabel(project?: string) {
  if (project === "订单中心") return t("订单中心", "Order Center");
  if (project === "测试") return t("测试", "Testing");
  if (project === "生产") return t("生产", "Production");
  return project || "—";
}
function demoClusterTypeLabel(typeStr?: string) {
  if (typeStr === "K3s · 平台安装") {
    return t("K3s · 平台安装", "K3s · Managed");
  }
  if (typeStr === "Kubernetes · 已有集群") {
    return t("Kubernetes · 已有集群", "Kubernetes · Imported");
  }
  return typeStr || "—";
}
function demoNodeRoleLabel(role?: string) {
  if (role === "Control plane") return tRole("control_plane");
  if (role === "Worker") return tRole("worker");
  return tRole(role);
}
function containerStatusLabel(status?: string) {
  if (status === "运行中") return t("运行中", "Running");
  if (status === "已停止") return t("已停止", "Stopped");
  return tStatus(status);
}
function details(row: Row) {
  selected.value = row;
  host.value = row.name;
  tab.value = "overview";
  drawer.value = true;
}
function command(kind: typeof operationKind.value) {
  operationKind.value = kind;
  modal.value = true;
}
function act() {
  if (selected.value.name) {
    const c = containerRows.value.find((c) => c.name === selected.value.name);
    if (c) {
      c.status =
        operationKind.value === "stop-container" ? "已停止" : "运行中";
    }
  }
  ElMessage.success(
    t(
      "示例操作已记录，仅影响设计预览",
      "Demo action recorded (affects preview only)",
    ),
  );
  modal.value = false;
}
</script>
<template>
  <div class="page-heading">
    <div>
      <h1>{{ title }}</h1>
      <p>
        {{
          page === "docker"
            ? t(
                "统一管理项目下的 Docker 宿主机池，签发节点 Agent 令牌，登记托管容器归属并预留宿主机 TCP 端口",
                "Manage Docker host pools, issue Node Agent tokens, register container ownership, and reserve host TCP ports",
              )
            : page === "kubernetes"
              ? t(
                  "新建平台托管 K3s / Kubernetes 集群或加密导入已有集群，集中执行环境预检、推进安装阶段并纳管节点",
                  "Create managed K3s / Kubernetes clusters or encrypted-import existing clusters, run preflight checks, advance install stages, and enroll nodes",
                )
              : t(
                  "实时采集各节点 CPU、内存与磁盘遥测指标，配置阈值规则并随时评估触发或恢复告警事件",
                  "Collect real-time node CPU, memory, and disk telemetry, configure threshold rules, and evaluate alert events on demand",
                )
        }}
      </p>
    </div>
    <div class="actions">
      <el-tooltip
        v-if="page === 'docker'"
        :content="
          t(
            '新建一个 Docker 宿主机池，随后可签发一次性 Agent 令牌接入 Linux 宿主机',
            'Create a Docker host pool, then issue one-time Agent tokens to enroll Linux hosts',
          )
        "
        placement="top"
      >
        <button
          class="btn primary"
          @click="
            demo ? command('add-docker') : clustersRef?.openCreateDialog()
          "
        >
          <Icon name="Plus" :size="16" />{{ t("新建主机池", "New Host Pool") }}
        </button>
      </el-tooltip>
      <template v-if="page === 'kubernetes'">
        <el-tooltip
          :content="
            t(
              '通过 Kubeconfig 加密导入已有外部 Kubernetes 集群（凭证加密保存且不回显）',
              'Encrypted-import an existing Kubernetes cluster via Kubeconfig (stored encrypted, never shown again)',
            )
          "
          placement="top"
        >
          <button
            class="btn"
            @click="
              demo ? command('import-cluster') : clustersRef?.openImportDialog()
            "
          >
            <Icon name="Download" :size="16" />{{
              t("加密导入集群", "Import Cluster")
            }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '创建一个平台托管的 K3s / Kubernetes 集群记录，支持环境预检与分阶段安装',
              'Create a managed K3s / Kubernetes cluster with preflight checks and staged installation',
            )
          "
          placement="top"
        >
          <button
            class="btn primary"
            @click="
              demo ? command('create-cluster') : clustersRef?.openCreateDialog()
            "
          >
            <Icon name="Plus" :size="16" />{{
              t("新建托管集群", "New Managed Cluster")
            }}
          </button>
        </el-tooltip>
      </template>
      <template v-if="page === 'monitoring' && !demo">
        <el-tooltip
          :content="
            t(
              '立即根据各节点最新采集的真实指标，按当前阈值规则检查并生成或解除告警事件',
              'Evaluate active threshold rules against the latest collected node telemetry immediately',
            )
          "
          placement="top"
        >
          <button class="btn" @click="monitoringRef?.evaluateNow()">
            <Icon name="RefreshCw" :size="15" />{{
              t("触发告警评估", "Evaluate Alerts")
            }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '为当前项目新增一条 CPU、内存、磁盘或节点离线阈值告警规则',
              'Add a CPU, memory, disk, or node-offline alert rule for this project',
            )
          "
          placement="top"
        >
          <button class="btn primary" @click="monitoringRef?.openCreateRule()">
            <Icon name="Plus" :size="16" />{{
              t("新建告警规则", "New Alert Rule")
            }}
          </button>
        </el-tooltip>
      </template>
      <select
        v-else-if="page === 'monitoring'"
        v-model="range"
        :aria-label="t('监控时间范围', 'Monitoring time range')"
      >
        <option value="1h">{{ t("最近 1 小时", "Last 1 hour") }}</option>
        <option value="6h">{{ t("最近 6 小时", "Last 6 hours") }}</option>
        <option value="24h">{{ t("最近 24 小时", "Last 24 hours") }}</option>
      </select>
    </div>
  </div>
  <template v-if="page === 'docker'"
    ><template v-if="demo"
      ><div class="summary-strip panel">
        <div>
          <span>{{ t("主机总数", "Total Hosts") }}</span
          ><b>3</b>
        </div>
        <div>
          <span>{{ t("在线主机", "Online Hosts") }}</span
          ><b class="green-text">3</b>
        </div>
        <div>
          <span>{{ t("运行中容器", "Running Containers") }}</span
          ><b>18</b>
        </div>
        <div>
          <span>{{ t("可用 CPU / 内存", "Available CPU / Memory") }}</span
          ><b
            >24<small>{{ t("核", " cores") }}</small> / 48<small>GiB</small></b
          >
        </div>
      </div>
      <section class="panel">
        <div class="panel-title">
          <h2>{{ t("主机列表", "Host List") }}</h2>
          <Badge
            :text="
              demo
                ? t('Agent 在线', 'Agent Online')
                : t('等待接入', 'Pending')
            "
            :tone="demo ? 'success' : 'muted'"
          />
        </div>
        <table v-if="hosts.length">
          <thead>
            <tr>
              <th>{{ t("主机名称 / 地址", "Host / Address") }}</th>
              <th>{{ t("项目", "Project") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>CPU</th>
              <th>{{ t("内存", "Memory") }}</th>
              <th>{{ t("容器", "Containers") }}</th>
              <th>{{ t("操作", "Action") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(h, i) in hosts" :key="h.id">
              <td>
                <button class="link" @click="details(h)">{{ h.name }}</button
                ><small class="block muted">10.10.1.{{ 11 + i }}</small>
              </td>
              <td>{{ demoProjectLabel(h.project) }}</td>
              <td><Badge :text="t('在线', 'Online')" tone="success" /></td>
              <td>
                <div class="usage-cell">
                  {{ h.cpu }}%
                  <div class="mini-progress">
                    <i :style="{ width: h.cpu + '%' }" />
                  </div>
                </div>
              </td>
              <td>
                <div class="usage-cell">
                  {{ h.memory }}%
                  <div class="mini-progress">
                    <i :style="{ width: h.memory + '%' }" />
                  </div>
                </div>
              </td>
              <td>{{ 6 - i }}</td>
              <td>
                <button class="link" @click="details(h)">
                  {{ t("管理主机", "Manage") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="
            demo
              ? t('当前范围暂无主机', 'No hosts in current scope')
              : t('接入你的第一台 Docker 主机', 'Connect your first Docker host')
          "
          :description="
            t(
              '通过主动出站的宿主机 Agent，管理授权范围内的容器、卷和网络。',
              'Manage authorized containers, volumes, and networks via outbound host Agent.',
            )
          "
          icon="Server"
        />
      </section>
      <div class="notice info mt">
        <Icon name="Info" :size="16" />{{
          t(
            "每台 Docker 主机独立运行。跨机调度和故障漂移需要 Kubernetes 目标。",
            "Each Docker host runs independently. Cross-host scheduling and failover require Kubernetes.",
          )
        }}
      </div></template
    ><ClustersWorkspace v-else ref="clustersRef" mode="docker" :search="search"
  /></template>
  <template v-else-if="page === 'kubernetes'"
    ><template v-if="demo"
      ><div v-if="clusters.length" class="cluster-grid">
        <button
          v-for="c in clusters"
          :key="c.id"
          class="panel cluster-card"
          @click="details(c)"
        >
          <div class="inline">
            <span class="cluster-icon"><Icon name="Network" :size="30" /></span>
            <div>
              <h2>{{ c.name }}</h2>
              <small class="muted">{{ demoClusterTypeLabel(c.type) }}</small>
            </div>
            <Badge
              class="push-right"
              :text="t('就绪', 'Ready')"
              tone="success"
            />
          </div>
          <div class="cluster-spec">
            <div>
              <b>{{ c.nodes }}</b
              ><span>{{ t("节点", "Nodes") }}</span>
            </div>
            <div>
              <b>{{ c.workloads }}</b
              ><span>{{ t("工作负载", "Workloads") }}</span>
            </div>
            <div>
              <b>{{ c.name === "k8s-prod" ? "v1.34" : "v1.33" }}</b
              ><span>{{ t("示例版本", "Sample Version") }}</span>
            </div>
          </div>
          <div class="cluster-footer">
            <Icon name="MapPin" :size="14" />{{ demoProjectLabel(c.project)
            }}{{ isZh ? "环境" : " Env" }}
            <span class="push-right"
              >{{ t("查看集群", "View Cluster") }} →</span
            >
          </div>
        </button>
      </div>
      <section v-else class="panel">
        <Empty
          :title="
            t('将集群连接到你的工作空间', 'Connect clusters to your workspace')
          "
          :description="
            t(
              '支持 K3s、Kubeadm 安装和已有 Kubernetes 导入，按检测结果开放能力。',
              'Supports K3s, Kubeadm, and existing Kubernetes imports based on detected capabilities.',
            )
          "
          icon="Network"
        />
      </section>
      <section class="panel mt">
        <div class="panel-title">
          <h2>{{ t("集群接入方式", "Cluster Onboarding Methods") }}</h2>
          <small>{{
            t("选择适合你的基础设施", "Choose what fits your infrastructure")
          }}</small>
        </div>
        <div class="onboarding-grid">
          <div v-for="m in onboardingMethods" :key="m[4]">
            <Icon :name="m[0]" :size="26" />
            <h3>{{ m[1] }}</h3>
            <p>{{ m[2] }}</p>
            <small class="muted">{{ m[3] }}</small
            ><button class="link block" @click="command(m[4])">
              {{ t("查看接入要求", "View requirements") }} →
            </button>
          </div>
        </div>
      </section></template
    ><ClustersWorkspace
      v-else
      ref="clustersRef"
      mode="kubernetes"
      :search="search"
  /></template>
  <template v-else
    ><template v-if="demo"
      ><div class="stat-grid">
        <div v-for="m in demoMetrics" :key="m[3]" class="panel metric-card">
          <div class="inline">
            <span>{{ m[0] }}</span
            ><Icon :name="m[3]" :size="18" />
          </div>
          <strong
            >{{ m[1] }}<small>{{ m[2] }}</small></strong
          ><small class="muted">{{
            t("设计示例 · 非实时指标", "Design sample · non-realtime metrics")
          }}</small>
        </div>
      </div>
      <div class="chart-grid">
        <section
          v-for="(metric, i) in demoChartMetrics"
          :key="i"
          class="panel chart-panel"
        >
          <div class="panel-title">
            <h2>{{ metric }}</h2>
            <small>{{
              demo
                ? t("示例指标", "Sample metrics")
                : t("暂无采集源", "No source")
            }}</small>
          </div>
          <template v-if="demo"
            ><div class="chart">
              <div class="chart-gridlines">
                <span v-for="n in [100, 75, 50, 25, 0]" :key="n">{{ n }}%</span>
              </div>
              <svg
                viewBox="0 0 800 200"
                preserveAspectRatio="none"
                role="img"
                :aria-label="metric + t(' 示例曲线', ' sample chart')"
              >
                <defs>
                  <linearGradient :id="'area' + i" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#6369ee" stop-opacity=".18" />
                    <stop offset="100%" stop-color="#6369ee" stop-opacity="0" />
                  </linearGradient>
                </defs>
                <path
                  :d="
                    range === '1h'
                      ? 'M0 150 L40 148 L80 155 L120 138 L160 145 L200 122 L240 134 L280 114 L320 126 L360 98 L400 110 L440 107 L480 130 L520 122 L560 138 L600 106 L640 116 L680 88 L720 102 L760 90 L800 98 L800 200 L0 200Z'
                      : 'M0 160 L40 158 L80 150 L120 160 L160 130 L200 142 L240 118 L280 135 L320 102 L360 115 L400 80 L440 102 L480 94 L520 120 L560 109 L600 138 L640 112 L680 118 L720 88 L760 102 L800 89 L800 200 L0 200Z'
                  "
                  :fill="'url(#area' + i + ')'"
                  stroke="#6166ed"
                  stroke-width="2"
                  vector-effect="non-scaling-stroke"
                />
              </svg>
            </div>
            <div class="chart-axis">
              <span>{{
                range === "1h"
                  ? "09:30"
                  : range === "6h"
                    ? "04:30"
                    : t("昨天 10:30", "Yesterday 10:30")
              }}</span
              ><span>{{
                range === "1h" ? "09:45" : t("中间采样点", "Midpoint")
              }}</span
              ><span>10:00</span><span>10:15</span><span>10:30</span>
            </div></template
          ><Empty
            v-else
            :title="t('暂无监控数据', 'No telemetry data')"
            :description="
              t(
                '缺失的采样值显示为未知，接入 Agent 后查看真实曲线。',
                'Missing samples are shown as unknown; connect an Agent to see live charts.',
              )
            "
            icon="ChartNoAxesCombined"
          />
        </section>
      </div>
      <section class="panel mt">
        <div class="panel-title">
          <h2>{{ t("告警事件", "Alert Events") }}</h2>
          <Badge
            :text="
              demo
                ? t('1 待确认', '1 unverified')
                : t('暂无事件', 'No events')
            "
            :tone="demo ? 'warning' : 'muted'"
          />
        </div>
        <table v-if="demo">
          <thead>
            <tr>
              <th>{{ t("告警", "Alert") }}</th>
              <th>{{ t("资源", "Resource") }}</th>
              <th>{{ t("等级", "Severity") }}</th>
              <th>{{ t("开始时间", "Started At") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("操作", "Action") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                {{
                  t(
                    "环境目标状态未确认",
                    "Target environment status unverified",
                  )
                }}
              </td>
              <td>{{ t("web-console / 生产", "web-console / Production") }}</td>
              <td><Badge :text="t('警告', 'Warning')" tone="warning" /></td>
              <td>2026-11-12 10:18</td>
              <td>{{ t("等待确认", "Pending verification") }}</td>
              <td>
                <button class="link" @click="emit('navigate', 'applications')">
                  {{ t("查看详情", "Details") }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="t('暂无告警事件', 'No alert events')"
          :description="
            t(
              '接入采集源后评估规则，不使用缺失指标触发假恢复。',
              'Rules evaluate against connected telemetry; missing samples never trigger false recovery.',
            )
          "
          icon="Bell"
        /></section></template
    ><MonitoringWorkspace v-else ref="monitoringRef" :search="search"
  /></template>
  <el-drawer
    v-model="drawer"
    :title="
      selected.name +
      ' · ' +
      (page === 'docker'
        ? t('主机详情', 'Host Details')
        : t('集群概览', 'Cluster Overview'))
    "
    size="820px"
    ><div class="resource-hero">
      <span class="cluster-icon"
        ><Icon :name="page === 'docker' ? 'Server' : 'Network'" :size="32"
      /></span>
      <div>
        <h2>{{ selected.name }}</h2>
        <p>
          {{
            page === "docker"
              ? "Ubuntu 24.04 LTS · linux/amd64"
              : t(
                  "Kubernetes · 已有集群 · 已检测能力",
                  "Kubernetes · Imported · Capabilities detected",
                )
          }}
        </p>
      </div>
      <Badge
        class="push-right"
        :text="page === 'docker' ? t('在线', 'Online') : t('就绪', 'Ready')"
        tone="success"
      />
    </div>
    <div class="tabs standalone">
      <button
        v-for="tabItem in drawerTabs"
        :key="tabItem[0]"
        :class="{ active: tab === tabItem[0] }"
        @click="tab = tabItem[0]"
      >
        {{ tabItem[1] }}
      </button>
    </div>
    <template v-if="page === 'docker'"
      ><table v-if="tab === 'overview'">
        <thead>
          <tr>
            <th>{{ t("容器", "Container") }}</th>
            <th>{{ t("状态", "Status") }}</th>
            <th>{{ t("端口", "Ports") }}</th>
            <th>{{ t("内存", "Memory") }}</th>
            <th>{{ t("操作", "Action") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in containerRows" :key="c.name">
            <td>
              <b>{{ c.name }}</b
              ><small class="muted block">{{ c.image }}</small>
            </td>
            <td>
              <Badge
                :text="containerStatusLabel(c.status)"
                :tone="tone(c.status)"
              />
            </td>
            <td>{{ c.ports }}</td>
            <td>{{ c.memory }}</td>
            <td>
              <div class="inline">
                <button
                  class="link"
                  @click="
                    selected = { ...selected, container: c.name };
                    tab = 'logs';
                  "
                >
                  {{ t("日志", "Logs") }}</button
                ><button
                  class="link"
                  @click="
                    selected = { ...selected, name: c.name };
                    command(
                      c.status === '运行中'
                        ? 'stop-container'
                        : 'start-container',
                    );
                  "
                >
                  {{
                    c.status === "运行中" ? t("停止", "Stop") : t("启动", "Start")
                  }}
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      <template v-else-if="tab === 'logs'"
        ><div class="table-toolbar">
          <b>{{ selected.container || "order-api-v1.8.1" }}</b
          ><input
            v-model="logSearch"
            :placeholder="t('过滤日志', 'Filter logs')"
            :aria-label="t('过滤日志', 'Filter logs')"
          /><button class="btn" @click="logPaused = !logPaused">
            <Icon :name="logPaused ? 'Play' : 'Pause'" :size="14" />{{
              logPaused ? t("继续跟随", "Resume") : t("暂停跟随", "Pause")
            }}
          </button>
        </div>
        <div class="terminal-header">
          <span class="status-dot green" />{{ t("示例日志", "Sample logs") }} ·
          {{
            logPaused
              ? t("已暂停跟随", "Paused")
              : t("静态预览", "Static Preview")
          }}<span class="push-right">stdout</span>
        </div>
        <pre
          class="terminal log-terminal"
        ><span v-for="line in filteredLogs" :key="line">{{line}}
</span></pre>
        <div class="notice info">
          {{
            t(
              "设计预览不提供实时日志流或宿主机终端。实际操作需要独立的日志 / Exec 授权。",
              "Demo preview does not provide live log streams or host terminals. Live actions require explicit Log / Exec authorization.",
            )
          }}
        </div></template
      >
      <table v-else>
        <thead>
          <tr>
            <th>{{ t("名称", "Name") }}</th>
            <th>{{ t("项目归属", "Project") }}</th>
            <th>
              {{
                tab === "volumes"
                  ? t("挂载点", "Mount Path")
                  : t("网络类型", "Network Type")
              }}
            </th>
            <th>{{ t("状态", "Status") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>order-{{ tab === "volumes" ? "data" : "network" }}</td>
            <td>{{ t("订单中心 / 默认团队", "Order Center / Default Team") }}</td>
            <td>
              {{
                tab === "volumes"
                  ? "/data/order"
                  : t("bridge · 项目隔离", "bridge · Project-isolated")
              }}
            </td>
            <td><Badge :text="t('使用中', 'In Use')" tone="primary" /></td>
          </tr>
        </tbody></table></template
    ><template v-else
      ><template v-if="tab === 'overview'"
        ><div class="summary-strip">
          <div>
            <span>{{ t("节点", "Nodes") }}</span
            ><b>6<small> / 6 {{ t("就绪", "Ready") }}</small></b>
          </div>
          <div>
            <span>{{ t("工作负载", "Workloads") }}</span
            ><b>24</b>
          </div>
          <div>
            <span>{{ t("命名空间", "Namespaces") }}</span
            ><b>8</b>
          </div>
        </div>
        <h3>{{ t("集群能力", "Cluster Capabilities") }}</h3>
        <div class="capability-list">
          <span v-for="c in clusterCapabilities" :key="c"
            ><Icon name="SquareCheck" :size="16" />{{ c }}</span
          >
        </div>
        <div class="notice info">
          {{
            t(
              "已有集群的安装与升级由外部管理。导入不自动接管生命周期。",
              "Installation and upgrades for imported clusters are managed externally.",
            )
          }}
        </div></template
      >
      <table v-else-if="tab === 'nodes'">
        <thead>
          <tr>
            <th>{{ t("节点 / 地址", "Node / Address") }}</th>
            <th>{{ t("角色", "Role") }}</th>
            <th>{{ t("状态", "Status") }}</th>
            <th>CPU</th>
            <th>{{ t("内存", "Memory") }}</th>
            <th>{{ t("操作", "Action") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in nodes" :key="n.name">
            <td>
              {{ n.name }}<small class="block muted">{{ n.ip }}</small>
            </td>
            <td>{{ demoNodeRoleLabel(n.role) }}</td>
            <td><Badge :text="n.status" tone="success" /></td>
            <td>{{ n.cpu }}%</td>
            <td>{{ n.memory }}%</td>
            <td>
              <button class="link" @click="command('drain-node')">
                {{ t("运维", "Manage") }}
              </button>
            </td>
          </tr>
        </tbody>
      </table>
      <template v-else-if="tab === 'workloads'"
        ><div class="table-toolbar">
          <select v-model="namespace" aria-label="Namespace">
            <option value="all">
              {{ t("全部获准 Namespace", "All Authorized Namespaces") }}
            </option>
            <option>order</option>
            <option>platform</option>
          </select>
        </div>
        <table>
          <thead>
            <tr>
              <th>{{ t("名称", "Name") }}</th>
              <th>Namespace</th>
              <th>{{ t("类型", "Type") }}</th>
              <th>{{ t("可用副本", "Ready Replicas") }}</th>
              <th>{{ t("状态", "Status") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="w in [
                'order-api',
                'payment-service',
                'web-console',
              ].filter(() => namespace !== 'platform')"
              :key="w"
            >
              <td>{{ w }}</td>
              <td>order</td>
              <td>{{ t("无状态部署 (Deployment)", "Deployment") }}</td>
              <td>3 / 3</td>
              <td><Badge :text="t('可用', 'Available')" tone="success" /></td>
            </tr>
          </tbody></table
      ></template>
      <div v-else class="detail-body">
        <dl>
          <dt>{{ t("接入模式", "Onboarding Mode") }}</dt>
          <dd>{{ t("外部导入", "Imported") }}</dd>
          <dt>{{ t("资源管理", "Resource Management") }}</dt>
          <dd>{{ t("获授权命名空间", "Authorized Namespaces") }}</dd>
          <dt>{{ t("生命周期", "Lifecycle") }}</dt>
          <dd>{{ t("外部管理", "Externally Managed") }}</dd>
          <dt>{{ t("主机指标", "Host Metrics") }}</dt>
          <dd>{{ t("需要节点 Agent", "Requires Node Agent") }}</dd>
          <dt>{{ t("存储 / 入口", "Storage / Ingress") }}</dt>
          <dd>{{ t("复用已检测设施", "Reuse Detected Add-ons") }}</dd>
        </dl>
      </div></template
    ></el-drawer
  >
  <el-dialog v-model="modal" :title="operationTitle" width="560px"
    ><template v-if="!demo"
      ><Empty
        :title="t('执行服务尚未接入', 'Execution service not connected')"
        :description="
          t(
            '当前阶段未连接 Agent 或 Kubernetes API。实际接入需要实现身份、预检与持久操作协调。',
            'Agent or Kubernetes API is not connected here. Live access requires identity, preflight, and persistent operation orchestration.',
          )
        "
        icon="Cable" /></template
    ><template
      v-else-if="
        operationKind === 'stop-container' ||
        operationKind === 'start-container'
      "
      ><div class="notice warning">
        {{ t("设计预览：", "Demo Preview: ") }}{{ operationTitle
        }}{{
          t(
            "只改变当前页面的示例状态。",
            " only updates sample state on this page.",
          )
        }}
      </div>
      <p>{{ t("资源：", "Resource: ") }}{{ selected.name }}</p>
      <p>
        {{
          t(
            "执行前应检查主体、项目归属和当前操作权限。",
            "Verify actor identity, project ownership, and permissions before executing.",
          )
        }}
      </p>
      <div class="dialog-actions">
        <button class="btn" @click="modal = false">
          {{ t("取消", "Cancel") }}</button
        ><button class="btn primary" @click="act">
          {{ t("确认示例操作", "Confirm Demo Action") }}
        </button>
      </div></template
    ><template v-else
      ><div class="notice info">
        {{
          t(
            "接入前必须完成网络、TLS、OS / 架构、磁盘与权限预检。",
            "Network, TLS, OS/arch, disk, and permission preflight checks are required before onboarding.",
          )
        }}
      </div>
      <div class="check-list">
        <span v-for="item in preflightChecks" :key="item"
          ><Icon name="Circle" :size="14" />{{ item }}</span
        >
      </div>
      <p class="muted">
        {{
          t(
            "此预览不会生成真实引导凭证或对主机执行命令。",
            "This preview does not generate real bootstrap tokens or execute host commands.",
          )
        }}
      </p>
      <div class="dialog-actions">
        <button class="btn primary" @click="modal = false">
          {{ t("知道了", "Got it") }}
        </button>
      </div></template
    ></el-dialog
  >
</template>
