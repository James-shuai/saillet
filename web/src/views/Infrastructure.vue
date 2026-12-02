<script setup lang="ts">
import { ref, computed } from "vue";
import Icon from "../components/Icon.vue";
import ClustersWorkspace from "../components/ClustersWorkspace.vue";
import MonitoringWorkspace from "../components/MonitoringWorkspace.vue";
import { t } from "../utils/i18n";

const props = defineProps<{
  page: string;
  search: string;
  resource?: string;
}>();
defineEmits<{ navigate: [page: string] }>();

const clustersRef = ref<InstanceType<typeof ClustersWorkspace> | null>(null);
const monitoringRef = ref<InstanceType<typeof MonitoringWorkspace> | null>(null);

const title = computed(() =>
  props.page === "docker"
    ? t("Docker 主机", "Docker Hosts")
    : props.page === "kubernetes"
      ? t("Kubernetes 集群", "Kubernetes Clusters")
      : t("监控与告警", "Monitoring & Alerts"),
);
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
        <button class="btn primary" @click="clustersRef?.openCreateDialog()">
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
          <button class="btn" @click="clustersRef?.openImportDialog()">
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
          <button class="btn primary" @click="clustersRef?.openCreateDialog()">
            <Icon name="Plus" :size="16" />{{
              t("新建托管集群", "New Managed Cluster")
            }}
          </button>
        </el-tooltip>
      </template>
      <template v-if="page === 'monitoring'">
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
    </div>
  </div>
  <ClustersWorkspace
    v-if="page === 'docker'"
    ref="clustersRef"
    mode="docker"
    :search="search"
  />
  <ClustersWorkspace
    v-else-if="page === 'kubernetes'"
    ref="clustersRef"
    mode="kubernetes"
    :search="search"
  />
  <MonitoringWorkspace v-else ref="monitoringRef" :search="search" />
</template>
