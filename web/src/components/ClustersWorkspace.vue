<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, patch, del } from "../api/client";
import { useSession } from "../stores/session";
import { isZh, t } from "../utils/i18n";
import {
  tRole,
  tTopology,
  tDistro,
  tProvisionMode,
  tInstallStage,
  tBootstrapMethod,
  tBootstrapRole,
  tMirror,
} from "../utils/labels";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";

const props = defineProps<{
  mode: "docker" | "kubernetes";
  search: string;
}>();

type BootstrapMethod = "" | "k3s_native" | "k3s_docker" | "kubeadm";
type BootstrapMode = "k3s_native" | "k3s_docker" | "kubeadm";
type BootstrapRole = "control_plane" | "worker";
type BootstrapMirror = "cn" | "official";

const BOOTSTRAP_MODES: readonly BootstrapMode[] = [
  "k3s_native",
  "k3s_docker",
  "kubeadm",
];

const INSTALL_STAGES = [
  "planned",
  "preflight",
  "downloading",
  "verifying",
  "installing",
  "joining",
  "validating",
  "succeeded",
] as const;

const s = useSession();
const clusters = ref<any[]>([]);
const selectedCluster = ref<any>(null);
const clusterDetail = ref<any>(null);
const nodes = ref<any[]>([]);
const latestToken = ref<any>(null);
const teams = ref<any[]>([]);
const loading = ref(false);
const error = ref("");

const submitting = ref(false);
const preflighting = ref(false);
const advancingStage = ref(false);
const busyNodeId = ref("");

const createDialogOpen = ref(false);
const importDialogOpen = ref(false);
const enrollDialogOpen = ref(false);
const containerDialogOpen = ref(false);
const portDialogOpen = ref(false);
const editDialogOpen = ref(false);
const dockerActionDialogOpen = ref(false);
const joinConfigDialogOpen = ref(false);

const newName = ref("");
const newDistro = ref(props.mode === "docker" ? "other" : "k3s");
const newBootstrapMethod = ref<BootstrapMethod>(
  props.mode === "docker" ? "" : "k3s_native",
);
const newTopology = ref("single");
const newEndpoint = ref("");

const editName = ref("");
const editDistro = ref("k3s");
const editTopology = ref("single");
const editEndpoint = ref("");
const editKubeconfig = ref("");

const clusterInspect = ref<any>(null);
const inspectingCluster = ref(false);

const dockerResources = ref<any[]>([]);
const dockerPorts = ref<any[]>([]);
const loadingDockerResources = ref(false);
const dockerActionResource = ref<any>(null);
const dockerActionDigest = ref("");
const busyDockerResId = ref("");

const importName = ref("");
const importEndpoint = ref("");
const importKubeconfig = ref("");

const enrollNodeName = ref("");
const enrollRole = ref(props.mode === "docker" ? "docker_host" : "worker");
const enrollArch = ref("amd64");
const enrollPubkeyFp = ref("");

const bootstrapRole = ref<BootstrapRole>("control_plane");
const bootstrapMode = ref<BootstrapMode>("k3s_native");
const bootstrapMirror = ref<BootstrapMirror>(isZh.value ? "cn" : "official");
const bootstrapNodeName = ref("");
const bootstrapArch = ref<"amd64" | "arm64">("amd64");
const bootstrapExistingCluster = ref(false);
const bootstrapPodCidr = ref("");
const bootstrapK3sImage = ref("");
const generatingBootstrap = ref(false);
const bootstrapResult = ref<any>(null);
const copiedBootstrapCmd = ref(false);
const lastBootstrapClusterId = ref("");
let copyCmdTimer: ReturnType<typeof setTimeout> | null = null;

const joinConfigMethod = ref<BootstrapMode>("k3s_native");
const joinConfigMasterUrl = ref("");
const joinConfigToken = ref("");
const joinConfigCaCertHash = ref("");
const joinConfigCommand = ref("");
const savingJoinConfig = ref(false);

const installStage = ref("preflight");
const containerNodeId = ref("");
const containerTeamId = ref("");
const containerName = ref("");
const containerEnvId = ref("");
const portHostIp = ref("127.0.0.1");
const portNumber = ref(18080);

watch(
  () => props.mode,
  (m) => {
    newDistro.value = m === "docker" ? "other" : "k3s";
    newBootstrapMethod.value = m === "docker" ? "" : "k3s_native";
    enrollRole.value = m === "docker" ? "docker_host" : "worker";
    selectedCluster.value = null;
    clusterDetail.value = null;
    clusterInspect.value = null;
    nodes.value = [];
    dockerResources.value = [];
    dockerPorts.value = [];
    latestToken.value = null;
    bootstrapResult.value = null;
    lastBootstrapClusterId.value = "";
    containerNodeId.value = "";
  },
);

const modeClusters = computed(() =>
  clusters.value.filter((c) => c.runtime_kind === props.mode),
);

const visibleClusters = computed(() =>
  modeClusters.value.filter(
    (c) =>
      !props.search ||
      (c.name || "").toLowerCase().includes(props.search.toLowerCase()),
  ),
);

const readyClusterCount = computed(
  () =>
    visibleClusters.value.filter((c) =>
      ["ready", "active", "online", "succeeded", "passed"].includes(c.status),
    ).length,
);

const onlineNodeCount = computed(
  () =>
    nodes.value.filter((n) =>
      ["ready", "active", "online", "healthy", "ok"].includes(
        n.health_status || n.status,
      ),
    ).length,
);

const currentProject = computed(
  () => s.projects.find((p) => p.id === s.projectId) || null,
);

const activeCluster = computed(() => {
  const detailCluster = clusterDetail.value?.cluster;
  if (
    detailCluster &&
    selectedCluster.value &&
    detailCluster.id === selectedCluster.value.id
  ) {
    return detailCluster;
  }
  return selectedCluster.value || detailCluster || null;
});

const clusterBootstrapMethod = computed<BootstrapMethod>(() => {
  const m =
    activeCluster.value?.bootstrap_method ||
    clusterDetail.value?.bootstrap_method ||
    selectedCluster.value?.bootstrap_method ||
    "";
  if (m === "k3s_native" || m === "k3s_docker" || m === "kubeadm") {
    return m;
  }
  return "";
});

const clusterHasJoinConfig = computed<boolean>(() =>
  Boolean(
    clusterDetail.value?.has_join_config ??
      activeCluster.value?.has_join_config ??
      selectedCluster.value?.has_join_config ??
      false,
  ),
);

const showWorkerJoinHint = computed(() => {
  if (bootstrapRole.value !== "worker") return false;
  if (
    bootstrapResult.value &&
    bootstrapResult.value.role === "worker" &&
    bootstrapResult.value.has_join_config === false
  ) {
    return true;
  }
  return !clusterHasJoinConfig.value;
});

const latestTokenValue = computed(
  () =>
    latestToken.value?.bootstrap_token ||
    latestToken.value?.recovery_token ||
    latestToken.value?.token ||
    "",
);

const latestEnrollCommand = computed(() => {
  const tok = latestTokenValue.value;
  if (!latestToken.value || !tok) return "";
  const node = latestToken.value.node || {};
  const nodeId = node.id || latestToken.value.node_id || "<node_id>";
  const clusterId =
    node.cluster_id || selectedCluster.value?.id || "<cluster_id>";
  const role = node.role || (props.mode === "docker" ? "docker_host" : "worker");
  const os = node.os || "linux";
  const arch = node.architecture || "amd64";
  const endpoint =
    latestToken.value.agent_endpoint ||
    `https://${window.location.hostname}:8444`;
  const caPem = (latestToken.value.server_ca_pem || "").trim();
  const isRecover = Boolean(
    latestToken.value.recovery_token && !latestToken.value.bootstrap_token,
  );

  const cfg: Record<string, any> = {
    server_origin: endpoint,
    server_ca_file: "/etc/saillet-agent/server-ca.crt",
    client_cert_file: "/etc/saillet-agent/agent.crt",
    client_key_file: "/etc/saillet-agent/agent.key",
    state_dir: "/var/lib/saillet-agent",
    cluster_id: clusterId,
    node_id: nodeId,
    role,
    os,
    architecture: arch,
  };
  if (role === "docker_host") {
    cfg.docker_socket = "/var/run/docker.sock";
  }

  const originUrl = window.location.origin;
  const downloadCmd = caPem
    ? `if ! command -v saillet-agent >/dev/null 2>&1; then curl -fsSL --cacert /etc/saillet-agent/server-ca.crt '${originUrl}/downloads/saillet-agent' -o /usr/local/bin/saillet-agent && chmod +x /usr/local/bin/saillet-agent; fi`
    : `if ! command -v saillet-agent >/dev/null 2>&1; then curl -fsSLk '${originUrl}/downloads/saillet-agent' -o /usr/local/bin/saillet-agent && chmod +x /usr/local/bin/saillet-agent; fi`;
  const systemdUnit = [
    t(
      "# 可选：写入 systemd 长期托管服务（首次测试也可直接运行 saillet-agent serve --config /etc/saillet-agent/agent.json）",
      "# Optional: install a systemd service (or run saillet-agent serve --config /etc/saillet-agent/agent.json directly)",
    ),
    "cat <<'EOF' > /etc/systemd/system/saillet-agent.service",
    "[Unit]",
    "Description=Saillet Node Agent",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    "ExecStart=/usr/local/bin/saillet-agent serve --config /etc/saillet-agent/agent.json",
    "Restart=always",
    "RestartSec=5",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "EOF",
    "systemctl daemon-reload && systemctl enable --now saillet-agent",
  ].join("\n");

  return [
    "mkdir -p /etc/saillet-agent /var/lib/saillet-agent",
    caPem
      ? `cat <<'EOF' > /etc/saillet-agent/server-ca.crt\n${caPem}\nEOF`
      : t(
          "# 请将服务端 TLS CA 证书保存为 /etc/saillet-agent/server-ca.crt",
          "# Place the server TLS CA certificate at /etc/saillet-agent/server-ca.crt",
        ),
    downloadCmd,
    `cat <<'EOF' > /etc/saillet-agent/agent.json\n${JSON.stringify(cfg, null, 2)}\nEOF`,
    "chmod 600 /etc/saillet-agent/agent.json",
    `saillet-agent ${isRecover ? "recover" : "enroll"} --config /etc/saillet-agent/agent.json --token '${tok}'`,
    systemdUnit,
  ].join("\n");
});

function distroLabel(distro?: string | null, runtimeMode?: string) {
  if (!distro) return "—";
  const key = distro.toLowerCase();
  if (key === "upstream") {
    return t("标准 Kubernetes (upstream)", "Upstream Kubernetes");
  }
  if (key === "other" && (runtimeMode || props.mode) === "kubernetes") {
    return t("其他 / 外部集群", "Other / External Cluster");
  }
  return tDistro(distro);
}

function osArchLabel(os?: string | null, arch?: string | null) {
  const osKey = (os || "linux").toLowerCase();
  const osName =
    osKey === "linux"
      ? "Linux"
      : osKey === "darwin"
        ? "macOS"
        : osKey === "windows"
          ? "Windows"
          : os || "Linux";
  const archKey = (arch || "amd64").toLowerCase();
  const archName =
    archKey === "amd64"
      ? "x86_64 (amd64)"
      : archKey === "arm64"
        ? "ARM64 (arm64)"
        : arch || "amd64";
  return `${osName} / ${archName}`;
}

function toneForStatus(status: string) {
  if (["ready", "active", "online", "succeeded", "passed"].includes(status))
    return "success";
  if (["offline", "revoked", "failed", "blocked"].includes(status))
    return "danger";
  if (
    ["suspect", "pending", "enrolling", "installing", "unknown"].includes(
      status,
    )
  )
    return "warning";
  return "muted";
}

async function copyText(text: string, label = t("令牌", "Token")) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    ElMessage.success(
      t(`${label}已复制到剪贴板`, `${label} copied to clipboard`),
    );
  } catch {
    ElMessage.warning(
      t(
        "当前环境不支持自动复制，请手动选择复制",
        "Clipboard access unavailable; please copy manually",
      ),
    );
  }
}

function onNewBootstrapMethodChange(method: BootstrapMethod) {
  if (props.mode !== "kubernetes") return;
  if (method === "kubeadm") {
    newDistro.value = "upstream";
  } else if (method === "k3s_native" || method === "k3s_docker") {
    newDistro.value = "k3s";
  }
}

function onNewDistroChange(distro: string) {
  if (props.mode !== "kubernetes") return;
  if (distro === "upstream" && newBootstrapMethod.value !== "kubeadm") {
    newBootstrapMethod.value = "kubeadm";
  } else if (distro === "k3s" && newBootstrapMethod.value === "kubeadm") {
    newBootstrapMethod.value = "k3s_native";
  }
}

function inferBootstrapMode(cluster: any): BootstrapMode {
  const m = cluster?.bootstrap_method;
  if (m === "k3s_native" || m === "k3s_docker" || m === "kubeadm") {
    return m;
  }
  const distro = String(cluster?.distribution || "").toLowerCase();
  if (distro === "upstream" || distro === "kubeadm") {
    return "kubeadm";
  }
  return "k3s_native";
}

function syncBootstrapDefaults(cluster: any, hasJoin: boolean) {
  lastBootstrapClusterId.value = cluster?.id || "";
  bootstrapResult.value = null;
  copiedBootstrapCmd.value = false;
  bootstrapNodeName.value = "";
  bootstrapPodCidr.value = "";
  bootstrapK3sImage.value = "";
  bootstrapMode.value = inferBootstrapMode(cluster);
  const isImported = (cluster?.provisioning_mode || "") === "imported";
  bootstrapExistingCluster.value = isImported;
  bootstrapRole.value = isImported
    ? "control_plane"
    : hasJoin
      ? "worker"
      : "control_plane";
}

function formatTimestamp(ts?: string | null) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString(isZh.value ? "zh-CN" : "en-US", { hour12: false });
}

function openCreateDialog() {
  newDistro.value = props.mode === "docker" ? "other" : "k3s";
  newBootstrapMethod.value = props.mode === "docker" ? "" : "k3s_native";
  createDialogOpen.value = true;
}

function openImportDialog() {
  importDialogOpen.value = true;
}

function openEnrollDialog() {
  enrollRole.value = props.mode === "docker" ? "docker_host" : "worker";
  enrollDialogOpen.value = true;
}

function openJoinConfigDialog() {
  if (!selectedCluster.value) return;
  joinConfigMethod.value = bootstrapMode.value;
  joinConfigMasterUrl.value =
    activeCluster.value?.api_endpoint ||
    clusterDetail.value?.api_endpoint ||
    selectedCluster.value?.api_endpoint ||
    "";
  joinConfigToken.value = "";
  joinConfigCaCertHash.value = "";
  joinConfigCommand.value = "";
  joinConfigDialogOpen.value = true;
}

function openContainerDialog() {
  if (
    nodes.value.length > 0 &&
    !nodes.value.some((n) => n.id === containerNodeId.value)
  ) {
    containerNodeId.value = nodes.value[0].id;
  }
  if (teams.value.length > 0 && !containerTeamId.value) {
    containerTeamId.value = teams.value[0].id;
  }
  containerDialogOpen.value = true;
}

function openPortDialog() {
  if (
    nodes.value.length > 0 &&
    !nodes.value.some((n) => n.id === containerNodeId.value)
  ) {
    containerNodeId.value = nodes.value[0].id;
  }
  portDialogOpen.value = true;
}

async function loadClusters() {
  loading.value = true;
  error.value = "";
  try {
    const q = s.projectId
      ? `?project_id=${encodeURIComponent(s.projectId)}`
      : "";
    const [res, teamRes] = await Promise.all([
      request<{ items: any[] }>(`/clusters${q}`),
      s.projectId
        ? request<{ items: any[] }>(
            `/projects/${encodeURIComponent(s.projectId)}/teams`,
          )
        : Promise.resolve({ items: [] }),
    ]);
    teams.value = teamRes.items || [];
    if (
      teams.value.length > 0 &&
      !teams.value.some((t) => t.id === containerTeamId.value)
    ) {
      containerTeamId.value = teams.value[0].id;
    }
    clusters.value = res.items || [];
    if (selectedCluster.value) {
      const match = visibleClusters.value.find(
        (c) => c.id === selectedCluster.value.id,
      );
      selectedCluster.value = match || visibleClusters.value[0] || null;
    } else if (visibleClusters.value.length > 0) {
      selectedCluster.value = visibleClusters.value[0];
    }
    if (selectedCluster.value) {
      await loadClusterDetails(selectedCluster.value);
    } else {
      clusterDetail.value = null;
      nodes.value = [];
      bootstrapResult.value = null;
      lastBootstrapClusterId.value = "";
    }
  } catch (e: any) {
    error.value =
      e.message || t("加载基础设施列表失败", "Failed to load infrastructure");
  } finally {
    loading.value = false;
  }
}

async function loadClusterDetails(cluster: any) {
  const isSwitchingCluster = cluster.id !== lastBootstrapClusterId.value;
  selectedCluster.value = cluster;
  clusterInspect.value = null;
  dockerResources.value = [];
  dockerPorts.value = [];
  try {
    const [detail, nodeRes] = await Promise.all([
      request<any>(`/clusters/${cluster.id}`),
      request<{ items: any[] }>(`/clusters/${cluster.id}/nodes`),
    ]);
    clusterDetail.value = detail;
    nodes.value = nodeRes.items || [];
    const detailCluster = detail?.cluster || detail;
    const resolvedHasJoin = Boolean(
      detail?.has_join_config ??
        detailCluster?.has_join_config ??
        cluster?.has_join_config ??
        false,
    );
    if (detailCluster && detailCluster.id === cluster.id) {
      const merged = {
        ...cluster,
        ...detailCluster,
        has_join_config: resolvedHasJoin,
      };
      selectedCluster.value = merged;
      const idx = clusters.value.findIndex((c) => c.id === merged.id);
      if (idx !== -1) {
        clusters.value[idx] = { ...clusters.value[idx], ...merged };
      }
    }
    const stage = detailCluster?.install_stage || detail?.install_stage;
    if (stage && (INSTALL_STAGES as readonly string[]).includes(stage)) {
      installStage.value = stage;
    }
    if (isSwitchingCluster) {
      syncBootstrapDefaults(detailCluster || cluster, resolvedHasJoin);
    }
    if (
      nodes.value.length > 0 &&
      !nodes.value.some((n) => n.id === containerNodeId.value)
    ) {
      containerNodeId.value = nodes.value[0].id;
    }
    if (cluster.runtime_kind === "kubernetes" && detail?.has_kubeconfig) {
      void inspectCluster(false);
    } else if (cluster.runtime_kind === "docker") {
      void loadDockerResources(cluster.id);
    }
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function inspectCluster(notify = true) {
  if (!selectedCluster.value) return;
  inspectingCluster.value = true;
  try {
    const res = await request<any>(
      `/clusters/${encodeURIComponent(selectedCluster.value.id)}/inspect`,
    );
    clusterInspect.value = res;
    if (res?.reachable && selectedCluster.value.status !== "ready") {
      selectedCluster.value.status = "ready";
    }
    if (notify) {
      if (res?.reachable) {
        ElMessage.success(
          t(
            `集群探测成功：${res.server_version || "Kubernetes"}（${(res.nodes || []).length} 节点）`,
            `Cluster reachable: ${res.server_version || "Kubernetes"} (${(res.nodes || []).length} nodes)`,
          ),
        );
      } else {
        ElMessage.warning(res?.error || t("集群暂不可达", "Cluster unreachable"));
      }
    }
  } catch (e: any) {
    clusterInspect.value = { reachable: false, nodes: [], namespaces: [], error: e.message };
    if (notify) ElMessage.error(e.message);
  } finally {
    inspectingCluster.value = false;
  }
}

function openEditClusterDialog() {
  if (!selectedCluster.value) return;
  editName.value = selectedCluster.value.name || "";
  editDistro.value = selectedCluster.value.distribution || (props.mode === "docker" ? "other" : "k3s");
  editTopology.value = selectedCluster.value.topology || "single";
  editEndpoint.value = clusterDetail.value?.api_endpoint || selectedCluster.value.api_endpoint || "";
  editKubeconfig.value = "";
  editDialogOpen.value = true;
}

async function saveClusterEdit() {
  if (!selectedCluster.value || !editName.value.trim()) {
    ElMessage.error(t("请填写集群名称", "Please enter a name"));
    return;
  }
  submitting.value = true;
  try {
    const body: Record<string, any> = {
      name: editName.value.trim(),
      distribution: editDistro.value,
      topology: editTopology.value,
      api_endpoint: editEndpoint.value.trim(),
    };
    if (editKubeconfig.value.trim()) {
      body.kubeconfig = editKubeconfig.value;
    }
    await patch(`/clusters/${encodeURIComponent(selectedCluster.value.id)}`, body);
    ElMessage.success(t("配置已保存", "Updated successfully"));
    editDialogOpen.value = false;
    await loadClusters();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function deleteSelectedCluster() {
  if (!selectedCluster.value) return;
  const target = selectedCluster.value;
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除「${target.name}」吗？若仍有应用环境关联到此目标将无法删除。`,
        `Delete "${target.name}"? Targets still referenced by environments cannot be deleted.`,
      ),
      t("确认删除", "Confirm Delete"),
      { type: "warning", confirmButtonText: t("删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/clusters/${encodeURIComponent(target.id)}`);
    ElMessage.success(t("已删除", "Deleted"));
    selectedCluster.value = null;
    clusterDetail.value = null;
    clusterInspect.value = null;
    await loadClusters();
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function loadDockerResources(clusterId: string) {
  if (!clusterId) return;
  loadingDockerResources.value = true;
  try {
    const res = await request<any>(
      `/clusters/${encodeURIComponent(clusterId)}/docker-resources`,
    );
    dockerResources.value = res.resources || [];
    dockerPorts.value = res.ports || [];
  } catch {
    dockerResources.value = [];
    dockerPorts.value = [];
  } finally {
    loadingDockerResources.value = false;
  }
}

function openDockerApplyDialog(resItem: any) {
  dockerActionResource.value = resItem;
  dockerActionDigest.value = "";
  dockerActionDialogOpen.value = true;
}

async function submitDockerApply() {
  if (!dockerActionResource.value) return;
  const digest = dockerActionDigest.value.trim();
  if (!/^sha256:[a-fA-F0-9]{64}$/.test(digest)) {
    ElMessage.warning(t("请输入完整的 sha256:64位摘要", "Enter a full sha256:... image digest"));
    return;
  }
  busyDockerResId.value = dockerActionResource.value.id;
  try {
    const r = dockerActionResource.value;
    await post(`/nodes/${encodeURIComponent(r.node_id)}/operations`, {
      action: "docker_apply",
      project_id: s.projectId || r.project_id,
      environment_id: r.environment_id || undefined,
      payload: { resource_id: r.id, image_digest: digest },
    });
    ElMessage.success(t("已下发 Docker 启动/更新指令（等待 Node Agent 执行回执）", "Docker apply command queued for Node Agent"));
    dockerActionDialogOpen.value = false;
    if (selectedCluster.value) await loadDockerResources(selectedCluster.value.id);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyDockerResId.value = "";
  }
}

async function stopDockerResource(r: any) {
  try {
    await ElMessageBox.confirm(
      t(`确认向节点下发停止容器 ${r.logical_name} 的指令吗？`, `Send docker_stop command for ${r.logical_name}?`),
      t("停止容器", "Stop Container"),
      { type: "warning", confirmButtonText: t("确认停止", "Stop"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  busyDockerResId.value = r.id;
  try {
    await post(`/nodes/${encodeURIComponent(r.node_id)}/operations`, {
      action: "docker_stop",
      project_id: s.projectId || r.project_id,
      environment_id: r.environment_id || undefined,
      payload: { resource_id: r.id },
    });
    ElMessage.success(t("已下发 Docker 停止指令（等待 Node Agent 执行）", "Docker stop command queued for Node Agent"));
    if (selectedCluster.value) await loadDockerResources(selectedCluster.value.id);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyDockerResId.value = "";
  }
}

async function createCluster() {
  if (!s.projectId || !newName.value.trim()) {
    ElMessage.error(
      t("请先选择项目并填写名称", "Please select a project and enter a name"),
    );
    return;
  }
  submitting.value = true;
  try {
    const payload: Record<string, any> = {
      project_id: s.projectId,
      name: newName.value.trim(),
      runtime_kind: props.mode,
      distribution: newDistro.value,
      topology: newTopology.value,
      api_endpoint: newEndpoint.value.trim() || undefined,
    };
    if (props.mode === "kubernetes") {
      payload.bootstrap_method = newBootstrapMethod.value;
    }
    const created = await post<any>("/clusters", payload);
    ElMessage.success(
      props.mode === "docker"
        ? t("Docker 目标已创建", "Docker host pool created")
        : t("集群已创建", "Cluster created"),
    );
    newName.value = "";
    newEndpoint.value = "";
    createDialogOpen.value = false;
    await loadClusters();
    if (created?.id) await loadClusterDetails(created);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function importExistingCluster() {
  if (
    !s.projectId ||
    !importName.value.trim() ||
    !importKubeconfig.value.trim()
  ) {
    ElMessage.error(
      t(
        "请填写集群名称和 Kubeconfig",
        "Please enter cluster name and Kubeconfig",
      ),
    );
    return;
  }
  submitting.value = true;
  try {
    const res = await post<any>("/clusters/new/import", {
      project_id: s.projectId,
      name: importName.value.trim(),
      runtime_kind: "kubernetes",
      distribution: "other",
      topology: "multi",
      api_endpoint:
        importEndpoint.value.trim() || "https://kubernetes.default.svc",
      kubeconfig: importKubeconfig.value,
    });
    ElMessage.success(
      t(
        "已有 Kubernetes 集群已导入并加密保存凭证",
        "Kubernetes cluster imported with encrypted credentials",
      ),
    );
    importName.value = "";
    importEndpoint.value = "";
    importKubeconfig.value = "";
    importDialogOpen.value = false;
    await loadClusters();
    const imported = res?.id ? res : res?.cluster;
    if (imported?.id) await loadClusterDetails(imported);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function preflight() {
  if (!selectedCluster.value) return;
  preflighting.value = true;
  try {
    const rev =
      clusterDetail.value?.cluster?.revision ??
      selectedCluster.value?.revision ??
      1;
    await request(`/clusters/${selectedCluster.value.id}/preflight`, {
      method: "POST",
      body: JSON.stringify({}),
      headers: { "If-Match": String(rev) },
    });
    ElMessage.success(t("预检状态已刷新", "Preflight status refreshed"));
    await loadClusters();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    preflighting.value = false;
  }
}

async function advanceInstallStage() {
  if (!selectedCluster.value) return;
  advancingStage.value = true;
  try {
    const rev =
      clusterDetail.value?.cluster?.revision ??
      selectedCluster.value?.revision ??
      1;
    await request(`/clusters/${selectedCluster.value.id}/install-stage`, {
      method: "POST",
      body: JSON.stringify({ stage: installStage.value }),
      headers: { "If-Match": String(rev) },
    });
    ElMessage.success(
      t(
        `安装阶段已更新为：${tInstallStage(installStage.value)}`,
        `Install stage updated to: ${tInstallStage(installStage.value)}`,
      ),
    );
    await loadClusters();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    advancingStage.value = false;
  }
}

async function createEnrollment() {
  if (!selectedCluster.value || !enrollNodeName.value.trim()) {
    ElMessage.error(
      t("请填写节点名称", "Please enter a node name"),
    );
    return;
  }
  submitting.value = true;
  try {
    const res = await post<any>(
      `/clusters/${selectedCluster.value.id}/enrollments`,
      {
        name: enrollNodeName.value.trim(),
        role: enrollRole.value,
        os: "linux",
        architecture: enrollArch.value,
        pubkey_fingerprint: enrollPubkeyFp.value.trim(),
      },
    );
    latestToken.value = res;
    enrollNodeName.value = "";
    enrollPubkeyFp.value = "";
    enrollDialogOpen.value = false;
    ElMessage.success(
      t(
        "已签发一次性 Node Agent 注册令牌（仅此一次展示）",
        "One-time Node Agent enrollment token issued (shown once only)",
      ),
    );
    await loadClusterDetails(selectedCluster.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function recoverNode(nodeId: string) {
  busyNodeId.value = nodeId;
  try {
    const res = await post<any>(`/nodes/${nodeId}/recover`, {});
    latestToken.value = res;
    ElMessage.success(
      t("已签发一次性恢复令牌", "One-time recovery token issued"),
    );
    if (selectedCluster.value) await loadClusterDetails(selectedCluster.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyNodeId.value = "";
  }
}

async function revokeNode(node: any) {
  busyNodeId.value = node.id;
  try {
    await request(`/nodes/${node.id}/revoke`, {
      method: "POST",
      headers: { "If-Match": String(node.revision) },
    });
    ElMessage.success(t("节点凭证已吊销", "Node credentials revoked"));
    if (selectedCluster.value) await loadClusterDetails(selectedCluster.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyNodeId.value = "";
  }
}

async function registerContainer() {
  if (
    !s.projectId ||
    !containerNodeId.value ||
    !containerTeamId.value ||
    !containerName.value.trim()
  ) {
    ElMessage.error(
      t(
        "请选择节点、项目团队并填写容器名称",
        "Please select a node, team, and enter a container name",
      ),
    );
    return;
  }
  submitting.value = true;
  try {
    await post(`/nodes/${containerNodeId.value}/containers`, {
      project_id: s.projectId,
      team_id: containerTeamId.value,
      environment_id: containerEnvId.value.trim() || undefined,
      logical_name: containerName.value.trim(),
      status: "planned",
    });
    ElMessage.success(
      t("容器归属记录已登记", "Container ownership registered"),
    );
    containerName.value = "";
    containerEnvId.value = "";
    containerDialogOpen.value = false;
    if (selectedCluster.value) await loadDockerResources(selectedCluster.value.id);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function allocatePort() {
  if (!s.projectId || !containerNodeId.value) {
    ElMessage.error(t("请先选择目标节点", "Please select a target node first"));
    return;
  }
  submitting.value = true;
  try {
    await post(`/nodes/${containerNodeId.value}/ports`, {
      project_id: s.projectId,
      protocol: "tcp",
      host_ip: portHostIp.value.trim() || "127.0.0.1",
      host_port: Number(portNumber.value),
    });
    ElMessage.success(
      t(
        `宿主机端口 ${portNumber.value}/tcp 已预留`,
        `Host port ${portNumber.value}/tcp allocated`,
      ),
    );
    portDialogOpen.value = false;
    if (selectedCluster.value) await loadDockerResources(selectedCluster.value.id);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function generateBootstrapCommand() {
  if (!selectedCluster.value) return;
  generatingBootstrap.value = true;
  copiedBootstrapCmd.value = false;
  try {
    const payload: Record<string, any> = {
      role: bootstrapRole.value,
      mode: bootstrapMode.value,
      mirror: bootstrapMirror.value,
      architecture: bootstrapArch.value,
      existing_cluster:
        bootstrapRole.value === "control_plane"
          ? bootstrapExistingCluster.value
          : false,
    };
    if (bootstrapNodeName.value.trim()) {
      payload.node_name = bootstrapNodeName.value.trim();
    }
    if (bootstrapMode.value === "kubeadm" && bootstrapPodCidr.value.trim()) {
      payload.pod_cidr = bootstrapPodCidr.value.trim();
    }
    if (
      bootstrapMode.value === "k3s_docker" &&
      bootstrapK3sImage.value.trim()
    ) {
      payload.k3s_image = bootstrapK3sImage.value.trim();
    }
    const res = await post<any>(
      `/clusters/${encodeURIComponent(selectedCluster.value.id)}/bootstrap-command`,
      payload,
    );
    bootstrapResult.value = res;
    if (typeof res?.has_join_config === "boolean") {
      selectedCluster.value = {
        ...selectedCluster.value,
        has_join_config: res.has_join_config,
      };
      if (clusterDetail.value) {
        clusterDetail.value.has_join_config = res.has_join_config;
        if (clusterDetail.value.cluster) {
          clusterDetail.value.cluster.has_join_config = res.has_join_config;
        }
      }
      const idx = clusters.value.findIndex(
        (c) => c.id === selectedCluster.value?.id,
      );
      if (idx !== -1) {
        clusters.value[idx] = {
          ...clusters.value[idx],
          has_join_config: res.has_join_config,
        };
      }
    }
    ElMessage.success(
      t(
        "已生成一键部署 / 接入命令",
        "One-click bootstrap command generated",
      ),
    );
    await loadClusterDetails(selectedCluster.value);
  } catch (e: any) {
    ElMessage.error(
      e.message ||
        t("生成一键接入命令失败", "Failed to generate bootstrap command"),
    );
  } finally {
    generatingBootstrap.value = false;
  }
}

async function copyBootstrapCommand() {
  const cmd = bootstrapResult.value?.command;
  if (!cmd) return;
  try {
    await navigator.clipboard.writeText(cmd);
    copiedBootstrapCmd.value = true;
    if (copyCmdTimer) clearTimeout(copyCmdTimer);
    copyCmdTimer = setTimeout(() => {
      copiedBootstrapCmd.value = false;
    }, 2500);
    ElMessage.success(
      t("一键接入命令已复制到剪贴板", "Bootstrap command copied to clipboard"),
    );
  } catch {
    ElMessage.warning(
      t(
        "当前环境不支持自动复制，请手动选择复制",
        "Clipboard access unavailable; please copy manually",
      ),
    );
  }
}

async function saveJoinConfig() {
  if (!selectedCluster.value) return;
  const cmdText = joinConfigCommand.value.trim();
  const masterUrl = joinConfigMasterUrl.value.trim();
  const joinToken = joinConfigToken.value.trim();
  const caCertHash = joinConfigCaCertHash.value.trim();
  if (!cmdText && (!masterUrl || !joinToken)) {
    ElMessage.error(
      t(
        "请填写完整的 Join Command，或同时填写 Master URL 与 Join Token",
        "Please enter a full Join Command, or both Master URL and Join Token",
      ),
    );
    return;
  }
  savingJoinConfig.value = true;
  try {
    const payload: Record<string, any> = {
      method: joinConfigMethod.value,
    };
    if (masterUrl) payload.master_url = masterUrl;
    if (joinToken) payload.join_token = joinToken;
    if (caCertHash) payload.ca_cert_hash = caCertHash;
    if (cmdText) payload.join_command = cmdText;

    const res = await post<any>(
      `/clusters/${encodeURIComponent(selectedCluster.value.id)}/join-config`,
      payload,
    );
    const nextHasJoin = Boolean(res?.has_join_config ?? true);
    const nextMethod = (res?.bootstrap_method || joinConfigMethod.value) as BootstrapMode;
    const nextMasterUrl = res?.master_url || masterUrl;

    selectedCluster.value = {
      ...selectedCluster.value,
      has_join_config: nextHasJoin,
      bootstrap_method: nextMethod,
      ...(nextMasterUrl ? { api_endpoint: nextMasterUrl } : {}),
    };
    if (clusterDetail.value) {
      clusterDetail.value.has_join_config = nextHasJoin;
      if (clusterDetail.value.cluster) {
        clusterDetail.value.cluster.has_join_config = nextHasJoin;
        clusterDetail.value.cluster.bootstrap_method = nextMethod;
        if (nextMasterUrl) {
          clusterDetail.value.cluster.api_endpoint = nextMasterUrl;
        }
      }
    }
    const idx = clusters.value.findIndex(
      (c) => c.id === selectedCluster.value?.id,
    );
    if (idx !== -1) {
      clusters.value[idx] = {
        ...clusters.value[idx],
        has_join_config: nextHasJoin,
        bootstrap_method: nextMethod,
        ...(nextMasterUrl ? { api_endpoint: nextMasterUrl } : {}),
      };
    }
    if (BOOTSTRAP_MODES.includes(nextMethod)) {
      bootstrapMode.value = nextMethod;
    }
    if (bootstrapResult.value) {
      if (
        bootstrapResult.value.role === "worker" &&
        !bootstrapResult.value.has_join_config
      ) {
        bootstrapResult.value = null;
      } else {
        bootstrapResult.value = {
          ...bootstrapResult.value,
          has_join_config: nextHasJoin,
        };
      }
    }
    joinConfigDialogOpen.value = false;
    ElMessage.success(
      t(
        "集群 Join 凭证已加密保存，现在可生成 Worker 一键加入命令",
        "Join credentials saved; you can now generate one-click Worker join commands",
      ),
    );
    await loadClusterDetails(selectedCluster.value);
  } catch (e: any) {
    ElMessage.error(
      e.message || t("保存 Join 凭证失败", "Failed to save join credentials"),
    );
  } finally {
    savingJoinConfig.value = false;
  }
}

onMounted(loadClusters);
onUnmounted(() => {
  if (copyCmdTimer) clearTimeout(copyCmdTimer);
});
watch([() => s.projectId, () => props.mode], loadClusters);
defineExpose({
  openCreateDialog,
  openImportDialog,
  openEnrollDialog,
  openJoinConfigDialog,
});
</script>

<template>
  <div v-if="error" class="notice danger mb">
    <Icon name="TriangleAlert" :size="15" />
    <span>{{ error }}</span>
  </div>

  <div class="kpi-strip">
    <div class="kpi-card">
      <span>{{
        mode === "docker"
          ? t("主机池总数", "Total Host Pools")
          : t("集群总数", "Total Clusters")
      }}</span>
      <strong>{{ visibleClusters.length }}</strong>
      <small>
        {{
          props.search
            ? t(
                `已按关键词筛选（共 ${modeClusters.length} 个）`,
                `Filtered (${modeClusters.length} total)`,
              )
            : mode === "docker"
              ? t("Docker 运行时目标", "Docker runtime targets")
              : t("Kubernetes 集群目标", "Kubernetes cluster targets")
        }}
      </small>
    </div>
    <div class="kpi-card">
      <span>{{ t("就绪目标", "Ready Targets") }}</span>
      <strong>{{ readyClusterCount }}</strong>
      <small>{{ t("健康 / 运行就绪状态", "Healthy / ready") }}</small>
    </div>
    <div class="kpi-card">
      <span>{{ t("已注册节点", "Enrolled Nodes") }}</span>
      <strong>{{ nodes.length }}</strong>
      <small>
        {{
          selectedCluster
            ? `${selectedCluster.name} · ${t("在线", "Online")} ${onlineNodeCount}`
            : t("选择目标后查看节点", "Select a target to view nodes")
        }}
      </small>
    </div>
    <div class="kpi-card">
      <span>{{ t("所属项目", "Project") }}</span>
      <strong style="font-size: 18px; line-height: 1.5">
        {{ currentProject?.name || t("未选择", "None selected") }}
      </strong>
      <small>{{
        currentProject?.slug ||
        s.projectId ||
        t("请在顶部切换项目", "Switch project in topbar")
      }}</small>
    </div>
  </div>

  <div class="workspace-split">
    <section class="panel detail-body">
      <div class="ui-toolbar">
        <h2>
          {{
            mode === "docker"
              ? t("Docker 主机池", "Docker Host Pools")
              : t("Kubernetes 集群", "Kubernetes Clusters")
          }}
        </h2>
        <div class="actions">
          <el-tooltip
            :content="
              t(
                '重新拉取当前项目的集群/主机池及节点状态',
                'Reload cluster/pool and node status for the current project',
              )
            "
            placement="top"
          >
            <button
              type="button"
              class="btn small"
              @click="loadClusters"
              :disabled="loading"
              :aria-label="t('刷新列表', 'Refresh list')"
            >
              <Icon name="RefreshCw" :size="13" />
            </button>
          </el-tooltip>
        </div>
      </div>

      <div v-if="visibleClusters.length" class="ui-item-list">
        <button
          v-for="c in visibleClusters"
          :key="c.id"
          type="button"
          class="ui-item-card"
          :class="{ selected: selectedCluster?.id === c.id }"
          @click="loadClusterDetails(c)"
        >
          <div class="ui-item-row">
            <strong>{{ c.name }}</strong>
            <Badge :text="c.status" :tone="toneForStatus(c.status)" />
          </div>
          <div class="ui-item-meta">
            <span>
              {{ t("发行版:", "Distro:") }}
              {{ distroLabel(c.distribution, c.runtime_kind) }}
            </span>
            <span>{{ t("拓扑:", "Topology:") }} {{ tTopology(c.topology) }}</span>
            <span v-if="c.provisioning_mode">{{
              tProvisionMode(c.provisioning_mode)
            }}</span>
            <span v-if="c.bootstrap_method">{{
              tBootstrapMethod(c.bootstrap_method)
            }}</span>
          </div>
        </button>
      </div>
      <Empty
        v-else
        :icon="mode === 'docker' ? 'Container' : 'Server'"
        :title="
          mode === 'docker'
            ? t('暂无 Docker 主机池', 'No Docker host pools')
            : t('暂无 Kubernetes 集群', 'No Kubernetes clusters')
        "
        :description="
          mode === 'docker'
            ? t(
                '为当前项目创建一个 Docker 主机池以接入 Node Agent 与容器归属管理。',
                'Create a Docker host pool for this project to enroll Node Agents and manage container ownership.',
              )
            : t(
                '创建托管 Kubernetes 集群或加密导入已有集群凭证。',
                'Create a managed Kubernetes cluster or encrypted-import existing credentials.',
              )
        "
      >
        <button
          type="button"
          class="btn primary small"
          @click="openCreateDialog"
        >
          <Icon name="Plus" :size="13" />
          {{
            mode === "docker"
              ? t("新建 Docker 主机池", "New Docker Pool")
              : t("新建集群", "New Cluster")
          }}
        </button>
      </Empty>
    </section>

    <section class="panel detail-body">
      <template v-if="selectedCluster">
        <div class="ui-toolbar">
          <div class="inline" style="flex-wrap: wrap">
            <h2>{{ selectedCluster.name }}</h2>
            <Badge
              :text="selectedCluster.status"
              :tone="toneForStatus(selectedCluster.status)"
            />
            <Badge
              :text="
                distroLabel(
                  selectedCluster.distribution,
                  selectedCluster.runtime_kind,
                )
              "
              tone="primary"
            />
            <Badge
              v-if="mode === 'kubernetes' && clusterBootstrapMethod"
              :text="tBootstrapMethod(clusterBootstrapMethod)"
              tone="muted"
            />
            <Badge
              v-if="mode === 'kubernetes'"
              :text="
                clusterHasJoinConfig
                  ? t('Join 凭证已同步', 'Join Credentials Synced')
                  : t('Join 凭证未配置', 'Join Credentials Not Configured')
              "
              :tone="clusterHasJoinConfig ? 'success' : 'warning'"
            />
            <Badge
              v-if="clusterDetail?.has_kubeconfig"
              :text="t('Kubeconfig 已加密托管', 'Encrypted Kubeconfig Stored')"
              tone="success"
            />
          </div>
          <div class="actions">
            <button
              v-if="mode === 'kubernetes'"
              type="button"
              class="btn small"
              @click="openJoinConfigDialog"
            >
              <Icon name="KeyRound" :size="14" />
              {{ t("配置 Join 凭证", "Configure Join Credentials") }}
            </button>
            <button
              v-if="mode === 'kubernetes'"
              type="button"
              class="btn small"
              :disabled="inspectingCluster"
              @click="inspectCluster(true)"
            >
              <Icon name="Activity" :size="14" />
              {{
                inspectingCluster
                  ? t("探测中...", "Inspecting...")
                  : t("探测实时状态", "Inspect Live")
              }}
            </button>
            <el-tooltip
              :content="
                t(
                  '检查目标节点网络、端口、磁盘和容器引擎是否满足部署条件',
                  'Verify target node network, ports, disk, and runtime prerequisites',
                )
              "
              placement="top"
            >
              <button
                type="button"
                class="btn small"
                :disabled="preflighting"
                @click="preflight"
              >
                <Icon name="ShieldCheck" :size="14" />
                {{
                  preflighting
                    ? t("预检中...", "Running...")
                    : t("执行预检", "Run Preflight")
                }}
              </button>
            </el-tooltip>
            <button
              type="button"
              class="btn small"
              @click="openEditClusterDialog"
            >
              <Icon name="Pencil" :size="14" />
              {{ t("编辑", "Edit") }}
            </button>
            <button
              type="button"
              class="btn small danger"
              @click="deleteSelectedCluster"
            >
              <Icon name="Trash2" :size="14" />
              {{ t("删除", "Delete") }}
            </button>
          </div>
        </div>

        <div class="ui-subcard">
          <div class="ui-item-meta" style="font-size: 12px">
            <span>
              <b>{{ t("拓扑:", "Topology:") }}</b>
              {{ tTopology(selectedCluster.topology) }}
            </span>
            <span>
              <b>{{ t("供给模式:", "Provisioning:") }}</b>
              {{ tProvisionMode(selectedCluster.provisioning_mode) }}
            </span>
            <span v-if="mode === 'kubernetes' && clusterBootstrapMethod">
              <b>{{ t("部署方式:", "Bootstrap Method:") }}</b>
              {{ tBootstrapMethod(clusterBootstrapMethod) }}
            </span>
            <span v-if="mode === 'kubernetes'">
              <b>{{ t("Join 凭证:", "Join Credentials:") }}</b>
              {{
                clusterHasJoinConfig
                  ? t("已同步", "Synced")
                  : t("未配置", "Not configured")
              }}
            </span>
            <span
              v-if="
                mode === 'kubernetes' &&
                selectedCluster.provisioning_mode !== 'imported' &&
                (activeCluster?.install_stage || clusterDetail?.install_stage)
              "
            >
              <b>{{ t("当前安装阶段:", "Install Stage:") }}</b>
              {{
                tInstallStage(
                  activeCluster?.install_stage || clusterDetail?.install_stage,
                )
              }}
            </span>
            <span
              v-if="
                activeCluster?.api_endpoint ||
                clusterDetail?.api_endpoint ||
                selectedCluster.api_endpoint
              "
            >
              <b>{{ t("API 接入地址:", "API Endpoint:") }}</b>
              <code>{{
                activeCluster?.api_endpoint ||
                clusterDetail?.api_endpoint ||
                selectedCluster.api_endpoint
              }}</code>
            </span>
            <span>
              <b>Kubeconfig:</b>
              {{
                mode === "docker"
                  ? t("仅 Kubernetes 集群需要", "Kubernetes only")
                  : clusterDetail?.has_kubeconfig
                    ? t("已加密托管", "Encrypted")
                    : t("未配置", "Not configured")
              }}
            </span>
          </div>

          <div
            v-if="mode === 'kubernetes' && selectedCluster.provisioning_mode !== 'imported'"
            class="mt"
            style="margin-top: 12px"
          >
            <div class="inline-form">
              <div style="flex: 1 1 220px; max-width: 280px">
                <el-select
                  v-model="installStage"
                  :placeholder="t('选择安装阶段', 'Select install stage')"
                >
                  <el-option
                    v-for="stage in INSTALL_STAGES"
                    :key="stage"
                    :label="tInstallStage(stage)"
                    :value="stage"
                  />
                </el-select>
              </div>
              <el-tooltip
                :content="
                  t(
                    '按步骤推进托管集群的初始化安装状态机',
                    'Advance the managed cluster installation state machine step by step',
                  )
                "
                placement="top"
              >
                <button
                  type="button"
                  class="btn small"
                  :disabled="advancingStage"
                  @click="advanceInstallStage"
                >
                  <Icon name="Terminal" :size="14" />
                  {{
                    advancingStage
                      ? t("更新中...", "Updating...")
                      : t("推进安装阶段", "Advance Stage")
                  }}
                </button>
              </el-tooltip>
            </div>
            <p class="form-hint" style="margin: 6px 0 0">
              {{
                t(
                  "按初始化顺序（待初始化 → 环境预检 → 下载组件 → 校验完整性 → 安装部署 → 节点入群 → 集群验收 → 部署完成）记录并推进托管集群安装进度。",
                  "Track and advance managed cluster installation progress in order (Planned → Preflight → Downloading → Verifying → Installing → Joining → Validating → Succeeded).",
                )
              }}
            </p>
          </div>
        </div>

        <div
          v-if="mode === 'kubernetes' && (clusterInspect || inspectingCluster)"
          class="ui-subcard mt"
        >
          <div class="ui-toolbar" style="margin-bottom: 8px">
            <div class="inline" style="flex-wrap: wrap">
              <strong>{{ t("实时集群探测结果", "Live Kubernetes Cluster Status") }}</strong>
              <Badge
                v-if="clusterInspect"
                :text="clusterInspect.reachable ? t('在线可达', 'Reachable') : t('不可达', 'Unreachable')"
                :tone="clusterInspect.reachable ? 'success' : 'danger'"
              />
              <code v-if="clusterInspect?.server_version" class="code-chip">{{ clusterInspect.server_version }}</code>
            </div>
            <span v-if="clusterInspect?.checked_at" class="form-hint">
              {{ t("探测时间:", "Checked:") }} {{ clusterInspect.checked_at }}
            </span>
          </div>
          <div v-if="clusterInspect?.error" class="notice danger mb">
            <Icon name="TriangleAlert" :size="14" />
            <span>{{ clusterInspect.error }}</span>
          </div>
          <template v-if="clusterInspect?.nodes?.length">
            <div class="table-wrap mb">
              <table>
                <thead>
                  <tr>
                    <th>{{ t("K8s 节点", "K8s Node") }}</th>
                    <th>{{ t("状态", "Status") }}</th>
                    <th>{{ t("角色", "Roles") }}</th>
                    <th>{{ t("版本", "Version") }}</th>
                    <th>IP</th>
                    <th>{{ t("系统镜像", "OS") }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="kn in clusterInspect.nodes" :key="kn.name">
                    <td><b>{{ kn.name }}</b></td>
                    <td><Badge :text="kn.status || (kn.ready ? 'Ready' : 'Unknown')" :tone="kn.ready || kn.status === 'Ready' ? 'success' : 'warning'" /></td>
                    <td><code class="code-chip">{{ Array.isArray(kn.roles) ? (kn.roles.join(', ') || 'node') : (kn.roles || 'node') }}</code></td>
                    <td><code class="code-chip">{{ kn.kubelet_version || kn.version || '—' }}</code></td>
                    <td><code class="code-chip">{{ kn.internal_ip || '—' }}</code></td>
                    <td class="muted">{{ kn.os_image || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
          <div v-if="clusterInspect?.namespaces?.length" class="inline" style="flex-wrap: wrap; gap: 6px">
            <span class="form-hint">{{ t("命名空间:", "Namespaces:") }}</span>
            <span v-for="ns in clusterInspect.namespaces" :key="ns" class="code-chip">{{ ns }}</span>
          </div>
        </div>

        <!-- Rancher-Style One-Click Node Provisioning Panel (managed & imported clusters) -->
        <div v-if="mode === 'kubernetes'" class="bootstrap-panel mt">
          <div class="bootstrap-panel-head">
            <div>
              <div class="inline" style="flex-wrap: wrap">
                <Icon name="Rocket" :size="16" />
                <h3>
                  {{
                    t(
                      "一键节点部署与集群接入",
                      "One-Click Node Provisioning & Cluster Attach",
                    )
                  }}
                </h3>
                <Badge
                  :text="
                    clusterHasJoinConfig
                      ? t('Join 凭证已同步', 'Join Credentials Synced')
                      : t('Join 凭证未配置', 'Join Credentials Not Configured')
                  "
                  :tone="clusterHasJoinConfig ? 'success' : 'warning'"
                />
              </div>
              <p class="form-hint" style="margin: 4px 0 0">
                {{
                  t(
                    "选择节点角色、部署方案与镜像源，生成可在目标 Linux 主机一键执行的 Shell 命令（托管与已导入集群均适用）。",
                    "Choose node role, provisioning mode, and mirror to generate a ready-to-run shell command for your Linux host (supports both managed and existing/imported clusters).",
                  )
                }}
              </p>
            </div>
            <div class="actions">
              <button
                type="button"
                class="btn small"
                @click="openJoinConfigDialog"
              >
                <Icon name="KeyRound" :size="13" />
                {{ t("配置 Join 凭证", "Configure Join Credentials") }}
              </button>
            </div>
          </div>

          <!-- Role selector -->
          <div class="bootstrap-role-grid">
            <button
              type="button"
              class="bootstrap-role-card"
              :class="{ active: bootstrapRole === 'control_plane' }"
              @click="bootstrapRole = 'control_plane'"
            >
              <div class="bootstrap-role-title">
                <Icon name="Server" :size="15" />
                <strong>{{ tBootstrapRole("control_plane") }}</strong>
              </div>
              <span class="form-hint">
                {{
                  t(
                    "初始化首个或高可用 Master，或接入已有集群的控制面节点并同步 Join 凭证。",
                    "Bootstrap a primary/HA Master, or attach an existing Master and sync join credentials.",
                  )
                }}
              </span>
            </button>
            <button
              type="button"
              class="bootstrap-role-card"
              :class="{ active: bootstrapRole === 'worker' }"
              @click="bootstrapRole = 'worker'"
            >
              <div class="bootstrap-role-title">
                <Icon name="Cpu" :size="15" />
                <strong>{{ tBootstrapRole("worker") }}</strong>
              </div>
              <span class="form-hint">
                {{
                  t(
                    "将计算节点一键加入当前集群并自动接入 saillet-agent 监控与调度。",
                    "Join a compute Worker node into this cluster and enroll saillet-agent automatically.",
                  )
                }}
              </span>
            </button>
          </div>

          <!-- Attach Existing Master toggle (when control_plane) -->
          <label
            v-if="bootstrapRole === 'control_plane'"
            class="bootstrap-toggle-card"
          >
            <el-switch v-model="bootstrapExistingCluster" />
            <div class="bootstrap-toggle-copy">
              <div class="inline" style="flex-wrap: wrap">
                <strong>{{
                  t("接入已有 Master 节点", "Attach Existing Master")
                }}</strong>
                <span class="code-chip">existing_cluster</span>
              </div>
              <span class="form-hint">
                {{
                  t(
                    "勾选后不会重装或覆盖 Kubernetes，仅在已有 K3s / Kubernetes Master 上安装 saillet-agent 并自动提取同步集群 Join 凭证。",
                    "Attaches an existing K3s/Kubernetes Master with saillet-agent and syncs join credentials without reinstalling Kubernetes.",
                  )
                }}
              </span>
            </div>
          </label>

          <!-- Actionable hint when worker & !has_join_config -->
          <div
            v-if="showWorkerJoinHint"
            class="notice warning bootstrap-worker-hint"
          >
            <Icon name="TriangleAlert" :size="16" />
            <div class="bootstrap-hint-body">
              <span>
                {{
                  t(
                    "当前集群尚未配置 Join 凭证（Master URL / Join Token）。您可以先运行或接入控制面 Master 节点，或立即手动配置 Join 凭证。",
                    "Join credentials (Master URL / Join Token) are not configured for this cluster yet. Run or attach a Master node first, or click Configure Join Credentials right away.",
                  )
                }}
              </span>
              <button
                type="button"
                class="btn small"
                @click="openJoinConfigDialog"
              >
                <Icon name="KeyRound" :size="13" />
                {{ t("配置 Join 凭证", "Configure Join Credentials") }}
              </button>
            </div>
          </div>

          <!-- Mode, Mirror, Node Name, Arch & optional fields -->
          <div class="form-grid">
            <div class="form-field">
              <label>{{ t("部署方案", "Provisioning Mode") }}</label>
              <el-select v-model="bootstrapMode">
                <el-option
                  v-for="m in BOOTSTRAP_MODES"
                  :key="m"
                  :label="tBootstrapMethod(m)"
                  :value="m"
                />
              </el-select>
            </div>
            <div class="form-field">
              <label>{{ t("软件与镜像源", "Mirror Source") }}</label>
              <el-select v-model="bootstrapMirror">
                <el-option :label="tMirror('cn')" value="cn" />
                <el-option :label="tMirror('official')" value="official" />
              </el-select>
            </div>
            <div class="form-field">
              <label>{{ t("节点名称（可选）", "Node Name (Optional)") }}</label>
              <el-input
                v-model="bootstrapNodeName"
                :placeholder="
                  bootstrapRole === 'control_plane'
                    ? t('留空自动生成，例如 master-01', 'Auto-generated if blank, e.g. master-01')
                    : t('留空自动生成，例如 worker-01', 'Auto-generated if blank, e.g. worker-01')
                "
              />
            </div>
            <div class="form-field">
              <label>{{ t("节点架构", "Architecture") }}</label>
              <el-select v-model="bootstrapArch">
                <el-option label="Linux / x86_64 (amd64)" value="amd64" />
                <el-option label="Linux / ARM64 (arm64)" value="arm64" />
              </el-select>
            </div>
            <div
              v-if="bootstrapMode === 'kubeadm'"
              class="form-field span-2"
            >
              <label>{{ t("Pod 网段 CIDR（可选）", "Pod CIDR (Optional)") }}</label>
              <el-input
                v-model="bootstrapPodCidr"
                class="mono-input"
                placeholder="10.244.0.0/16"
              />
              <span class="form-hint">
                {{
                  t(
                    "仅 kubeadm 初始化控制面时生效，留空默认使用 10.244.0.0/16（适配 Flannel）。",
                    "Used by kubeadm control-plane init (--pod-network-cidr); defaults to 10.244.0.0/16 if blank.",
                  )
                }}
              </span>
            </div>
            <div
              v-if="bootstrapMode === 'k3s_docker'"
              class="form-field span-2"
            >
              <label>{{
                t("K3s 容器镜像（可选）", "K3s Container Image (Optional)")
              }}</label>
              <el-input
                v-model="bootstrapK3sImage"
                class="mono-input"
                placeholder="rancher/k3s:v1.31.4-k3s1"
              />
              <span class="form-hint">
                {{
                  t(
                    "仅 Docker 版 K3s 生效，留空将按所选镜像源自动使用默认镜像。",
                    "Used by Docker K3s mode; leave blank to use the mirror-default K3s image.",
                  )
                }}
              </span>
            </div>
          </div>

          <div class="bootstrap-actions-bar">
            <span class="form-hint">
              {{
                t(
                  "每次生成将签发绑定该角色的一次性引导令牌（15 分钟有效），并自动登记待接入节点。",
                  "Each generation issues a role-bound 15-minute bootstrap token and registers the pending node.",
                )
              }}
            </span>
            <button
              type="button"
              class="btn primary"
              :disabled="generatingBootstrap"
              @click="generateBootstrapCommand"
            >
              <Icon name="Terminal" :size="14" />
              {{
                generatingBootstrap
                  ? t("生成命令中...", "Generating...")
                  : t("生成一键接入命令", "Generate One-Click Command")
              }}
            </button>
          </div>

          <!-- Generated bootstrap command output -->
          <div v-if="bootstrapResult" class="bootstrap-output">
            <div class="bootstrap-output-head">
              <div class="inline" style="flex-wrap: wrap">
                <Badge
                  :text="tBootstrapRole(bootstrapResult.role)"
                  tone="primary"
                />
                <Badge
                  :text="tBootstrapMethod(bootstrapResult.mode)"
                  tone="muted"
                />
                <Badge :text="tMirror(bootstrapResult.mirror)" tone="muted" />
                <Badge
                  v-if="bootstrapResult.existing_cluster"
                  :text="t('接入已有 Master', 'Attach Existing Master')"
                  tone="primary"
                />
                <Badge
                  :text="
                    bootstrapResult.has_join_config
                      ? t('Join 凭证已同步', 'Join Credentials Synced')
                      : t('Join 凭证未配置', 'Join Credentials Not Configured')
                  "
                  :tone="bootstrapResult.has_join_config ? 'success' : 'warning'"
                />
              </div>
              <button
                type="button"
                class="link"
                @click="bootstrapResult = null"
              >
                {{ t("收起", "Dismiss") }}
              </button>
            </div>

            <div class="ui-item-meta" style="font-size: 12px">
              <span v-if="bootstrapResult.node?.name">
                <b>{{ t("目标节点:", "Node:") }}</b>
                <code>{{ bootstrapResult.node.name }}</code>
                <span v-if="bootstrapResult.node?.id" class="muted">
                  ({{ String(bootstrapResult.node.id).slice(0, 8) }})
                </span>
              </span>
              <span v-if="bootstrapResult.expires_at">
                <b>{{ t("令牌过期时间:", "Expires At:") }}</b>
                <code>{{ formatTimestamp(bootstrapResult.expires_at) }}</code>
              </span>
              <span v-if="bootstrapResult.agent_endpoint">
                <b>{{ t("Agent 接入地址:", "Agent Endpoint:") }}</b>
                <code>{{ bootstrapResult.agent_endpoint }}</code>
              </span>
            </div>

            <div class="bootstrap-terminal">
              <div class="bootstrap-terminal-head">
                <div class="inline">
                  <span class="status-dot green" />
                  <span>bash · {{
                    t(
                      "在目标 Linux 主机以 root / sudo 权限执行",
                      "Run on target Linux host as root / sudo",
                    )
                  }}</span>
                </div>
                <button
                  type="button"
                  class="bootstrap-copy-btn"
                  @click="copyBootstrapCommand"
                >
                  <Icon
                    :name="copiedBootstrapCmd ? 'Check' : 'ClipboardCheck'"
                    :size="13"
                  />
                  {{
                    copiedBootstrapCmd
                      ? t("已复制", "Copied")
                      : t("复制命令", "Copy Command")
                  }}
                </button>
              </div>
              <pre class="bootstrap-cmd-pre"><code>{{ bootstrapResult.command }}</code></pre>
            </div>

            <div
              v-if="Array.isArray(bootstrapResult.notes) && bootstrapResult.notes.length"
              class="bootstrap-notes-box"
            >
              <strong>{{ t("注意事项", "Notes") }}</strong>
              <ul class="bootstrap-notes">
                <li
                  v-for="(note, idx) in bootstrapResult.notes"
                  :key="idx"
                >
                  {{ note }}
                </li>
              </ul>
            </div>
          </div>
        </div>

        <div class="ui-toolbar mt">
          <div>
            <h3>
              {{ t("节点与 Agent 注册", "Nodes & Agent Enrollment") }}
              <small class="muted">({{ nodes.length }})</small>
            </h3>
            <p class="form-hint" style="margin: 4px 0 0">
              {{
                t(
                  "签发一次性接入令牌并在目标 Linux 主机运行 saillet-agent，即可通过 mTLS 主动连接控制平面。",
                  "Issue a one-time enrollment token and run saillet-agent on the target Linux host to connect via outbound mTLS.",
                )
              }}
            </p>
          </div>
          <div class="actions">
            <el-tooltip
              :content="
                t(
                  '生成一次性接入令牌，复制到目标 Linux 主机运行 saillet-agent 即可纳管该节点',
                  'Generate a one-time enrollment token and run saillet-agent on the target Linux host',
                )
              "
              placement="top"
            >
              <button
                type="button"
                class="btn primary small"
                @click="openEnrollDialog"
              >
                <Icon name="KeyRound" :size="13" />
                {{ t("签发注册令牌", "Issue Enroll Token") }}
              </button>
            </el-tooltip>
          </div>
        </div>

        <div v-if="latestToken && latestTokenValue" class="token-callout mb">
          <div class="ui-item-row">
            <strong style="color: #1f4d28">
              {{
                t(
                  "一次性注册 / 恢复令牌（请立即复制保存，关闭后不再回显）",
                  "One-time enrollment / recovery token (copy now; it will not be shown again)",
                )
              }}
            </strong>
            <div class="actions">
              <button
                type="button"
                class="btn small"
                @click="
                  copyText(
                    latestTokenValue,
                    t('一次性令牌', 'One-time token'),
                  )
                "
              >
                <Icon name="ClipboardCheck" :size="13" />
                {{ t("复制令牌", "Copy Token") }}
              </button>
              <button
                v-if="latestEnrollCommand"
                type="button"
                class="btn primary small"
                @click="
                  copyText(
                    latestEnrollCommand,
                    t('一键接入命令', 'Onboarding command'),
                  )
                "
              >
                <Icon name="Terminal" :size="13" />
                {{ t("复制接入命令", "Copy Command") }}
              </button>
              <button type="button" class="link" @click="latestToken = null">
                {{ t("关闭", "Dismiss") }}
              </button>
            </div>
          </div>
          <code>{{ latestTokenValue }}</code>
          <div class="ui-item-meta">
            <span>
              {{ t("节点 ID:", "Node ID:") }}
              <code>{{
                latestToken.node?.id || latestToken.node_id || "—"
              }}</code>
            </span>
          </div>
          <div v-if="latestEnrollCommand" class="enroll-cmd-wrap">
            <div class="ui-item-meta">
              <span>{{
                t(
                  "在目标 Linux 节点执行以下命令即可自动生成密钥、完成注册并启动守护进程：",
                  "Run these commands on the target Linux host to generate keys, enroll, and start the agent:",
                )
              }}</span>
            </div>
            <pre class="enroll-cmd-pre">{{ latestEnrollCommand }}</pre>
          </div>
        </div>

        <div v-if="nodes.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("节点", "Node") }}</th>
                <th>{{ t("角色", "Role") }}</th>
                <th>{{ t("平台", "Platform") }}</th>
                <th>{{ t("健康状态", "Health") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="n in nodes" :key="n.id">
                <td>
                  <b>{{ n.name }}</b>
                  <small class="block muted">
                    <code>{{ (n.id || "").slice(0, 8) }}</code>
                  </small>
                </td>
                <td>
                  <span class="code-chip">{{ tRole(n.role) }}</span>
                </td>
                <td>
                  <span class="code-chip">{{
                    osArchLabel(n.os, n.architecture)
                  }}</span>
                </td>
                <td>
                  <div class="inline" style="flex-wrap: wrap">
                    <Badge
                      :text="n.health_status || n.status"
                      :tone="toneForStatus(n.health_status || n.status)"
                    />
                    <Badge
                      v-if="n.write_protected"
                      :text="t('写保护锁定', 'Write Protected')"
                      tone="warning"
                    />
                  </div>
                </td>
                <td>
                  <div class="actions">
                    <el-tooltip
                      :content="
                        t(
                          '当节点证书过期或长期离线无法自动重连时，签发一次性恢复令牌重新绑定',
                          'Issue a one-time recovery token if the node cert expired or cannot reconnect',
                        )
                      "
                      placement="top"
                    >
                      <button
                        type="button"
                        class="link"
                        :disabled="busyNodeId === n.id"
                        @click="recoverNode(n.id)"
                      >
                        {{ t("恢复令牌", "Recover") }}
                      </button>
                    </el-tooltip>
                    <el-tooltip
                      :content="
                        t(
                          '立即作废该节点的 mTLS 证书并断开连接，不可恢复',
                          'Immediately revoke this node mTLS certificate and disconnect (irreversible)',
                        )
                      "
                      placement="top"
                    >
                      <button
                        type="button"
                        class="link danger"
                        :disabled="busyNodeId === n.id"
                        @click="revokeNode(n)"
                      >
                        {{ t("吊销", "Revoke") }}
                      </button>
                    </el-tooltip>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <Empty
          v-else
          icon="Server"
          :title="t('暂无已注册节点', 'No enrolled nodes')"
          :description="
            t(
              '签发注册令牌后，在目标主机执行 saillet-agent enroll 主动接入控制平面。',
              'Issue an enrollment token, then run saillet-agent enroll on the target host.',
            )
          "
        >
          <button
            type="button"
            class="btn primary small"
            @click="openEnrollDialog"
          >
            <Icon name="KeyRound" :size="13" />
            {{ t("签发注册令牌", "Issue Enroll Token") }}
          </button>
        </Empty>

        <div v-if="mode === 'docker' && nodes.length" class="ui-subcard mt">
          <div class="ui-toolbar" style="margin-bottom: 6px">
            <div>
              <h3>
                {{
                  t(
                    "Docker 宿主机归属与端口控制",
                    "Docker Host Ownership & Port Allocation",
                  )
                }}
              </h3>
              <p class="form-hint" style="margin: 4px 0 0">
                {{
                  t(
                    "为已接入的 Docker 宿主机登记逻辑容器归属与预留 TCP 宿主机端口。",
                    "Register logical container ownership and reserve TCP host ports on enrolled Docker hosts.",
                  )
                }}
              </p>
            </div>
            <div class="actions">
              <el-tooltip
                :content="
                  t(
                    '在平台账本中登记托管容器的团队/环境归属，方便后续统一发布与隔离',
                    'Record team/environment ownership for managed containers for safe deployment & isolation',
                  )
                "
                placement="top"
              >
                <button
                  type="button"
                  class="btn small"
                  @click="openContainerDialog"
                >
                  <Icon name="Container" :size="13" />
                  {{ t("+ 登记容器", "+ Register Container") }}
                </button>
              </el-tooltip>
              <el-tooltip
                :content="
                  t(
                    '在宿主机显式占用一个 TCP 端口，避免多个容器发生端口冲突',
                    'Explicitly reserve a TCP host port to prevent port conflicts across containers',
                  )
                "
                placement="top"
              >
                <button
                  type="button"
                  class="btn small"
                  @click="openPortDialog"
                >
                  <Icon name="Network" :size="13" />
                  {{ t("+ 预留端口", "+ Allocate Port") }}
                </button>
              </el-tooltip>
              <button
                type="button"
                class="btn small"
                :disabled="loadingDockerResources"
                @click="loadDockerResources(selectedCluster.id)"
              >
                <Icon name="RefreshCw" :size="13" />
                {{ t("刷新容器列表", "Refresh") }}
              </button>
            </div>
          </div>
          <div class="ui-item-meta mb">
            <span>{{ t("可用节点:", "Nodes:") }} {{ nodes.length }}</span>
            <span>{{ t("登记容器:", "Containers:") }} {{ dockerResources.length }}</span>
            <span>{{ t("预留端口:", "Allocated Ports:") }} {{ dockerPorts.length }}</span>
            <span>{{ t("项目团队:", "Teams:") }} {{ teams.length }}</span>
          </div>

          <div v-if="dockerResources.length" class="table-wrap mb">
            <table>
              <thead>
                <tr>
                  <th>{{ t("容器逻辑名称", "Logical Name") }}</th>
                  <th>{{ t("宿主机节点", "Node") }}</th>
                  <th>{{ t("状态", "Status") }}</th>
                  <th>{{ t("物理 ID", "Physical ID") }}</th>
                  <th>{{ t("操作", "Actions") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="resItem in dockerResources" :key="resItem.id">
                  <td>
                    <b>{{ resItem.logical_name }}</b>
                    <small class="block muted" v-if="resItem.environment_id">env: <code>{{ resItem.environment_id.slice(0, 8) }}</code></small>
                  </td>
                  <td><code class="code-chip">{{ (nodes.find((n) => n.id === resItem.node_id)?.name) || resItem.node_id?.slice(0, 8) }}</code></td>
                  <td><Badge :text="resItem.status || 'planned'" :tone="toneForStatus(resItem.status)" /></td>
                  <td><code class="code-chip">{{ resItem.physical_id ? resItem.physical_id.slice(0, 12) : '—' }}</code></td>
                  <td>
                    <div class="actions">
                      <button
                        type="button"
                        class="link"
                        :disabled="busyDockerResId === resItem.id"
                        @click="openDockerApplyDialog(resItem)"
                      >
                        {{ t("启动 / 更新", "Start / Apply") }}
                      </button>
                      <button
                        type="button"
                        class="link danger"
                        :disabled="busyDockerResId === resItem.id"
                        @click="stopDockerResource(resItem)"
                      >
                        {{ t("停止", "Stop") }}
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-if="dockerPorts.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t("宿主机绑定 IP", "Host IP") }}</th>
                  <th>{{ t("宿主机端口", "Host Port") }}</th>
                  <th>{{ t("协议", "Protocol") }}</th>
                  <th>{{ t("目标节点", "Node") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pt in dockerPorts" :key="pt.id">
                  <td><code>{{ pt.host_ip }}</code></td>
                  <td><b>{{ pt.host_port }}</b></td>
                  <td><code class="code-chip">{{ pt.protocol }}</code></td>
                  <td><code class="code-chip">{{ (nodes.find((n) => n.id === pt.node_id)?.name) || pt.node_id?.slice(0, 8) }}</code></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>
      <Empty
        v-else
        :icon="mode === 'docker' ? 'Container' : 'Server'"
        :title="
          mode === 'docker'
            ? t('请选择 Docker 主机池', 'Select a Docker host pool')
            : t('请选择 Kubernetes 集群', 'Select a Kubernetes cluster')
        "
        :description="
          mode === 'docker'
            ? t(
                '从左侧选择一个 Docker 主机池查看已注册节点、签发 Agent 令牌及管理容器与端口归属。',
                'Select a Docker host pool on the left to view nodes, issue Agent tokens, and manage containers & ports.',
              )
            : t(
                '从左侧选择一个 Kubernetes 集群查看节点状态、执行预检并推进安装阶段。',
                'Select a Kubernetes cluster on the left to inspect nodes, run preflight checks, and advance install stages.',
              )
        "
      />
    </section>
  </div>

  <!-- Create Cluster / Docker Pool Dialog -->
  <el-dialog
    v-model="createDialogOpen"
    :title="
      mode === 'docker'
        ? t('新建 Docker 主机群组', 'New Docker Host Pool')
        : t('新建托管 Kubernetes 集群', 'New Managed Kubernetes Cluster')
    "
    width="540px"
  >
    <form @submit.prevent="createCluster">
      <div class="form-grid">
        <div class="form-field">
          <label>{{ t("名称", "Name") }}</label>
          <el-input
            v-model="newName"
            :placeholder="mode === 'docker' ? 'docker-host-1' : 'k8s-prod'"
          />
        </div>
        <div class="form-field">
          <label>{{ t("发行版", "Distribution") }}</label>
          <el-select v-model="newDistro" @change="onNewDistroChange">
            <el-option
              v-if="mode === 'docker'"
              :label="t('Docker 引擎', 'Docker Engine')"
              value="other"
            />
            <template v-else>
              <el-option
                :label="t('K3s 轻量集群 (k3s)', 'K3s (k3s)')"
                value="k3s"
              />
              <el-option
                :label="
                  t(
                    '标准 Kubernetes (upstream)',
                    'Upstream Kubernetes (upstream)',
                  )
                "
                value="upstream"
              />
              <el-option
                :label="t('其他 / 自定义集群 (other)', 'Other / Custom (other)')"
                value="other"
              />
            </template>
          </el-select>
        </div>
        <div v-if="mode === 'kubernetes'" class="form-field span-2">
          <label>{{ t("部署方案", "Provisioning Method") }}</label>
          <el-select
            v-model="newBootstrapMethod"
            @change="onNewBootstrapMethodChange"
          >
            <el-option
              :label="tBootstrapMethod('k3s_native')"
              value="k3s_native"
            />
            <el-option
              :label="tBootstrapMethod('k3s_docker')"
              value="k3s_docker"
            />
            <el-option
              :label="tBootstrapMethod('kubeadm')"
              value="kubeadm"
            />
          </el-select>
          <span class="form-hint">
            {{
              t(
                "方案 A：原生 K3s（systemd，轻量快速）；方案 B：Docker 版 K3s（容器化部署）；方案 C：标准 Kubernetes (kubeadm)。创建后可在集群详情页一键生成节点部署命令。",
                "Plan A: Native K3s (systemd, lightweight); Plan B: Docker K3s (containerized); Plan C: Standard Kubernetes (kubeadm). Generate node bootstrap commands in Cluster Detail after creation.",
              )
            }}
          </span>
        </div>
        <div class="form-field">
          <label>{{ t("拓扑", "Topology") }}</label>
          <el-select v-model="newTopology">
            <el-option
              :label="t('单节点 (single)', 'Single Node (single)')"
              value="single"
            />
            <el-option
              :label="t('多节点 (multi)', 'Multi-Node (multi)')"
              value="multi"
            />
            <el-option
              :label="t('高可用多节点 (ha)', 'High Availability (ha)')"
              value="ha"
            />
          </el-select>
        </div>
        <div v-if="mode === 'kubernetes'" class="form-field">
          <label>{{ t("API 接入地址（可选）", "API Endpoint (optional)") }}</label>
          <el-input
            v-model="newEndpoint"
            placeholder="https://10.0.0.10:6443"
          />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="createDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("创建中...", "Creating...")
              : mode === "docker"
                ? t("创建 Docker 主机群组", "Create Docker Pool")
                : t("创建托管集群", "Create Cluster")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Import Existing K8s Cluster Dialog -->
  <el-dialog
    v-model="importDialogOpen"
    :title="t('加密导入已有 Kubernetes 集群', 'Encrypted Import Kubernetes Cluster')"
    width="580px"
  >
    <form @submit.prevent="importExistingCluster">
      <div class="form-grid">
        <div class="form-field">
          <label>{{ t("集群名称", "Cluster Name") }}</label>
          <el-input v-model="importName" placeholder="imported-k8s" />
        </div>
        <div class="form-field">
          <label>{{ t("API 接入地址（可选）", "API Endpoint (optional)") }}</label>
          <el-input
            v-model="importEndpoint"
            placeholder="https://kubernetes.default.svc"
          />
        </div>
        <div class="form-field span-2">
          <label>Kubeconfig (YAML)</label>
          <el-input
            v-model="importKubeconfig"
            type="textarea"
            :rows="6"
            class="mono-input"
            placeholder="apiVersion: v1&#10;kind: Config&#10;clusters: ..."
          />
          <span class="form-hint">
            {{
              t(
                "Kubeconfig 凭证由服务端使用主密钥加密保存，导入后不会明文回显。",
                "Kubeconfig credentials are encrypted at rest by the server master key and will never be displayed again.",
              )
            }}
          </span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="importDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("导入中...", "Importing...")
              : t("加密导入集群", "Import Cluster")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Enroll Node Dialog -->
  <el-dialog
    v-model="enrollDialogOpen"
    :title="t('签发 Node Agent 注册令牌', 'Issue Node Agent Enrollment Token')"
    width="540px"
  >
    <form @submit.prevent="createEnrollment">
      <div class="form-grid">
        <div class="form-field span-2">
          <label>{{ t("节点名称", "Node Name") }}</label>
          <el-input
            v-model="enrollNodeName"
            :placeholder="t('例如 node-01', 'e.g. node-01')"
          />
        </div>
        <div class="form-field">
          <label>{{ t("节点角色", "Node Role") }}</label>
          <el-select v-model="enrollRole">
            <el-option
              v-if="mode === 'docker'"
              :label="tRole('docker_host')"
              value="docker_host"
            />
            <template v-else>
              <el-option
                :label="tRole('control_plane')"
                value="control_plane"
              />
              <el-option :label="tRole('worker')" value="worker" />
            </template>
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("操作系统与架构", "OS & Architecture") }}</label>
          <el-select v-model="enrollArch">
            <el-option label="Linux / x86_64 (amd64)" value="amd64" />
            <el-option label="Linux / ARM64 (arm64)" value="arm64" />
          </el-select>
        </div>
        <div class="form-field span-2">
          <label>{{
            t("公钥指纹（可选）", "Public Key Fingerprint (Optional)")
          }}</label>
          <el-input
            v-model="enrollPubkeyFp"
            class="mono-input"
            :placeholder="
              t(
                '留空将在首次注册时自动绑定；如需预先锁定可填 sha256:...',
                'Leave blank to auto-bind on first enroll, or enter sha256:...',
              )
            "
          />
          <span class="form-hint">
            {{
              t(
                "默认留空即可：节点首次携带令牌注册时会自动生成 Ed25519 密钥并绑定指纹；如需事前锁定，也可先在目标节点运行 saillet-agent fingerprint 获取。令牌有效期 15 分钟且仅展示一次。",
                "Leave blank by default: the host auto-generates an Ed25519 key and binds its fingerprint on first enroll (or run saillet-agent fingerprint on the host to pre-lock). Tokens expire in 15 minutes and are shown once.",
              )
            }}
          </span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="enrollDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("签发中...", "Issuing...")
              : t("生成注册令牌", "Issue Token")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Register Docker Container Dialog -->
  <el-dialog
    v-model="containerDialogOpen"
    :title="t('登记 Docker 容器归属', 'Register Docker Container Ownership')"
    width="540px"
  >
    <form @submit.prevent="registerContainer">
      <div class="form-grid">
        <div class="form-field">
          <label>{{ t("目标节点", "Target Node") }}</label>
          <el-select
            v-model="containerNodeId"
            :placeholder="t('选择节点', 'Select node')"
          >
            <el-option
              v-for="n in nodes"
              :key="n.id"
              :label="n.name"
              :value="n.id"
            />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("所属团队", "Team") }}</label>
          <el-select
            v-model="containerTeamId"
            :placeholder="t('选择团队', 'Select team')"
          >
            <el-option
              v-for="team in teams"
              :key="team.id"
              :label="team.name"
              :value="team.id"
            />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("逻辑容器名", "Container Name") }}</label>
          <el-input v-model="containerName" placeholder="order-api" />
        </div>
        <div class="form-field">
          <label>{{ t("环境 ID (可选)", "Environment ID (optional)") }}</label>
          <el-input v-model="containerEnvId" placeholder="env UUID" />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="containerDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("登记中...", "Registering...")
              : t("登记容器归属", "Register Container")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Allocate Host Port Dialog -->
  <el-dialog
    v-model="portDialogOpen"
    :title="t('预留宿主机端口 (TCP)', 'Allocate Host Port (TCP)')"
    width="480px"
  >
    <form @submit.prevent="allocatePort">
      <div class="form-grid">
        <div class="form-field span-2">
          <label>{{ t("目标节点", "Target Node") }}</label>
          <el-select
            v-model="containerNodeId"
            :placeholder="t('选择节点', 'Select node')"
          >
            <el-option
              v-for="n in nodes"
              :key="n.id"
              :label="n.name"
              :value="n.id"
            />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("宿主机绑定 IP", "Host Bind IP") }}</label>
          <el-input v-model="portHostIp" placeholder="127.0.0.1" />
        </div>
        <div class="form-field">
          <label>{{ t("宿主机端口 (TCP)", "Host Port (TCP)") }}</label>
          <el-input-number
            v-model="portNumber"
            :min="1"
            :max="65535"
            controls-position="right"
          />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="portDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("预留中...", "Allocating...")
              : t("预留宿主机端口", "Allocate Port")
          }}
        </button>
      </div>
    </form>
  </el-dialog>

  <!-- Edit Cluster / Pool Dialog -->
  <el-dialog
    v-model="editDialogOpen"
    :title="mode === 'docker' ? t('编辑 Docker 主机池', 'Edit Docker Pool') : t('编辑 Kubernetes 集群', 'Edit Kubernetes Cluster')"
    width="560px"
  >
    <form @submit.prevent="saveClusterEdit">
      <div class="form-grid">
        <div class="form-field">
          <label>{{ t("名称", "Name") }}</label>
          <el-input v-model="editName" />
        </div>
        <div class="form-field">
          <label>{{ t("发行版", "Distribution") }}</label>
          <el-select v-model="editDistro">
            <el-option v-if="mode === 'docker'" :label="t('Docker 引擎', 'Docker Engine')" value="other" />
            <template v-else>
              <el-option :label="t('K3s 轻量集群 (k3s)', 'K3s (k3s)')" value="k3s" />
              <el-option :label="t('标准 Kubernetes (upstream)', 'Upstream Kubernetes (upstream)')" value="upstream" />
              <el-option :label="t('其他 / 自定义集群 (other)', 'Other / Custom (other)')" value="other" />
            </template>
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("拓扑架构", "Topology") }}</label>
          <el-select v-model="editTopology">
            <el-option :label="tTopology('single')" value="single" />
            <el-option :label="tTopology('multi')" value="multi" />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("API 接入地址", "API Endpoint") }}</label>
          <el-input v-model="editEndpoint" placeholder="https://k8s-api.example.com:6443" />
        </div>
        <div v-if="mode === 'kubernetes'" class="form-field span-2">
          <label>{{ t("替换 Kubeconfig（留空保持不变）", "Replace Kubeconfig (leave empty to keep current)") }}</label>
          <el-input v-model="editKubeconfig" type="textarea" :rows="5" class="mono-input" placeholder="apiVersion: v1..." />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="editDialogOpen = false">{{ t("取消", "Cancel") }}</button>
        <button type="submit" class="btn primary" :disabled="submitting">{{ submitting ? t("保存中...", "Saving...") : t("保存修改", "Save") }}</button>
      </div>
    </form>
  </el-dialog>

  <!-- Docker Apply Container Digest Dialog -->
  <el-dialog
    v-model="dockerActionDialogOpen"
    :title="t(`启动 / 更新 Docker 容器 · ${dockerActionResource?.logical_name || ''}`, `Start / Apply Container · ${dockerActionResource?.logical_name || ''}`)"
    width="500px"
  >
    <form @submit.prevent="submitDockerApply">
      <div class="form-grid cols-1">
        <div class="form-field">
          <label>{{ t("不可变镜像摘要 Digest", "Immutable Image Digest") }}</label>
          <el-input v-model="dockerActionDigest" class="mono-input" placeholder="sha256:..." />
          <span class="form-hint">{{ t("将通过 mTLS 向该宿主机 Node Agent 下发 docker_apply 指令。", "Queues a docker_apply command to the host Node Agent via mTLS.") }}</span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="dockerActionDialogOpen = false">{{ t("取消", "Cancel") }}</button>
        <button type="submit" class="btn primary" :disabled="Boolean(busyDockerResId)">{{ t("下发启动指令", "Dispatch Apply") }}</button>
      </div>
    </form>
  </el-dialog>

  <!-- Configure Join Credentials Dialog -->
  <el-dialog
    v-model="joinConfigDialogOpen"
    :title="t('配置集群 Join 凭证', 'Configure Cluster Join Credentials')"
    width="600px"
  >
    <form @submit.prevent="saveJoinConfig">
      <div class="notice info mb">
        <Icon name="Info" :size="15" />
        <span>
          {{
            t(
              "录入集群 Master Join 凭证后，即可为该集群直接生成 Worker 节点一键加入命令。敏感令牌由服务端加密存储，保存后不会明文回显。",
              "Once saved, you can immediately generate one-click Worker join commands for this cluster. Sensitive tokens are encrypted at rest by the server.",
            )
          }}
        </span>
      </div>
      <div class="form-grid">
        <div class="form-field span-2">
          <label>{{ t("引导方式 (Method)", "Provisioning Method") }}</label>
          <el-select v-model="joinConfigMethod">
            <el-option
              v-for="m in BOOTSTRAP_MODES"
              :key="m"
              :label="tBootstrapMethod(m)"
              :value="m"
            />
          </el-select>
        </div>
        <div class="form-field span-2">
          <label>{{
            t("完整 Join 命令（可选，支持自动解析）", "Full Join Command (Optional, Auto-Parsed)")
          }}</label>
          <el-input
            v-model="joinConfigCommand"
            type="textarea"
            :rows="3"
            class="mono-input"
            :placeholder="
              joinConfigMethod === 'kubeadm'
                ? 'kubeadm join 10.0.0.10:6443 --token abcdef.0123456789abcdef --discovery-token-ca-cert-hash sha256:...'
                : 'K3S_URL=https://10.0.0.10:6443 K3S_TOKEN=K10...'
            "
          />
          <span class="form-hint">
            {{
              t(
                "可直接粘贴完整的 kubeadm join 命令或 K3S_URL / K3S_TOKEN 命令，也可在下方逐项填写。",
                "Paste a full kubeadm join or K3S_URL / K3S_TOKEN command, or fill the structured fields below.",
              )
            }}
          </span>
        </div>
        <div class="form-field">
          <label>{{ t("Master API 地址 (master_url)", "Master URL") }}</label>
          <el-input
            v-model="joinConfigMasterUrl"
            class="mono-input"
            placeholder="https://10.0.0.10:6443"
          />
        </div>
        <div class="form-field">
          <label>{{ t("加入令牌 (join_token)", "Join Token") }}</label>
          <el-input
            v-model="joinConfigToken"
            class="mono-input"
            type="password"
            show-password
            :placeholder="
              joinConfigMethod === 'kubeadm'
                ? 'abcdef.0123456789abcdef'
                : 'K10...::server:...'
            "
          />
        </div>
        <div class="form-field span-2">
          <label>{{
            t("CA 证书哈希 (ca_cert_hash，可选)", "CA Cert Hash (ca_cert_hash, Optional)")
          }}</label>
          <el-input
            v-model="joinConfigCaCertHash"
            class="mono-input"
            placeholder="sha256:..."
          />
          <span class="form-hint">
            {{
              t(
                "kubeadm 模式需要 sha256:... 校验哈希；K3s 模式通常可留空。",
                "Required for kubeadm discovery verification (sha256:...); optional for K3s.",
              )
            }}
          </span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button
          type="button"
          class="btn"
          @click="joinConfigDialogOpen = false"
        >
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="savingJoinConfig">
          {{
            savingJoinConfig
              ? t("保存中...", "Saving...")
              : t("保存 Join 凭证", "Save Join Credentials")
          }}
        </button>
      </div>
    </form>
  </el-dialog>
</template>
<style scoped>
@media (min-width: 961px) {
  .workspace-split > section {
    position: sticky;
    top: 72px;
    max-height: calc(100vh - 96px);
    overflow-y: auto;
    scrollbar-width: thin;
  }
}
@media (max-width: 960px) {
  .workspace-split > section {
    position: static;
    max-height: none;
    overflow-y: visible;
  }
}
.enroll-cmd-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.enroll-cmd-pre {
  margin: 0;
  padding: 10px 12px;
  background: var(--surface, var(--panel));
  border: 1px solid var(--border, var(--line));
  border-radius: 6px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
  max-height: 220px;
  overflow: auto;
  white-space: pre;
  color: var(--ink);
}

.bootstrap-panel {
  background: var(--surface, var(--panel));
  border: 1px solid var(--border, var(--line));
  border-radius: 10px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.bootstrap-panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.bootstrap-panel-head h3 {
  margin: 0;
  color: var(--ink);
}
.bootstrap-role-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.bootstrap-role-card {
  text-align: left;
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid var(--border, var(--line));
  background: var(--surface-soft, var(--surface-alt));
  color: var(--ink);
  display: flex;
  flex-direction: column;
  gap: 6px;
  transition:
    border-color 0.16s ease,
    background-color 0.16s ease,
    box-shadow 0.16s ease;
}
.bootstrap-role-card:hover {
  border-color: var(--accent, var(--primary));
}
.bootstrap-role-card.active {
  border-color: var(--accent, var(--primary));
  background: var(--accent-soft, var(--primary-soft));
  background: color-mix(in srgb, var(--accent, var(--primary)) 10%, var(--surface, var(--panel)));
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent, var(--primary)) 25%, transparent);
}
.bootstrap-role-title {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--ink);
}
.bootstrap-role-card.active .bootstrap-role-title {
  color: var(--accent, var(--primary));
}
.bootstrap-toggle-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid var(--border, var(--line));
  background: var(--surface-soft, var(--surface-alt));
  color: var(--ink);
  cursor: pointer;
}
.bootstrap-toggle-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.bootstrap-worker-hint {
  margin-bottom: 0;
  align-items: flex-start;
}
.bootstrap-hint-body {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex: 1;
}
.bootstrap-actions-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-top: 4px;
}
.bootstrap-output {
  background: var(--surface-soft, var(--surface-alt));
  border: 1px solid var(--border, var(--line));
  border-radius: 8px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.bootstrap-output-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.bootstrap-terminal {
  border-radius: 8px;
  overflow: hidden;
  border: 1px solid var(--terminal-border, #253249);
  background: var(--terminal-bg, #0f172a);
}
.bootstrap-terminal-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 12px;
  background: var(--terminal-head-bg, #1e293b);
  color: var(--terminal-muted, #94a3b8);
  font-size: 11px;
}
.bootstrap-copy-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid rgba(148, 163, 184, 0.35);
  background: rgba(15, 23, 42, 0.55);
  color: #e2e8f0;
  font-size: 11px;
  font-weight: 550;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease;
}
.bootstrap-copy-btn:hover {
  background: rgba(51, 65, 85, 0.85);
  border-color: rgba(148, 163, 184, 0.65);
}
.bootstrap-cmd-pre {
  margin: 0;
  padding: 12px 14px;
  max-height: 280px;
  overflow: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.55;
  white-space: pre;
  color: var(--terminal-ink, #e2e8f0);
  background: transparent;
}
.bootstrap-notes-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 12px;
  color: var(--ink);
}
.bootstrap-notes {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  color: var(--ink-soft, var(--muted));
  line-height: 1.5;
}
:global(html.dark) .bootstrap-panel {
  background: var(--surface, var(--panel));
  border-color: var(--border, var(--line));
}
:global(html.dark) .bootstrap-role-card,
:global(html.dark) .bootstrap-toggle-card,
:global(html.dark) .bootstrap-output {
  background: var(--surface-soft, var(--surface-alt));
  border-color: var(--border, var(--line));
}
:global(html.dark) .bootstrap-role-card.active {
  background: color-mix(in srgb, var(--accent, var(--primary)) 18%, transparent);
}
@media (max-width: 720px) {
  .bootstrap-role-grid {
    grid-template-columns: 1fr;
  }
}
</style>
