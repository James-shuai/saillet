<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted, watch, nextTick } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, patch, del, streamSSE } from "../api/client";
import { useSession } from "../stores/session";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tRuntime, tStatus, tStrategy } from "../utils/labels";
import { t } from "../utils/i18n";

const s = useSession();
const tab = ref<"apps" | "configs" | "secrets">("apps");
const apps = ref<any[]>([]);
const appEnvsMap = ref<Record<string, any[]>>({});
const selectedApp = ref<any>(null);
const inAppDetail = ref(false);
const environments = ref<any[]>([]);
const selectedEnv = ref<any>(null);
const releases = ref<any[]>([]);
const configs = ref<any[]>([]);
const secrets = ref<any[]>([]);
const clusters = ref<any[]>([]);
const registryRepos = ref<any[]>([]);
const appQuery = ref("");

const error = ref("");
const loading = ref(false);
const submitting = ref(false);

const showCreateAppDialog = ref(false);
const showEditAppDialog = ref(false);
const showCreateEnvDialog = ref(false);
const showEditEnvDialog = ref(false);
const showCreateReleaseDialog = ref(false);
const showCreateConfigDialog = ref(false);
const showCreateSecretDialog = ref(false);
const showScaleDialog = ref(false);

const envTab = ref<"runtime" | "releases">("runtime");
const workloads = ref<any>(null);
const loadingWorkloads = ref(false);
const logLines = ref<string[]>([]);
const logAutoScroll = ref(true);
const logStreamStatus = ref<"idle" | "connecting" | "live" | "ended" | "error">("idle");
const logStreamError = ref("");
const pendingNewLines = ref(0);
const logPreRef = ref<HTMLElement | null>(null);
const loadingLogs = ref(false);
const selectedLogPod = ref("");
const selectedLogContainer = ref("");
const logContainers = ref<string[]>([]);
const logTailLines = ref(200);
const logTimestamps = ref(true);
const logFilter = ref("");
let logStreamAbort: AbortController | null = null;
let logReconnectTimer: number | null = null;
let programmaticScroll = false;
const scaleReplicasTarget = ref(1);
const busyOp = ref(false);

const clusterNamespacesMap = ref<Record<string, string[]>>({});
const editEnvTarget = ref<any>(null);
const editEnvName = ref("");
const editEnvClusterId = ref("");
const editEnvNamespace = ref("");
const editEnvDockerNodeId = ref("");
const editEnvStrategy = ref("rolling");

// Create App Form (includes default OCI repo/tag + optional initial environment!)
const appName = ref("");
const appSlug = ref("");
const appDesc = ref("");
const appDefaultRepoId = ref("");
const appDefaultTag = ref("");
const appRepoTags = ref<any[]>([]);
const createInitEnv = ref(true);
const initEnvName = ref("prod");
const initEnvTargetKind = ref("kubernetes");
const initEnvClusterId = ref("");
const initEnvNamespace = ref("default");
const initEnvDockerNodeId = ref("");
const initEnvStrategy = ref("rolling");

// Edit App Form
const editAppTarget = ref<any>(null);
const editAppName = ref("");
const editAppDesc = ref("");
const editAppRepoId = ref("");
const editAppTag = ref("");
const editAppTags = ref<any[]>([]);

// Create Environment Form
const envName = ref("");
const envTargetKind = ref("kubernetes");
const envClusterId = ref("");
const envNamespace = ref("default");
const envDockerNodeId = ref("");
const envStrategy = ref("rolling");

// Config & Secret Form
const cfgName = ref("");
const cfgDataText = ref('{"APP_ENV":"production"}');
const secName = ref("");
const secDataText = ref('{"API_KEY":"change-me"}');

// Release Form
const relRepoId = ref("");
const relRepoTags = ref<any[]>([]);
const relSelectedTag = ref("");
const relDigest = ref("");
const relConfigId = ref("");
const relSecretId = ref("");
const relReplicas = ref(1);
const relContainerPort = ref<number | undefined>(8080);
const relNodePort = ref<number | undefined>(undefined);
const relMemoryLimit = ref("256Mi");
const relResourcesText = ref(
  '[{"api_group":"apps","resource_kind":"deployment","namespace":"default","name":"web"}]',
);

const filteredApps = computed(() => {
  const q = appQuery.value.trim().toLowerCase();
  if (!q) return apps.value;
  return apps.value.filter(
    (a) =>
      (a.name || "").toLowerCase().includes(q) ||
      (a.slug || "").toLowerCase().includes(q) ||
      (a.description || "").toLowerCase().includes(q),
  );
});

const filteredLiveLogs = computed(() => {
  const lines = logLines.value;
  if (!lines.length) return "";
  const q = logFilter.value.trim().toLowerCase();
  if (!q) return lines.join("\n");
  return lines.filter((line) => line.toLowerCase().includes(q)).join("\n");
});

const initEnvNamespaceOptions = computed(
  () => clusterNamespacesMap.value[initEnvClusterId.value] || [],
);
const createEnvNamespaceOptions = computed(
  () => clusterNamespacesMap.value[envClusterId.value] || [],
);
const editEnvNamespaceOptions = computed(
  () => clusterNamespacesMap.value[editEnvClusterId.value] || [],
);

function repoById(id?: string) {
  if (!id) return null;
  return registryRepos.value.find((r) => r.id === id) || null;
}

function repoLabelById(id?: string) {
  const r = repoById(id);
  return r ? r.full_path || r.name : id ? id.slice(0, 8) : "—";
}

const currentRelease = computed(() => {
  const cid = selectedEnv.value?.current_release_id;
  if (!cid) return null;
  return releases.value.find((r) => r.id === cid) || null;
});

function isCurrentRelease(rel: any): boolean {
  return Boolean(selectedEnv.value?.current_release_id && rel?.id === selectedEnv.value.current_release_id);
}

function toneForStatus(status: string) {
  if (["healthy", "succeeded", "ready"].includes(status)) return "success";
  if (["failed", "unhealthy"].includes(status)) return "danger";
  if (status === "rolled_back") return "muted";
  if (
    [
      "pending",
      "preparing",
      "applying",
      "verifying",
      "rollback_pending",
      "deploying",
      "unknown",
      "unknown_frozen",
      "reconciling",
    ].includes(status)
  )
    return "warning";
  return "muted";
}

function shortDigest(digest?: string) {
  if (!digest) return "—";
  return digest.length > 22 ? `${digest.slice(0, 19)}…` : digest;
}

function formatDateTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

function deriveSlug(raw: string) {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/^([^a-z]+)/, "app-");
}

watch(appName, (val) => {
  if (!showCreateAppDialog.value) return;
  if (!appSlug.value || appSlug.value.startsWith("app-")) {
    const sSlug = deriveSlug(val);
    if (sSlug && /^[a-z][a-z0-9-]{1,47}$/.test(sSlug)) {
      appSlug.value = sSlug;
    }
  }
});

async function fetchRepoTagsList(repoId: string): Promise<any[]> {
  if (!repoId) return [];
  try {
    const res = await request<{ items: any[] }>(
      `/registry/repositories/${encodeURIComponent(repoId)}/tags`,
    );
    return res.items || [];
  } catch {
    return [];
  }
}

async function fetchClusterNamespaces(clusterId: string) {
  if (!clusterId) return;
  const cls = clusters.value.find((c) => c.id === clusterId);
  if (cls && cls.runtime_kind !== "kubernetes") return;
  if (clusterNamespacesMap.value[clusterId]) return;
  try {
    const res = await request<{ items: string[] }>(
      `/clusters/${encodeURIComponent(clusterId)}/namespaces`,
    );
    clusterNamespacesMap.value = {
      ...clusterNamespacesMap.value,
      [clusterId]: res.items || [],
    };
  } catch {
    // ignore unreachable cluster during typing
  }
}

watch(initEnvClusterId, (id) => {
  if (showCreateAppDialog.value && id) fetchClusterNamespaces(id);
});
watch(envClusterId, (id) => {
  if (showCreateEnvDialog.value && id) fetchClusterNamespaces(id);
});
watch(editEnvClusterId, (id) => {
  if (showEditEnvDialog.value && id) fetchClusterNamespaces(id);
});

watch(appDefaultRepoId, async (id) => {
  appDefaultTag.value = "";
  appRepoTags.value = await fetchRepoTagsList(id);
  if (appRepoTags.value[0]) {
    appDefaultTag.value = appRepoTags.value[0].tag;
  }
});

watch(editAppRepoId, async (id) => {
  if (!showEditAppDialog.value) return;
  editAppTags.value = await fetchRepoTagsList(id);
});

watch(relRepoId, async (id) => {
  if (!showCreateReleaseDialog.value) return;
  relSelectedTag.value = "";
  relDigest.value = "";
  relRepoTags.value = await fetchRepoTagsList(id);
  const preferredTag =
    selectedApp.value?.default_registry_repository_id === id
      ? selectedApp.value?.default_image_tag
      : "";
  const match =
    (preferredTag && relRepoTags.value.find((t) => t.tag === preferredTag)) ||
    relRepoTags.value[0];
  if (match) {
    relSelectedTag.value = match.tag;
    relDigest.value = match.digest;
  }
});

watch(relSelectedTag, (tag) => {
  const match = relRepoTags.value.find((t) => t.tag === tag);
  if (match) {
    relDigest.value = match.digest;
  }
});

function openCreateAppDialog() {
  appName.value = "";
  appSlug.value = "";
  appDesc.value = "";
  appDefaultRepoId.value = registryRepos.value[0]?.id || "";
  createInitEnv.value = true;
  initEnvName.value = "prod";
  initEnvTargetKind.value = "kubernetes";
  initEnvClusterId.value =
    clusters.value.find((c) => c.runtime_kind === "kubernetes")?.id ||
    clusters.value[0]?.id ||
    "";
  initEnvNamespace.value = "default";
  initEnvDockerNodeId.value = "";
  initEnvStrategy.value = "rolling";
  showCreateAppDialog.value = true;
  if (initEnvClusterId.value) fetchClusterNamespaces(initEnvClusterId.value);
}

async function openEditAppDialog(app: any) {
  editAppTarget.value = app;
  editAppName.value = app.name || "";
  editAppDesc.value = app.description || "";
  editAppRepoId.value = app.default_registry_repository_id || "";
  editAppTag.value = app.default_image_tag || "";
  showEditAppDialog.value = true;
  if (editAppRepoId.value) {
    editAppTags.value = await fetchRepoTagsList(editAppRepoId.value);
  } else {
    editAppTags.value = [];
  }
}

function openCreateEnvDialog() {
  envName.value = "";
  envTargetKind.value = "kubernetes";
  envClusterId.value =
    clusters.value.find((c) => c.runtime_kind === "kubernetes")?.id ||
    clusters.value[0]?.id ||
    "";
  envNamespace.value = selectedApp.value?.slug || "default";
  envDockerNodeId.value = "";
  envStrategy.value = "rolling";
  showCreateEnvDialog.value = true;
  if (envClusterId.value) fetchClusterNamespaces(envClusterId.value);
}

function openEditEnvDialog(ev: any) {
  editEnvTarget.value = ev;
  editEnvName.value = ev.name || "";
  editEnvClusterId.value = ev.cluster_id || "";
  editEnvNamespace.value = ev.namespace || "default";
  editEnvDockerNodeId.value = ev.docker_node_id || "";
  editEnvStrategy.value = ev.deploy_strategy || "rolling";
  showEditEnvDialog.value = true;
  if (editEnvClusterId.value) fetchClusterNamespaces(editEnvClusterId.value);
}

async function openCreateReleaseDialog() {
  if (!selectedEnv.value) return;
  const targetRepo =
    selectedApp.value?.default_registry_repository_id ||
    registryRepos.value[0]?.id ||
    "";
  relRepoId.value = targetRepo;
  const ns = selectedEnv.value.namespace || "default";
  const name = selectedApp.value?.slug || "web";
  relResourcesText.value = JSON.stringify([
    { api_group: "apps", resource_kind: "deployment", namespace: ns, name },
  ]);
  relReplicas.value = 1;
  relContainerPort.value = 8080;
  relNodePort.value = undefined;
  relMemoryLimit.value = "256Mi";
  showCreateReleaseDialog.value = true;
  if (targetRepo) {
    relRepoTags.value = await fetchRepoTagsList(targetRepo);
    const defTag = selectedApp.value?.default_image_tag || "";
    const match =
      (defTag && relRepoTags.value.find((x) => x.tag === defTag)) ||
      relRepoTags.value[0];
    if (match) {
      relSelectedTag.value = match.tag;
      relDigest.value = match.digest;
    }
  }
}

async function loadAll() {
  if (!s.projectId) return;
  loading.value = true;
  error.value = "";
  try {
    const pid = encodeURIComponent(s.projectId);
    const [a, cfgs, secs, cls, repos] = await Promise.all([
      request<{ items: any[] }>(`/projects/${pid}/applications`),
      request<{ items: any[] }>(`/projects/${pid}/configs`),
      request<{ items: any[] }>(`/projects/${pid}/secrets`),
      request<{ items: any[] }>(`/clusters?project_id=${pid}`),
      request<{ items: any[] }>(`/projects/${pid}/registry/repositories`),
    ]);
    apps.value = a.items || [];
    configs.value = cfgs.items || [];
    secrets.value = secs.items || [];
    clusters.value = cls.items || [];
    registryRepos.value = repos.items || [];

    // Fetch environment summaries for list rows.
    const envResults = await Promise.all(
      apps.value.map((appItem) =>
        request<{ items: any[] }>(`/applications/${encodeURIComponent(appItem.id)}/environments`)
          .then((res): [string, any[]] => [appItem.id, res.items || []])
          .catch((): [string, any[]] => [appItem.id, []]),
      ),
    );
    const nextMap: Record<string, any[]> = {};
    for (const [id, list] of envResults) {
      nextMap[id] = [...list];
    }
    appEnvsMap.value = nextMap;

    if (selectedApp.value) {
      const match = apps.value.find((x) => x.id === selectedApp.value.id);
      if (match) {
        selectedApp.value = match;
        if (inAppDetail.value) await selectApp(match);
      } else {
        selectedApp.value = null;
        inAppDetail.value = false;
        environments.value = [];
        selectedEnv.value = null;
        releases.value = [];
      }
    }
  } catch (e: any) {
    error.value =
      e.message || t("加载应用与发布工作区失败", "Failed to load applications workspace");
  } finally {
    loading.value = false;
  }
}

async function openAppDetail(app: any) {
  inAppDetail.value = true;
  await selectApp(app);
}

async function selectApp(app: any) {
  selectedApp.value = app;
  try {
    const res = await request<{ items: any[] }>(
      `/applications/${encodeURIComponent(app.id)}/environments`,
    );
    environments.value = res.items || [];
    appEnvsMap.value = { ...appEnvsMap.value, [app.id]: environments.value };
    if (selectedEnv.value) {
      const match = environments.value.find(
        (e) => e.id === selectedEnv.value.id,
      );
      selectedEnv.value = match || environments.value[0] || null;
    } else if (environments.value.length > 0) {
      selectedEnv.value = environments.value[0];
    }
    if (selectedEnv.value) {
      await selectEnv(selectedEnv.value);
    } else {
      releases.value = [];
    }
  } catch (e: any) {
    error.value = e.message || t("加载环境列表失败", "Failed to load environments");
  }
}

async function selectEnv(env: any) {
  selectedEnv.value = env;
  workloads.value = null;
  logLines.value = [];
  logStreamError.value = "";
  pendingNewLines.value = 0;
  selectedLogPod.value = "";
  selectedLogContainer.value = "";
  logContainers.value = [];
  stopLogStream();
  try {
    const res = await request<{ items: any[] }>(
      `/environments/${encodeURIComponent(env.id)}/releases`,
    );
    releases.value = res.items || [];
  } catch (e: any) {
    error.value = e.message || t("加载发布记录失败", "Failed to load releases");
  }
  await loadWorkloadsAndLogs(false);
}

function stopLogStream() {
  if (logReconnectTimer !== null) {
    window.clearTimeout(logReconnectTimer);
    logReconnectTimer = null;
  }
  if (logStreamAbort) {
    const ac = logStreamAbort;
    logStreamAbort = null;
    ac.abort();
  }
  loadingLogs.value = false;
  logStreamStatus.value = "idle";
}

function scrollLogsToBottom() {
  nextTick(() => {
    const el = logPreRef.value;
    if (!el) return;
    programmaticScroll = true;
    el.scrollTop = el.scrollHeight;
    window.requestAnimationFrame(() => {
      programmaticScroll = false;
    });
  });
}

function toggleLogAutoScroll() {
  if (logAutoScroll.value) {
    logAutoScroll.value = false;
    return;
  }
  logAutoScroll.value = true;
  pendingNewLines.value = 0;
  scrollLogsToBottom();
}

function handleLogScroll() {
  if (programmaticScroll) return;
  const el = logPreRef.value;
  if (!el) return;
  const distFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
  if (distFromBottom > 32 && logAutoScroll.value) {
    logAutoScroll.value = false;
  } else if (distFromBottom <= 16 && !logAutoScroll.value) {
    logAutoScroll.value = true;
    pendingNewLines.value = 0;
  }
}

function clearLogs() {
  logLines.value = [];
  pendingNewLines.value = 0;
}

async function loadWorkloadsAndLogs(withSpinner = true) {
  if (!selectedEnv.value) return;
  if (withSpinner) loadingWorkloads.value = true;
  try {
    const wl = await request<any>(
      `/environments/${encodeURIComponent(selectedEnv.value.id)}/workloads`,
    );
    workloads.value = wl;
    if (wl?.target_kind === "kubernetes" && wl.pods?.length) {
      let podChanged = false;
      const curPod = wl.pods.find((p: any) => p.name === selectedLogPod.value);
      const hasHealthyPod = wl.pods.some(
        (p: any) => p.ready || String(p.phase || "").toLowerCase() === "running",
      );
      if (
        !curPod ||
        (!curPod.ready &&
          String(curPod.phase || "").toLowerCase() !== "running" &&
          hasHealthyPod)
      ) {
        const runningPod =
          wl.pods.find(
            (p: any) => p.ready || String(p.phase || "").toLowerCase() === "running",
          ) || wl.pods[0];
        if (selectedLogPod.value !== runningPod.name) {
          podChanged = true;
        }
        selectedLogPod.value = runningPod.name;
        logContainers.value = runningPod.containers || [];
        selectedLogContainer.value = logContainers.value[0] || "";
      } else {
        logContainers.value = curPod.containers || [];
      }
      if (
        inAppDetail.value &&
        envTab.value === "runtime" &&
        (podChanged || logStreamStatus.value !== "live")
      ) {
        void startLogStream(true);
      }
    } else {
      stopLogStream();
    }
  } catch (e: any) {
    workloads.value = { reachable: false, pods: [], events: [], error: e.message };
  } finally {
    if (withSpinner) loadingWorkloads.value = false;
  }
}

async function startLogStream(resetBuffer = true) {
  stopLogStream();
  if (!selectedEnv.value || selectedEnv.value.target_kind !== "kubernetes") return;
  if (!inAppDetail.value || envTab.value !== "runtime") return;
  if (!selectedLogPod.value && !(workloads.value?.pods?.length)) return;

  if (resetBuffer) {
    logLines.value = [];
    pendingNewLines.value = 0;
  }
  logStreamError.value = "";
  logStreamStatus.value = "connecting";
  loadingLogs.value = true;

  const envId = selectedEnv.value.id;
  const q = new URLSearchParams({
    tail: String(logTailLines.value || 200),
    timestamps: logTimestamps.value ? "true" : "false",
  });
  if (selectedLogPod.value) q.set("pod", selectedLogPod.value);
  if (selectedLogContainer.value) q.set("container", selectedLogContainer.value);

  const ac = new AbortController();
  logStreamAbort = ac;
  let sawStreamError = false;

  try {
    await streamSSE(
      `/environments/${encodeURIComponent(envId)}/logs/stream?${q.toString()}`,
      {
        onOpen: () => {
          if (logStreamAbort !== ac || ac.signal.aborted) return;
          loadingLogs.value = false;
        },
        onEvent: (eventName, dataStr) => {
          if (logStreamAbort !== ac || ac.signal.aborted) return;
          if (eventName === "meta") {
            try {
              const meta = JSON.parse(dataStr);
              if (meta.pod) selectedLogPod.value = meta.pod;
              if (Array.isArray(meta.containers)) logContainers.value = meta.containers;
              if (meta.container) selectedLogContainer.value = meta.container;
            } catch {
              // ignore malformed meta payload
            }
            logStreamStatus.value = "live";
            loadingLogs.value = false;
          } else if (eventName === "log") {
            let incoming: string[] = [];
            try {
              const payload = JSON.parse(dataStr);
              if (Array.isArray(payload?.lines)) {
                incoming = payload.lines.map((x: unknown) => String(x));
              }
            } catch {
              if (dataStr) incoming = [dataStr];
            }
            if (!incoming.length) return;
            const maxLines = logAutoScroll.value ? 5000 : 20000;
            const merged = logLines.value.concat(incoming);
            logLines.value =
              merged.length > maxLines ? merged.slice(merged.length - maxLines) : merged;
            if (logAutoScroll.value) {
              scrollLogsToBottom();
            } else {
              pendingNewLines.value += incoming.length;
            }
          } else if (eventName === "end") {
            logStreamStatus.value = "ended";
          } else if (eventName === "error") {
            sawStreamError = true;
            try {
              const errObj = JSON.parse(dataStr);
              logStreamError.value =
                errObj?.message || t("日志流已断开", "Log stream disconnected");
            } catch {
              logStreamError.value =
                dataStr || t("日志流已断开", "Log stream disconnected");
            }
            logStreamStatus.value = "error";
          }
        },
      },
      ac.signal,
    );
    if (logStreamAbort === ac && !ac.signal.aborted && !sawStreamError) {
      logStreamStatus.value = "ended";
      if (logAutoScroll.value) {
        logReconnectTimer = window.setTimeout(() => {
          if (
            inAppDetail.value &&
            envTab.value === "runtime" &&
            selectedEnv.value?.target_kind === "kubernetes"
          ) {
            void loadWorkloadsAndLogs(false);
          }
        }, 2500);
      }
    }
  } catch (e: any) {
    if (logStreamAbort !== ac || ac.signal.aborted || e?.name === "AbortError") return;
    logStreamStatus.value = "error";
    logStreamError.value =
      e?.message || t("连接实时日志流失败", "Failed to connect live log stream");
  } finally {
    if (logStreamAbort === ac && !ac.signal.aborted) {
      loadingLogs.value = false;
    }
  }
}

function selectPodForLogs(pod: any) {
  selectedLogPod.value = pod.name;
  logContainers.value = pod.containers || [];
  selectedLogContainer.value = logContainers.value[0] || "";
  void startLogStream(true);
}

watch(envTab, (tabVal) => {
  if (
    tabVal === "runtime" &&
    inAppDetail.value &&
    selectedEnv.value?.target_kind === "kubernetes" &&
    (selectedLogPod.value || workloads.value?.pods?.length)
  ) {
    void startLogStream(true);
  } else {
    stopLogStream();
  }
});

watch(inAppDetail, (inDetail) => {
  if (!inDetail) {
    stopLogStream();
  }
});

watch(logFilter, () => {
  if (logAutoScroll.value) {
    scrollLogsToBottom();
  }
});

async function copyLogs() {
  if (!filteredLiveLogs.value) return;
  try {
    await navigator.clipboard.writeText(filteredLiveLogs.value);
    ElMessage.success(t("日志已复制", "Logs copied"));
  } catch {
    ElMessage.warning(t("请手动选择复制日志", "Clipboard unavailable"));
  }
}

function downloadLogs() {
  const text = filteredLiveLogs.value || "";
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${selectedLogPod.value || selectedEnv.value?.name || "app"}.log`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function restartCurrentEnv() {
  if (!selectedEnv.value) return;
  try {
    await ElMessageBox.confirm(
      t(
        `确认对环境 ${selectedEnv.value.name} 执行滚动重启？`,
        `Trigger rolling restart for ${selectedEnv.value.name}?`,
      ),
      t("确认重启", "Confirm Restart"),
      {
        type: "warning",
        confirmButtonText: t("确认重启", "Restart"),
        cancelButtonText: t("取消", "Cancel"),
      },
    );
  } catch {
    return;
  }
  busyOp.value = true;
  try {
    await post(`/environments/${encodeURIComponent(selectedEnv.value.id)}/restart`, {});
    ElMessage.success(t("已触发 Kubernetes 滚动重启", "Rolling restart triggered"));
    await loadWorkloadsAndLogs(true);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyOp.value = false;
  }
}

function openScaleDialog() {
  scaleReplicasTarget.value = Number(workloads.value?.deployment?.replicas ?? 1);
  showScaleDialog.value = true;
}

async function saveEnvScale() {
  if (!selectedEnv.value) return;
  busyOp.value = true;
  try {
    await post(`/environments/${encodeURIComponent(selectedEnv.value.id)}/scale`, {
      replicas: Number(scaleReplicasTarget.value),
    });
    ElMessage.success(
      t(`已调整副本数为 ${scaleReplicasTarget.value}`, `Scaled replicas to ${scaleReplicasTarget.value}`),
    );
    showScaleDialog.value = false;
    await loadWorkloadsAndLogs(true);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    busyOp.value = false;
  }
}

async function createApp() {
  if (!s.projectId || !appName.value.trim()) {
    ElMessage.warning(t("请填写应用名称", "Please enter an application name"));
    return;
  }
  const slugVal = appSlug.value.trim() || deriveSlug(appName.value);
  if (!/^[a-z][a-z0-9-]{1,47}$/.test(slugVal)) {
    ElMessage.warning(
      t(
        "应用标识 Slug 须为小写字母开头、由小写字母/数字/短横线组成（2-48位）",
        "Slug must start with lowercase letter and contain [a-z0-9-] (2-48 chars)",
      ),
    );
    return;
  }
  submitting.value = true;
  try {
    const created = await post<any>(
      `/projects/${encodeURIComponent(s.projectId)}/applications`,
      {
        name: appName.value.trim(),
        slug: slugVal,
        description: appDesc.value.trim(),
        default_registry_repository_id: appDefaultRepoId.value || undefined,
        default_image_tag: appDefaultTag.value.trim() || undefined,
      },
    );
    if (created?.id && createInitEnv.value && initEnvName.value.trim()) {
      await post(`/applications/${encodeURIComponent(created.id)}/environments`, {
        name: initEnvName.value.trim(),
        target_kind: initEnvTargetKind.value,
        cluster_id: (initEnvClusterId.value || "").trim() || undefined,
        namespace:
          initEnvTargetKind.value === "kubernetes"
            ? (initEnvNamespace.value.trim() || "default")
            : undefined,
        docker_node_id:
          initEnvTargetKind.value === "docker"
            ? initEnvDockerNodeId.value.trim()
            : undefined,
        deploy_strategy: initEnvStrategy.value,
        require_approval: false,
      });
    }
    ElMessage.success(t("应用已创建", "Application created"));
    showCreateAppDialog.value = false;
    await loadAll();
    if (created?.id) await openAppDetail(created);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function saveAppEdit() {
  if (!editAppTarget.value || !editAppName.value.trim()) return;
  submitting.value = true;
  try {
    const updated = await patch<any>(
      `/applications/${encodeURIComponent(editAppTarget.value.id)}`,
      {
        name: editAppName.value.trim(),
        description: editAppDesc.value.trim(),
        default_registry_repository_id: editAppRepoId.value || "",
        default_image_tag: editAppTag.value.trim() || "",
      },
    );
    showEditAppDialog.value = false;
    ElMessage.success(t("应用配置已更新", "Application updated"));
    if (selectedApp.value?.id === updated?.id) {
      selectedApp.value = updated;
    }
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function removeApp(app: any) {
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除应用「${app.name}」及其运行环境与历史发布记录吗？（正在部署中的环境无法删除）`,
        `Delete application "${app.name}" and its environments/releases?`,
      ),
      t("删除应用", "Delete Application"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/applications/${encodeURIComponent(app.id)}`);
    ElMessage.success(t("应用已删除", "Application deleted"));
    if (selectedApp.value?.id === app.id) {
      selectedApp.value = null;
      inAppDetail.value = false;
    }
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function createEnvironment() {
  if (!selectedApp.value || !envName.value.trim()) {
    ElMessage.warning(t("请填写运行环境名称", "Please enter an environment name"));
    return;
  }
  submitting.value = true;
  try {
    await post(`/applications/${encodeURIComponent(selectedApp.value.id)}/environments`, {
      name: envName.value.trim(),
      target_kind: envTargetKind.value,
      cluster_id: (envClusterId.value || "").trim() || undefined,
      namespace:
        envTargetKind.value === "kubernetes"
          ? envNamespace.value.trim()
          : undefined,
      docker_node_id:
        envTargetKind.value === "docker"
          ? envDockerNodeId.value.trim()
          : undefined,
      deploy_strategy: envStrategy.value,
      require_approval: false,
    });
    ElMessage.success(t("运行环境已创建", "Environment created"));
    envName.value = "";
    showCreateEnvDialog.value = false;
    await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function saveEnvEdit() {
  if (!editEnvTarget.value || !editEnvName.value.trim()) return;
  submitting.value = true;
  try {
    const updated = await patch<any>(
      `/environments/${encodeURIComponent(editEnvTarget.value.id)}`,
      {
        name: editEnvName.value.trim(),
        cluster_id:
          editEnvTarget.value.target_kind === "kubernetes"
            ? editEnvClusterId.value.trim()
            : undefined,
        namespace:
          editEnvTarget.value.target_kind === "kubernetes"
            ? editEnvNamespace.value.trim()
            : undefined,
        docker_node_id:
          editEnvTarget.value.target_kind === "docker"
            ? editEnvDockerNodeId.value.trim()
            : undefined,
        deploy_strategy: editEnvStrategy.value,
      },
    );
    ElMessage.success(t("环境配置已更新", "Environment updated"));
    showEditEnvDialog.value = false;
    if (selectedEnv.value?.id === updated.id) selectedEnv.value = updated;
    if (selectedApp.value) await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  } finally {
    submitting.value = false;
  }
}

async function deleteCurrentEnv() {
  if (!selectedEnv.value) return;
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除运行环境 ${selectedEnv.value.name} 及其发布代次记录？已部署到集群的工作负载不会被强行清理。`,
        `Delete environment ${selectedEnv.value.name} and its release history? Running workloads in the cluster remain untouched.`,
      ),
      t("删除运行环境", "Delete Environment"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/environments/${encodeURIComponent(selectedEnv.value.id)}`);
    ElMessage.success(t("运行环境已删除", "Environment deleted"));
    selectedEnv.value = null;
    releases.value = [];
    workloads.value = null;
    stopLogStream();
    if (selectedApp.value) await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function deleteConfigVersion(cfg: any) {
  try {
    await ElMessageBox.confirm(
      t(`确认删除配置 ${cfg.name} v${cfg.version}？`, `Delete config ${cfg.name} v${cfg.version}?`),
      t("删除配置版本", "Delete Config"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/configs/${encodeURIComponent(cfg.id)}`);
    ElMessage.success(t("配置版本已删除", "Config version deleted"));
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function deleteSecretVersion(sec: any) {
  try {
    await ElMessageBox.confirm(
      t(`确认删除机密 ${sec.name} v${sec.version}？`, `Delete secret ${sec.name} v${sec.version}?`),
      t("删除加密机密", "Delete Secret"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/secrets/${encodeURIComponent(sec.id)}`);
    ElMessage.success(t("机密版本已删除", "Secret version deleted"));
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function createConfig() {
  if (!s.projectId || !cfgName.value.trim()) {
    ElMessage.warning(t("请填写配置名称", "Please enter a config name"));
    return;
  }
  submitting.value = true;
  try {
    const parsed = JSON.parse(cfgDataText.value || "{}");
    await post(`/projects/${encodeURIComponent(s.projectId)}/configs`, {
      name: cfgName.value.trim(),
      data: parsed,
    });
    ElMessage.success(t("不可变配置版本已创建", "Immutable config version created"));
    cfgName.value = "";
    showCreateConfigDialog.value = false;
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message || t("配置 JSON 格式无效", "Invalid config JSON"));
  } finally {
    submitting.value = false;
  }
}

async function createSecret() {
  if (!s.projectId || !secName.value.trim()) {
    ElMessage.warning(t("请填写机密名称", "Please enter a secret name"));
    return;
  }
  submitting.value = true;
  try {
    const parsed = JSON.parse(secDataText.value || "{}");
    await post(`/projects/${encodeURIComponent(s.projectId)}/secrets`, {
      name: secName.value.trim(),
      data: parsed,
    });
    ElMessage.success(t("加密机密版本已创建", "Encrypted secret version created"));
    secName.value = "";
    showCreateSecretDialog.value = false;
    await loadAll();
  } catch (e: any) {
    ElMessage.error(e.message || t("机密 JSON 格式无效", "Invalid secret JSON"));
  } finally {
    submitting.value = false;
  }
}

async function createRelease() {
  if (!selectedEnv.value) return;
  if (!(relRepoId.value || "").trim() || !relDigest.value.trim()) {
    ElMessage.warning(
      t("请选择镜像仓库与版本标签或输入 Digest", "Select OCI repository & tag or enter image digest"),
    );
    return;
  }
  submitting.value = true;
  try {
    const resources = JSON.parse(relResourcesText.value || "[]");
    const repoObj = repoById(relRepoId.value);
    const imageRef = repoObj
      ? `${location.host}/${repoObj.full_path}@${relDigest.value.trim()}`
      : "";
    const manifest: Record<string, any> = {
      replicas: Number(relReplicas.value || 1),
      memory_limit: relMemoryLimit.value || "256Mi",
    };
    if (imageRef) manifest.image_ref = imageRef;
    if (relContainerPort.value && relContainerPort.value > 0) {
      manifest.container_port = Number(relContainerPort.value);
    }
    if (relNodePort.value && relNodePort.value >= 30000 && relNodePort.value <= 32767) {
      manifest.node_port = Number(relNodePort.value);
    }
    await post(`/environments/${encodeURIComponent(selectedEnv.value.id)}/releases`, {
      registry_repository_id: (relRepoId.value || "").trim(),
      image_digest: relDigest.value.trim(),
      config_version_id: (relConfigId.value || "").trim() || undefined,
      secret_version_id: (relSecretId.value || "").trim() || undefined,
      manifest,
      resources,
    });
    ElMessage.success(t("发布已提交执行", "Immutable release submitted"));
    showCreateReleaseDialog.value = false;
    await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message || t("创建发布失败", "Failed to create release"));
  } finally {
    submitting.value = false;
  }
}

async function rollbackRelease(releaseId: string) {
  if (!selectedEnv.value) return;
  if (selectedEnv.value.current_release_id === releaseId) return;
  const originId = selectedEnv.value.current_release_id || releaseId;
  try {
    await post(`/releases/${encodeURIComponent(originId)}/rollback`, {
      target_release_id: releaseId,
    });
    ElMessage.success(t("已发起代次回滚", "Generation rollback initiated"));
    await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

async function refreshEnvState() {
  if (!selectedApp.value) return;
  await selectApp(selectedApp.value);
  ElMessage.success(t("环境状态已刷新", "Environment status refreshed"));
}

async function reconcileEnv(healthy: boolean) {
  if (!selectedEnv.value) return;
  try {
    await post(`/environments/${encodeURIComponent(selectedEnv.value.id)}/reconcile`, {
      target_state_healthy: healthy,
    });
    ElMessage.success(
      healthy
        ? t("已确认目标状态健康", "Target state confirmed healthy")
        : t("已触发环境校准与冻结合查", "Environment reconciliation & freeze check triggered"),
    );
    await selectApp(selectedApp.value);
  } catch (e: any) {
    ElMessage.error(e.message);
  }
}

onMounted(loadAll);
onUnmounted(stopLogStream);
watch(
  () => s.projectId,
  () => {
    stopLogStream();
    selectedApp.value = null;
    inAppDetail.value = false;
    loadAll();
  },
);
defineExpose({
  openCreateApp: () => {
    tab.value = "apps";
    openCreateAppDialog();
  },
  openCreateRelease: () => {
    tab.value = "apps";
    if (!selectedEnv.value) {
      if (!selectedApp.value) {
        openCreateAppDialog();
        ElMessage.info(
          t("请先创建应用与运行环境后再发起发布", "Create an application and environment before releasing"),
        );
      } else {
        openCreateEnvDialog();
        ElMessage.info(t("请先添加运行环境后再发起发布", "Add an environment before releasing"));
      }
      return;
    }
    openCreateReleaseDialog();
  },
});
</script>

<template>
  <section class="panel detail-body" v-if="!s.projectId">
    <Empty
      :title="t('请先选择项目', 'Select a Project First')"
      :description="
        t(
          '请在项目管理中创建或选择一个项目，以列表化管理应用、绑定默认镜像仓库与环境并触发发布。',
          'Create or select a project to manage applications, default image bindings, environments, and releases.',
        )
      "
      icon="Folder"
    />
  </section>

  <template v-else>
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <div v-if="!inAppDetail || !selectedApp" class="workspace-tabs-bar mb">
      <div class="tabs">
        <button :class="{ active: tab === 'apps' }" @click="tab = 'apps'">
          {{ t("应用与发布", "Applications & Releases") }} ({{ apps.length }})
        </button>
        <button :class="{ active: tab === 'configs' }" @click="tab = 'configs'">
          {{ t("配置版本", "Config Versions") }} ({{ configs.length }})
        </button>
        <button :class="{ active: tab === 'secrets' }" @click="tab = 'secrets'">
          {{ t("加密机密", "Secrets") }} ({{ secrets.length }})
        </button>
      </div>
      <div class="row-actions">
        <button class="btn small" @click="loadAll" :disabled="loading">
          <Icon name="RefreshCw" :size="13" />
          {{ t("刷新", "Refresh") }}
        </button>
      </div>
    </div>

    <!-- APPLICATIONS LIST VIEW -->
    <template v-if="tab === 'apps'">
      <section v-if="!inAppDetail || !selectedApp" class="panel detail-body">
        <div class="ui-toolbar">
          <div>
            <h2>{{ t("应用列表", "Applications") }}</h2>
            <p class="form-hint">
              {{
                t(
                  "新建应用时可直接绑定镜像仓库、默认版本标签与运行环境；点击任意应用进入多环境发布历史与回滚控制。",
                  "Bind an OCI image repository and environment right when creating an app. Click any row to manage deployments and rollbacks.",
                )
              }}
            </p>
          </div>
          <div class="row-actions">
            <el-input
              v-model="appQuery"
              clearable
              :placeholder="t('搜索应用名称、标识或说明…', 'Search applications…')"
              style="width: 240px"
            />
            <button class="btn primary small" @click="openCreateAppDialog">
              <Icon name="Plus" :size="13" />
              {{ t("新建应用", "New App") }}
            </button>
          </div>
        </div>

        <Empty
          v-if="!apps.length"
          :title="t('暂无应用', 'No Applications')"
          :description="
            t(
              '点击右上角「新建应用」，选择对应的镜像仓库与 K8s/Docker 部署环境，即可一键发布上线。',
              'Click New App to bind an OCI image repository and target cluster/Docker environment.',
            )
          "
          icon="Rocket"
        />

        <div v-else class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("应用名称 / 标识", "Application / Slug") }}</th>
                <th>{{ t("绑定镜像仓库与标签", "Default Image Source") }}</th>
                <th>{{ t("运行环境", "Environments") }}</th>
                <th>{{ t("说明", "Description") }}</th>
                <th>{{ t("创建时间", "Created At") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="app in filteredApps" :key="app.id">
                <td>
                  <button class="text-button repo-link" @click="openAppDetail(app)">
                    <Icon name="Rocket" :size="14" />
                    <b>{{ app.name }}</b>
                  </button>
                  <div class="muted" style="font-size:11px"><code>{{ app.slug }}</code> · r{{ app.revision }}</div>
                </td>
                <td>
                  <template v-if="app.default_registry_repository_id">
                    <code class="code-chip">{{ repoLabelById(app.default_registry_repository_id) }}</code>
                    <Badge v-if="app.default_image_tag" :text="app.default_image_tag" tone="primary" />
                  </template>
                  <span v-else class="muted">{{ t("未绑定（发布时选择）", "Select on release") }}</span>
                </td>
                <td>
                  <div v-if="(appEnvsMap[app.id] || []).length" class="env-pills">
                    <span v-for="ev in appEnvsMap[app.id]" :key="ev.id" class="env-pill">
                      {{ ev.name }} · {{ tRuntime(ev.target_kind) }}
                    </span>
                  </div>
                  <span v-else class="muted">{{ t("未配置环境", "No environments") }}</span>
                </td>
                <td class="muted item-desc">{{ app.description || "—" }}</td>
                <td class="muted">{{ formatDateTime(app.created_at) }}</td>
                <td>
                  <div class="row-actions">
                    <button class="text-button" @click="openAppDetail(app)">
                      <Icon name="Eye" :size="13" />
                      {{ t("进入详情", "Manage") }}
                    </button>
                    <button class="text-button" @click="openEditAppDialog(app)">
                      <Icon name="Pencil" :size="13" />
                      {{ t("编辑", "Edit") }}
                    </button>
                    <button class="text-button danger-text" @click="removeApp(app)">
                      <Icon name="Trash2" :size="13" />
                      {{ t("删除", "Delete") }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- APPLICATION DETAIL VIEW -->
      <section v-else class="panel detail-body">
        <div class="crumb-bar mb">
          <button class="btn small" @click="inAppDetail = false">
            <Icon name="ArrowLeft" :size="13" />
            {{ t("返回应用列表", "Back to Applications") }}
          </button>
          <div class="crumb-title">
            <h2>{{ selectedApp.name }}</h2>
            <code class="code-chip">{{ selectedApp.slug }}</code>
            <code v-if="selectedApp.default_registry_repository_id" class="code-chip">
              {{ repoLabelById(selectedApp.default_registry_repository_id) }}{{ selectedApp.default_image_tag ? ":" + selectedApp.default_image_tag : "" }}
            </code>
          </div>
          <div class="row-actions" style="margin-left: auto">
            <button class="btn small" @click="openCreateEnvDialog">
              <Icon name="Plus" :size="13" />
              {{ t("新建环境", "New Env") }}
            </button>
          </div>
        </div>

        <div v-if="!environments.length" class="mb">
          <Empty
            :title="t('该应用尚未绑定部署环境', 'No Deployment Environments')"
            :description="t('请点击右上角「新建环境」绑定 Kubernetes 集群或 Docker 主机。', 'Click New Env to bind a Kubernetes cluster or Docker host.')"
            icon="Server"
          />
        </div>
        <template v-else>
          <div class="env-strip mb">
            <button
              v-for="ev in environments"
              :key="ev.id"
              class="env-card"
              :class="{ active: selectedEnv?.id === ev.id }"
              @click="selectEnv(ev)"
            >
              <div class="env-card-head">
                <b>{{ ev.name }}</b>
                <Badge :text="tStatus(ev.status)" :tone="toneForStatus(ev.status)" />
              </div>
              <small class="muted">
                {{ tRuntime(ev.target_kind) }} ·
                {{ ev.target_kind === "kubernetes" ? `${t("命名空间", "NS")}: ${ev.namespace}` : ev.docker_node_id.slice(0, 12) }} ·
                {{ t("下一代次", "Next") }} #{{ ev.next_generation }}
              </small>
            </button>
          </div>

          <template v-if="selectedEnv">
            <div v-if="selectedEnv.status === 'unknown_frozen'" class="notice warning mb">
              <Icon name="TriangleAlert" :size="15" />
              <span>
                {{
                  t(
                    "该环境因部署结果超时未确认而处于状态冻结，请在核实线上实际状态后点击右侧「确认线上健康并解冻」或「标记异常并解冻」。",
                    "This environment is frozen due to an uncertain deployment result. Verify the actual cluster/host state, then confirm healthy or mark failed to unfreeze.",
                  )
                }}
              </span>
            </div>

            <div class="ui-subcard mb env-summary-head">
              <div class="env-summary-title">
                <h3>{{ selectedApp.name }} / {{ selectedEnv.name }}</h3>
                <span class="form-hint">
                  <template v-if="currentRelease">
                    {{ t(`当前在用: #${currentRelease.generation}`, `Active: #${currentRelease.generation}`) }} ·
                  </template>
                  {{ t("发布策略", "Strategy") }}: {{ tStrategy(selectedEnv.deploy_strategy) }}
                </span>
              </div>
              <div class="row-actions">
                <button
                  class="btn primary small"
                  :disabled="selectedEnv.status === 'unknown_frozen'"
                  @click="openCreateReleaseDialog"
                >
                  <Icon name="Rocket" :size="13" />
                  {{ t("发起发布", "Deploy Release") }}
                </button>
                <template v-if="selectedEnv.status === 'unknown_frozen'">
                  <button class="btn small" @click="reconcileEnv(true)">
                    <Icon name="Check" :size="13" />
                    {{ t("确认线上健康并解冻", "Confirm Healthy & Unfreeze") }}
                  </button>
                  <button class="btn small" @click="reconcileEnv(false)">
                    <Icon name="TriangleAlert" :size="13" />
                    {{ t("标记异常并解冻", "Mark Failed & Unfreeze") }}
                  </button>
                </template>
                <button v-else class="btn small" @click="refreshEnvState">
                  <Icon name="RefreshCw" :size="13" />
                  {{ t("刷新状态", "Refresh Status") }}
                </button>
                <button class="btn small" @click="openEditEnvDialog(selectedEnv)">
                  <Icon name="Pencil" :size="13" />
                  {{ t("编辑环境", "Edit") }}
                </button>
                <button class="btn small danger" @click="deleteCurrentEnv">
                  <Icon name="Trash2" :size="13" />
                  {{ t("删除环境", "Delete") }}
                </button>
              </div>
            </div>

            <div class="row-actions mb">
              <button
                type="button"
                class="btn small"
                :class="{ primary: envTab === 'runtime' }"
                @click="envTab = 'runtime'"
              >
                <Icon name="Terminal" :size="13" />
                {{ t("运行态与实时日志", "Runtime & Live Logs") }}
              </button>
              <button
                type="button"
                class="btn small"
                :class="{ primary: envTab === 'releases' }"
                @click="envTab = 'releases'"
              >
                <Icon name="ScrollText" :size="13" />
                {{ t(`发布代次与回滚 (${releases.length})`, `Releases & Rollback (${releases.length})`) }}
              </button>
            </div>

            <template v-if="envTab === 'runtime'">
              <template v-if="selectedEnv.target_kind === 'kubernetes'">
                <div v-if="workloads && !workloads.reachable && workloads.error" class="notice danger mb">
                  <Icon name="TriangleAlert" :size="15" />
                  <span>{{ workloads.error }}</span>
                </div>

                <div class="ui-subcard mb deploy-summary-bar">
                  <div>
                    <div class="inline" style="flex-wrap:wrap">
                      <strong>
                        Deployment:
                        <code>{{ workloads?.deployment?.name || workloads?.deployment_name || selectedApp?.slug }}</code>
                      </strong>
                      <span class="code-chip">ns: {{ workloads?.namespace || selectedEnv.namespace || 'default' }}</span>
                      <Badge
                        v-if="workloads?.deployment"
                        :text="`${workloads.deployment.ready_replicas ?? 0}/${workloads.deployment.replicas ?? 0} Ready`"
                        :tone="(workloads.deployment.ready_replicas || 0) >= (workloads.deployment.replicas || 1) ? 'success' : 'warning'"
                      />
                    </div>
                    <div class="form-hint" style="margin-top:4px">
                      <template v-if="workloads?.deployment?.images?.length">
                        {{ t("运行镜像", "Images") }}:
                        <code>{{ workloads.deployment.images.join(', ') }}</code>
                      </template>
                      <template v-else-if="workloads?.deployment">
                        {{ t("已部署就绪，等待 Pod 汇报容器镜像", "Deployment inspected.") }}
                      </template>
                      <template v-else>
                        {{ loadingWorkloads ? t("正在连接集群读取运行态...", "Loading live cluster workload...") : t("尚未检测到运行中的 Deployment，请先发起发布部署。", "No live Deployment found yet. Deploy a release first.") }}
                      </template>
                    </div>
                  </div>
                  <div class="row-actions">
                    <button
                      type="button"
                      class="btn small"
                      :disabled="busyOp || !workloads?.reachable"
                      @click="openScaleDialog"
                    >
                      <Icon name="Layers" :size="13" />
                      {{ t("扩缩容", "Scale") }}
                    </button>
                    <button
                      type="button"
                      class="btn small"
                      :disabled="busyOp || !workloads?.reachable || !workloads?.deployment"
                      @click="restartCurrentEnv"
                    >
                      <Icon name="RefreshCw" :size="13" />
                      {{ t("滚动重启", "Restart") }}
                    </button>
                    <button
                      type="button"
                      class="btn small"
                      :disabled="loadingWorkloads"
                      @click="loadWorkloadsAndLogs(true)"
                    >
                      <Icon name="Activity" :size="13" />
                      {{ loadingWorkloads ? t("加载中...", "Loading...") : t("刷新运行态", "Refresh") }}
                    </button>
                  </div>
                </div>

                <div class="table-wrap mb" v-if="workloads?.pods?.length">
                  <table>
                    <thead>
                      <tr>
                        <th>Pod</th>
                        <th>{{ t("节点", "Node") }}</th>
                        <th>{{ t("阶段 / 就绪", "Phase / Ready") }}</th>
                        <th>{{ t("重启", "Restarts") }}</th>
                        <th>Pod IP</th>
                        <th>{{ t("操作", "Actions") }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="p in workloads.pods" :key="p.name" :class="{ selected: selectedLogPod === p.name }">
                        <td>
                          <b>{{ p.name }}</b>
                          <small class="block muted" v-if="p.reason">{{ p.reason }}</small>
                        </td>
                        <td class="muted">{{ p.node_name || '—' }}</td>
                        <td>
                          <div class="inline">
                            <Badge :text="p.phase || 'Unknown'" :tone="p.ready ? 'success' : 'warning'" />
                            <span class="muted" style="font-size:12px">{{ p.ready ? 'Ready' : 'NotReady' }}</span>
                          </div>
                        </td>
                        <td>{{ p.restarts ?? 0 }}</td>
                        <td><code class="code-chip">{{ p.pod_ip || '—' }}</code></td>
                        <td>
                          <button type="button" class="text-button" @click="selectPodForLogs(p)">
                            {{ selectedLogPod === p.name ? t("当前日志源", "Viewing Logs") : t("查看日志", "View Logs") }}
                          </button>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div v-if="workloads?.events?.length" class="ui-subcard mb">
                  <strong style="display:block; margin-bottom:6px">{{ t("最近 Kubernetes 事件", "Recent Kubernetes Events") }}</strong>
                  <div style="display:flex; flex-direction:column; gap:4px; font-size:12px">
                    <div v-for="(ev, idx) in workloads.events.slice(0, 6)" :key="idx" class="inline" style="justify-content:space-between; align-items:flex-start">
                      <span>
                        <Badge :text="ev.type || 'Normal'" :tone="ev.type === 'Warning' ? 'warning' : 'muted'" />
                        <b style="margin:0 6px">{{ ev.reason }}</b>
                        <span>{{ ev.message }}</span>
                      </span>
                      <span class="muted" style="white-space:nowrap">{{ ev.count ? `x${ev.count}` : '' }}</span>
                    </div>
                  </div>
                </div>

                <div class="ui-subcard">
                  <div class="log-toolbar mb">
                    <div class="inline" style="flex-wrap:wrap">
                      <strong>{{ t("实时容器日志", "Live Container Logs") }}</strong>
                      <span
                        class="live-log-status"
                        :class="{
                          live: logStreamStatus === 'live' && logAutoScroll,
                          paused: logStreamStatus === 'live' && !logAutoScroll,
                          connecting: logStreamStatus === 'connecting',
                          error: logStreamStatus === 'error',
                          ended: logStreamStatus === 'ended' || logStreamStatus === 'idle',
                        }"
                      >
                        <span class="live-log-dot"></span>
                        <span>
                          <template v-if="logStreamStatus === 'live' && logAutoScroll">
                            {{ t("实时滚动中", "Live") }}
                          </template>
                          <template v-else-if="logStreamStatus === 'live' && !logAutoScroll">
                            {{ t("已暂停滚动", "Scroll Paused") }}
                          </template>
                          <template v-else-if="logStreamStatus === 'connecting'">
                            {{ t("连接中...", "Connecting...") }}
                          </template>
                          <template v-else-if="logStreamStatus === 'error' || logStreamStatus === 'ended'">
                            {{ t("已断开", "Disconnected") }}
                          </template>
                          <template v-else>
                            {{ t("未连接", "Idle") }}
                          </template>
                        </span>
                      </span>
                      <el-select
                        v-if="workloads?.pods?.length"
                        v-model="selectedLogPod"
                        size="small"
                        style="width:220px"
                        @change="() => { const p = (workloads?.pods || []).find((x: any) => x.name === selectedLogPod); if (p) selectPodForLogs(p); else startLogStream(true); }"
                      >
                        <el-option v-for="p in workloads.pods" :key="p.name" :label="p.name" :value="p.name" />
                      </el-select>
                      <el-select
                        v-if="logContainers.length > 1"
                        v-model="selectedLogContainer"
                        size="small"
                        style="width:140px"
                        @change="startLogStream(true)"
                      >
                        <el-option v-for="cn in logContainers" :key="cn" :label="cn" :value="cn" />
                      </el-select>
                      <el-select v-model="logTailLines" size="small" style="width:105px" @change="startLogStream(true)">
                        <el-option :value="50" label="50 行" />
                        <el-option :value="200" label="200 行" />
                        <el-option :value="500" label="500 行" />
                        <el-option :value="1000" label="1000 行" />
                      </el-select>
                    </div>
                    <div class="inline" style="flex-wrap:wrap">
                      <el-input
                        v-model="logFilter"
                        size="small"
                        clearable
                        style="width:160px"
                        :placeholder="t('过滤关键字', 'Filter logs')"
                      />
                      <button
                        type="button"
                        class="btn small"
                        :class="{ primary: !logAutoScroll }"
                        :disabled="!workloads?.pods?.length"
                        @click="toggleLogAutoScroll"
                      >
                        <Icon :name="logAutoScroll ? 'Pause' : 'Play'" :size="12" />
                        {{
                          logAutoScroll
                            ? t("暂停滚动", "Pause Scroll")
                            : pendingNewLines > 0
                              ? t(`继续滚动 (+${pendingNewLines})`, `Resume (+${pendingNewLines})`)
                              : t("继续滚动", "Resume Scroll")
                        }}
                      </button>
                      <button type="button" class="btn small" :disabled="!workloads?.pods?.length" @click="startLogStream(true)">
                        <Icon name="RefreshCw" :size="12" />
                        {{ logStreamStatus === 'connecting' ? t("连接中...", "Connecting...") : t("重连", "Reconnect") }}
                      </button>
                      <button type="button" class="btn small" :disabled="!logLines.length" @click="clearLogs">
                        <Icon name="Trash2" :size="12" />
                        {{ t("清屏", "Clear") }}
                      </button>
                      <button type="button" class="btn small" :disabled="!filteredLiveLogs" @click="copyLogs">
                        <Icon name="ClipboardCheck" :size="12" />
                        {{ t("复制", "Copy") }}
                      </button>
                      <button type="button" class="btn small" :disabled="!filteredLiveLogs" @click="downloadLogs">
                        <Icon name="Download" :size="12" />
                        {{ t("下载", "Download") }}
                      </button>
                    </div>
                  </div>
                  <div v-if="logStreamError" class="notice danger mb">
                    <Icon name="TriangleAlert" :size="14" />
                    <span>{{ logStreamError }}</span>
                  </div>
                  <div class="live-log-wrap">
                    <pre ref="logPreRef" class="live-log-pre" @scroll="handleLogScroll">{{ filteredLiveLogs || (logStreamStatus === 'connecting' || loadingLogs ? t("正在建立实时日志流...", "Connecting to live Pod log stream...") : t("暂无日志输出（实时日志流保持连接中）", "No log output yet (stream active).")) }}</pre>
                    <button
                      v-if="!logAutoScroll"
                      type="button"
                      class="live-log-jump-btn"
                      @click="toggleLogAutoScroll"
                    >
                      ↓
                      {{
                        pendingNewLines > 0
                          ? t(`继续滚动 · ${pendingNewLines} 条新日志`, `Resume · ${pendingNewLines} new`)
                          : t("回到底部并继续滚动", "Jump to bottom & resume")
                      }}
                    </button>
                  </div>
                </div>
              </template>

              <template v-else>
                <div class="ui-subcard mb deploy-summary-bar">
                  <div>
                    <strong>{{ t("Docker 宿主机运行目标", "Docker Host Runtime Target") }}</strong>
                    <div class="form-hint" style="margin-top:4px">
                      {{ t("节点", "Node") }}:
                      <code>{{ workloads?.node?.name || selectedEnv.docker_node_id || '—' }}</code>
                      <template v-if="workloads?.node?.status"> · {{ workloads.node.status }}</template>
                    </div>
                  </div>
                  <button type="button" class="btn small" :disabled="loadingWorkloads" @click="loadWorkloadsAndLogs(true)">
                    <Icon name="RefreshCw" :size="13" />
                    {{ t("刷新状态", "Refresh") }}
                  </button>
                </div>
                <div class="table-wrap" v-if="workloads?.resources?.length">
                  <table>
                    <thead>
                      <tr>
                        <th>{{ t("容器名称", "Container") }}</th>
                        <th>{{ t("镜像 Digest / 状态", "Status") }}</th>
                        <th>{{ t("登记时间", "Created") }}</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="r in workloads.resources" :key="r.id">
                        <td><b>{{ r.logical_name }}</b></td>
                        <td><Badge :text="r.status || 'planned'" :tone="toneForStatus(r.status)" /></td>
                        <td class="muted">{{ formatDateTime(r.created_at) }}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <Empty v-else icon="Container" :title="t('暂无关联 Docker 容器记录', 'No Docker Containers Found')" :description="t('在「发布代次与回滚」发起部署，或在「Docker 节点管理」登记容器归属。', 'Deploy a release or manage containers in Docker Hosts.')" />
              </template>
            </template>

            <div v-else-if="envTab === 'releases'" class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{{ t("代次", "Gen") }}</th>
                    <th>{{ t("镜像 Digest", "Pinned Digest") }}</th>
                    <th>{{ t("配置 / 机密", "Config / Secret") }}</th>
                    <th>{{ t("状态", "Status") }}</th>
                    <th>{{ t("发布时间", "Created") }}</th>
                    <th>{{ t("操作", "Actions") }}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="rel in releases" :key="rel.id" :class="{ selected: isCurrentRelease(rel) }">
                    <td>
                      <div class="inline">
                        <b>#{{ rel.generation }}</b>
                        <Badge v-if="isCurrentRelease(rel)" :text="t('当前在用', 'Active')" tone="primary" />
                        <Badge v-if="rel.rollback_of_release_id" :text="t('回滚', 'Rollback')" tone="muted" />
                      </div>
                    </td>
                    <td><code class="code-chip">{{ shortDigest(rel.image_digest) }}</code></td>
                    <td class="muted">{{ rel.config_version_id ? rel.config_version_id.slice(0, 8) : "—" }} / {{ rel.secret_version_id ? rel.secret_version_id.slice(0, 8) : "—" }}</td>
                    <td><Badge :text="tStatus(rel.status)" :tone="toneForStatus(rel.status)" /></td>
                    <td class="muted">{{ formatDateTime(rel.created_at) }}</td>
                    <td>
                      <span v-if="isCurrentRelease(rel)" class="muted">{{ t("当前在线版本", "Currently Active") }}</span>
                      <button
                        v-else-if="rel.status === 'healthy' || rel.status === 'rolled_back'"
                        class="text-button"
                        @click="rollbackRelease(rel.id)"
                      >
                        {{ t("回滚至此版本", "Rollback Here") }}
                      </button>
                      <span v-else class="muted">—</span>
                    </td>
                  </tr>
                  <tr v-if="!releases.length">
                    <td colspan="6" class="muted" style="text-align:center; padding:24px">
                      {{ t("当前环境暂无发布记录，点击上方「发起发布」即可从仓库选择镜像部署。", "No releases yet in this environment. Click Deploy Release above.") }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
        </template>
      </section>
    </template>

    <!-- CONFIGS TAB -->
    <section v-else-if="tab === 'configs'" class="panel detail-body">
      <div class="ui-toolbar">
        <h2>{{ t("不可变配置版本", "Immutable Config Versions") }}</h2>
        <button class="btn primary small" @click="showCreateConfigDialog = true">
          <Icon name="Plus" :size="13" />
          {{ t("新建配置版本", "New Config") }}
        </button>
      </div>
      <div class="table-wrap" v-if="configs.length">
        <table>
          <thead><tr><th>{{ t("名称", "Name") }}</th><th>{{ t("版本", "Version") }}</th><th>Hash</th><th>{{ t("创建时间", "Created") }}</th><th>{{ t("操作", "Actions") }}</th></tr></thead>
          <tbody>
            <tr v-for="c in configs" :key="c.id">
              <td><b>{{ c.name }}</b></td>
              <td><code class="code-chip">v{{ c.version }}</code></td>
              <td><code class="code-chip">{{ shortDigest(c.content_hash) }}</code></td>
              <td class="muted">{{ formatDateTime(c.created_at) }}</td>
              <td><button type="button" class="text-button danger-text" @click="deleteConfigVersion(c)">{{ t("删除", "Delete") }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty v-else :title="t('暂无配置版本', 'No Config Versions')" :description="t('创建版本化配置 JSON，在应用发布时安全注入为容器环境变量。', 'Create immutable config JSON to inject as environment variables on release.')" icon="Settings" />
    </section>

    <!-- SECRETS TAB -->
    <section v-else class="panel detail-body">
      <div class="ui-toolbar">
        <h2>{{ t("加密机密版本", "Encrypted Secret Versions") }}</h2>
        <button class="btn primary small" @click="showCreateSecretDialog = true">
          <Icon name="LockKeyhole" :size="13" />
          {{ t("新建加密机密", "New Secret") }}
        </button>
      </div>
      <div class="table-wrap" v-if="secrets.length">
        <table>
          <thead><tr><th>{{ t("名称", "Name") }}</th><th>{{ t("版本", "Version") }}</th><th>{{ t("加密状态", "Encryption") }}</th><th>{{ t("创建时间", "Created") }}</th><th>{{ t("操作", "Actions") }}</th></tr></thead>
          <tbody>
            <tr v-for="sec in secrets" :key="sec.id">
              <td><b>{{ sec.name }}</b></td>
              <td><code class="code-chip">v{{ sec.version }}</code></td>
              <td><Badge :text="t('AEAD 密文落盘', 'Encrypted')" tone="success" /></td>
              <td class="muted">{{ formatDateTime(sec.created_at) }}</td>
              <td><button type="button" class="text-button danger-text" @click="deleteSecretVersion(sec)">{{ t("删除", "Delete") }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty v-else :title="t('暂无加密机密', 'No Secrets')" :description="t('创建加密机密版本（密钥/数据库连接串等），支持只注入不回显明文。', 'Create encrypted secret versions for passwords and API keys.')" icon="LockKeyhole" />
    </section>

    <!-- ALL-IN-ONE CREATE APPLICATION DIALOG -->
    <el-dialog v-model="showCreateAppDialog" :title="t('新建应用与部署绑定', 'New Application')" width="640px" destroy-on-close>
      <div class="form-grid">
        <div class="form-field">
          <span>{{ t("应用名称", "App Name") }}</span>
          <el-input v-model="appName" :placeholder="t('例如 Java Web 订单服务', 'e.g. Order Service')" />
        </div>
        <div class="form-field">
          <span>{{ t("应用标识 Slug", "Slug") }}</span>
          <el-input v-model="appSlug" class="mono-input" placeholder="order-service" />
        </div>
        <div class="form-field span-2">
          <span>{{ t("应用说明（可选）", "Description") }}</span>
          <el-input v-model="appDesc" />
        </div>
        <div class="form-field">
          <span>{{ t("默认关联镜像仓库（推荐）", "Default OCI Repository") }}</span>
          <el-select v-model="appDefaultRepoId" clearable :placeholder="t('选择镜像仓库', 'Select OCI repository')">
            <el-option v-for="r in registryRepos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("默认镜像标签 Tag", "Default Image Tag") }}</span>
          <el-select v-model="appDefaultTag" filterable allow-create clearable :placeholder="t('选择或输入默认标签', 'Select or type tag')">
            <el-option v-for="tg in appRepoTags" :key="tg.id" :label="tg.tag" :value="tg.tag" />
          </el-select>
        </div>
      </div>

      <div class="ui-subcard mt" style="margin-top:14px">
        <div class="form-field inline" style="margin-bottom:10px">
          <el-switch v-model="createInitEnv" />
          <b>{{ t("同时初始化默认部署环境（推荐）", "Create Initial Deployment Environment") }}</b>
        </div>
        <div v-if="createInitEnv" class="form-grid">
          <div class="form-field">
            <span>{{ t("环境名称", "Env Name") }}</span>
            <el-input v-model="initEnvName" placeholder="prod" />
          </div>
          <div class="form-field">
            <span>{{ t("目标运行平台", "Target Runtime") }}</span>
            <el-select v-model="initEnvTargetKind">
              <el-option :label="t('Kubernetes 集群', 'Kubernetes')" value="kubernetes" />
              <el-option :label="t('Docker 宿主机', 'Docker Host')" value="docker" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("关联集群 / 主机池", "Cluster / Pool") }}</span>
            <el-select v-model="initEnvClusterId" clearable>
              <el-option v-for="c in clusters" :key="c.id" :label="`${c.name} (${tRuntime(c.runtime_kind)})`" :value="c.id" />
            </el-select>
          </div>
          <div class="form-field" v-if="initEnvTargetKind === 'kubernetes'">
            <span>{{ t("K8s 命名空间", "Namespace") }}</span>
            <el-select
              v-model="initEnvNamespace"
              filterable
              allow-create
              default-first-option
              :placeholder="t('选择或输入命名空间（如 default）', 'Select or enter namespace')"
            >
              <el-option label="default" value="default" />
              <el-option v-for="ns in initEnvNamespaceOptions" :key="ns" :label="ns" :value="ns" />
            </el-select>
          </div>
          <div class="form-field" v-else>
            <span>{{ t("Docker 节点 ID", "Docker Node ID") }}</span>
            <el-input v-model="initEnvDockerNodeId" class="mono-input" />
          </div>
        </div>
      </div>

      <div class="dialog-footer-bar">
        <button class="btn" @click="showCreateAppDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !appName.trim()" @click="createApp">{{ t("创建应用", "Create App") }}</button>
      </div>
    </el-dialog>

    <!-- EDIT APP DIALOG -->
    <el-dialog v-model="showEditAppDialog" :title="t('编辑应用与镜像绑定', 'Edit Application')" width="540px" destroy-on-close>
      <div class="form-grid">
        <div class="form-field span-2">
          <span>{{ t("应用名称", "App Name") }}</span>
          <el-input v-model="editAppName" />
        </div>
        <div class="form-field span-2">
          <span>{{ t("应用说明", "Description") }}</span>
          <el-input v-model="editAppDesc" />
        </div>
        <div class="form-field">
          <span>{{ t("默认关联镜像仓库", "Default OCI Repository") }}</span>
          <el-select v-model="editAppRepoId" clearable>
            <el-option v-for="r in registryRepos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("默认镜像标签 Tag", "Default Image Tag") }}</span>
          <el-select v-model="editAppTag" filterable allow-create clearable>
            <el-option v-for="tg in editAppTags" :key="tg.id" :label="tg.tag" :value="tg.tag" />
          </el-select>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showEditAppDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !editAppName.trim()" @click="saveAppEdit">{{ t("保存修改", "Save") }}</button>
      </div>
    </el-dialog>

    <!-- CREATE ENVIRONMENT DIALOG -->
    <el-dialog v-model="showCreateEnvDialog" :title="t(`新增运行环境 · ${selectedApp?.name || ''}`, `New Environment · ${selectedApp?.name || ''}`)" width="560px" destroy-on-close>
      <div class="form-grid">
        <div class="form-field">
          <span>{{ t("环境名称", "Env Name") }}</span>
          <el-input v-model="envName" placeholder="prod" />
        </div>
        <div class="form-field">
          <span>{{ t("目标运行平台", "Target Runtime") }}</span>
          <el-select v-model="envTargetKind">
            <el-option :label="t('Kubernetes 集群 (K8s / K3s)', 'Kubernetes (K8s / K3s)')" value="kubernetes" />
            <el-option :label="t('Docker 宿主机节点', 'Docker Host')" value="docker" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("选择已纳管集群", "Target Cluster") }}</span>
          <el-select v-model="envClusterId" clearable>
            <el-option v-for="c in clusters" :key="c.id" :label="`${c.name} (${tRuntime(c.runtime_kind)})`" :value="c.id" />
          </el-select>
        </div>
        <div class="form-field" v-if="envTargetKind === 'kubernetes'">
          <span>{{ t("命名空间", "Namespace") }}</span>
          <el-select
            v-model="envNamespace"
            filterable
            allow-create
            default-first-option
            :placeholder="t('选择或输入命名空间（如 default）', 'Select or enter namespace')"
          >
            <el-option label="default" value="default" />
            <el-option v-for="ns in createEnvNamespaceOptions" :key="ns" :label="ns" :value="ns" />
          </el-select>
        </div>
        <div class="form-field" v-else>
          <span>{{ t("Docker 节点 ID", "Docker Node ID") }}</span>
          <el-input v-model="envDockerNodeId" class="mono-input" />
        </div>
        <div class="form-field">
          <span>{{ t("发布策略", "Strategy") }}</span>
          <el-select v-model="envStrategy">
            <el-option :label="t('滚动更新（推荐）', 'Rolling Update')" value="rolling" />
            <el-option :label="t('重建发布', 'Recreate')" value="recreate" />
          </el-select>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showCreateEnvDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !envName.trim()" @click="createEnvironment">{{ t("创建环境", "Create") }}</button>
      </div>
    </el-dialog>

    <!-- EDIT ENVIRONMENT DIALOG -->
    <el-dialog v-model="showEditEnvDialog" :title="t(`编辑环境 · ${editEnvTarget?.name || ''}`, `Edit Environment · ${editEnvTarget?.name || ''}`)" width="540px" destroy-on-close>
      <div class="form-grid">
        <div class="form-field">
          <span>{{ t("环境名称", "Env Name") }}</span>
          <el-input v-model="editEnvName" />
        </div>
        <div class="form-field">
          <span>{{ t("发布策略", "Strategy") }}</span>
          <el-select v-model="editEnvStrategy">
            <el-option :label="t('滚动更新（推荐）', 'Rolling Update')" value="rolling" />
            <el-option :label="t('重建发布', 'Recreate')" value="recreate" />
          </el-select>
        </div>
        <template v-if="editEnvTarget?.target_kind === 'kubernetes'">
          <div class="form-field">
            <span>{{ t("关联集群", "Target Cluster") }}</span>
            <el-select v-model="editEnvClusterId" clearable>
              <el-option v-for="c in clusters" :key="c.id" :label="`${c.name} (${tRuntime(c.runtime_kind)})`" :value="c.id" />
            </el-select>
          </div>
          <div class="form-field">
            <span>{{ t("命名空间", "Namespace") }}</span>
            <el-select v-model="editEnvNamespace" filterable allow-create default-first-option>
              <el-option label="default" value="default" />
              <el-option v-for="ns in editEnvNamespaceOptions" :key="ns" :label="ns" :value="ns" />
            </el-select>
          </div>
        </template>
        <div v-else class="form-field span-2">
          <span>{{ t("Docker 节点 ID", "Docker Node ID") }}</span>
          <el-input v-model="editEnvDockerNodeId" class="mono-input" />
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showEditEnvDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !editEnvName.trim()" @click="saveEnvEdit">{{ t("保存", "Save") }}</button>
      </div>
    </el-dialog>

    <!-- SCALE ENVIRONMENT DIALOG -->
    <el-dialog v-model="showScaleDialog" :title="t(`副本扩缩容 · ${selectedEnv?.name || ''}`, `Scale Replicas · ${selectedEnv?.name || ''}`)" width="400px" destroy-on-close>
      <div class="form-grid cols-1">
        <div class="form-field">
          <span>{{ t("目标副本数 (0 - 20)", "Target Replicas (0 - 20)") }}</span>
          <el-input-number v-model="scaleReplicasTarget" :min="0" :max="20" />
          <span class="form-hint">{{ t("设为 0 将缩容并停止该 Deployment 下的全部 Pod。", "Setting 0 scales down all running Pods.") }}</span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showScaleDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="busyOp" @click="saveEnvScale">{{ t("应用副本数", "Apply Replicas") }}</button>
      </div>
    </el-dialog>

    <!-- DEPLOY RELEASE DIALOG -->
    <el-dialog v-model="showCreateReleaseDialog" :title="t(`发起部署 · ${selectedApp?.name || ''} / ${selectedEnv?.name || ''}`, `Deploy Release · ${selectedEnv?.name || ''}`)" width="660px" destroy-on-close>
      <div class="form-grid">
        <div class="form-field">
          <span>{{ t("选择镜像仓库", "OCI Repository") }}</span>
          <el-select v-model="relRepoId" clearable>
            <el-option v-for="r in registryRepos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("选择镜像标签 Tag（自动锁定 Digest）", "Select Image Tag") }}</span>
          <el-select v-model="relSelectedTag" filterable clearable :placeholder="t('选择版本标签', 'Select tag')">
            <el-option v-for="tg in relRepoTags" :key="tg.id" :label="`${tg.tag} (${shortDigest(tg.digest)})`" :value="tg.tag" />
          </el-select>
        </div>
        <div class="form-field span-2">
          <details>
            <summary class="form-hint" style="cursor:pointer">
              {{ t("已自动锁定不可变镜像 Digest", "Auto-pinned Image Digest") }}:
              <code>{{ relDigest ? shortDigest(relDigest) : t("请先选择上方镜像标签，或点击展开手动输入", "Select tag above or expand to override") }}</code>
            </summary>
            <div style="margin-top:8px">
              <el-input v-model="relDigest" class="mono-input" placeholder="sha256:..." />
            </div>
          </details>
        </div>
        <div class="form-field">
          <span>{{ t("副本数 (Replicas)", "Replicas") }}</span>
          <el-input-number v-model="relReplicas" :min="1" :max="5" />
        </div>
        <div class="form-field">
          <span>{{ t("内存限额 (Memory Limit)", "Memory Limit") }}</span>
          <el-select v-model="relMemoryLimit" allow-create filterable>
            <el-option label="128Mi" value="128Mi" />
            <el-option label="256Mi (Java / Spring 推荐)" value="256Mi" />
            <el-option label="512Mi" value="512Mi" />
            <el-option label="1Gi" value="1Gi" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("容器端口 (Container Port)", "Container Port") }}</span>
          <el-input-number v-model="relContainerPort" :min="1" :max="65535" />
        </div>
        <div class="form-field">
          <span>{{ t("宿主机 NodePort (可选 30000-32767)", "NodePort (Optional 30000-32767)") }}</span>
          <el-input-number v-model="relNodePort" :min="30000" :max="32767" :placeholder="t('留空仅 ClusterIP', 'Optional external port')" />
        </div>
        <div class="form-field">
          <span>{{ t("绑定配置版本（可选）", "Config Version (Optional)") }}</span>
          <el-select v-model="relConfigId" clearable :placeholder="t('不绑定', 'Unbound')">
            <el-option v-for="c in configs" :key="c.id" :label="`${c.name} v${c.version}`" :value="c.id" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("绑定加密机密（可选）", "Secret Version (Optional)") }}</span>
          <el-select v-model="relSecretId" clearable :placeholder="t('不绑定', 'Unbound')">
            <el-option v-for="sec in secrets" :key="sec.id" :label="`${sec.name} v${sec.version}`" :value="sec.id" />
          </el-select>
        </div>
      </div>
      <details style="margin-top:10px">
        <summary class="form-hint" style="cursor:pointer">{{ t("高级：目标资源清单 JSON", "Advanced: Target Resources JSON") }}</summary>
        <div class="form-grid" style="margin-top:8px">
          <div class="form-field span-2">
            <span>{{ t("资源清单 JSON", "Resources JSON") }}</span>
            <el-input v-model="relResourcesText" type="textarea" :rows="3" class="mono-input" />
          </div>
        </div>
      </details>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showCreateReleaseDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting" @click="createRelease">{{ t("提交并部署上线", "Submit Release") }}</button>
      </div>
    </el-dialog>

    <!-- CREATE CONFIG / SECRET DIALOGS -->
    <el-dialog v-model="showCreateConfigDialog" :title="t('新建不可变配置版本', 'New Config Version')" width="520px" destroy-on-close>
      <div class="form-grid cols-1">
        <div class="form-field"><span>{{ t("配置名称", "Config Name") }}</span><el-input v-model="cfgName" /></div>
        <div class="form-field"><span>JSON</span><el-input v-model="cfgDataText" type="textarea" :rows="5" class="mono-input" /></div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showCreateConfigDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !cfgName.trim()" @click="createConfig">{{ t("创建", "Create") }}</button>
      </div>
    </el-dialog>

    <el-dialog v-model="showCreateSecretDialog" :title="t('加密写入机密版本', 'New Encrypted Secret')" width="520px" destroy-on-close>
      <div class="form-grid cols-1">
        <div class="form-field"><span>{{ t("机密名称", "Secret Name") }}</span><el-input v-model="secName" /></div>
        <div class="form-field"><span>JSON</span><el-input v-model="secDataText" type="textarea" :rows="5" class="mono-input" /></div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="showCreateSecretDialog = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="submitting || !secName.trim()" @click="createSecret">{{ t("加密保存", "Encrypt & Save") }}</button>
      </div>
    </el-dialog>
  </template>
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
  flex-wrap: wrap;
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
.danger-text {
  color: #c84b4b;
}
.env-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}
.env-pill {
  font-size: 11px;
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--surface-alt, #f1f4fb);
  color: var(--ink);
  border: 1px solid var(--line);
}
.env-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
.env-card {
  text-align: left;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid var(--line);
  background: var(--panel);
  cursor: pointer;
  min-width: 210px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.env-card.active {
  border-color: var(--primary);
  box-shadow: 0 0 0 2px rgba(73, 79, 238, 0.14);
}
.env-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.env-summary-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}
.env-summary-title h3 {
  margin: 0 0 4px;
}
.item-desc {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 200px;
}
.deploy-summary-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.log-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.live-log-wrap {
  position: relative;
}
.live-log-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 500;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--surface-alt, #f1f5f9);
  color: var(--ink-muted, #475569);
}
.live-log-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: #94a3b8;
}
.live-log-status.live {
  background: rgba(16, 185, 129, 0.12);
  border-color: rgba(16, 185, 129, 0.32);
  color: #047857;
}
.live-log-status.live .live-log-dot {
  background: #10b981;
  box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.55);
  animation: liveLogPulse 1.6s infinite;
}
.live-log-status.paused {
  background: rgba(245, 158, 11, 0.12);
  border-color: rgba(245, 158, 11, 0.35);
  color: #b45309;
}
.live-log-status.paused .live-log-dot {
  background: #f59e0b;
}
.live-log-status.error {
  background: rgba(239, 68, 68, 0.1);
  border-color: rgba(239, 68, 68, 0.32);
  color: #b91c1c;
}
.live-log-status.error .live-log-dot {
  background: #ef4444;
}
@keyframes liveLogPulse {
  0% {
    box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.55);
  }
  70% {
    box-shadow: 0 0 0 6px rgba(16, 185, 129, 0);
  }
  100% {
    box-shadow: 0 0 0 0 rgba(16, 185, 129, 0);
  }
}
.live-log-pre {
  margin: 0;
  padding: 12px;
  background: #0f172a;
  color: #e2e8f0;
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
  min-height: 220px;
  max-height: 460px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.live-log-jump-btn {
  position: absolute;
  right: 16px;
  bottom: 14px;
  z-index: 2;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid rgba(99, 102, 241, 0.45);
  background: rgba(15, 23, 42, 0.92);
  color: #f8fafc;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  box-shadow: 0 4px 12px rgba(15, 23, 42, 0.28);
  transition: background 0.15s ease, transform 0.15s ease;
}
.live-log-jump-btn:hover {
  background: var(--primary, #494fee);
  transform: translateY(-1px);
}
.danger-text {
  color: #dc2626;
}
</style>
