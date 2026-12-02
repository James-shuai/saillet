<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { ApiError, post, request } from "../api/client";
import { useSession } from "../stores/session";
import { providers } from "../data";
import Icon from "./Icon.vue";
import Empty from "./Empty.vue";
import ProviderEndpoints from "./ProviderEndpoints.vue";
import { tStatus } from "../utils/labels";
import { locale, t } from "../utils/i18n";

type Endpoint = {
  id: string;
  project_id: string;
  name: string;
  provider: string;
  base_url: string;
  organization_id: string;
};
type Credential = {
  id: string;
  project_id: string;
  name: string;
  provider: string;
  kind: string;
  username: string;
  revision: number;
  current_version: number;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
};
type Integration = {
  id: string;
  project_id: string;
  name: string;
  provider: string;
  endpoint_id: string;
  credential_id: string;
  repository_url: string;
  revision: number;
  status: string;
  last_checked_at: string | null;
  last_error_code: string;
  credential_version: number;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
};
type Repository = {
  id: string;
  name: string;
  full_name: string;
  clone_url: string;
  default_branch: string;
};
type GitRef = { name: string; commit: string; kind: string };
const props = withDefaults(defineProps<{ providerFilter?: string }>(), {
  providerFilter: "all",
});
const session = useSession();
const items = ref<Integration[]>([]),
  credentials = ref<Credential[]>([]),
  endpoints = ref<Endpoint[]>([]),
  integrationCursor = ref(""),
  credentialCursor = ref("");
const view = ref("connections"),
  loading = ref(false),
  error = ref(""),
  credentialError = ref(""),
  endpointError = ref(""),
  credentialLoading = ref(false),
  endpointCursor = ref(""),
  endpointLoading = ref(false);
const selected = ref<Integration | null>(null),
  capabilities = ref<Record<string, boolean>>({}),
  detailError = ref(""),
  testing = ref(false),
  testResult = ref<{ ok: boolean; errorCode?: string } | null>(null);
const repositories = ref<Repository[]>([]),
  repositoryCursor = ref(""),
  reposBusy = ref(false),
  reposLoaded = ref(false),
  reposError = ref("");
const activeRepository = ref<Repository | null>(null),
  refs = ref<GitRef[]>([]),
  refsCursor = ref(""),
  refsBusy = ref(false),
  refsError = ref(""),
  reference = ref(""),
  commit = ref(""),
  resolving = ref(false);
const showConnectionForm = ref(false),
  connectionName = ref(""),
  endpointId = ref(""),
  credentialId = ref(""),
  repositoryURL = ref(""),
  connectionSaving = ref(false),
  connectionError = ref(""),
  connectionKey = ref(crypto.randomUUID());
const showCredentialForm = ref(false),
  credentialName = ref(""),
  credentialProvider = ref("github"),
  credentialUsername = ref(""),
  secret = ref(""),
  expiry = ref(""),
  credentialSaving = ref(false),
  credentialFormError = ref(""),
  credentialKey = ref(crypto.randomUUID());
const rotating = ref<Credential | null>(null),
  rotateSecret = ref(""),
  rotateExpiry = ref(""),
  rotatingBusy = ref(false),
  rotateError = ref(""),
  rotateKey = ref(crypto.randomUUID());
const pendingRevoke = ref(""),
  revoking = ref(""),
  revokeError = ref("");
let live = true,
  listGeneration = 0,
  detailGeneration = 0,
  repositoryGeneration = 0,
  refsGeneration = 0,
  resolveGeneration = 0,
  credentialGeneration = 0,
  endpointGeneration = 0;
const choices = providers.filter((p) => p.id !== "internal");
const filtered = computed(() =>
  items.value.filter(
    (item) =>
      props.providerFilter === "all" || item.provider === props.providerFilter,
  ),
);
const selectedEndpoint = computed(() =>
  endpoints.value.find((e) => e.id === endpointId.value),
);
const matchingCredentials = computed(() =>
  credentials.value.filter(
    (c) =>
      c.provider === selectedEndpoint.value?.provider &&
      !c.revoked_at &&
      (!c.expires_at || new Date(c.expires_at).getTime() > Date.now()),
  ),
);
const visibleCredentials = computed(() =>
  credentials.value.filter(
    (c) =>
      props.providerFilter === "all" || c.provider === props.providerFilter,
  ),
);
function adaptationPending(id?: string) {
  return id === "codeup" || id === "gitee";
}
function providerName(id: string) {
  if (id === "internal") return t("内置 Git", "Built-in Git");
  if (id === "codeup") return t("阿里云效", "Alibaba Codeup");
  if (id === "generic") return t("通用 Git", "Generic Git");
  return choices.find((p) => p.id === id)?.name || id;
}
function date(value: string | null) {
  return value ? new Date(value).toLocaleString(locale.value) : t("尚未检查", "Not checked yet");
}
function status(item: Integration) {
  return (
    (
      {
        unverified: t("尚未验证", "Unverified"),
        ready: t("连接可用", "Ready"),
        active: t("已启用", "Active"),
        failed: t("检查失败", "Failed"),
        revoked: t("已吊销", "Revoked"),
        stale: t("凭证已更新 · 待重测", "Credential Rotated · Retest"),
      } as Record<string, string>
    )[item.status] || tStatus(item.status)
  );
}
function credentialKindLabel(kind?: string) {
  return (
    (
      {
        http_token: t("HTTP 访问令牌", "HTTP Token"),
        ssh_key: t("SSH 密钥", "SSH Key"),
        basic: t("账号密码", "Basic Auth"),
      } as Record<string, string>
    )[kind || ""] ||
    kind ||
    t("访问凭证", "Credential")
  );
}
function formatErrorCode(code?: string) {
  if (!code) return t("未知错误", "Unknown Error");
  const map: Record<string, [string, string]> = {
    REMOTE_UNAVAILABLE: ["远端服务不可达", "Remote service unavailable"],
    UNAUTHORIZED: ["凭证认证失败（令牌无效或已过期）", "Authentication failed (invalid or expired token)"],
    FORBIDDEN: ["凭证权限不足，无法访问目标资源", "Insufficient permissions for target resource"],
    NOT_FOUND: ["远端服务地址或仓库不存在", "Remote endpoint or repository not found"],
    TIMEOUT: ["连接远端服务超时", "Connection to remote service timed out"],
    SSRF_BLOCKED: ["目标地址未在批准的网段白名单内", "Target address is outside allowed CIDR whitelist"],
    TLS_ERROR: ["TLS 证书校验失败", "TLS certificate verification failed"],
    INVALID_CREDENTIAL: ["凭证格式无效或已吊销", "Credential format invalid or revoked"],
  };
  const pair = map[code.toUpperCase()];
  return pair ? t(pair[0], pair[1]) : code;
}
function credentialStatus(item: Credential) {
  return item.revoked_at
    ? t("已撤销", "Revoked")
    : item.expires_at && new Date(item.expires_at).getTime() <= Date.now()
      ? t("已到期", "Expired")
      : t("可用", "Active");
}
function capabilityName(key: string) {
  return (
    (
      {
        repository_discovery: t("仓库发现", "Repo Discovery"),
        list_repositories: t("仓库发现", "Repo Discovery"),
        list_refs: t("分支与 Tag", "Branches & Tags"),
        read_refs: t("分支与 Tag", "Branches & Tags"),
        resolve_commit: t("提交解析", "Commit Resolution"),
        webhooks: "Webhook",
        register_webhook: t("Webhook 登记", "Webhook Registration"),
        report_status: t("状态回写", "Status Reporting"),
        clone: t("服务端克隆", "Server-side Clone"),
        ssh: "SSH",
        validate_credential: t("凭证验证", "Credential Validation"),
      } as Record<string, string>
    )[key] || key.replaceAll("_", " ")
  );
}
function friendly(error: unknown, management = false) {
  return error instanceof ApiError && error.status === 404 && management
    ? error.message +
        t(
          "。管理连接和凭证需要项目负责人或维护者权限。",
          ". Managing connections and credentials requires Owner or Maintainer role.",
        )
    : (error as Error).message;
}
function projectURL(part: string) {
  return "/projects/" + encodeURIComponent(session.projectId) + "/" + part;
}
function inputChanged(kind: string) {
  if (kind === "connection") connectionKey.value = crypto.randomUUID();
  if (kind === "credential") credentialKey.value = crypto.randomUUID();
  if (kind === "rotate") rotateKey.value = crypto.randomUUID();
}
function resetDetail() {
  detailGeneration++;
  repositoryGeneration++;
  refsGeneration++;
  resolveGeneration++;
  selected.value = null;
  capabilities.value = {};
  detailError.value = "";
  testResult.value = null;
  testing.value = false;
  repositories.value = [];
  repositoryCursor.value = "";
  reposLoaded.value = false;
  reposBusy.value = false;
  reposError.value = "";
  activeRepository.value = null;
  refs.value = [];
  refsCursor.value = "";
  refsBusy.value = false;
  refsError.value = "";
  reference.value = "";
  commit.value = "";
  resolving.value = false;
}
async function loadCredentials(more = false) {
  const own = ++credentialGeneration,
    project = session.projectId;
  credentialError.value = "";
  credentialLoading.value = true;
  if (!project) {
    credentials.value = [];
    credentialLoading.value = false;
    return;
  }
  try {
    const data = await request<{ items: Credential[]; next_cursor: string }>(
      projectURL("external-credentials") +
        (more && credentialCursor.value
          ? "?cursor=" + encodeURIComponent(credentialCursor.value)
          : ""),
    );
    if (!live || own !== credentialGeneration || session.projectId !== project)
      return;
    credentials.value = more
      ? [...credentials.value, ...data.items]
      : data.items;
    credentialCursor.value = data.next_cursor;
  } catch (e) {
    if (live && own === credentialGeneration && session.projectId === project)
      credentialError.value = friendly(e, true);
  } finally {
    if (live && own === credentialGeneration && session.projectId === project)
      credentialLoading.value = false;
  }
}
async function loadEndpoints(more = false) {
  const project = session.projectId,
    own = ++endpointGeneration;
  endpointError.value = "";
  endpointLoading.value = true;
  if (!project) {
    endpoints.value = [];
    endpointLoading.value = false;
    return;
  }
  try {
    const query = new URLSearchParams({
      project_id: project,
      ...(more && endpointCursor.value ? { cursor: endpointCursor.value } : {}),
    });
    const data = await request<{ items: Endpoint[]; next_cursor: string }>(
      "/provider-endpoints?" + query,
    );
    if (live && own === endpointGeneration && session.projectId === project) {
      endpoints.value = more ? [...endpoints.value, ...data.items] : data.items;
      endpointCursor.value = data.next_cursor;
    }
  } catch (e) {
    if (live && own === endpointGeneration && session.projectId === project)
      endpointError.value = friendly(e);
  } finally {
    if (live && own === endpointGeneration && session.projectId === project)
      endpointLoading.value = false;
  }
}
async function load(more = false) {
  const own = ++listGeneration,
    project = session.projectId;
  error.value = "";
  loading.value = true;
  if (!project) {
    items.value = [];
    loading.value = false;
    return;
  }
  try {
    const data = await request<{ items: Integration[]; next_cursor: string }>(
      projectURL("integrations") +
        (more && integrationCursor.value
          ? "?cursor=" + encodeURIComponent(integrationCursor.value)
          : ""),
    );
    if (!live || own !== listGeneration || session.projectId !== project)
      return;
    items.value = more ? [...items.value, ...data.items] : data.items;
    integrationCursor.value = data.next_cursor;
    if (selected.value) {
      const current = items.value.find((x) => x.id === selected.value?.id);
      if (current) selected.value = current;
      else if (!more) resetDetail();
    }
  } catch (e) {
    if (live && own === listGeneration && session.projectId === project)
      error.value = friendly(e);
  } finally {
    if (live && own === listGeneration && session.projectId === project)
      loading.value = false;
  }
}
async function refresh() {
  await Promise.all([load(), loadCredentials(), loadEndpoints()]);
}
async function selectIntegration(item: Integration) {
  resetDetail();
  selected.value = item;
  const own = detailGeneration;
  try {
    const data = await request<Record<string, boolean>>(
      "/integrations/" + encodeURIComponent(item.id) + "/capabilities",
    );
    if (live && own === detailGeneration) capabilities.value = data;
  } catch (e) {
    if (live && own === detailGeneration) detailError.value = friendly(e);
  }
}
async function testConnection() {
  if (
    !selected.value ||
    adaptationPending(selected.value.provider) ||
    testing.value
  )
    return;
  const item = selected.value,
    own = detailGeneration;
  testing.value = true;
  testResult.value = null;
  detailError.value = "";
  try {
    const data = await post<{
      integration: Integration;
      status: string;
      error_code: string;
      checked_at: string;
      credential_version: number;
    }>("/integrations/" + encodeURIComponent(item.id) + "/test", {});
    if (!live || own !== detailGeneration) return;
    selected.value = data.integration;
    items.value = items.value.map((x) =>
      x.id === item.id ? data.integration : x,
    );
    testResult.value =
      data.status === "succeeded"
        ? { ok: true }
        : { ok: false, errorCode: data.error_code || "REMOTE_UNAVAILABLE" };
  } catch (e) {
    if (live && own === detailGeneration) detailError.value = friendly(e, true);
  } finally {
    if (live && own === detailGeneration) testing.value = false;
  }
}
async function loadRepositories(more = false) {
  if (
    !selected.value ||
    selected.value.revoked_at ||
    !capabilities.value.repository_discovery
  )
    return;
  const own = ++repositoryGeneration,
    id = selected.value.id;
  reposBusy.value = true;
  reposError.value = "";
  try {
    const data = await request<{ items: Repository[]; next_cursor: string }>(
      "/integrations/" +
        encodeURIComponent(id) +
        "/repositories" +
        (more && repositoryCursor.value
          ? "?cursor=" + encodeURIComponent(repositoryCursor.value)
          : ""),
    );
    if (!live || own !== repositoryGeneration || selected.value?.id !== id)
      return;
    repositories.value = more
      ? [...repositories.value, ...data.items]
      : data.items;
    repositoryCursor.value = data.next_cursor;
    reposLoaded.value = true;
  } catch (e) {
    if (live && own === repositoryGeneration) reposError.value = friendly(e);
  } finally {
    if (live && own === repositoryGeneration) reposBusy.value = false;
  }
}
async function chooseRepository(repo: Repository) {
  activeRepository.value = repo;
  refsGeneration++;
  resolveGeneration++;
  refs.value = [];
  refsCursor.value = "";
  reference.value = repo.default_branch || "";
  commit.value = "";
  refsError.value = "";
  await loadRefs();
}
async function loadRefs(more = false) {
  if (
    !selected.value ||
    !activeRepository.value ||
    !capabilities.value.read_refs
  )
    return;
  const own = ++refsGeneration,
    id = selected.value.id,
    repo = activeRepository.value.id;
  refsBusy.value = true;
  refsError.value = "";
  try {
    const query = new URLSearchParams({
      repository: repo,
      ...(more && refsCursor.value ? { cursor: refsCursor.value } : {}),
    });
    const data = await request<{ items: GitRef[]; next_cursor: string }>(
      "/integrations/" + encodeURIComponent(id) + "/refs?" + query,
    );
    if (
      !live ||
      own !== refsGeneration ||
      selected.value?.id !== id ||
      activeRepository.value?.id !== repo
    )
      return;
    refs.value = more ? [...refs.value, ...data.items] : data.items;
    refsCursor.value = data.next_cursor;
    if (!reference.value && data.items.length)
      reference.value = data.items[0].name;
  } catch (e) {
    if (live && own === refsGeneration) refsError.value = friendly(e);
  } finally {
    if (live && own === refsGeneration) refsBusy.value = false;
  }
}
function clearResolution() {
  resolveGeneration++;
  commit.value = "";
  resolving.value = false;
}
async function resolveCommit() {
  if (
    !selected.value ||
    !activeRepository.value ||
    !reference.value.trim() ||
    resolving.value
  )
    return;
  const own = ++resolveGeneration,
    id = selected.value.id;
  resolving.value = true;
  refsError.value = "";
  commit.value = "";
  try {
    const query = new URLSearchParams({
      repository: activeRepository.value.id,
      ref: reference.value.trim(),
    });
    const data = await request<{ commit: string }>(
      "/integrations/" + encodeURIComponent(id) + "/resolve?" + query,
    );
    if (live && own === resolveGeneration) commit.value = data.commit;
  } catch (e) {
    if (live && own === resolveGeneration) refsError.value = friendly(e);
  } finally {
    if (live && own === resolveGeneration) resolving.value = false;
  }
}
function knownRepository() {
  if (selected.value && capabilities.value.read_refs)
    chooseRepository({
      id: selected.value.repository_url,
      name: selected.value.repository_url,
      full_name: selected.value.repository_url,
      clone_url: selected.value.repository_url,
      default_branch: "",
    });
}
async function createConnection() {
  if (connectionSaving.value || !session.projectId) return;
  connectionError.value = "";
  connectionSaving.value = true;
  const project = session.projectId;
  try {
    const item = await post<Integration>(
      projectURL("integrations"),
      {
        name: connectionName.value.trim(),
        endpoint_id: endpointId.value,
        credential_id: credentialId.value,
        repository_url:
          selectedEndpoint.value?.provider === "generic"
            ? repositoryURL.value.trim()
            : "",
      },
      connectionKey.value,
    );
    if (!live || session.projectId !== project) return;
    connectionName.value = "";
    endpointId.value = "";
    credentialId.value = "";
    repositoryURL.value = "";
    showConnectionForm.value = false;
    inputChanged("connection");
    await load();
    if (live && session.projectId === project) await selectIntegration(item);
    if (live && session.projectId === project)
      ElMessage.success(
        adaptationPending(item.provider)
          ? t(
              `配置已保存；${providerName(item.provider)} 适配待完成。`,
              `Configuration saved; ${providerName(item.provider)} adapter pending.`,
            )
          : t("连接配置已保存，请执行连接测试。", "Connection saved; please run a connectivity test."),
      );
  } catch (e) {
    if (live && session.projectId === project)
      connectionError.value = friendly(e, true);
  } finally {
    if (live && session.projectId === project) connectionSaving.value = false;
  }
}
async function createCredential() {
  if (credentialSaving.value || !session.projectId) return;
  credentialFormError.value = "";
  credentialSaving.value = true;
  const project = session.projectId;
  try {
    await post(
      projectURL("external-credentials"),
      {
        name: credentialName.value.trim(),
        provider: credentialProvider.value,
        kind: "http_token",
        username: credentialUsername.value.trim(),
        secret: secret.value,
        expires_at: expiry.value ? new Date(expiry.value).toISOString() : null,
      },
      credentialKey.value,
    );
    if (!live || session.projectId !== project) return;
    secret.value = "";
    credentialName.value = "";
    credentialUsername.value = "";
    expiry.value = "";
    showCredentialForm.value = false;
    inputChanged("credential");
    await loadCredentials();
    if (live && session.projectId === project)
      ElMessage.success(t("凭证已加密保存，原值不会回显。", "Credential encrypted and saved; secret will not be shown again."));
  } catch (e) {
    if (live && session.projectId === project)
      credentialFormError.value = friendly(e, true);
  } finally {
    if (live && session.projectId === project) credentialSaving.value = false;
  }
}
function closeCredentialForm() {
  showCredentialForm.value = false;
  secret.value = "";
  credentialFormError.value = "";
  inputChanged("credential");
}
function beginRotation(item: Credential) {
  rotating.value = item;
  rotateSecret.value = "";
  rotateExpiry.value = "";
  rotateError.value = "";
  inputChanged("rotate");
}
function closeRotation() {
  rotating.value = null;
  rotateSecret.value = "";
  rotateError.value = "";
  inputChanged("rotate");
}
async function rotateCredential() {
  if (!rotating.value || rotatingBusy.value) return;
  const item = rotating.value,
    project = session.projectId;
  rotateError.value = "";
  rotatingBusy.value = true;
  try {
    await request(
      "/external-credentials/" + encodeURIComponent(item.id) + "/rotate",
      {
        method: "POST",
        headers: {
          "If-Match": String(item.revision),
          "Idempotency-Key": rotateKey.value,
        },
        body: JSON.stringify({
          secret: rotateSecret.value,
          expires_at: rotateExpiry.value
            ? new Date(rotateExpiry.value).toISOString()
            : null,
        }),
      },
    );
    if (!live || session.projectId !== project) return;
    closeRotation();
    resetDetail();
    await Promise.all([loadCredentials(), load()]);
    if (live && session.projectId === project)
      ElMessage.success(t("凭证已更新，关联连接需要重新测试。", "Credential rotated; linked connections must be retested."));
  } catch (e) {
    if (live && session.projectId === project)
      rotateError.value = friendly(e, true);
  } finally {
    if (live && session.projectId === project) rotatingBusy.value = false;
  }
}
async function revoke(
  kind: "credential" | "integration",
  item: Credential | Integration,
) {
  if (revoking.value) return;
  const project = session.projectId;
  revoking.value = item.id;
  revokeError.value = "";
  try {
    await request(
      "/" +
        (kind === "credential" ? "external-credentials" : "integrations") +
        "/" +
        encodeURIComponent(item.id) +
        "/revoke",
      {
        method: "POST",
        headers: { "If-Match": String(item.revision) },
        body: "{}",
      },
    );
    if (!live || session.projectId !== project) return;
    pendingRevoke.value = "";
    resetDetail();
    if (kind === "credential") await loadCredentials();
    await load();
    ElMessage.success(
      kind === "credential"
        ? t("凭证已撤销，关联连接将拒绝后续访问。", "Credential revoked; linked connections will deny further requests.")
        : t("连接已停用，不再发起新的远程读取。", "Connection revoked; remote reads disabled."),
    );
  } catch (e) {
    if (live && session.projectId === project)
      revokeError.value = friendly(e, true);
  } finally {
    if (live && session.projectId === project) revoking.value = "";
  }
}
function clearSensitive() {
  secret.value = "";
  rotateSecret.value = "";
  rotating.value = null;
}
watch(endpointId, () => {
  credentialId.value = "";
  repositoryURL.value = "";
  inputChanged("connection");
});
watch(
  () => session.projectId,
  () => {
    listGeneration++;
    credentialGeneration++;
    endpointGeneration++;
    endpointCursor.value = "";
    integrationCursor.value = "";
    credentialCursor.value = "";
    resetDetail();
    clearSensitive();
    connectionName.value = "";
    endpointId.value = "";
    credentialId.value = "";
    repositoryURL.value = "";
    credentialName.value = "";
    credentialUsername.value = "";
    expiry.value = "";
    connectionError.value = "";
    credentialFormError.value = "";
    revokeError.value = "";
    inputChanged("connection");
    inputChanged("credential");
    inputChanged("rotate");
    items.value = [];
    credentials.value = [];
    endpoints.value = [];
    connectionSaving.value = false;
    credentialSaving.value = false;
    rotatingBusy.value = false;
    revoking.value = "";
    pendingRevoke.value = "";
    showConnectionForm.value = false;
    showCredentialForm.value = false;
    refresh();
  },
);
watch(
  () => props.providerFilter,
  () => resetDetail(),
);
watch(view, (next) => {
  if (next !== "credentials") {
    closeCredentialForm();
    closeRotation();
  }
});
onMounted(refresh);
onUnmounted(() => {
  live = false;
  listGeneration++;
  credentialGeneration++;
  endpointGeneration++;
  resetDetail();
  clearSensitive();
});
</script>
<template>
  <div class="external-integrations">
    <div class="external-heading">
      <span class="external-mark"><Icon name="Cable" :size="24" /></span>
      <div>
        <h3>{{ t("连接已有代码源", "Connect External Code Sources") }}</h3>
        <p>{{ t("登记服务地址、关联项目凭证，再读取真实仓库与提交。", "Register provider endpoints, bind project credentials, and browse repositories & commits.") }}</p>
      </div>
      <button
        class="icon-button"
        :aria-label="t('刷新外部代码源', 'Refresh external integrations')"
        :disabled="loading"
        @click="refresh"
      >
        <Icon name="RefreshCw" :size="16" />
      </button>
    </div>
    <div class="integration-tabs tabs">
      <button
        :class="{ active: view === 'connections' }"
        @click="view = 'connections'"
      >
        {{ t("项目连接", "Connections") }}</button
      ><button
        :class="{ active: view === 'credentials' }"
        @click="view = 'credentials'"
      >
        {{ t("加密凭证", "Credentials") }}</button
      ><button
        :class="{ active: view === 'endpoints' }"
        @click="view = 'endpoints'"
      >
        {{ t("服务地址", "Endpoints") }}
      </button>
    </div>
    <Empty
      v-if="!session.projectId"
      :title="t('先选择一个项目', 'Select a Project First')"
      :description="t('外部连接和凭证均按项目隔离。', 'External connections and credentials are isolated per project.')"
      icon="FolderClosed"
    />
    <template v-else-if="view === 'connections'">
      <div class="section-toolbar">
        <p>{{ t("保存连接不会创建远端仓库或开启 Webhook。", "Saving a connection does not create remote repos or enable webhooks.") }}</p>
        <el-tooltip
          :content="t('关联已登记的外部代码源服务地址与项目加密凭证，建立受控只读代码接入', 'Link a registered provider endpoint and encrypted credential for controlled read-only access')"
          placement="top"
        >
          <button
            class="btn primary"
            :disabled="!session.projectId"
            @click="showConnectionForm = !showConnectionForm"
          >
            <Icon name="Plus" :size="15" />{{ t("新建连接", "New Connection") }}
          </button>
        </el-tooltip>
      </div>
      <form
        v-if="showConnectionForm"
        class="setup-form"
        @submit.prevent="createConnection"
        @input="inputChanged('connection')"
        @change="inputChanged('connection')"
      >
        <h4>{{ t("关联服务与项目凭证", "Bind Endpoint & Project Credential") }}</h4>
        <label class="form-label"
          >{{ t("连接名称", "Connection Name") }}<input
            v-model="connectionName"
            maxlength="100"
            required
            :disabled="connectionSaving"
            :placeholder="t('例如：订单服务代码源', 'e.g. Order Service Source')"
        /></label>
        <div class="form-columns">
          <label class="form-label"
            >{{ t("服务地址", "Endpoint") }}<select
              v-model="endpointId"
              required
              :disabled="connectionSaving"
            >
              <option value="" disabled>{{ t("选择已登记服务", "Select registered endpoint") }}</option>
              <option
                v-for="endpoint in endpoints"
                :key="endpoint.id"
                :value="endpoint.id"
              >
                {{ endpoint.name }} · {{ providerName(endpoint.provider)
                }}{{
                  adaptationPending(endpoint.provider) ? t("（适配待完成）", " (Adapter Pending)") : ""
                }}
              </option>
            </select></label
          ><label class="form-label"
            >{{ t("项目凭证", "Project Credential") }}<select
              v-model="credentialId"
              required
              :disabled="connectionSaving || !endpointId"
            >
              <option value="" disabled>{{ t("选择同一提供方的凭证", "Select matching provider credential") }}</option>
              <option
                v-for="c in matchingCredentials"
                :key="c.id"
                :value="c.id"
              >
                {{ c.name }} · v{{ c.current_version }}
              </option>
            </select></label
          >
        </div>
        <button
          v-if="endpointCursor"
          class="text-button more"
          type="button"
          :disabled="endpointLoading"
          @click="loadEndpoints(true)"
        >
          {{ t("加载更多服务地址", "Load More Endpoints") }}
        </button>
        <p
          v-if="adaptationPending(selectedEndpoint?.provider)"
          class="notice warning"
        >
          {{ providerName(selectedEndpoint?.provider || "") }}
          {{ t("适配待完成，保存只登记配置，尚不能验证连接或读取仓库。", "adapter is pending; configuration can be saved, but connectivity tests and repo reads are not enabled yet.") }}
        </p>
        <label
          v-if="selectedEndpoint?.provider === 'generic'"
          class="form-label"
          >{{ t("已知仓库 HTTPS 地址", "Known Repository HTTPS URL") }}<input
            v-model="repositoryURL"
            type="url"
            required
            :disabled="connectionSaving"
            placeholder="https://git.example.com/team/repository.git"
        /></label>
        <p class="help">
          {{
            t(
              "没有可选项时，先在「服务地址」登记服务，在「加密凭证」保存项目凭证。创建和管理连接需要项目负责人或维护者权限。",
              "If options are empty, register an endpoint under Endpoints and a token under Credentials first. Requires Owner or Maintainer role.",
            )
          }}
        </p>
        <div v-if="endpointError || credentialError" class="notice warning">
          {{ endpointError || credentialError }}
        </div>
        <div v-if="connectionError" class="notice danger" role="alert">
          {{ connectionError }}
        </div>
        <div class="form-actions">
          <button class="btn primary" :disabled="connectionSaving">
            {{ connectionSaving ? t("保存中…", "Saving…") : t("保存连接", "Save Connection") }}</button
          ><button
            class="btn"
            type="button"
            :disabled="connectionSaving"
            @click="showConnectionForm = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
        </div>
      </form>
      <div v-if="error" class="notice danger" role="alert">
        {{ error }} <button class="text-button" @click="load()">{{ t("重试", "Retry") }}</button>
      </div>
      <p v-if="loading" class="help" role="status">{{ t("正在读取项目连接…", "Loading connections…") }}</p>
      <Empty
        v-if="!loading && !error && !filtered.length"
        :title="t('代码源尚未连接', 'No External Connections')"
        :description="t('连接 GitHub、GitLab 或通用 HTTPS Git，读取已有代码。Gitee / Codeup 适配待完成。', 'Connect GitHub, GitLab, or Generic HTTPS Git to read existing repos. Gitee / Codeup adapters pending.')"
        icon="Link"
      />
      <div v-else class="connections-layout">
        <div class="connections-list">
          <button
            v-for="item in filtered"
            :key="item.id"
            :class="['connection-card', { selected: selected?.id === item.id }]"
            @click="selectIntegration(item)"
          >
            <span class="card-provider">{{ providerName(item.provider) }}</span
            ><b>{{ item.name }}</b
            ><span
              :class="[
                'connection-status',
                {
                  ready: item.status === 'ready',
                  failed: item.status === 'failed',
                },
              ]"
              >{{ status(item) }}</span
            ><small>{{
              item.last_checked_at
                ? t("检查于 ", "Checked ") + date(item.last_checked_at)
                : t("尚未执行连接测试", "Not tested yet")
            }}</small></button
          ><button
            v-if="integrationCursor"
            class="btn more"
            :disabled="loading"
            @click="load(true)"
          >
            {{ t("加载更多连接", "Load More Connections") }}
          </button>
        </div>
        <section v-if="selected" class="connection-detail">
          <div class="detail-heading">
            <div>
              <h4>{{ selected.name }}</h4>
              <p>
                {{ status(selected) }} · {{ providerName(selected.provider) }}
              </p>
            </div>
            <el-tooltip
              :content="
                t(
                  '测试连通性：使用已关联的加密凭证向远端代码平台发起实时鉴权探测，验证网络可达性与令牌有效性',
                  'Test Connectivity: verify network reachability and token validity using the bound encrypted credential',
                )
              "
              placement="top"
            >
              <button
                class="btn"
                :disabled="
                  testing ||
                  !!selected.revoked_at ||
                  adaptationPending(selected.provider)
                "
                @click="testConnection"
              >
                <Icon name="RefreshCw" :size="14" />{{
                  testing ? t("测试中…", "Testing…") : t("测试连通性", "Test Connectivity")
                }}
              </button>
            </el-tooltip>
          </div>
          <div v-if="detailError" class="notice danger" role="alert">
            {{ detailError }}
          </div>
          <div
            v-if="testResult"
            :class="[
              'notice',
              selected.status === 'ready' ? 'success' : 'warning',
            ]"
            role="status"
          >
            {{
              testResult.ok
                ? t(
                    "连接测试通过。可继续读取当前授权范围内的仓库或引用。",
                    "Connection test passed. You can now browse authorized repositories and refs.",
                  )
                : t("连接测试失败：", "Connection test failed: ") +
                  formatErrorCode(testResult.errorCode) +
                  t("。请检查服务地址、凭证权限与到期状态。", ". Check endpoint URL, credential permissions, and expiry.")
            }}
          </div>
          <p v-if="adaptationPending(selected.provider)" class="notice warning">
            {{ providerName(selected.provider) }}
            {{ t("适配待完成，此配置当前不能测试连接或读取仓库。", "adapter is pending; connectivity test and repo reads are not available yet.") }}
          </p>
          <el-tooltip
            v-if="selected.last_error_code"
            :content="t('原始错误码: ', 'Error code: ') + selected.last_error_code"
            placement="top"
          >
            <p class="check-error">
              {{ t("最近错误：", "Last Error: ") }}{{ formatErrorCode(selected.last_error_code) }}
            </p>
          </el-tooltip>
          <div class="capabilities">
            <span
              v-for="(supported, key) in capabilities"
              :key="key"
              :class="{ supported }"
              ><Icon :name="supported ? 'Check' : 'Circle'" :size="13" />{{
                capabilityName(String(key))
              }}{{ supported ? "" : t(" · 未支持", " · Unsupported") }}</span
            >
          </div>
          <p v-if="selected.revoked_at" class="help">
            {{ t("此连接已停用，历史配置保留，不能再发起远程读取。", "Connection revoked; configuration is retained but remote reads are disabled.") }}
          </p>
          <template v-else-if="!adaptationPending(selected.provider)"
            ><div class="remote-heading">
              <h4>
                {{ selected.provider === "generic" ? t("已知仓库", "Known Repository") : t("远程仓库", "Remote Repositories") }}
              </h4>
              <button
                v-if="selected.provider !== 'generic'"
                class="text-button"
                :disabled="reposBusy || !capabilities.repository_discovery"
                @click="loadRepositories()"
              >
                {{ reposBusy ? t("读取中…", "Loading…") : t("读取仓库", "Fetch Repositories") }}
              </button>
            </div>
            <button
              v-if="selected.provider === 'generic'"
              class="remote-repository known"
              :disabled="!capabilities.read_refs"
              @click="knownRepository"
            >
              <Icon name="GitBranch" :size="16" /><span>{{
                selected.repository_url
              }}</span
              ><Icon name="ChevronRight" :size="14" />
            </button>
            <div v-if="reposError" class="notice danger" role="alert">
              {{ reposError }}
              <button class="text-button" @click="loadRepositories()">
                {{ t("重试", "Retry") }}
              </button>
            </div>
            <p v-if="reposBusy" class="help" role="status">{{ t("正在读取远程仓库…", "Loading remote repositories…") }}</p>
            <p
              v-if="reposLoaded && !reposBusy && !repositories.length"
              class="help"
            >
              {{ t("当前凭证没有可见仓库。", "No repositories visible with this credential.") }}
            </p>
            <button
              v-for="repo in repositories"
              :key="repo.id"
              :class="[
                'remote-repository',
                { active: activeRepository?.id === repo.id },
              ]"
              @click="chooseRepository(repo)"
            >
              <Icon name="GitBranch" :size="16" /><span
                ><b>{{ repo.full_name || repo.name }}</b
                ><small>{{
                  repo.default_branch || t("未设置默认分支", "No default branch")
                }}</small></span
              ><Icon name="ChevronRight" :size="14" /></button
            ><button
              v-if="repositoryCursor"
              class="btn more"
              :disabled="reposBusy"
              @click="loadRepositories(true)"
            >
              {{ t("加载更多仓库", "Load More Repositories") }}
            </button>
            <div v-if="activeRepository" class="remote-refs">
              <h4>{{ activeRepository.full_name || activeRepository.name }}</h4>
              <p class="help">{{ activeRepository.clone_url }}</p>
              <div v-if="refsError" class="notice danger" role="alert">
                {{ refsError }}
                <button class="text-button" @click="loadRefs()">
                  {{ t("重试引用", "Retry Refs") }}
                </button>
              </div>
              <p v-if="refsBusy" class="help" role="status">
                {{ t("正在读取分支与 Tag…", "Loading branches and tags…") }}
              </p>
              <p v-else-if="!refs.length && !refsError" class="help">
                {{ t("仓库暂无可见引用。", "No visible refs in repository.") }}
              </p>
              <div class="refs-list">
                <button
                  v-for="r in refs"
                  :key="r.name"
                  :class="{ active: reference === r.name }"
                  @click="
                    reference = r.name;
                    clearResolution();
                  "
                >
                  <span>{{ r.name }}</span
                  ><code>{{ r.commit.slice(0, 12) }}</code>
                </button>
              </div>
              <button
                v-if="refsCursor"
                class="text-button more"
                :disabled="refsBusy"
                @click="loadRefs(true)"
              >
                {{ t("加载更多引用", "Load More Refs") }}
              </button>
              <form class="resolve-form" @submit.prevent="resolveCommit">
                <label class="form-label"
                  >{{ t("解析固定提交", "Resolve Commit SHA") }}<input
                    v-model="reference"
                    @input="clearResolution"
                    required
                    :placeholder="t('分支、标签或完整提交哈希', 'Branch, tag, or full commit SHA')" /></label
                ><el-tooltip
                  :content="t('将所选分支或标签实时解析为远端对应的完整提交哈希（Commit SHA）', 'Resolve selected branch or tag to its remote Commit SHA')"
                  placement="top"
                >
                  <button class="btn" :disabled="resolving">
                    {{ resolving ? t("解析中…", "Resolving…") : t("解析提交", "Resolve") }}
                  </button>
                </el-tooltip>
              </form>
              <div v-if="commit" class="resolved-commit">
                <Icon name="Check" :size="15" /><code>{{ commit }}</code>
              </div>
            </div></template
          >
          <div class="connection-footer">
            <el-tooltip
              v-if="!selected.revoked_at"
              :content="t('吊销接入：停用该外部代码源连接，停用后将不再发起新的远程读取请求（历史配置保留）', 'Revoke connection: disable future remote reads while preserving historical config')"
              placement="top"
            >
              <button
                class="text-button danger"
                @click="
                  pendingRevoke = selected.id;
                  revokeError = '';
                "
              >
                {{ t("吊销接入", "Revoke Connection") }}
              </button>
            </el-tooltip>
            <p v-if="pendingRevoke === selected.id" class="confirm-line">
              {{ t("停用后不再发起远程读取。", "Remote reads will stop once disabled.") }}<button
                class="text-button danger"
                :disabled="!!revoking"
                @click="revoke('integration', selected)"
              >
                {{ t("确认停用", "Confirm Revoke") }}</button
              ><button class="text-button" @click="pendingRevoke = ''">
                {{ t("取消", "Cancel") }}
              </button>
            </p>
            <div v-if="revokeError" class="notice danger" role="alert">
              {{ revokeError }}
            </div>
          </div>
        </section>
        <div v-else class="connection-placeholder">
          <Icon name="GitBranch" :size="28" />
          <p>{{ t("选择一个连接查看能力与仓库", "Select a connection to inspect capabilities and repositories") }}</p>
        </div>
      </div>
      <p class="boundary-note">
        <Icon name="Info" :size="14" />{{
          t(
            "当前接入用于凭证验证与代码读取，尚未开启 Webhook、状态回写或流水线执行。",
            "This integration covers credential checks and read-only source access; webhooks, status reporting, and pipeline execution are separate.",
          )
        }}
      </p>
    </template>
    <template v-else-if="view === 'credentials'">
      <div class="section-toolbar">
        <p>{{ t("凭证原值只用于保存，列表与详情均不提供原值查询。", "Raw secrets are write-only and never displayed in lists or details.") }}</p>
        <el-tooltip
          :content="t('加密保存外部代码平台访问令牌，服务端加密存储且不回显明文', 'Encrypt and store external Git access tokens with no plaintext readback')"
          placement="top"
        >
          <button
            class="btn primary"
            @click="
              showCredentialForm = !showCredentialForm;
              secret = '';
            "
          >
            {{ t("新建加密凭证", "New Encrypted Credential") }}
          </button>
        </el-tooltip>
      </div>
      <div v-if="credentialError" class="notice danger" role="alert">
        {{ credentialError }}
        <button class="text-button" @click="loadCredentials()">{{ t("重试", "Retry") }}</button>
      </div>
      <p v-if="credentialLoading" class="help" role="status">
        {{ t("正在读取项目凭证…", "Loading project credentials…") }}
      </p>
      <form
        v-if="showCredentialForm"
        class="setup-form"
        @submit.prevent="createCredential"
        @input="inputChanged('credential')"
        @change="inputChanged('credential')"
      >
        <h4>{{ t("保存项目代码源凭证", "Save Project Source Credential") }}</h4>
        <div class="form-columns">
          <label class="form-label"
            >{{ t("凭证名称", "Credential Name") }}<input
              v-model="credentialName"
              maxlength="100"
              required
              :disabled="credentialSaving"
              :placeholder="t('例如：GitLab 仓库只读', 'e.g. GitLab Read-Only')" /></label
          ><label class="form-label"
            >{{ t("提供方", "Provider") }}<select
              v-model="credentialProvider"
              :disabled="credentialSaving"
            >
              <option v-for="p in choices" :key="p.id" :value="p.id">
                {{ providerName(p.id)
                }}{{ adaptationPending(p.id) ? t("（适配待完成）", " (Adapter Pending)") : "" }}
              </option>
            </select></label
          >
        </div>
        <label class="form-label"
          >{{ t("认证用户名（可选）", "Username (Optional)") }}<input
            v-model="credentialUsername"
            maxlength="128"
            :disabled="credentialSaving"
            autocomplete="off"
            :placeholder="t('通用 HTTPS Git 使用的用户名', 'Username for Generic HTTPS Git')" /></label
        ><label class="form-label"
          >{{ t("访问令牌", "Access Token") }}<input
            v-model="secret"
            type="password"
            required
            :disabled="credentialSaving"
            autocomplete="new-password"
            :placeholder="t('仅用于加密保存，不会回显', 'Encrypted on save; never shown again')" /></label
        ><label class="form-label"
          >{{ t("到期时间（可选）", "Expires At (Optional)") }}<input
            v-model="expiry"
            type="datetime-local"
            :disabled="credentialSaving"
        /></label>
        <p class="help">
          {{ t("请使用仅允许读取目标仓库的凭证。凭证按当前项目保存，不会改变远端权限。", "Use least-privilege read tokens. Credentials are stored per project without modifying remote permissions.") }}
        </p>
        <div v-if="credentialFormError" class="notice danger" role="alert">
          {{ credentialFormError }}
        </div>
        <div class="form-actions">
          <button class="btn primary" :disabled="credentialSaving">
            {{ credentialSaving ? t("加密保存中…", "Encrypting…") : t("加密保存", "Encrypt & Save") }}</button
          ><button
            class="btn"
            type="button"
            :disabled="credentialSaving"
            @click="closeCredentialForm"
          >
            {{ t("取消", "Cancel") }}
          </button>
        </div>
      </form>
      <Empty
        v-if="
          !credentialLoading && !credentialError && !visibleCredentials.length
        "
        :title="t('还没有项目凭证', 'No Project Credentials')"
        :description="t('保存提供方访问令牌后，将它关联到同项目的外部连接。', 'Save a provider access token, then bind it to a connection in this project.')"
        icon="KeyRound"
      />
      <article
        v-for="item in visibleCredentials"
        :key="item.id"
        class="credential-card"
      >
        <div class="credential-heading">
          <b>{{ item.name }}</b
          ><span
            >{{ providerName(item.provider) }} ·
            {{ credentialKindLabel(item.kind) }} · v{{
              item.current_version
            }}</span
          ><small>{{ credentialStatus(item) }}</small>
        </div>
        <p>
          {{ item.username ? t("用户名：", "Username: ") + item.username + " · " : ""
          }}{{
            item.expires_at
              ? t("到期：", "Expires: ") + date(item.expires_at)
              : t("未设置平台到期时间", "No platform expiry set")
          }}
        </p>
        <div v-if="!item.revoked_at" class="credential-actions">
          <el-tooltip
            :content="t('轮换凭据：使用新访问令牌生成更高版本，替换后关联的外部连接需重新测试连通性', 'Rotate credential: save a new token version; linked connections must be retested')"
            placement="top"
          >
            <button class="text-button" @click="beginRotation(item)">
              {{ t("轮换凭据", "Rotate") }}
            </button>
          </el-tooltip>
          <el-tooltip
            :content="t('吊销该外部加密凭证，所有关联连接将立即停止远程访问', 'Revoke credential: all linked connections immediately lose remote access')"
            placement="top"
          >
            <button
              class="text-button danger"
              @click="
                pendingRevoke = item.id;
                revokeError = '';
              "
            >
              {{ t("吊销凭证", "Revoke") }}
            </button>
          </el-tooltip>
        </div>
        <p v-if="pendingRevoke === item.id" class="confirm-line">
          {{ t("撤销后关联连接将拒绝后续访问。", "Linked connections will fail once revoked.") }}<button
            class="text-button danger"
            :disabled="!!revoking"
            @click="revoke('credential', item)"
          >
            {{ t("确认撤销", "Confirm Revoke") }}</button
          ><button class="text-button" @click="pendingRevoke = ''">{{ t("取消", "Cancel") }}</button>
        </p>
        <div
          v-if="pendingRevoke === item.id && revokeError"
          class="notice danger"
          role="alert"
        >
          {{ revokeError }}
        </div>
        <form
          v-if="rotating?.id === item.id"
          class="rotation-form"
          @submit.prevent="rotateCredential"
          @input="inputChanged('rotate')"
          @change="inputChanged('rotate')"
        >
          <label class="form-label"
            >{{ t("新访问令牌", "New Access Token") }}<input
              v-model="rotateSecret"
              type="password"
              autocomplete="new-password"
              required
              :disabled="rotatingBusy"
              :placeholder="t('新版本会替代原凭证', 'New version replaces previous secret')" /></label
          ><label class="form-label"
            >{{ t("新到期时间（留空清除到期时间）", "New Expiry (leave blank to clear)") }}<input
              v-model="rotateExpiry"
              type="datetime-local"
              :disabled="rotatingBusy"
          /></label>
          <div v-if="rotateError" class="notice danger" role="alert">
            {{ rotateError }}
          </div>
          <div class="form-actions">
            <button class="btn primary" :disabled="rotatingBusy">
              {{ rotatingBusy ? t("更新中…", "Updating…") : t("保存新版本", "Save New Version") }}</button
            ><button
              class="btn"
              type="button"
              :disabled="rotatingBusy"
              @click="closeRotation"
            >
              {{ t("取消", "Cancel") }}
            </button>
          </div>
        </form>
      </article>
      <button
        v-if="credentialCursor"
        class="btn more"
        :disabled="credentialLoading"
        @click="loadCredentials(true)"
      >
        {{ t("加载更多凭证", "Load More Credentials") }}
      </button>
    </template>
    <ProviderEndpoints
      v-else-if="view === 'endpoints'"
      @updated="loadEndpoints"
    />
  </div>
</template>
<style scoped>
.external-integrations {
  min-width: 0;
  color: inherit;
}
.external-heading {
  display: flex;
  gap: 13px;
  align-items: flex-start;
  margin-bottom: 24px;
}
.external-heading h3 {
  font-size: 16px;
  margin: 0 0 7px;
}
.external-heading p {
  font-size: 11px;
  color: #929eb3;
  line-height: 1.8;
  margin: 0;
}
.external-heading > .icon-button {
  margin-left: auto;
}
.external-mark {
  width: 44px;
  height: 44px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
  background: #edf2fc;
  border-radius: 12px;
  color: #6e85bb;
}
.integration-tabs {
  margin-bottom: 20px;
}
.section-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  margin-bottom: 18px;
}
.section-toolbar > p,
.help {
  font-size: 11px;
  line-height: 1.9;
  color: #96a0b3;
  margin: 0 0 14px;
}
.section-toolbar > p {
  margin: 0;
}
.section-toolbar > .btn {
  flex-shrink: 0;
}
.setup-form {
  padding: 20px;
  margin: 0 0 22px;
  border: 1px solid var(--line);
  background: #fafbfe;
  border-radius: 8px;
}
.setup-form h4 {
  font-size: 13px;
  margin: 0 0 20px;
}
.form-columns {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
}
.form-label {
  font-size: 12px;
}
.form-label > input,
.form-label > select {
  width: 100%;
  font-size: 12px;
}
.form-actions {
  display: flex;
  gap: 9px;
}
.connections-layout {
  display: grid;
  grid-template-columns: 220px minmax(0, 1fr);
  gap: 22px;
}
.connections-list {
  min-width: 0;
}
.connection-card {
  width: 100%;
  border: 1px solid var(--line);
  border-radius: 7px;
  background: #fff;
  padding: 15px;
  text-align: left;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 10px;
  color: inherit;
}
.connection-card.selected {
  border-color: #a5b6e2;
  background: #f7f9ff;
}
.card-provider {
  font-size: 10px;
  color: #8c9ab4;
  letter-spacing: 0.4px;
}
.connection-card > b {
  font-size: 13px;
  overflow-wrap: anywhere;
}
.connection-status {
  font-size: 10px;
  color: #98a2b4;
}
.connection-status.ready {
  color: #5b9b81;
}
.connection-status.failed {
  color: #bd7b80;
}
.connection-card > small {
  font-size: 9px;
  color: #a4adbe;
  line-height: 1.6;
}
.connection-detail {
  min-width: 0;
  padding: 18px;
  border: 1px solid var(--line);
  border-radius: 8px;
}
.detail-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}
.detail-heading h4 {
  margin: 0 0 6px;
  font-size: 14px;
  overflow-wrap: anywhere;
}
.detail-heading p {
  font-size: 10px;
  color: #8b99b2;
  margin: 0 0 15px;
}
.detail-heading .btn {
  font-size: 11px;
  flex-shrink: 0;
}
.check-error {
  font-size: 10px;
  color: #b37b81;
  overflow-wrap: anywhere;
}
.capabilities {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin: 14px 0 23px;
}
.capabilities > span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 10px;
  color: #a4adbd;
  padding: 5px 7px;
  background: #f4f5f8;
  border-radius: 4px;
}
.capabilities > .supported {
  color: #7186b1;
  background: #edf3fc;
}
.remote-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-top: 1px solid var(--line);
  padding: 17px 0 12px;
}
.remote-heading h4,
.remote-refs > h4 {
  font-size: 12px;
  margin: 0;
  overflow-wrap: anywhere;
}
.remote-heading .text-button {
  font-size: 11px;
}
.remote-repository {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 0;
  background: transparent;
  border: 0;
  border-bottom: 1px solid var(--line);
  font-size: 11px;
  text-align: left;
  color: #6e7fa2;
}
.remote-repository > span {
  min-width: 0;
  flex: 1;
  overflow-wrap: anywhere;
}
.remote-repository > svg {
  flex-shrink: 0;
}
.remote-repository b {
  font-weight: 500;
  display: block;
}
.remote-repository small {
  font-size: 9px;
  color: #a2acbd;
  margin-top: 5px;
  display: block;
}
.remote-repository.active {
  color: #515ace;
}
.known {
  line-height: 1.8;
}
.remote-refs {
  background: #fafbfd;
  margin-top: 18px;
  border-radius: 6px;
  padding: 15px;
  min-width: 0;
}
.remote-refs > .help {
  overflow-wrap: anywhere;
  margin-top: 8px;
}
.refs-list {
  max-height: 240px;
  overflow: auto;
}
.refs-list > button {
  width: 100%;
  display: flex;
  justify-content: space-between;
  gap: 10px;
  border: 0;
  border-bottom: 1px solid #e9edf5;
  background: none;
  padding: 10px 0;
  color: #74829d;
  font-size: 10px;
  text-align: left;
}
.refs-list > button.active {
  color: #555bc6;
}
.refs-list span {
  overflow-wrap: anywhere;
}
.refs-list code {
  flex-shrink: 0;
  color: #98a3b9;
  font-size: 9px;
}
.resolve-form {
  display: flex;
  gap: 10px;
  align-items: flex-end;
  margin-top: 17px;
}
.resolve-form > .form-label {
  flex: 1;
  min-width: 0;
  margin: 0;
}
.resolve-form > .btn {
  flex-shrink: 0;
  font-size: 11px;
}
.resolved-commit {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  background: #edf6f1;
  color: #64917d;
  padding: 12px;
  margin-top: 12px;
  border-radius: 5px;
}
.resolved-commit code {
  font-size: 10px;
  overflow-wrap: anywhere;
}
.resolved-commit svg {
  flex-shrink: 0;
}
.connection-placeholder {
  display: grid;
  place-content: center;
  justify-items: center;
  gap: 5px;
  min-height: 220px;
  color: #a6b0c3;
  border: 1px dashed #dfe5ef;
  border-radius: 8px;
  font-size: 11px;
}
.connection-footer {
  margin-top: 20px;
  border-top: 1px solid var(--line);
  padding-top: 14px;
  font-size: 10px;
}
.danger {
  color: #ba7b82;
}
.confirm-line {
  font-size: 10px;
  color: #ae8084;
  line-height: 2;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin: 12px 0;
}
.boundary-note {
  display: flex;
  gap: 7px;
  font-size: 10px;
  line-height: 1.9;
  color: #9fa9ba;
  margin: 22px 0 0;
}
.boundary-note > svg {
  flex-shrink: 0;
  margin-top: 3px;
}
.credential-card {
  padding: 19px 0;
  border-bottom: 1px solid var(--line);
}
.credential-heading {
  display: flex;
  gap: 9px;
  align-items: center;
  flex-wrap: wrap;
  font-size: 12px;
}
.credential-heading b {
  overflow-wrap: anywhere;
}
.credential-heading span {
  font-size: 10px;
  color: #94a1b6;
}
.credential-heading small {
  margin-left: auto;
  font-size: 10px;
  color: #8f9db0;
  background: #f1f4fa;
  padding: 3px 7px;
  border-radius: 4px;
}
.credential-card > p {
  font-size: 10px;
  color: #9ca6b8;
  line-height: 1.8;
  overflow-wrap: anywhere;
}
.credential-actions {
  display: flex;
  gap: 14px;
  font-size: 11px;
  margin-top: 12px;
}
.rotation-form {
  padding: 17px;
  background: #fafbfe;
  border-radius: 6px;
  margin-top: 15px;
}
.more {
  margin-top: 14px;
}
@media (max-width: 850px) {
  .connections-layout {
    grid-template-columns: 1fr;
    gap: 12px;
  }
  .connections-list {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
  }
  .connection-card {
    width: calc(50% - 5px);
    margin-bottom: 0;
  }
  .connections-list > .more {
    width: 100%;
  }
}
@media (max-width: 550px) {
  .form-columns {
    grid-template-columns: 1fr;
    gap: 0;
  }
  .setup-form,
  .connection-detail {
    padding: 15px;
  }
  .section-toolbar {
    align-items: flex-start;
    gap: 10px;
  }
  .section-toolbar > p {
    max-width: 55%;
  }
  .section-toolbar > .btn {
    font-size: 11px;
    padding: 8px 10px;
  }
  .connection-card {
    width: 100%;
    padding: 13px;
  }
  .detail-heading {
    flex-wrap: wrap;
  }
  .resolve-form {
    flex-wrap: wrap;
  }
  .resolve-form > .form-label {
    flex-basis: 100%;
  }
  .resolve-form > .btn {
    width: 100%;
    justify-content: center;
  }
  .external-heading {
    gap: 10px;
  }
  .external-heading h3 {
    font-size: 15px;
  }
  .external-mark {
    width: 38px;
    height: 38px;
  }
  .remote-refs {
    padding: 12px;
  }
  .refs-list > button {
    flex-wrap: wrap;
  }
  .integration-tabs button {
    font-size: 11px;
  }
}
</style>
