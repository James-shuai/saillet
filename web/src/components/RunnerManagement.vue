<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { ApiError, request } from "../api/client";
import { useSession } from "../stores/session";
import { isZh, t } from "../utils/i18n";
import { tStatus, tTrust } from "../utils/labels";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
type Pool = {
  id: string;
  project_id: string;
  name: string;
  os: string;
  architecture: string;
  trust_level: string;
  max_concurrent: number;
  cpu_millis: number;
  memory_bytes: number;
  disk_bytes: number;
  revision: number;
  status: string;
  revoked_at: string | null;
};
type Runner = {
  id: string;
  pool_id: string;
  name: string;
  status: string;
  key_fingerprint: string;
  certificate_serial: string;
  certificate_expires_at: string | null;
  revision: number;
  created_at: string;
  enrolled_at: string | null;
  revoked_at: string | null;
};
type Registration = {
  runner: Runner;
  bootstrap_id: string;
  bootstrap_token?: string | null;
  expires_at: string;
  secret_available?: boolean;
};
type Page<T> = { items: T[]; next_cursor: string };
type Modal =
  | ""
  | "pool"
  | "registration"
  | "recovery"
  | "revoke-pool"
  | "revoke-runner"
  | "token";
const s = useSession(),
  gib = 1024 ** 3;
const admin = computed(() => s.user?.role === "system_admin"),
  project = computed(() => s.projects.find((p) => p.id === s.projectId));
const pools = ref<Pool[]>([]),
  runners = ref<Runner[]>([]),
  poolCursor = ref(""),
  runnerCursor = ref(""),
  selectedId = ref("");
const selected = computed(() =>
  pools.value.find((p) => p.id === selectedId.value),
);
const poolActive = computed(
  () =>
    !!selected.value &&
    !selected.value.revoked_at &&
    selected.value.status !== "revoked",
);
const enrollment = ref(false),
  capabilityLoading = ref(false),
  capabilityError = ref(""),
  loading = ref(false),
  runnerLoading = ref(false),
  error = ref(""),
  runnerError = ref("");
const modal = ref<Modal>(""),
  busy = ref(false),
  formError = ref(""),
  target = ref<Runner | null>(null),
  name = ref(""),
  architecture = ref("amd64"),
  slots = ref(1),
  cpu = ref(4),
  memory = ref(8),
  disk = ref(40),
  fingerprint = ref("");
const token = ref(""),
  tokenExpiry = ref(""),
  tokenRunner = ref<Runner | null>(null),
  tokenKind = ref<"registration" | "recovery">("registration"),
  tokenKindLabel = computed(() =>
    tokenKind.value === "recovery" ? t("恢复", "Recovery") : t("注册", "Registration"),
  ),
  replayed = ref(false),
  mutationKey = ref(crypto.randomUUID());
let live = true,
  epoch = 0,
  poolSeq = 0,
  runnerSeq = 0,
  capabilitySeq = 0;
const controllers = new Set<AbortController>();
function control() {
  const c = new AbortController();
  controllers.add(c);
  return c;
}
function current(e: number, id: string) {
  return live && e === epoch && s.projectId === id && admin.value;
}
function aborted(e: unknown) {
  return e instanceof DOMException && e.name === "AbortError";
}
function message(e: unknown) {
  return e instanceof ApiError && e.code === "REVISION_CONFLICT"
    ? t(
        "记录已变化，请刷新后重新操作。",
        "Record changed; please refresh and try again.",
      )
    : e instanceof Error
      ? e.message
      : t("请求未完成，请稍后重试。", "Request failed; please try again.");
}
function date(v?: string | null) {
  return v
    ? new Date(v).toLocaleString(isZh.value ? "zh-CN" : "en-US", {
        timeZone: "Asia/Shanghai",
        hour12: false,
      })
    : "—";
}
function expired(r: Runner) {
  return (
    r.status === "active" &&
    !!r.certificate_expires_at &&
    new Date(r.certificate_expires_at).getTime() <= Date.now()
  );
}
function osLabel(v?: string | null) {
  const key = (v || "linux").toLowerCase();
  if (key === "linux") return "Linux";
  if (key === "darwin") return "macOS";
  if (key === "windows") return "Windows";
  return v || "Linux";
}
function archLabel(v?: string | null) {
  const key = (v || "").toLowerCase();
  if (key === "amd64") return "x86_64 (amd64)";
  if (key === "arm64") return "ARM64 (arm64)";
  return v || "—";
}
function archChip(v?: string | null) {
  const key = (v || "").toLowerCase();
  if (key === "amd64") return "x86_64";
  if (key === "arm64") return "ARM64";
  return v || "—";
}
function state(r: Runner) {
  return r.revoked_at || r.status === "revoked"
    ? t("已吊销", "Revoked")
    : expired(r)
      ? t("证书已过期", "Cert Expired")
      : r.status === "active"
        ? t("已注册", "Enrolled")
        : r.status === "pending" || r.status === "enrolling"
          ? t("等待注册", "Pending Enrollment")
          : tStatus(r.status);
}
function stateTone(r: Runner) {
  return r.revoked_at || r.status === "revoked"
    ? "muted"
    : expired(r) || r.status !== "active"
      ? "warning"
      : "success";
}
function clearSecret() {
  token.value = "";
  tokenExpiry.value = "";
  tokenRunner.value = null;
  replayed.value = false;
}
function close() {
  modal.value = "";
  formError.value = "";
  fingerprint.value = "";
  target.value = null;
  name.value = "";
  clearSecret();
}
function open(kind: Modal, item: Runner | null = null) {
  close();
  modal.value = kind;
  target.value = item;
  mutationKey.value = crypto.randomUUID();
  if (kind === "pool") {
    architecture.value = "amd64";
    slots.value = 1;
    cpu.value = 4;
    memory.value = 8;
    disk.value = 40;
  }
}
async function loadCapabilities() {
  const e = epoch,
    id = s.projectId,
    seq = ++capabilitySeq,
    c = control();
  capabilityLoading.value = true;
  capabilityError.value = "";
  try {
    const result = await request<{ runner_enrollment?: boolean }>(
      "/system/capabilities",
      { signal: c.signal },
    );
    if (current(e, id) && seq === capabilitySeq)
      enrollment.value = result.runner_enrollment === true;
  } catch (err) {
    if (current(e, id) && seq === capabilitySeq && !aborted(err))
      capabilityError.value = message(err);
  } finally {
    controllers.delete(c);
    if (current(e, id) && seq === capabilitySeq)
      capabilityLoading.value = false;
  }
}
async function loadPools(cursor = "") {
  if (!admin.value || !s.projectId) return;
  const e = epoch,
    id = s.projectId,
    seq = ++poolSeq,
    c = control();
  loading.value = true;
  error.value = "";
  try {
    const query = new URLSearchParams({
      project_id: id,
      ...(cursor ? { cursor } : {}),
    });
    const result = await request<Page<Pool>>("/runner-pools?" + query, {
      signal: c.signal,
    });
    if (!current(e, id) || seq !== poolSeq) return;
    pools.value = cursor
      ? [
          ...pools.value,
          ...result.items.filter(
            (p) => !pools.value.some((old) => old.id === p.id),
          ),
        ]
      : result.items;
    poolCursor.value = result.next_cursor;
    if (!pools.value.some((p) => p.id === selectedId.value))
      selectedId.value =
        pools.value.find((p) => !p.revoked_at && p.status !== "revoked")?.id ||
        pools.value[0]?.id ||
        "";
  } catch (err) {
    if (current(e, id) && seq === poolSeq && !aborted(err))
      error.value = message(err);
  } finally {
    controllers.delete(c);
    if (current(e, id) && seq === poolSeq) loading.value = false;
  }
}
async function loadRunners(cursor = "") {
  if (!admin.value || !selectedId.value) return;
  const e = epoch,
    id = s.projectId,
    pool = selectedId.value,
    seq = ++runnerSeq,
    c = control();
  runnerLoading.value = true;
  runnerError.value = "";
  try {
    const result = await request<Page<Runner>>(
      "/runner-pools/" +
        pool +
        "/runners" +
        (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""),
      { signal: c.signal },
    );
    if (!current(e, id) || pool !== selectedId.value || seq !== runnerSeq)
      return;
    runners.value = cursor
      ? [
          ...runners.value,
          ...result.items.filter(
            (r) => !runners.value.some((old) => old.id === r.id),
          ),
        ]
      : result.items;
    runnerCursor.value = result.next_cursor;
  } catch (err) {
    if (
      current(e, id) &&
      pool === selectedId.value &&
      seq === runnerSeq &&
      !aborted(err)
    )
      runnerError.value = message(err);
  } finally {
    controllers.delete(c);
    if (current(e, id) && pool === selectedId.value && seq === runnerSeq)
      runnerLoading.value = false;
  }
}
async function refresh() {
  await Promise.all([loadPools(), loadRunners(), loadCapabilities()]);
}
async function submit() {
  if (!admin.value || !s.projectId || busy.value) return;
  formError.value = "";
  const kind = modal.value;
  if (
    kind === "pool" &&
    (!name.value.trim() ||
      name.value.trim().length > 100 ||
      !Number.isInteger(slots.value) ||
      slots.value < 1 ||
      slots.value > 8 ||
      !Number.isSafeInteger(cpu.value * 1000) ||
      cpu.value < slots.value * 4 ||
      !Number.isSafeInteger(memory.value * gib) ||
      memory.value < slots.value * 8 ||
      !Number.isSafeInteger(disk.value * gib) ||
      disk.value < slots.value * 40)
  ) {
    formError.value = t(
      "填写名称与有效容量：每槽至少 4 vCPU、8 GiB 内存、40 GiB 临时盘。",
      "Enter a name and valid capacity: at least 4 vCPU, 8 GiB memory, and 40 GiB disk per slot.",
    );
    return;
  }
  if (
    kind === "registration" &&
    (!name.value.trim() ||
      name.value.trim().length > 100 ||
      (fingerprint.value.trim() &&
        !/^sha256:[a-f0-9]{64}$/.test(fingerprint.value.trim())))
  ) {
    formError.value = t(
      "填写名称；可选公钥指纹格式为 sha256: 加 64 位小写十六进制。",
      "Enter a name; optional key fingerprint must be sha256: followed by 64 lowercase hex chars.",
    );
    return;
  }
  const e = epoch,
    id = s.projectId,
    pool = selectedId.value,
    item = target.value,
    c = control();
  busy.value = true;
  try {
    let path = "",
      body: Record<string, unknown> = {},
      revision: number | undefined;
    if (kind === "pool") {
      path = "/runner-pools";
      body = {
        project_id: id,
        name: name.value.trim(),
        os: "linux",
        architecture: architecture.value,
        trust_level: "trusted",
        max_concurrent: slots.value,
        cpu_millis: cpu.value * 1000,
        memory_bytes: memory.value * gib,
        disk_bytes: disk.value * gib,
      };
    } else if (
      kind === "registration" &&
      poolActive.value &&
      enrollment.value
    ) {
      path = "/runner-pools/" + pool + "/registrations";
      body = {
        name: name.value.trim(),
        ...(fingerprint.value.trim()
          ? { key_fingerprint: fingerprint.value.trim() }
          : {}),
      };
    } else if (
      kind === "recovery" &&
      item &&
      expired(item) &&
      !item.revoked_at &&
      poolActive.value &&
      enrollment.value
    ) {
      path = "/runners/" + item.id + "/recovery";
      revision = item.revision;
    } else if (kind === "revoke-pool" && selected.value) {
      path = "/runner-pools/" + pool + "/revoke";
      revision = selected.value.revision;
    } else if (kind === "revoke-runner" && item) {
      path = "/runners/" + item.id + "/revoke";
      revision = item.revision;
    } else {
      formError.value = t(
        "记录或签发能力已变化，请刷新后操作。",
        "Record or enrollment capability changed; please refresh.",
      );
      return;
    }
    const result = await request<Pool | Runner | Registration>(path, {
      method: "POST",
      signal: c.signal,
      headers: {
        "Idempotency-Key": mutationKey.value,
        ...(revision === undefined ? {} : { "If-Match": String(revision) }),
      },
      body: JSON.stringify(body),
    });
    if (!current(e, id) || (kind !== "pool" && pool !== selectedId.value))
      return;
    if (kind === "registration" || kind === "recovery") {
      const r = result as Registration;
      clearSecret();
      token.value = r.bootstrap_token || "";
      tokenExpiry.value = r.expires_at;
      tokenRunner.value = r.runner;
      tokenKind.value = kind === "recovery" ? "recovery" : "registration";
      replayed.value = r.secret_available === false || !token.value;
      modal.value = "token";
      name.value = "";
      fingerprint.value = "";
      await loadRunners();
    } else {
      close();
      ElMessage.success(
        kind === "pool"
          ? t(
              "Runner 池已登记，未安装或连接执行器。",
              "Runner pool registered (no runner installed or connected yet).",
            )
          : t(
              "吊销已保存，相关身份不能继续注册或使用证书。",
              "Revocation saved; credentials can no longer be used.",
            ),
      );
      await loadPools();
      if (kind === "pool") selectedId.value = (result as Pool).id;
      await loadRunners();
    }
  } catch (err) {
    if (
      current(e, id) &&
      (kind === "pool" || pool === selectedId.value) &&
      !aborted(err)
    )
      formError.value = message(err);
  } finally {
    controllers.delete(c);
    if (current(e, id)) busy.value = false;
  }
}
const runnerOnboardCmd = computed(() => {
  if (!token.value || !selected.value) return "";
  const runnerHost = window.location.hostname || "127.0.0.1";
  const arch = selected.value.architecture || "amd64";
  const osName = selected.value.os || "linux";
  const slotsCount = Number(selected.value.max_concurrent || 1);
  return [
    "# 在目标 Runner 主机执行：生成私钥 + CSR 并通过 mTLS 专用入口注册证书",
    "mkdir -p /etc/saillet-runner /var/lib/saillet-runner",
    "chmod 700 /etc/saillet-runner /var/lib/saillet-runner",
    "openssl ecparam -name prime256v1 -genkey -noout -out /etc/saillet-runner/runner.key",
    "chmod 600 /etc/saillet-runner/runner.key",
    `openssl req -new -key /etc/saillet-runner/runner.key -subj "/CN=${tokenRunner.value?.name || "runner"}" -out /etc/saillet-runner/runner.csr`,
    `# 使用 bootstrap_token 调用 POST https://${runnerHost}:8445/runner/v1/enroll (或实际 SAILLET_RUNNER_ADDR)`,
    `# 返回 certificate_pem 保存到 /etc/saillet-runner/runner.crt，服务端 CA 保存到 /etc/saillet-runner/server-ca.crt`,
    `# 写入配置文件并设为 0600：`,
    `cat <<'EOF' > /etc/saillet-runner/runner.json`,
    JSON.stringify(
      {
        server_origin: `https://${runnerHost}:8445`,
        server_ca_file: "/etc/saillet-runner/server-ca.crt",
        client_cert_file: "/etc/saillet-runner/runner.crt",
        client_key_file: "/etc/saillet-runner/runner.key",
        work_dir: "/var/lib/saillet-runner",
        architecture: arch,
        free_slots: slotsCount,
      },
      null,
      2,
    ),
    "EOF",
    "chmod 600 /etc/saillet-runner/runner.json",
    `# 当前池系统: ${osName}/${arch} · 完成后执行预检与连通性自检：`,
    "saillet-runner check --config /etc/saillet-runner/runner.json",
  ].join("\n");
});
async function copy() {
  if (!token.value) return;
  try {
    await navigator.clipboard.writeText(token.value);
    ElMessage.success(
      t(
        "令牌已复制，请仅交给对应 Runner 的操作人员。",
        "Token copied. Share only with the operator of the target Runner.",
      ),
    );
  } catch {
    ElMessage.warning(
      t(
        "无法访问剪贴板，请手动选择并复制。",
        "Clipboard unavailable; please select and copy manually.",
      ),
    );
  }
}
async function copyOnboardCmd() {
  if (!runnerOnboardCmd.value) return;
  try {
    await navigator.clipboard.writeText(runnerOnboardCmd.value);
    ElMessage.success(
      t("Runner 接入引导命令已复制", "Runner onboarding command copied"),
    );
  } catch {
    ElMessage.warning(
      t("无法访问剪贴板，请手动选择并复制。", "Clipboard unavailable; copy manually."),
    );
  }
}
watch(selectedId, () => {
  runnerSeq++;
  runners.value = [];
  runnerCursor.value = "";
  runnerError.value = "";
  close();
  void loadRunners();
});
watch(
  () => [s.projectId, admin.value],
  () => {
    epoch++;
    for (const c of controllers) c.abort();
    controllers.clear();
    pools.value = [];
    selectedId.value = "";
    runners.value = [];
    poolCursor.value = "";
    runnerCursor.value = "";
    enrollment.value = false;
    error.value = "";
    runnerError.value = "";
    capabilityError.value = "";
    busy.value = false;
    loading.value = false;
    runnerLoading.value = false;
    capabilityLoading.value = false;
    close();
    if (admin.value && s.projectId)
      void Promise.all([loadPools(), loadCapabilities()]);
  },
  { immediate: true },
);
onUnmounted(() => {
  live = false;
  epoch++;
  for (const c of controllers) c.abort();
  controllers.clear();
  clearSecret();
});
</script>
<template>
  <section class="runner-management">
    <Empty
      v-if="!admin"
      :title="
        t(
          '仅系统管理员可管理 Runner',
          'System Admin required for Runner management',
        )
      "
      :description="
        t(
          'Runner 身份及项目执行范围由系统管理员登记。',
          'Runner identities and project scopes are managed by system admins.',
        )
      "
      icon="ShieldCheck"
    />
    <Empty
      v-else-if="!s.projectId"
      :title="t('先选择一个项目', 'Select a project first')"
      :description="
        t(
          '每个 Runner 池只归属一个项目。',
          'Each Runner pool belongs to a single project.',
        )
      "
      icon="Folder"
    />
    <template v-else>
      <div class="runner-intro">
        <div class="runner-emblem"><Icon name="ShieldCheck" :size="24" /></div>
        <div>
          <p class="eyebrow">
            {{ t("构建执行器身份管理", "Runner Identity Management") }}
          </p>
          <h2>
            {{
              t(
                "让每一次连接，都有明确身份",
                "Explicit identity for every connection",
              )
            }}
          </h2>
          <p>
            {{
              t(
                `为 ${project?.name || "当前项目"} 登记 Runner 构建池、签发一次性接入令牌并管理 mTLS 客户端证书。`,
                `Register Runner pools, issue one-time enrollment tokens, and manage mTLS client certificates for ${project?.name || "the current project"}.`,
              )
            }}
          </p>
        </div>
        <Badge :text="t('身份管理', 'Identity')" tone="primary" />
      </div>
      <div class="runner-boundary">
        <Icon name="Info" :size="17" />
        <p>
          <strong>{{ t("使用说明：", "Usage Notes: ") }}</strong
          >{{
            t(
              "Runner 池按项目隔离执行架构、信任级别与资源配额；“签发注册令牌”用于让远端执行器首次换取短期 mTLS 证书；证书过期时使用“恢复令牌”重新绑定原身份；“吊销”会立即作废证书且不可恢复。（本页仅管理身份与配额登记，不会在本机自动安装 Runner 或 BuildKit。）",
              "Runner pools isolate architecture, trust level, and quotas per project. Issue an Enrollment Token to exchange for short-lived mTLS certs, use Recovery Token to rebind expired certs, or Revoke to invalidate credentials permanently. (This page manages identities & quotas only; it does not install Runners or BuildKit.)",
            )
          }}
        </p>
      </div>
      <div v-if="capabilityError" class="notice danger" role="alert">
        {{ capabilityError }}
        <button
          class="link"
          :disabled="capabilityLoading"
          @click="loadCapabilities"
        >
          {{ t("重试能力查询", "Retry") }}
        </button>
      </div>
      <div v-else-if="!capabilityLoading && !enrollment" class="notice warning">
        {{
          t(
            "证书签发尚未启用。可先登记 Runner 池；管理员需显式初始化专用 CA 并配置受信任 TLS 入口后，才能签发注册令牌。",
            "Certificate enrollment is not enabled. You can still register pools; an admin must initialize a dedicated CA and trusted TLS endpoint before issuing tokens.",
          )
        }}
      </div>
      <div class="runner-toolbar">
        <span
          >{{
            t(`${pools.length} 个已加载池`, `${pools.length} pool(s) loaded`)
          }}<small
            >{{ t("项目范围", "Project scope") }} ·
            {{ project?.slug || s.projectId }}</small
          ></span
        >
        <div>
          <el-tooltip
            :content="
              t(
                '重新拉取当前项目的 Runner 构建池、节点身份与证书签发能力状态',
                'Reload Runner pools, identities, and enrollment capability status',
              )
            "
            placement="top"
          >
            <button
              class="btn"
              :disabled="loading || runnerLoading || busy"
              @click="refresh"
            >
              <Icon name="RefreshCw" :size="14" />{{ t("刷新", "Refresh") }}
            </button>
          </el-tooltip>
          <el-tooltip
            :content="
              t(
                '为当前项目新建一个按操作系统、CPU 架构和并发容量隔离的 Runner 构建池',
                'Create a Runner pool isolated by OS, CPU architecture, and concurrency slots',
              )
            "
            placement="top"
          >
            <button class="btn primary" :disabled="busy" @click="open('pool')">
              <Icon name="Plus" :size="15" />{{
                t("新建 Runner 池", "New Runner Pool")
              }}
            </button>
          </el-tooltip>
        </div>
      </div>
      <div v-if="error" class="notice danger" role="alert">
        {{ error }}
        <button class="link" :disabled="loading" @click="loadPools()">
          {{ t("重新加载", "Reload") }}
        </button>
      </div>
      <div v-if="loading && !pools.length" class="runner-loading" role="status">
        {{ t("正在读取 Runner 池…", "Loading Runner pools…") }}
      </div>
      <Empty
        v-else-if="!pools.length && !error"
        :title="t('还没有 Runner 池', 'No Runner pools yet')"
        :description="
          t(
            '先确定项目范围、架构与容量，再为受信任的独立执行环境登记身份。',
            'Define project scope, architecture, and capacity before enrolling isolated runners.',
          )
        "
        icon="Layers"
      />
      <div v-if="pools.length" class="runner-layout">
        <aside
          class="runner-pools"
          :aria-label="t('项目 Runner 池', 'Project Runner Pools')"
        >
          <button
            v-for="pool in pools"
            :key="pool.id"
            :class="['runner-pool', { selected: selectedId === pool.id }]"
            :disabled="busy"
            @click="selectedId = pool.id"
          >
            <div>
              <Icon name="Layers" :size="18" /><Badge
                v-if="pool.revoked_at || pool.status === 'revoked'"
                :text="t('已吊销', 'Revoked')"
              /><span v-else class="pool-arch">{{
                archChip(pool.architecture)
              }}</span>
            </div>
            <strong>{{ pool.name }}</strong
            ><small
              >{{ osLabel(pool.os) }} · {{ tTrust(pool.trust_level) }} ·
              {{ pool.max_concurrent }}
              {{ t("个并发槽", "concurrent slot(s)") }}</small
            ></button
          ><button
            v-if="poolCursor"
            class="btn pool-more"
            :disabled="loading"
            @click="loadPools(poolCursor)"
          >
            {{
              loading
                ? t("正在加载…", "Loading…")
                : t("加载更多池", "Load more pools")
            }}
          </button>
        </aside>
        <section v-if="selected" class="runner-pool-detail">
          <div class="runner-detail-heading">
            <div>
              <p class="eyebrow">
                {{ t("项目 Runner 构建池", "Project Runner Pool") }}
              </p>
              <h3>{{ selected.name }}</h3>
              <code>{{ selected.id }}</code>
            </div>
            <Badge
              :text="
                poolActive
                  ? `${tStatus(selected.status)} · ${t('可登记身份', 'Enrollable')}`
                  : t('已吊销', 'Revoked')
              "
              :tone="poolActive ? 'primary' : 'muted'"
            />
          </div>
          <div class="runner-capacities">
            <div>
              <span>{{
                t("平台架构与信任级别", "Platform & Trust Level")
              }}</span
              ><strong
                >{{ osLabel(selected.os) }} /
                {{ archLabel(selected.architecture) }}</strong
              ><small
                >{{ t("信任级别：", "Trust: ")
                }}{{ tTrust(selected.trust_level) }}</small
              >
            </div>
            <div>
              <span>{{ t("声明并发", "Declared Concurrency") }}</span
              ><strong
                >{{ selected.max_concurrent }}
                <small>{{ t("槽", "slots") }}</small></strong
              ><small>{{ t("最大并发构建槽位", "Max concurrent slots") }}</small>
            </div>
            <div>
              <span>{{ t("总声明容量", "Declared Capacity") }}</span
              ><strong
                >{{ selected.cpu_millis / 1000 }} vCPU ·
                {{ selected.memory_bytes / gib }} GiB</strong
              ><small
                >{{ selected.disk_bytes / gib }} GiB
                {{ t("临时盘", "scratch disk") }}</small
              >
            </div>
          </div>
          <p class="runner-capacity-note">
            {{
              t(
                "容量是管理员登记值，尚未探测远端主机或验证资源限额。",
                "Capacities are admin-declared values; remote host probing or quota enforcement is not implied.",
              )
            }}
          </p>
          <div class="runner-section-heading">
            <div>
              <h3>{{ t("Runner 身份", "Runner Identities") }}</h3>
              <p>
                {{
                  t(
                    "签发一次性注册令牌供远端执行器换取 mTLS 证书（证书有效期 24 小时，注册令牌有效期 15 分钟）。",
                    "Issue one-time enrollment tokens for remote runners to exchange for mTLS certs (24h cert TTL, 15m token TTL).",
                  )
                }}
              </p>
            </div>
            <el-tooltip
              :content="
                t(
                  '生成一次性注册令牌（15 分钟有效），供远端 Runner 提交 CSR 换取 mTLS 证书接入本构建池',
                  'Generate a one-time enrollment token (15m TTL) for a remote Runner to submit a CSR',
                )
              "
              placement="top"
            >
              <button
                class="btn primary"
                :disabled="
                  !poolActive || !enrollment || busy || capabilityLoading
                "
                @click="open('registration')"
              >
                <Icon name="Plus" :size="14" />{{
                  t("签发注册令牌", "Issue Enroll Token")
                }}
              </button>
            </el-tooltip>
          </div>
          <div v-if="runnerError" class="notice danger" role="alert">
            {{ runnerError }}
            <button
              class="link"
              :disabled="runnerLoading"
              @click="loadRunners()"
            >
              {{ t("重新加载", "Reload") }}
            </button>
          </div>
          <div
            v-if="runnerLoading && !runners.length"
            class="runner-loading"
            role="status"
          >
            {{ t("正在读取 Runner 身份…", "Loading Runner identities…") }}
          </div>
          <Empty
            v-else-if="!runners.length && !runnerError"
            :title="t('尚未登记 Runner', 'No Runners registered')"
            :description="
              t(
                '登记后由独立 Runner 提交 CSR，私钥始终保留在对应执行环境。',
                'After registration, the remote Runner submits a CSR while keeping its private key local.',
              )
            "
            icon="KeyRound"
          />
          <div v-for="item in runners" :key="item.id" class="runner-identity">
            <div class="identity-heading">
              <div>
                <strong>{{ item.name }}</strong
                ><code>{{ item.id }}</code>
              </div>
              <Badge :text="state(item)" :tone="stateTone(item)" />
            </div>
            <div class="identity-facts">
              <div>
                <span>{{ t("公钥指纹", "Key Fingerprint") }}</span
                ><code>{{
                  item.key_fingerprint || t("注册时绑定", "Bound on enroll")
                }}</code>
              </div>
              <div>
                <span>{{ t("证书到期", "Cert Expires") }}</span
                ><span>{{ date(item.certificate_expires_at) }}</span>
              </div>
              <div>
                <span>{{ t("证书序列号", "Cert Serial") }}</span
                ><code>{{
                  item.certificate_serial || t("尚未签发", "Not issued")
                }}</code>
              </div>
            </div>
            <div class="identity-footer">
              <small>{{
                item.enrolled_at
                  ? t("首次注册 ", "Enrolled ") + date(item.enrolled_at)
                  : t("登记于 ", "Created ") + date(item.created_at)
              }}</small>
              <div
                v-if="
                  !item.revoked_at && item.status !== 'revoked' && poolActive
                "
              >
                <el-tooltip
                  v-if="expired(item)"
                  :content="
                    t(
                      '当 Runner 证书过期或长期离线无法自动续签时，签发一次性恢复令牌重新绑定原身份与公钥',
                      'Issue a one-time recovery token to rebind the same identity & key when its cert expires',
                    )
                  "
                  placement="top"
                >
                  <button
                    class="link"
                    :disabled="!enrollment || busy"
                    @click="open('recovery', item)"
                  >
                    {{ t("恢复令牌", "Recovery Token") }}
                  </button>
                </el-tooltip>
                <el-tooltip
                  :content="
                    t(
                      '立即作废该 Runner 的 mTLS 证书与注册令牌并断开授权，操作不可恢复',
                      'Immediately invalidate this Runner mTLS cert and enrollment token (irreversible)',
                    )
                  "
                  placement="top"
                >
                  <button
                    class="link danger-link"
                    :disabled="busy"
                    @click="open('revoke-runner', item)"
                  >
                    {{ t("吊销", "Revoke") }}
                  </button>
                </el-tooltip>
              </div>
            </div>
          </div>
          <button
            v-if="runnerCursor"
            class="btn runner-more"
            :disabled="runnerLoading"
            @click="loadRunners(runnerCursor)"
          >
            {{
              runnerLoading
                ? t("正在加载…", "Loading…")
                : t("加载更多身份", "Load more identities")
            }}
          </button>
          <div v-if="poolActive" class="runner-pool-footer">
            <p>
              {{
                t(
                  "吊销池会同时撤销池内全部 Runner 身份及其证书授权，不可恢复。",
                  "Revoking this pool irreversibly invalidates all Runner identities and certs inside it.",
                )
              }}
            </p>
            <el-tooltip
              :content="
                t(
                  '立即停用整个构建池并作废池内所有 Runner 的 mTLS 证书授权，操作不可恢复',
                  'Irreversibly disable the entire pool and revoke all Runner certificates in it',
                )
              "
              placement="top"
            >
              <button
                class="link danger-link"
                :disabled="busy"
                @click="open('revoke-pool')"
              >
                {{ t("吊销 Runner 池", "Revoke Pool") }}
              </button>
            </el-tooltip>
          </div>
        </section>
      </div></template
    >
    <el-dialog
      :model-value="!!modal"
      :title="
        modal === 'pool'
          ? t('新建 Runner 池', 'New Runner Pool')
          : modal === 'registration'
            ? t('登记 Runner 身份', 'Register Runner Identity')
            : modal === 'recovery'
              ? t('恢复原 Runner 身份', 'Recover Runner Identity')
              : modal === 'token'
                ? t(
                    `${tokenKindLabel}令牌 · 仅此一次展示`,
                    `${tokenKindLabel} Token · Shown Once`,
                  )
                : modal === 'revoke-pool'
                  ? t('吊销 Runner 池', 'Revoke Runner Pool')
                  : t('吊销 Runner 身份', 'Revoke Runner Identity')
      "
      width="560px"
      :close-on-click-modal="!busy"
      :close-on-press-escape="!busy"
      :show-close="!busy"
      @close="close"
    >
      <form
        v-if="modal === 'pool'"
        class="runner-form"
        @submit.prevent="submit"
      >
        <label
          >{{ t("池名称", "Pool Name")
          }}<input
            v-model="name"
            required
            maxlength="100"
            :placeholder="t('例如：项目 Linux 构建池', 'e.g. project-linux-pool')"
            :disabled="busy"
        /></label>
        <div class="runner-form-grid">
          <label
            >{{ t("目标架构", "Target Architecture")
            }}<select v-model="architecture" :disabled="busy">
              <option value="amd64">Linux / x86_64 (amd64)</option>
              <option value="arm64">Linux / ARM64 (arm64)</option>
            </select></label
          ><label
            >{{ t("声明并发槽", "Concurrency Slots")
            }}<input
              v-model.number="slots"
              type="number"
              min="1"
              max="8"
              step="1"
              :disabled="busy"
              required
          /></label>
        </div>
        <p class="runner-form-note">
          {{
            t(
              "当前仅接受受信任代码执行池。以下为池的总容量，每槽至少 4 vCPU / 8 GiB / 40 GiB。",
              "Only trusted execution pools are accepted. Specify total pool capacity (min 4 vCPU / 8 GiB / 40 GiB per slot).",
            )
          }}
        </p>
        <div class="runner-form-grid triple">
          <label
            >{{ t("总 vCPU", "Total vCPU")
            }}<input
              v-model.number="cpu"
              type="number"
              :min="slots * 4"
              step="0.001"
              :disabled="busy"
              required /></label
          ><label
            >{{ t("总内存（GiB）", "Total Memory (GiB)")
            }}<input
              v-model.number="memory"
              type="number"
              :min="slots * 8"
              step="1"
              :disabled="busy"
              required /></label
          ><label
            >{{ t("总临时盘（GiB）", "Scratch Disk (GiB)")
            }}<input
              v-model.number="disk"
              type="number"
              :min="slots * 40"
              step="1"
              :disabled="busy"
              required
          /></label>
        </div>
        <div class="notice info">
          {{
            t(
              "只保存项目范围与容量配置，不会连接主机、安装软件或执行作业。",
              "Saves project scope and capacity metadata only; does not connect hosts or run jobs.",
            )
          }}
        </div>
        <p v-if="formError" class="form-error" role="alert">{{ formError }}</p>
        <div class="runner-modal-actions">
          <button class="btn" type="button" :disabled="busy" @click="close">
            {{ t("取消", "Cancel") }}</button
          ><button class="btn primary" type="submit" :disabled="busy">
            {{
              busy
                ? t("正在保存…", "Saving…")
                : t("保存 Runner 池", "Save Runner Pool")
            }}
          </button>
        </div>
      </form>
      <form
        v-else-if="modal === 'registration'"
        class="runner-form"
        @submit.prevent="submit"
      >
        <p class="runner-form-note">
          {{ t("所属池：", "Pool: ") }}{{ selected?.name }} ·
          {{ osLabel(selected?.os) }} /
          {{ archLabel(selected?.architecture) }}（{{
            tTrust(selected?.trust_level)
          }}）{{
            t(
              "。身份固定归属当前项目。",
              ". Identity is pinned to the current project.",
            )
          }}
        </p>
        <label
          >{{ t("Runner 名称", "Runner Name")
          }}<input
            v-model="name"
            required
            maxlength="100"
            :placeholder="t('例如：runner-linux-01', 'e.g. runner-linux-01')"
            :disabled="busy" /></label
        ><label
          >{{
            t("预登记公钥指纹（可选）", "Pre-registered Key Fingerprint (optional)")
          }}<input
            v-model="fingerprint"
            maxlength="71"
            placeholder="sha256:…"
            spellcheck="false"
            autocomplete="off"
            :disabled="busy"
          /><small>{{
            t(
              "仅填写 CSR 公钥 SHA-256 指纹，不要提交私钥；留空时首次注册绑定公钥。",
              "Enter the CSR public key SHA-256 fingerprint only (never a private key); leave empty to bind on first enrollment.",
            )
          }}</small></label
        >
        <div class="notice warning">
          {{
            t(
              "令牌只展示一次，15 分钟内由对应 Runner 通过受信任 TLS 入口提交 CSR。登记不等于已连接或构建可用。",
              "Token is shown once and expires in 15 minutes; the Runner submits a CSR via the trusted TLS endpoint. Registration does not mean connected.",
            )
          }}
        </div>
        <p v-if="formError" class="form-error" role="alert">{{ formError }}</p>
        <div class="runner-modal-actions">
          <button class="btn" type="button" :disabled="busy" @click="close">
            {{ t("取消", "Cancel") }}</button
          ><button
            class="btn primary"
            type="submit"
            :disabled="busy || !enrollment"
          >
            {{
              busy
                ? t("正在签发…", "Issuing…")
                : t("签发注册令牌", "Issue Enroll Token")
            }}
          </button>
        </div>
      </form>
      <div v-else-if="modal === 'token'" class="runner-token">
        <div v-if="replayed" class="notice warning">
          {{
            t(
              "请求已处理，令牌原值不再返回。若首次响应未能保存，请吊销待注册身份并重新登记；恢复令牌需重新发起受审计的恢复操作。",
              "Request already processed; the token value is not returned again. Revoke and re-register if lost, or issue a new audited recovery operation.",
            )
          }}
        </div>
        <template v-else
          ><div class="notice success">
            {{
              t(
                `${tokenKindLabel}令牌已签发。关闭窗口或切换项目后，页面会清除原值。`,
                `${tokenKindLabel} token issued. The value is cleared when you close this dialog or switch projects.`,
              )
            }}
          </div>
          <label
            >{{
              t(`一次性${tokenKindLabel}令牌`, `One-time ${tokenKindLabel} Token`)
            }}<textarea
              :value="token"
              readonly
              rows="3"
              spellcheck="false"
              autocomplete="off"
              :aria-label="t('一次性令牌', 'One-time token')"
            /></label
          ><div class="runner-modal-actions" style="justify-content: flex-start; margin-top: 4px">
            <button type="button" class="btn" @click="copy">
              <Icon name="ClipboardCheck" :size="14" />{{
                t("复制令牌", "Copy Token")
              }}
            </button>
            <button
              v-if="runnerOnboardCmd"
              type="button"
              class="btn primary"
              @click="copyOnboardCmd"
            >
              <Icon name="Terminal" :size="14" />{{
                t("复制接入命令", "Copy Onboarding Command")
              }}
            </button>
          </div>
          <label v-if="runnerOnboardCmd" style="margin-top: 8px">
            {{ t("目标机接入与自检命令", "Host Onboarding & Check Command") }}
            <textarea
              :value="runnerOnboardCmd"
              readonly
              rows="7"
              spellcheck="false"
              autocomplete="off"
              :aria-label="t('Runner 接入命令', 'Runner onboarding command')"
            />
          </label></template
        >
        <div class="token-facts">
          <div>
            <span>Runner</span><strong>{{ tokenRunner?.name }}</strong
            ><code>{{ tokenRunner?.id }}</code>
          </div>
          <div>
            <span>{{
              t("令牌到期时间（北京时间）", "Expires At (Asia/Shanghai)")
            }}</span
            ><strong>{{ date(tokenExpiry) }}</strong>
          </div>
        </div>
        <p>
          {{
            t(
              "对应 Runner 使用此令牌和本地生成的 CSR 调用专用 TLS 入口的",
              "The target Runner submits this token and a locally generated CSR to",
            )
          }}
          <code>POST /runner/v1/enroll</code>{{
            t(
              "。私钥不离开 Runner，客户端证书仅用于 Runner 身份。",
              ". The private key never leaves the Runner; the client cert is used solely for Runner auth.",
            )
          }}
        </p>
        <p v-if="tokenKind === 'recovery'">
          {{
            t(
              "恢复绑定原 Runner ID 和原公钥；不能恢复已吊销身份，也不会重新安装执行环境。",
              "Recovery rebinds the original Runner ID and public key; revoked identities cannot be recovered.",
            )
          }}
        </p>
        <p class="runner-form-note">
          {{
            t(
              "证书登记不等于任务预留已启用，也不授予构建执行能力。",
              "Certificate enrollment does not enable job leasing or grant execution capability.",
            )
          }}
        </p>
        <div class="runner-modal-actions">
          <button class="btn primary" @click="close">
            {{ t("已妥善保存，关闭", "Saved, Close") }}
          </button>
        </div>
      </div>
      <form
        v-else-if="modal === 'recovery'"
        class="runner-form"
        @submit.prevent="submit"
      >
        <p>
          {{ t("为", "Issue a 15-minute recovery token for") }}
          <strong>{{ target?.name }}</strong>
          {{
            t(
              "签发 15 分钟恢复令牌。新证书继续绑定原身份和公钥，过期证书本身不能恢复授权。",
              ". The new cert stays bound to the original identity and public key.",
            )
          }}
        </p>
        <div class="runner-key-box">
          <span>{{ t("已绑定公钥指纹", "Bound Key Fingerprint") }}</span
          ><code>{{ target?.key_fingerprint }}</code>
        </div>
        <p class="runner-form-note">
          {{
            t(
              "若已丢失或更换私钥，请吊销原身份并重新登记。",
              "If the private key was lost or rotated, revoke this identity and register a new one.",
            )
          }}
        </p>
        <p v-if="formError" class="form-error" role="alert">{{ formError }}</p>
        <div class="runner-modal-actions">
          <button class="btn" type="button" :disabled="busy" @click="close">
            {{ t("取消", "Cancel") }}</button
          ><button
            class="btn primary"
            type="submit"
            :disabled="busy || !enrollment"
          >
            {{
              busy
                ? t("正在签发…", "Issuing…")
                : t("签发恢复令牌", "Issue Recovery Token")
            }}
          </button>
        </div>
      </form>
      <form
        v-else-if="modal === 'revoke-pool' || modal === 'revoke-runner'"
        class="runner-form"
        @submit.prevent="submit"
      >
        <div class="notice warning">
          {{
            modal === "revoke-pool"
              ? t(
                  "池内所有 Runner 身份、注册令牌及证书授权将失效。",
                  "All Runner identities, enrollment tokens, and certificates in this pool will be invalidated.",
                )
              : t(
                  "该身份的令牌及证书授权将失效，不能通过恢复令牌重新启用。",
                  "This Runner tokens and cert authorization will be invalidated and cannot be recovered.",
                )
          }}
        </div>
        <p>
          {{ t("确认吊销", "Confirm revoking") }}
          <strong>{{
            modal === "revoke-pool" ? selected?.name : target?.name
          }}</strong
          >{{
            t(
              "？历史记录会保留，需要再次接入时登记新身份。",
              "? Historical records are preserved; register a new identity to reconnect.",
            )
          }}
        </p>
        <p v-if="formError" class="form-error" role="alert">{{ formError }}</p>
        <div class="runner-modal-actions">
          <button class="btn" type="button" :disabled="busy" @click="close">
            {{ t("保留", "Keep") }}</button
          ><button class="btn danger" type="submit" :disabled="busy">
            {{
              busy
                ? t("正在吊销…", "Revoking…")
                : t("确认吊销", "Confirm Revoke")
            }}
          </button>
        </div>
      </form>
    </el-dialog>
  </section>
</template>
<style scoped>
.runner-management {
  min-width: 0;
}
.runner-intro {
  display: flex;
  align-items: center;
  gap: 17px;
  padding: 24px;
  background: #f7f9ff;
  border: 1px solid #e5eafa;
  border-radius: 8px;
}
.runner-emblem {
  width: 48px;
  height: 48px;
  flex-shrink: 0;
  display: grid;
  place-items: center;
  color: #5769ca;
  background: #e9edff;
  border-radius: 10px;
}
.runner-intro > div:nth-child(2) {
  min-width: 0;
  flex: 1;
}
.eyebrow {
  margin: 0 0 8px;
  color: #8e9bb3;
  font-size: 9px;
  letter-spacing: 1.6px;
  font-weight: 600;
}
.runner-intro h2 {
  margin: 0 0 8px;
  font-size: 18px;
  color: #34445e;
}
.runner-intro p:last-child {
  margin: 0;
  color: #8d99ad;
  font-size: 12px;
  line-height: 1.7;
}
.runner-boundary {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  margin: 16px 0 22px;
  color: #8996ac;
  font-size: 12px;
  line-height: 1.8;
}
.runner-boundary svg {
  flex-shrink: 0;
  margin-top: 3px;
}
.runner-boundary p {
  margin: 0;
}
.runner-management > .notice {
  margin: 14px 0;
}
.runner-toolbar,
.runner-toolbar > div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.runner-toolbar {
  margin: 22px 0 16px;
}
.runner-toolbar > span {
  color: #60708b;
  font-size: 12px;
}
.runner-toolbar small {
  margin-left: 9px;
  color: #9aa6b8;
}
.runner-loading {
  padding: 38px 18px;
  text-align: center;
  color: #96a1b4;
  font-size: 12px;
}
.runner-layout {
  display: grid;
  grid-template-columns: 215px minmax(0, 1fr);
  gap: 18px;
  align-items: start;
}
.runner-pools {
  display: grid;
  gap: 10px;
}
.runner-pool {
  text-align: left;
  width: 100%;
  border: 1px solid #e5eaf2;
  background: white;
  border-radius: 7px;
  padding: 16px;
  color: #71819a;
}
.runner-pool:hover {
  border-color: #a7b3ee;
}
.runner-pool.selected {
  background: #f7f8ff;
  border-color: #8996e5;
  box-shadow: inset 3px 0 #7888dd;
}
.runner-pool > div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 13px;
}
.runner-pool strong {
  display: block;
  overflow-wrap: anywhere;
  font-size: 13px;
  color: #52617c;
  margin-bottom: 8px;
}
.runner-pool small {
  font-size: 10px;
  color: #9aa6b9;
}
.pool-arch {
  font-size: 10px;
  background: #eef1f8;
  padding: 3px 6px;
  border-radius: 3px;
}
.pool-more {
  justify-content: center;
}
.runner-pool-detail {
  border: 1px solid #e5eaf2;
  background: #fff;
  border-radius: 8px;
  padding: 23px;
  min-width: 0;
}
.runner-detail-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.runner-detail-heading > div {
  min-width: 0;
}
.runner-detail-heading h3 {
  margin: 0 0 9px;
  color: #43536d;
  font-size: 17px;
  overflow-wrap: anywhere;
}
.runner-detail-heading code {
  color: #a0aabc;
  font-size: 10px;
  overflow-wrap: anywhere;
}
.runner-detail-heading > .badge {
  flex-shrink: 0;
}
.runner-capacities {
  display: grid;
  grid-template-columns: 1fr 0.7fr 1.3fr;
  margin-top: 23px;
  padding: 17px 0;
  gap: 16px;
  border-top: 1px solid #edf0f5;
  border-bottom: 1px solid #edf0f5;
}
.runner-capacities > div {
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 7px;
}
.runner-capacities span {
  color: #97a3b7;
  font-size: 10px;
}
.runner-capacities strong {
  font-size: 12px;
  color: #61738d;
  line-height: 1.6;
  overflow-wrap: anywhere;
}
.runner-capacities small {
  color: #9aa5b6;
  font-size: 10px;
  font-weight: 400;
}
.runner-capacity-note {
  font-size: 10px;
  color: #a1aabc;
  line-height: 1.7;
  margin: 10px 0 25px;
}
.runner-section-heading {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 13px;
  margin-bottom: 17px;
}
.runner-section-heading h3 {
  font-size: 13px;
  color: #52617a;
  margin: 0 0 7px;
}
.runner-section-heading p {
  margin: 0;
  font-size: 10px;
  color: #9ca8b9;
  line-height: 1.7;
}
.runner-section-heading > button {
  flex-shrink: 0;
}
.runner-identity {
  padding: 17px;
  border: 1px solid #e8edf5;
  border-radius: 6px;
  margin-top: 12px;
}
.identity-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.identity-heading > div {
  min-width: 0;
}
.identity-heading strong {
  display: block;
  font-size: 13px;
  color: #53647e;
  margin-bottom: 8px;
  overflow-wrap: anywhere;
}
.identity-heading code {
  display: block;
  font-size: 9px;
  color: #a0abbd;
  overflow-wrap: anywhere;
}
.identity-heading > .badge {
  flex-shrink: 0;
}
.identity-facts {
  display: grid;
  gap: 12px;
  margin: 20px 0 17px;
}
.identity-facts > div {
  display: grid;
  grid-template-columns: 80px minmax(0, 1fr);
  align-items: start;
  gap: 10px;
  font-size: 10px;
  color: #71819b;
}
.identity-facts > div > span:first-child {
  color: #a0abbb;
}
.identity-facts code {
  font-size: 10px;
  overflow-wrap: anywhere;
}
.identity-footer {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  align-items: center;
  border-top: 1px solid #f0f2f7;
  padding-top: 13px;
}
.identity-footer small {
  font-size: 9px;
  color: #a5aebd;
}
.identity-footer > div {
  display: flex;
  gap: 14px;
  flex-shrink: 0;
}
.identity-footer .link {
  font-size: 10px;
}
.danger-link {
  color: #c57575;
}
.runner-more {
  margin-top: 16px;
  width: 100%;
  justify-content: center;
}
.runner-pool-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  border-top: 1px solid #edf0f5;
  margin-top: 24px;
  padding-top: 16px;
}
.runner-pool-footer p {
  margin: 0;
  color: #9ba6b8;
  font-size: 10px;
  line-height: 1.7;
}
.runner-pool-footer .link {
  flex-shrink: 0;
  font-size: 11px;
}
.runner-form {
  display: grid;
  gap: 18px;
}
.runner-form label,
.runner-token label {
  display: flex;
  flex-direction: column;
  gap: 9px;
  font-size: 12px;
  color: #6e7d95;
}
.runner-form input,
.runner-form select,
.runner-token textarea {
  min-width: 0;
  width: 100%;
  box-sizing: border-box;
}
.runner-form label small {
  font-size: 10px;
  color: #a0aaba;
  line-height: 1.7;
}
.runner-form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}
.runner-form-grid.triple {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}
.runner-form-note {
  color: #9aa5b7;
  font-size: 11px;
  line-height: 1.8;
  margin: 0;
}
.runner-modal-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 8px;
}
.runner-token {
  display: grid;
  gap: 17px;
  min-width: 0;
}
.runner-token .notice {
  margin: 0;
}
.runner-token textarea {
  color: #586b91;
  padding: 13px;
  border: 1px solid #dbe3f3;
  background: #f8faff;
  border-radius: 5px;
  font-family: ui-monospace, monospace;
  resize: vertical;
  overflow-wrap: anywhere;
}
.runner-token > .btn {
  justify-self: start;
}
.runner-token p {
  color: #8d9ab0;
  font-size: 11px;
  line-height: 1.9;
  margin: 0;
  overflow-wrap: anywhere;
}
.runner-token p code {
  font-size: 10px;
}
.token-facts {
  display: grid;
  gap: 16px;
  border-block: 1px solid #eef1f6;
  padding: 18px 0;
}
.token-facts > div {
  display: grid;
  gap: 7px;
}
.token-facts span,
.runner-key-box span {
  font-size: 10px;
  color: #9aa5b9;
}
.token-facts strong {
  font-size: 12px;
  font-weight: 500;
  color: #687a96;
}
.token-facts code,
.runner-key-box code {
  font-size: 10px;
  color: #8998b1;
  overflow-wrap: anywhere;
}
.runner-key-box {
  display: grid;
  gap: 9px;
  padding: 16px;
  background: #f8f9fc;
  border: 1px solid #e8edf5;
  border-radius: 5px;
}
@media (min-width: 961px) {
  .runner-pools,
  .runner-pool-detail {
    position: sticky;
    top: 72px;
    max-height: calc(100vh - 96px);
    overflow-y: auto;
    scrollbar-width: thin;
  }
  .runner-pools {
    padding-right: 4px;
  }
}
@media (max-width: 1100px) {
  .runner-layout {
    grid-template-columns: 180px minmax(0, 1fr);
    gap: 13px;
  }
  .runner-pool-detail {
    padding: 18px;
  }
  .runner-capacities {
    grid-template-columns: 1fr 1fr;
  }
  .runner-capacities > div:last-child {
    grid-column: 1/-1;
  }
}
@media (max-width: 960px) {
  .runner-layout {
    grid-template-columns: minmax(0, 1fr);
  }
  .runner-pools {
    position: static;
    max-height: none;
    overflow-y: visible;
    padding-right: 0;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .runner-pool-detail {
    position: static;
    max-height: none;
    overflow-y: visible;
  }
}
@media (max-width: 760px) {
  .runner-intro {
    padding: 18px;
    gap: 12px;
    align-items: flex-start;
  }
  .runner-intro h2 {
    font-size: 16px;
    line-height: 1.7;
  }
  .runner-intro > .badge {
    display: none;
  }
  .runner-emblem {
    width: 37px;
    height: 37px;
  }
  .runner-toolbar {
    align-items: flex-start;
  }
  .runner-toolbar small {
    display: block;
    margin: 7px 0 0;
    overflow-wrap: anywhere;
  }
  .runner-toolbar > div {
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .runner-layout {
    grid-template-columns: minmax(0, 1fr);
  }
  .runner-pools {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .runner-pool {
    padding: 13px;
  }
  .runner-pool small {
    line-height: 1.7;
    display: block;
  }
  .runner-detail-heading {
    flex-wrap: wrap;
  }
  .runner-pool-detail {
    padding: 17px;
  }
  .runner-section-heading {
    align-items: flex-start;
  }
  .identity-footer {
    align-items: flex-start;
    flex-direction: column;
  }
  .runner-pool-footer {
    align-items: flex-start;
    flex-direction: column;
  }
  .runner-form-grid.triple {
    grid-template-columns: minmax(0, 1fr);
  }
}
@media (max-width: 420px) {
  .runner-intro {
    padding: 15px;
  }
  .runner-intro h2 {
    font-size: 15px;
  }
  .runner-toolbar {
    flex-direction: column;
  }
  .runner-toolbar > div {
    width: 100%;
    justify-content: space-between;
  }
  .runner-pool-detail {
    padding: 15px;
  }
  .runner-pools {
    gap: 8px;
  }
  .runner-pool .badge {
    font-size: 9px;
  }
  .runner-section-heading {
    flex-direction: column;
  }
  .identity-facts > div {
    grid-template-columns: minmax(0, 1fr);
    gap: 6px;
  }
  .identity-heading {
    flex-wrap: wrap;
  }
  .runner-form-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
