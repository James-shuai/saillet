<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import { ElMessage } from "element-plus";
import { request, post, ApiError } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "./Icon.vue";
import Empty from "./Empty.vue";
import SSHKeys from "./SSHKeys.vue";
import { tScope, tStatus } from "../utils/labels";
import { locale, t } from "../utils/i18n";
type Credential = {
  id: string;
  name: string;
  project_id: string;
  scopes: string[];
  expires_at: string;
  created_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
};
const s = useSession(),
  items = ref<Credential[]>([]),
  loading = ref(false),
  saving = ref(false),
  revoking = ref(""),
  error = ref(""),
  formError = ref(""),
  cursor = ref(""),
  name = ref(""),
  projectId = ref(s.projectId),
  write = ref(false),
  days = ref(30),
  secret = ref(""),
  secretName = ref(""),
  secretId = ref(""),
  notice = ref(""),
  formKey = ref(crypto.randomUUID()),
  pendingRevoke = ref("");
const expiryPreview = computed(() =>
  new Date(
    Date.now() + Math.min(365, Math.max(1, Number(days.value) || 1)) * 86400000,
  ).toLocaleDateString(locale.value),
);
let live = true;
let listGeneration = 0;
let pendingFingerprint = "";
let pendingPayload: {
  name: string;
  project_id: string;
  scopes: string[];
  expires_at: string;
} | null = null;
function date(value: string | null) {
  if (!value) return t("尚未使用", "Never used");
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString(locale.value);
}
function project(id: string) {
  return s.projects.find((p) => p.id === id)?.name || t("已不可见的项目", "Inaccessible project");
}
function isTokenActive(item: Credential) {
  return !item.revoked_at && new Date(item.expires_at).getTime() > Date.now();
}
function status(item: Credential) {
  return item.revoked_at
    ? tStatus("revoked")
    : new Date(item.expires_at).getTime() <= Date.now()
      ? tStatus("expired")
      : t("生效中", "Active");
}
function formatScopes(scopes: string[]): string {
  if (!scopes?.length) return "—";
  return scopes.map((sc) => tScope(sc)).join(t("、", ", "));
}
async function load(more = false) {
  const own = ++listGeneration;
  loading.value = true;
  error.value = "";
  try {
    const data = await request<{ items: Credential[]; next_cursor: string }>(
      "/auth/tokens" +
        (more && cursor.value
          ? "?cursor=" + encodeURIComponent(cursor.value)
          : ""),
    );
    if (live && own === listGeneration) {
      items.value = more ? [...items.value, ...data.items] : data.items;
      cursor.value = data.next_cursor;
    }
  } catch (e) {
    if (live && own === listGeneration) error.value = (e as Error).message;
  } finally {
    if (live && own === listGeneration) loading.value = false;
  }
}
async function create() {
  if (saving.value) return;
  formError.value = "";
  notice.value = "";
  if (secret.value) {
    formError.value = t(
      "请先保存并关闭上一个令牌的一次性显示，再创建新令牌。",
      "Please save and dismiss the previous token display before creating a new one.",
    );
    return;
  }
  if (
    !name.value.trim() ||
    !projectId.value ||
    !Number.isInteger(Number(days.value)) ||
    Number(days.value) < 1 ||
    Number(days.value) > 365
  ) {
    formError.value = t(
      "请填写名称、项目，并选择 1–365 天的有效期。",
      "Please enter a name, project, and validity between 1 and 365 days.",
    );
    return;
  }
  saving.value = true;
  try {
    const fingerprint = JSON.stringify([
      name.value.trim(),
      projectId.value,
      write.value,
      days.value,
    ]);
    if (fingerprint !== pendingFingerprint || !pendingPayload) {
      pendingFingerprint = fingerprint;
      pendingPayload = {
        name: name.value.trim(),
        project_id: projectId.value,
        scopes: write.value ? ["git:read", "git:write"] : ["git:read"],
        expires_at: new Date(
          Date.now() + Number(days.value) * 86400000 - 1000,
        ).toISOString(),
      };
      formKey.value = crypto.randomUUID();
    }
    const result = await post<{
      credential: Credential;
      token: string | null;
      secret_available: boolean;
    }>("/auth/tokens", pendingPayload, formKey.value);
    if (!live) return;
    if (result.secret_available && result.token) {
      secret.value = result.token;
      secretName.value = result.credential.name;
      secretId.value = result.credential.id;
    } else
      notice.value = t(
        "该令牌已创建，但原值不会再次显示。若未保存原值，请撤销该令牌并重新创建。",
        "Token created, but the raw value cannot be shown again. Revoke and recreate if not saved.",
      );
    name.value = "";
    write.value = false;
    formKey.value = crypto.randomUUID();
    pendingPayload = null;
    pendingFingerprint = "";
    await load();
  } catch (e) {
    if (live) {
      formError.value =
        e instanceof ApiError
          ? e.message +
            (e.status === 404 && pendingPayload?.scopes.includes("git:write")
              ? t(
                  "。推送令牌需要当前项目的代码写入权限；可取消“允许推送代码”后重试。",
                  ". Write tokens require push permission in this project; uncheck push access to retry.",
                )
              : "")
          : t(
              "请求结果暂未确认。请保持表单内容不变后重试；若原值无法取回，请在列表中撤销后重新创建。",
              "Request outcome unconfirmed. Retry without changing form inputs, or revoke and recreate if needed.",
            );
    }
  } finally {
    if (live) saving.value = false;
  }
}
async function copySecret() {
  try {
    await navigator.clipboard.writeText(secret.value);
    ElMessage.success(t("令牌已复制，请妥善保存。", "Token copied; store it safely."));
  } catch {
    ElMessage.warning(
      t(
        "无法访问剪贴板，请手动复制。令牌不会再次显示。",
        "Clipboard unavailable; copy manually. The token will not be shown again.",
      ),
    );
  }
}
function dismissSecret() {
  secret.value = "";
  secretName.value = "";
  secretId.value = "";
}
async function revoke(item: Credential) {
  if (revoking.value) return;
  revoking.value = item.id;
  error.value = "";
  try {
    await post("/auth/tokens/" + encodeURIComponent(item.id) + "/revoke", {});
    if (!live) return;
    pendingRevoke.value = "";
    if (secretId.value === item.id) dismissSecret();
    await load();
    ElMessage.success(
      t(
        "令牌已撤销，后续 Git 请求将被拒绝。",
        "Token revoked; subsequent Git requests will be rejected.",
      ),
    );
  } catch (e) {
    if (live) error.value = (e as Error).message;
  } finally {
    if (live) revoking.value = "";
  }
}
onMounted(load);
onUnmounted(() => {
  live = false;
  listGeneration++;
  dismissSecret();
  pendingPayload = null;
  pendingFingerprint = "";
});
</script>
<template>
  <div class="personal-tokens">
    <div class="token-intro">
      <span class="token-icon"><Icon name="KeyRound" :size="23" /></span>
      <div>
        <h3>{{ t("个人访问令牌（PAT）与认证凭据", "Personal Access Tokens (PAT) & Credentials") }}</h3>
        <p>
          <strong>{{ t("个人访问令牌（PAT）", "Personal Access Tokens (PAT)") }}</strong
          >{{
            t(
              "适用于 Git HTTPS 克隆/推送与镜像仓库（OCI Registry）登录认证，按项目隔离并受实时账号权限约束；如需 Git SSH 免密推送与拉取，请使用下方的",
              " authenticate Git HTTPS clone/push and OCI Registry logins with project isolation and real-time role enforcement. For passwordless Git SSH, use ",
            )
          }}<strong>{{ t("SSH 公钥", "SSH Public Keys") }}</strong>{{ t("。", " below.") }}
        </p>
      </div>
    </div>
    <div v-if="secret" class="secret-card" role="status">
      <h4>
        <Icon name="ShieldCheck" :size="17" />{{ t(`请保存「${secretName}」的令牌`, `Save Token for "${secretName}"`) }}
      </h4>
      <p>
        {{
          t(
            "原值仅在这里显示一次，关闭后无法找回。不要提交到代码、写入克隆 URL 或分享给他人。",
            "Shown only once and cannot be retrieved later. Do not commit it, embed it in clone URLs, or share it.",
          )
        }}
      </p>
      <div class="secret-value">
        <code>{{ secret }}</code
        ><button class="btn" @click="copySecret">{{ t("复制令牌", "Copy Token") }}</button>
      </div>
      <button class="text-button" @click="dismissSecret">
        {{ t("已安全保存，关闭一次性显示", "Saved, Dismiss") }}
      </button>
    </div>
    <div v-if="notice" class="notice warning">{{ notice }}</div>
    <form class="token-form" @submit.prevent="create">
      <h4>{{ t("创建个人访问令牌", "Create Personal Access Token") }}</h4>
      <label class="form-label"
        >{{ t("用途名称", "Token Name") }}<input
          v-model="name"
          required
          maxlength="100"
          :placeholder="t('例如：工作电脑 Git', 'e.g. Workstation Git')"
          :disabled="saving"
      /></label>
      <div class="form-columns">
        <label class="form-label"
          >{{ t("所属项目", "Project") }}<select v-model="projectId" required :disabled="saving">
            <option value="" disabled>{{ t("请选择项目", "Select a project") }}</option>
            <option v-for="p in s.projects" :key="p.id" :value="p.id">
              {{ p.name }}
            </option>
          </select></label
        ><label class="form-label"
          >{{ t("有效期（天）", "Validity (Days)") }}<input
            v-model.number="days"
            type="number"
            min="1"
            max="365"
            step="1"
            required
            :disabled="saving"
        /></label>
      </div>
      <div class="scope-options">
        <el-tooltip
          :content="t('默认包含代码只读权限（git:read），允许通过 HTTPS 克隆与拉取项目仓库', 'Includes git:read by default for HTTPS clone and pull')"
          placement="top"
        >
          <span class="scope-read"
            ><Icon name="Check" :size="15" />{{ t("代码只读", "Git Read") }}</span
          >
        </el-tooltip>
        <el-tooltip
          :content="t('附加代码写入权限（git:write），允许推送提交；实际推送仍受项目角色与分支保护限制', 'Adds git:write for pushing commits; still governed by project roles and branch rules')"
          placement="top"
        >
          <label
            ><input
              v-model="write"
              type="checkbox"
              :disabled="saving"
            />{{ t("允许推送代码（代码读写）", "Allow Push (Git Write)") }}</label
          >
        </el-tooltip>
      </div>
      <p class="scope-help">
        {{ t(`预计 ${expiryPreview} 到期。推送权限还受项目角色和保护分支规则限制。`, `Expires on ${expiryPreview}. Push access also depends on project role and branch rules.`) }}
      </p>
      <div v-if="formError" class="notice danger" role="alert">
        {{ formError }}
      </div>
      <el-tooltip
        :content="t('签发项目级个人访问令牌，用于 Git HTTPS 推送拉取或镜像仓库登录（明文仅展示一次）', 'Issue a project-scoped PAT for Git HTTPS and OCI Registry login (shown once)')"
        placement="top"
      >
        <button
          class="btn primary"
          :disabled="saving || !!secret || !s.projects.length"
        >
          <Icon name="Plus" :size="16" />{{ saving ? t("创建中…", "Creating…") : t("创建令牌", "Create Token") }}
        </button>
      </el-tooltip>
      <p v-if="!s.projects.length" class="scope-help">
        {{ t("请先创建或加入一个项目。", "Create or join a project first.") }}
      </p>
    </form>
    <div class="token-list-heading">
      <h4>{{ t("我的令牌", "My Tokens") }}</h4>
      <button
        class="icon-button"
        :disabled="loading"
        :aria-label="t('刷新个人访问令牌', 'Refresh personal access tokens')"
        @click="load()"
      >
        <Icon name="RefreshCw" :size="16" />
      </button>
    </div>
    <div v-if="error" class="notice danger" role="alert">
      {{ error }} <button class="text-button" @click="load()">{{ t("重试", "Retry") }}</button>
    </div>
    <p v-if="loading" class="muted" role="status">{{ t("正在读取令牌…", "Loading tokens…") }}</p>
    <Empty
      v-if="!loading && !error && !items.length"
      :title="t('还没有个人访问令牌', 'No Personal Access Tokens')"
      :description="t('创建令牌后，在 Git 的密码提示中使用，不使用登录密码。', 'Use generated tokens instead of your account password when prompted by Git.')"
      icon="KeyRound"
    />
    <article v-for="item in items" :key="item.id" class="token-row">
      <div class="token-row-heading">
        <b>{{ item.name }}</b>
        <span
          :class="['token-status', { inactive: !isTokenActive(item) }]"
          >{{ status(item) }}</span
        >
        <el-tooltip
          v-if="!item.revoked_at"
          :content="t('立即吊销此访问令牌，使用该令牌的 Git HTTPS 与镜像登录请求将被立刻拒绝', 'Revoke immediately; Git HTTPS and OCI login requests using this token will fail')"
          placement="top"
        >
          <button
            class="text-button revoke"
            :disabled="!!revoking"
            @click="pendingRevoke = pendingRevoke === item.id ? '' : item.id"
          >
            {{ t("撤销", "Revoke") }}
          </button>
        </el-tooltip>
      </div>
      <p>
        {{ project(item.project_id) }}
        <span>· {{ formatScopes(item.scopes) }}</span>
      </p>
      <dl>
        <div>
          <dt>{{ t("到期", "Expires") }}</dt>
          <dd>{{ date(item.expires_at) }}</dd>
        </div>
        <div>
          <dt>{{ t("最近使用", "Last Used") }}</dt>
          <dd>{{ date(item.last_used_at) }}</dd>
        </div>
      </dl>
      <div v-if="pendingRevoke === item.id" class="revoke-confirm">
        <p>{{ t("撤销后无法恢复，使用此令牌的 Git 客户端将需要新令牌。", "Revocation is permanent; Git clients using this token will require a new one.") }}</p>
        <div>
          <button
            class="btn danger-outline"
            :disabled="!!revoking"
            @click="revoke(item)"
          >
            {{ revoking === item.id ? t("撤销中…", "Revoking…") : t("确认撤销", "Confirm Revoke") }}</button
          ><button
            class="btn"
            :disabled="!!revoking"
            @click="pendingRevoke = ''"
          >
            {{ t("取消", "Cancel") }}
          </button>
        </div>
      </div>
    </article>
    <button
      v-if="cursor"
      class="btn more-button"
      :disabled="loading"
      @click="load(true)"
    >
      {{ t("加载更多令牌", "Load More Tokens") }}
    </button>
    <SSHKeys />
    <p class="security-footer">
      <Icon
        name="LockKeyhole"
        :size="14"
      />{{ t("服务端只保存令牌哈希，不提供原值查询。关闭此面板会清除本次的一次性显示。", "Only token hashes are stored server-side. Closing this panel clears the one-time token display.") }}
    </p>
  </div>
</template>
<style scoped>
.personal-tokens {
  min-width: 0;
}
.token-intro {
  display: flex;
  gap: 14px;
  margin-bottom: 24px;
}
.token-icon {
  display: grid;
  place-items: center;
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  background: #eef3ff;
  color: #6378c7;
  border-radius: 12px;
}
.token-intro h3 {
  font-size: 15px;
  margin: 0 0 8px;
}
.token-intro p {
  color: #8b96aa;
  font-size: 12px;
  line-height: 1.9;
  margin: 0;
}
.token-form {
  padding: 20px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fafbfe;
}
.token-form h4,
.token-list-heading h4 {
  font-size: 13px;
  margin: 0 0 18px;
}
.token-form label {
  font-size: 12px;
}
.token-form input,
.token-form select {
  width: 100%;
  font-size: 12px;
}
.form-columns {
  display: grid;
  grid-template-columns: 1.4fr 1fr;
  gap: 14px;
}
.scope-options {
  display: flex;
  align-items: center;
  gap: 20px;
  padding: 5px 0;
  font-size: 12px;
}
.scope-options > label,
.scope-read {
  display: flex;
  align-items: center;
  gap: 7px;
}
.scope-options input {
  width: auto;
}
.scope-read {
  color: #7381aa;
}
.scope-help {
  font-size: 11px;
  color: #929db2;
  line-height: 1.8;
  margin: 10px 0 18px;
}
.token-list-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-top: 30px;
  border-bottom: 1px solid var(--line);
  padding-bottom: 9px;
}
.token-list-heading h4 {
  margin: 0;
}
.token-row {
  padding: 19px 0;
  border-bottom: 1px solid var(--line);
}
.token-row-heading {
  display: flex;
  align-items: center;
  gap: 9px;
  font-size: 12px;
}
.token-row-heading > b {
  overflow-wrap: anywhere;
}
.token-status {
  background: #eaf6f1;
  color: #4d9a7c;
  border-radius: 4px;
  padding: 3px 6px;
  font-size: 10px;
  flex-shrink: 0;
}
.token-status.inactive {
  background: #f0f2f6;
  color: #9ba4b4;
}
.revoke {
  margin-left: auto;
  color: #c3767b;
  flex-shrink: 0;
}
.token-row > p {
  font-size: 11px;
  color: #7d8aa4;
  margin: 10px 0;
}
.token-row > p > span {
  color: #a0aabc;
}
.token-row dl {
  display: flex;
  flex-wrap: wrap;
  gap: 5px 22px;
  margin: 0;
  color: #9aa5b8;
  font-size: 10px;
}
.token-row dl > div {
  display: flex;
  gap: 8px;
}
.token-row dd {
  margin: 0;
}
.revoke-confirm {
  background: #fff6f4;
  padding: 12px;
  border-radius: 6px;
  margin-top: 12px;
  font-size: 11px;
  color: #b27072;
}
.revoke-confirm > div {
  display: flex;
  gap: 8px;
}
.secret-card {
  background: #edf7f3;
  border: 1px solid #d1e9df;
  padding: 18px;
  border-radius: 8px;
  margin-bottom: 20px;
}
.secret-card h4 {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 13px;
  color: #437d67;
  margin: 0 0 10px;
}
.secret-card p {
  font-size: 11px;
  color: #709687;
  line-height: 1.9;
}
.secret-value {
  display: flex;
  align-items: center;
  gap: 10px;
  background: #fff;
  border: 1px solid #dbe9e2;
  padding: 12px;
  border-radius: 5px;
  margin: 12px 0;
}
.secret-value code {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
  font-size: 12px;
}
.secret-value .btn {
  flex-shrink: 0;
}
.security-footer {
  display: flex;
  align-items: flex-start;
  gap: 7px;
  font-size: 10px;
  line-height: 1.9;
  color: #9ca6b8;
  margin: 24px 0 0;
}
.security-footer > svg {
  flex-shrink: 0;
  margin-top: 3px;
}
.more-button {
  margin-top: 16px;
}
.muted {
  font-size: 12px;
}
@media (max-width: 550px) {
  .token-form {
    padding: 15px;
  }
  .form-columns {
    grid-template-columns: 1fr;
    gap: 0;
  }
  .secret-value {
    flex-direction: column;
    align-items: stretch;
  }
  .secret-value .btn {
    align-self: flex-end;
  }
  .scope-options {
    gap: 14px;
  }
  .token-intro {
    gap: 10px;
  }
}
</style>
