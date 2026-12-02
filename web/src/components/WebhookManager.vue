<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { post, request } from "../api/client";
import { useSession } from "../stores/session";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tStatus } from "../utils/labels";
import { t } from "../utils/i18n";

type WebhookRegistration = {
  id: string;
  project_id?: string;
  provider: string;
  target_ref: string;
  status: string;
  created_at?: string;
  revoked_at?: string | null;
};

type EventInboxItem = {
  id: string;
  registration_id?: string;
  provider: string;
  delivery_key: string;
  event_type: string;
  ref?: string;
  status: string;
  error?: string;
  received_at?: string;
};

type CreateWebhookResponse = {
  registration?: WebhookRegistration;
  webhook_secret?: string;
};

const s = useSession();
const registrations = ref<WebhookRegistration[]>([]);
const events = ref<EventInboxItem[]>([]);
const loading = ref(false);
const error = ref("");

// Create dialog state
const createDialogOpen = ref(false);
const createBusy = ref(false);
const createError = ref("");
const provider = ref("github");
const targetRef = ref("refs/heads/main");
const secretInput = ref("");

// One-time created callout state
const createdSecret = ref("");
const createdReceiverUrl = ref("");

const revokingId = ref("");
const replayingId = ref("");

const providerOptions = computed(() => [
  { value: "github", label: t("GitHub 代码平台", "GitHub") },
  { value: "gitlab", label: t("GitLab 代码平台", "GitLab") },
  { value: "generic", label: t("通用 HMAC 验签回调", "Generic HMAC Webhook") },
  { value: "internal", label: t("平台内置仓库", "Internal Repository") },
]);

const PROVIDER_LABELS: Record<string, [string, string]> = {
  github: ["GitHub", "GitHub"],
  gitlab: ["GitLab", "GitLab"],
  generic: ["通用 HMAC", "Generic HMAC"],
  internal: ["平台内置", "Built-in"],
  codeup: ["阿里云效", "Alibaba Codeup"],
  gitee: ["Gitee", "Gitee"],
};

const EVENT_TYPE_LABELS: Record<string, [string, string]> = {
  push: ["代码推送", "Push"],
  push_hook: ["代码推送", "Push Hook"],
  pull_request: ["合并请求变更", "Pull Request"],
  merge_request: ["合并请求变更", "Merge Request"],
  merge_request_hook: ["合并请求变更", "Merge Request Hook"],
  tag_push: ["标签推送", "Tag Push"],
  tag_push_hook: ["标签推送", "Tag Push Hook"],
  create: ["分支或标签创建", "Branch/Tag Created"],
  delete: ["分支或标签删除", "Branch/Tag Deleted"],
  ping: ["连通性测试", "Ping"],
  release: ["版本发布", "Release"],
  pipeline: ["流水线状态变更", "Pipeline Event"],
};

function providerLabel(p?: string): string {
  if (!p) return "—";
  const pair = PROVIDER_LABELS[p.toLowerCase()];
  return pair ? t(pair[0], pair[1]) : p;
}

function eventTypeLabel(evType?: string): string {
  if (!evType) return t("未知事件", "Unknown Event");
  const pair = EVENT_TYPE_LABELS[evType.toLowerCase()];
  return pair ? t(pair[0], pair[1]) : evType;
}

function receiverUrlFor(w: { provider: string; id: string }): string {
  const path = `/api/v1/webhooks/${encodeURIComponent(w.provider)}/${encodeURIComponent(w.id)}`;
  if (typeof window !== "undefined" && window.location?.origin) {
    return `${window.location.origin}${path}`;
  }
  return path;
}

function eventStatusMeta(status: string): { text: string; tone: string } {
  switch (status) {
    case "processed":
      return { text: t("已处理", "Processed"), tone: "success" };
    case "dispatched":
      return { text: t("已分发触发", "Dispatched"), tone: "success" };
    case "succeeded":
      return { text: t("投递成功", "Succeeded"), tone: "success" };
    case "replayed":
      return { text: t("已重放", "Replayed"), tone: "primary" };
    case "pending":
      return { text: t("待处理", "Pending"), tone: "warning" };
    case "received":
      return { text: t("已接收", "Received"), tone: "warning" };
    case "failed":
      return { text: t("投递失败", "Failed"), tone: "danger" };
    case "ignored":
      return { text: t("已忽略", "Ignored"), tone: "muted" };
    case "duplicate":
      return { text: t("重复已去重", "Duplicate"), tone: "muted" };
    default:
      return { text: tStatus(status), tone: "muted" };
  }
}

async function copyText(text: string, label: string) {
  try {
    await navigator.clipboard.writeText(text);
    ElMessage.success(t(`${label}已复制`, `${label} copied`));
  } catch {
    ElMessage.error(t("复制失败，请手动复制", "Copy failed; please copy manually"));
  }
}

function openCreateDialog() {
  createError.value = "";
  provider.value = "github";
  targetRef.value = "refs/heads/main";
  secretInput.value = "";
  createDialogOpen.value = true;
}

function dismissCreatedCallout() {
  createdSecret.value = "";
  createdReceiverUrl.value = "";
}

async function load() {
  if (!s.projectId) {
    registrations.value = [];
    events.value = [];
    return;
  }
  loading.value = true;
  error.value = "";
  try {
    const [wRes, eRes] = await Promise.all([
      request<{ items: WebhookRegistration[] }>(
        `/projects/${encodeURIComponent(s.projectId)}/webhooks`,
      ),
      request<{ items: EventInboxItem[] }>(
        `/projects/${encodeURIComponent(s.projectId)}/event-inbox`,
      ),
    ]);
    registrations.value = wRes.items || [];
    events.value = eRes.items || [];
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function createWebhook() {
  if (!s.projectId) return;
  createBusy.value = true;
  createError.value = "";
  error.value = "";
  createdSecret.value = "";
  createdReceiverUrl.value = "";
  try {
    const payload: Record<string, string> = {
      provider: provider.value,
      target_ref: targetRef.value,
    };
    if (secretInput.value.trim()) {
      payload.secret = secretInput.value.trim();
    }
    const res = await post<CreateWebhookResponse>(
      `/projects/${encodeURIComponent(s.projectId)}/webhooks`,
      payload,
    );
    createdSecret.value = res.webhook_secret || "";
    if (res.registration?.id && res.registration?.provider) {
      createdReceiverUrl.value = receiverUrlFor(res.registration);
    }
    secretInput.value = "";
    createDialogOpen.value = false;
    ElMessage.success(t("Webhook 已登记", "Webhook registered"));
    await load();
  } catch (e) {
    createError.value = (e as Error).message;
  } finally {
    createBusy.value = false;
  }
}

async function revoke(id: string) {
  revokingId.value = id;
  error.value = "";
  try {
    await post(`/webhooks-config/${encodeURIComponent(id)}/revoke`, {});
    ElMessage.success(t("Webhook 已吊销", "Webhook revoked"));
    await load();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    revokingId.value = "";
  }
}

async function replay(id: string) {
  replayingId.value = id;
  error.value = "";
  try {
    await post(`/event-inbox/${encodeURIComponent(id)}/replay`, {});
    ElMessage.success(t("事件已重放", "Event replayed"));
    await load();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    replayingId.value = "";
  }
}

watch(
  () => s.projectId,
  () => {
    dismissCreatedCallout();
    load();
  },
);
onMounted(load);
</script>

<template>
  <div class="webhook-mgr">
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <Empty
      v-if="!s.projectId"
      :title="t('请先选择项目', 'Select a Project First')"
      :description="t('在顶部切换目标项目上下文后，即可管理 Webhook 接收器并查看事件收件箱。', 'Switch project context in the top bar to manage webhook receivers and inspect the event inbox.')"
      icon="Cable"
    />

    <template v-else>
      <section class="webhook-section">
        <div class="ui-toolbar">
          <div class="section-heading-group">
            <h3>
              <Icon name="Cable" :size="16" />
              {{ t("Webhook 订阅与接收器", "Webhook Subscriptions & Receivers") }}
              <span class="count-pill">{{ registrations.length }}</span>
            </h3>
            <p class="form-hint">
              {{
                t(
                  "Webhook 订阅用于接收外部或内置代码事件并验证 HMAC 签名，按分支过滤自动触发下游构建与发布流程。",
                  "Webhook subscriptions receive Git events, verify HMAC signatures, and filter by branch to trigger downstream pipelines.",
                )
              }}
            </p>
          </div>
          <div class="actions">
            <el-tooltip
              :content="t('刷新 Webhook 订阅列表与入站事件收件箱', 'Refresh webhook subscriptions and event inbox')"
              placement="top"
            >
              <button class="btn small" :disabled="loading" @click="load">
                <Icon name="RefreshCw" :size="14" />{{ t("刷新", "Refresh") }}
              </button>
            </el-tooltip>
            <el-tooltip
              :content="t('新增 Webhook 订阅：接收外部或内置代码事件并验证 HMAC 签名', 'Add Webhook: receive Git events and verify HMAC signatures')"
              placement="top"
            >
              <button class="btn primary small" @click="openCreateDialog">
                <Icon name="Plus" :size="14" />{{ t("新增 Webhook 订阅", "New Webhook") }}
              </button>
            </el-tooltip>
          </div>
        </div>

        <div
          v-if="createdSecret || createdReceiverUrl"
          class="token-callout mb"
        >
          <div class="callout-head">
            <strong class="callout-title">
              <Icon name="ShieldCheck" :size="15" />
              {{ t("Webhook 接收器已创建（签名密钥仅本次展示，请立即保存）", "Webhook receiver created (signing secret is shown once; save it now)") }}
            </strong>
            <button type="button" class="link" @click="dismissCreatedCallout">
              {{ t("我已保存", "Saved, Dismiss") }}
            </button>
          </div>

          <div v-if="createdReceiverUrl" class="callout-field">
            <div class="callout-label-row">
              <span>{{ t("回调接收地址", "Callback Receiver URL") }}</span>
              <button
                type="button"
                class="btn small"
                @click="copyText(createdReceiverUrl, t('接收地址', 'Receiver URL'))"
              >
                <Icon name="ClipboardCheck" :size="13" />{{ t("复制地址", "Copy URL") }}
              </button>
            </div>
            <code>{{ createdReceiverUrl }}</code>
          </div>

          <div v-if="createdSecret" class="callout-field">
            <div class="callout-label-row">
              <span>{{ t("一次性 HMAC 签名密钥", "One-Time HMAC Signing Secret") }}</span>
              <button
                type="button"
                class="btn small"
                @click="copyText(createdSecret, t('签名密钥', 'Signing Secret'))"
              >
                <Icon name="ClipboardCheck" :size="13" />{{ t("复制密钥", "Copy Secret") }}
              </button>
            </div>
            <code>{{ createdSecret }}</code>
          </div>
        </div>

        <div v-if="registrations.length" class="table-wrap wh-table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("接收器 ID", "Receiver ID") }}</th>
                <th>{{ t("来源平台", "Provider") }}</th>
                <th>{{ t("分支过滤", "Ref Filter") }}</th>
                <th>{{ t("状态", "Status") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="w in registrations" :key="w.id">
                <td>
                  <div class="id-cell">
                    <code class="code-chip">{{ w.id }}</code>
                    <el-tooltip :content="t('复制接收地址', 'Copy receiver URL')" placement="top">
                      <button
                        type="button"
                        class="icon-button"
                        :aria-label="t('复制接收地址', 'Copy receiver URL')"
                        @click="copyText(receiverUrlFor(w), t('接收地址', 'Receiver URL'))"
                      >
                        <Icon name="Link" :size="14" />
                      </button>
                    </el-tooltip>
                  </div>
                </td>
                <td>
                  <el-tooltip
                    :content="t('平台标识: ', 'Provider code: ') + w.provider"
                    placement="top"
                  >
                    <Badge :text="providerLabel(w.provider)" tone="primary" />
                  </el-tooltip>
                </td>
                <td>
                  <code v-if="w.target_ref" class="code-chip">{{
                    w.target_ref
                  }}</code>
                  <span v-else class="muted">{{ t("全部分支", "All Branches") }}</span>
                </td>
                <td>
                  <Badge
                    :text="w.status === 'active' ? t('启用中', 'Active') : tStatus(w.status)"
                    :tone="w.status === 'active' ? 'success' : 'muted'"
                  />
                </td>
                <td>
                  <el-tooltip
                    v-if="w.status === 'active'"
                    :content="t('吊销该 Webhook 订阅，停用后将拒绝新的外部事件推送', 'Revoke this webhook subscription; incoming deliveries will be rejected')"
                    placement="top"
                  >
                    <button
                      class="link danger"
                      :disabled="revokingId === w.id"
                      @click="revoke(w.id)"
                    >
                      {{ revokingId === w.id ? t("撤销中…", "Revoking…") : t("撤销", "Revoke") }}
                    </button>
                  </el-tooltip>
                  <span v-else class="muted">—</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <Empty
          v-else-if="!loading"
          :title="t('暂无 Webhook 订阅', 'No Webhook Subscriptions')"
          :description="t('创建接收器后，将回调地址与 HMAC 签名密钥配置到代码源平台即可接收推送事件。', 'Create a receiver and configure the callback URL and HMAC secret in your Git provider.')"
          icon="Cable"
        >
          <button class="btn primary small mt-cta" @click="openCreateDialog">
            <Icon name="Plus" :size="14" />{{ t("新增 Webhook 订阅", "New Webhook") }}
          </button>
        </Empty>
      </section>

      <section class="webhook-section inbox-section">
        <div class="ui-toolbar">
          <div class="section-heading-group">
            <h3>
              <Icon name="ScrollText" :size="16" />
              {{ t("事件收件箱", "Event Inbox") }}
              <span class="count-pill">{{ events.length }}</span>
            </h3>
            <p class="form-hint">
              {{
                t(
                  "记录经 HMAC 签名校验后的入站投递与去重状态，投递失败的事件可点击重放以补触发流程。",
                  "Tracks verified inbound deliveries and deduplication status. Failed deliveries can be replayed.",
                )
              }}
            </p>
          </div>
        </div>

        <div v-if="events.length" class="table-wrap wh-table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("来源平台", "Provider") }}</th>
                <th>{{ t("投递键", "Delivery Key") }}</th>
                <th>{{ t("事件类型", "Event Type") }}</th>
                <th>{{ t("状态", "Status") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ev in events" :key="ev.id">
                <td>
                  <el-tooltip
                    :content="t('平台标识: ', 'Provider code: ') + ev.provider"
                    placement="top"
                  >
                    <Badge :text="providerLabel(ev.provider)" tone="primary" />
                  </el-tooltip>
                </td>
                <td>
                  <el-tooltip :content="ev.delivery_key" placement="top">
                    <code class="code-chip">{{
                      ev.delivery_key.slice(0, 20)
                    }}</code>
                  </el-tooltip>
                </td>
                <td>
                  <div class="event-type-cell">
                    <el-tooltip
                      :content="t('原始事件类型: ', 'Raw event type: ') + ev.event_type"
                      placement="top"
                    >
                      <b>{{ eventTypeLabel(ev.event_type) }}</b>
                    </el-tooltip>
                    <code v-if="ev.ref" class="code-chip">{{ ev.ref }}</code>
                  </div>
                </td>
                <td>
                  <el-tooltip
                    :content="
                      ev.error
                        ? t('原始状态: ', 'Raw status: ') + ev.status + t(' · 错误: ', ' · Error: ') + ev.error
                        : t('原始状态码: ', 'Status code: ') + ev.status
                    "
                    placement="top"
                  >
                    <Badge
                      :text="eventStatusMeta(ev.status).text"
                      :tone="eventStatusMeta(ev.status).tone"
                    />
                  </el-tooltip>
                </td>
                <td>
                  <el-tooltip
                    v-if="ev.status === 'failed'"
                    :content="t('重放事件：重新投递历史事件以补触发下游流程', 'Replay event: re-dispatch failed delivery to trigger downstream flows')"
                    placement="top"
                  >
                    <button
                      class="link"
                      :disabled="replayingId === ev.id"
                      @click="replay(ev.id)"
                    >
                      <Icon name="RefreshCw" :size="13" />
                      {{ replayingId === ev.id ? t("重放中…", "Replaying…") : t("重放事件", "Replay") }}
                    </button>
                  </el-tooltip>
                  <span v-else class="muted">—</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <Empty
          v-else-if="!loading"
          :title="t('暂无 Webhook 收件记录', 'No Inbox Events')"
          :description="t('当外部代码源向接收器推送事件并通过验签后，投递记录将展示在此处。', 'Verified inbound events pushed from Git providers appear here.')"
          icon="ScrollText"
        />
      </section>
    </template>

    <el-dialog
      v-model="createDialogOpen"
      :title="t('新增 Webhook 接收器', 'New Webhook Receiver')"
      width="520px"
      destroy-on-close
    >
      <div v-if="createError" class="notice danger mb">{{ createError }}</div>
      <form class="form-grid cols-1" @submit.prevent="createWebhook">
        <div class="form-field">
          <span>{{ t("事件来源平台", "Event Provider") }}</span>
          <el-select v-model="provider" :placeholder="t('选择提供方', 'Select provider')">
            <el-option
              v-for="opt in providerOptions"
              :key="opt.value"
              :label="opt.label"
              :value="opt.value"
            />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("分支过滤条件（可选）", "Branch Ref Filter (Optional)") }}</span>
          <el-input
            v-model="targetRef"
            :placeholder="t('例如 refs/heads/main；留空表示接收全部分支', 'e.g. refs/heads/main; blank for all refs')"
          />
        </div>
        <div class="form-field">
          <span>{{ t("自定义 HMAC 签名密钥（可选）", "Custom HMAC Secret (Optional)") }}</span>
          <el-input
            v-model="secretInput"
            type="password"
            show-password
            :placeholder="t('留空将由系统自动生成高强度随机密钥', 'Leave blank to auto-generate a strong random secret')"
          />
          <span class="form-hint">
            {{
              t(
                "推荐留空自动生成；如自定义需为 16–256 位不含首尾空格的字符。创建完成后密钥仅展示一次。",
                "Auto-generation recommended. Custom secrets must be 16–256 chars with no leading/trailing spaces and are shown once.",
              )
            }}
          </span>
        </div>
        <div class="dialog-footer-bar">
          <button
            type="button"
            class="btn"
            :disabled="createBusy"
            @click="createDialogOpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="createBusy">
            {{ createBusy ? t("创建中…", "Creating…") : t("创建 Webhook 接收器", "Create Receiver") }}
          </button>
        </div>
      </form>
    </el-dialog>
  </div>
</template>

<style scoped>
.webhook-mgr {
  min-width: 0;
}
.webhook-section {
  min-width: 0;
}
.inbox-section {
  margin-top: 24px;
  padding-top: 20px;
  border-top: 1px solid var(--line);
}
.section-heading-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.section-heading-group h3 {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  font-size: 14px;
  color: #202636;
}
.count-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0 7px;
  min-width: 20px;
  height: 18px;
  border-radius: 999px;
  background: #eef0f7;
  color: #6b7489;
  font-size: 11px;
  font-weight: 600;
}
.callout-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.callout-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: #1f5c2e;
}
.callout-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.callout-label-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  font-weight: 550;
  color: #2d6a3e;
}
.wh-table-wrap {
  padding: 0;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fff;
}
.id-cell,
.event-type-cell {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.muted {
  color: #8a91a1;
}
.mt-cta {
  margin-top: 12px;
}
</style>
