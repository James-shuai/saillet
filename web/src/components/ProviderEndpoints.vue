<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { post, request } from "../api/client";
import { useSession } from "../stores/session";
import { providers } from "../data";
import Icon from "./Icon.vue";
import Empty from "./Empty.vue";
import { t } from "../utils/i18n";

type Endpoint = {
  id: string;
  project_id: string;
  name: string;
  provider: string;
  base_url: string;
  allowed_cidrs: string[];
  organization_id: string;
  created_at: string;
};
const emit = defineEmits<{ updated: [] }>();
const session = useSession();
const items = ref<Endpoint[]>([]),
  cursor = ref(""),
  busy = ref(false),
  saving = ref(false),
  error = ref(""),
  formError = ref("");
const name = ref(""),
  provider = ref("github"),
  baseURL = ref(""),
  cidrs = ref(""),
  organizationID = ref(""),
  key = ref(crypto.randomUUID());
const canCreate = computed(() => session.user?.role === "system_admin");
const choices = providers.filter((p) => p.id !== "internal");
let live = true,
  generation = 0;
function adaptationPending(id: string) {
  return id === "codeup" || id === "gitee";
}
function providerName(id: string) {
  if (id === "internal") return t("内置 Git", "Built-in Git");
  if (id === "codeup") return t("阿里云效", "Alibaba Codeup");
  if (id === "generic") return t("通用 Git", "Generic Git");
  return choices.find((p) => p.id === id)?.name || id;
}
function resetKey() {
  key.value = crypto.randomUUID();
}
async function load(more = false) {
  const own = ++generation,
    project = session.projectId;
  if (!project) {
    items.value = [];
    cursor.value = "";
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    const result = await request<{ items: Endpoint[]; next_cursor: string }>(
      "/provider-endpoints?" +
        new URLSearchParams({
          project_id: project,
          ...(more && cursor.value ? { cursor: cursor.value } : {}),
        }),
    );
    if (!live || own !== generation) return;
    items.value = more ? [...items.value, ...result.items] : result.items;
    cursor.value = result.next_cursor;
  } catch (e) {
    if (live && own === generation) error.value = (e as Error).message;
  } finally {
    if (live && own === generation) busy.value = false;
  }
}
async function create() {
  if (saving.value || !canCreate.value || !session.projectId) return;
  const project = session.projectId;
  formError.value = "";
  let url: URL;
  try {
    url = new URL(baseURL.value.trim());
  } catch {
    formError.value = t("请输入完整的 HTTPS 服务地址。", "Please enter a valid HTTPS service URL.");
    return;
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    formError.value = t(
      "服务地址须为 HTTPS，不能包含账号、密码、查询参数或片段。",
      "Endpoint URL must use HTTPS without credentials, query params, or fragments.",
    );
    return;
  }
  saving.value = true;
  try {
    await post(
      "/provider-endpoints",
      {
        project_id: project,
        name: name.value.trim(),
        provider: provider.value,
        base_url: baseURL.value.trim(),
        allowed_cidrs: cidrs.value
          .split(/[\n,]/)
          .map((x) => x.trim())
          .filter(Boolean),
        organization_id: organizationID.value.trim(),
      },
      key.value,
    );
    if (!live || session.projectId !== project) return;
    name.value = "";
    baseURL.value = "";
    cidrs.value = "";
    organizationID.value = "";
    resetKey();
    ElMessage.success(
      adaptationPending(provider.value)
        ? t(
            `服务地址已登记；${providerName(provider.value)} 适配待完成。`,
            `Endpoint registered; ${providerName(provider.value)} adapter pending.`,
          )
        : t(
            "代码源服务地址已登记，请在项目连接中测试实际可用性。",
            "Endpoint registered; test connectivity in Project Connections.",
          ),
    );
    emit("updated");
    await load();
  } catch (e) {
    if (live && session.projectId === project)
      formError.value = (e as Error).message;
  } finally {
    if (live && session.projectId === project) saving.value = false;
  }
}
watch(
  () => session.projectId,
  () => {
    generation++;
    items.value = [];
    cursor.value = "";
    error.value = "";
    formError.value = "";
    saving.value = false;
    busy.value = false;
    name.value = "";
    baseURL.value = "";
    cidrs.value = "";
    organizationID.value = "";
    resetKey();
    load();
  },
);
onMounted(() => load());
onUnmounted(() => {
  live = false;
  generation++;
});
</script>
<template>
  <div class="provider-endpoints">
    <div v-if="!session.projectId" class="notice info">
      {{ t("请先选择项目，再登记或查看该项目的服务地址。", "Select a project first to register or view provider endpoints.") }}
    </div>
    <div class="endpoint-heading">
      <div>
        <h3>{{ t("当前项目的代码源服务", "Project Provider Endpoints") }}</h3>
        <p>
          {{
            t(
              "项目外部连接只能使用管理员在此登记的可信 HTTPS 地址，凭证不会随重定向泄露到未授权主机。",
              "External connections only allow trusted HTTPS endpoints registered here; credentials never leak across redirects.",
            )
          }}
        </p>
      </div>
      <el-tooltip :content="t('重新拉取当前项目已登记的外部代码源服务地址', 'Reload registered provider endpoints')" placement="top">
        <button
          class="icon-button"
          :aria-label="t('刷新代码源服务地址', 'Refresh provider endpoints')"
          :disabled="busy"
          @click="load()"
        >
          <Icon name="RefreshCw" :size="16" />
        </button>
      </el-tooltip>
    </div>
    <div v-if="error" class="notice danger" role="alert">
      {{ error }} <button class="text-button" @click="load()">{{ t("重试", "Retry") }}</button>
    </div>
    <p v-if="busy" class="muted" role="status">{{ t("正在读取服务地址…", "Loading endpoints…") }}</p>
    <Empty
      v-if="session.projectId && !busy && !error && !items.length"
      :title="t('还没有代码源服务地址', 'No Provider Endpoints Yet')"
      :description="
        canCreate
          ? t('先登记可信服务地址，再在项目中关联凭证和代码源。', 'Register a trusted endpoint first, then bind credentials and connections.')
          : t('请联系系统管理员登记你的代码源服务。', 'Contact a system administrator to register your code provider endpoint.')
      "
      icon="Globe"
    />
    <article v-for="item in items" :key="item.id" class="endpoint-row">
      <div>
        <b>{{ item.name }}</b
        ><span>{{ providerName(item.provider) }}</span>
      </div>
      <code>{{ item.base_url }}</code>
      <p v-if="item.organization_id">{{ t("组织：", "Org: ") }}{{ item.organization_id }}</p>
      <p v-if="item.allowed_cidrs?.length">
        {{ t("批准的内网范围：", "Allowed CIDRs: ") }}{{ item.allowed_cidrs.join(t("、", ", ")) }}
      </p>
      <p v-else>{{ t("仅访问允许的公网地址", "Allowed public addresses only") }}</p>
    </article>
    <button v-if="cursor" class="btn more" :disabled="busy" @click="load(true)">
      {{ t("加载更多服务地址", "Load More Endpoints") }}
    </button>
    <form
      v-if="canCreate && session.projectId"
      class="endpoint-form"
      @submit.prevent="create"
      @input="resetKey"
      @change="resetKey"
    >
      <h4><Icon name="Globe" :size="16" />{{ t("登记服务地址", "Register Endpoint") }}</h4>
      <p class="field-help">
        {{ t("所属项目：", "Project: ") }}{{
          session.projects.find((p) => p.id === session.projectId)?.name ||
          session.projectId
        }}{{ t("。地址仅向该项目授权管理者开放。", ". Endpoints are visible only to authorized project managers.") }}
      </p>
      <div class="columns">
        <label class="form-label"
          >{{ t("名称", "Name") }}<input
            v-model="name"
            maxlength="100"
            required
            :disabled="saving"
            :placeholder="t('例如：团队 GitLab', 'e.g. Team GitLab')" /></label
        ><label class="form-label"
          >{{ t("提供方", "Provider") }}<select v-model="provider" :disabled="saving">
            <option v-for="p in choices" :key="p.id" :value="p.id">
              {{ providerName(p.id) }}{{ adaptationPending(p.id) ? t("（适配待完成）", " (Adapter Pending)") : "" }}
            </option>
          </select></label
        >
      </div>
      <label class="form-label"
        >{{ t("服务地址", "Endpoint URL") }}<input
          v-model="baseURL"
          type="url"
          required
          :disabled="saving"
          :placeholder="t('例如 https://gitlab.example.com 或提供方 API 基础路径', 'e.g. https://gitlab.example.com or API base URL')"
          autocomplete="off"
      /></label>
      <p class="field-help">
        {{
          t(
            "填写该提供方的 API 基础地址；通用 Git 填写仓库所属的 HTTPS 服务地址或路径前缀。",
            "Enter the provider API base URL; for Generic Git, enter the HTTPS host or path prefix.",
          )
        }}
      </p>
      <p v-if="adaptationPending(provider)" class="notice warning">
        {{ providerName(provider) }}
        {{ t("适配待完成，目前只能登记配置，尚不能验证凭证或读取远程仓库。", "adapter is pending; configuration can be saved, but verification and repo reads are not enabled yet.") }}
      </p>
      <label v-if="provider === 'codeup'" class="form-label"
        >{{ t("云效组织 ID", "Codeup Organization ID") }}<input
          v-model="organizationID"
          required
          :disabled="saving"
          autocomplete="off"
      /></label>
      <details>
        <summary>{{ t("批准内网地址范围（可选）", "Allowed Intranet CIDRs (Optional)") }}</summary>
        <label class="form-label"
          >{{ t("CIDR 列表", "CIDR List") }}<textarea
            v-model="cidrs"
            rows="3"
            :disabled="saving"
            :placeholder="t('每行一项，例如 10.20.0.0/16', 'One per line, e.g. 10.20.0.0/16')"
          />
        </label>
        <p class="field-help">
          {{
            t(
              "仅登记实际需要的内网范围。回环、链路本地和元数据地址始终不可访问。",
              "Only list required private ranges. Loopback, link-local, and cloud metadata addresses are always blocked.",
            )
          }}
        </p>
      </details>
      <div v-if="formError" class="notice danger" role="alert">
        {{ formError }}
      </div>
      <el-tooltip
        :content="
          t(
            '将受信任的外部代码源 HTTPS 服务地址与可选内网网段登记到白名单，防止 SSRF 与凭证外泄',
            'Whitelist trusted HTTPS endpoint URL and optional CIDRs to prevent SSRF and secret leaks',
          )
        "
        placement="top"
      >
        <button class="btn primary" :disabled="saving">
          <Icon name="Plus" :size="15" />{{
            saving ? t("登记中…", "Registering…") : t("登记服务地址", "Register Endpoint")
          }}
        </button>
      </el-tooltip>
    </form>
    <p v-else class="field-help">
      {{ t("服务地址由系统管理员统一登记；项目成员可在授权范围内建立连接。", "Endpoints are registered by system administrators; project members can connect within authorized scopes.") }}
    </p>
  </div>
</template>
<style scoped>
.provider-endpoints {
  min-width: 0;
}
.endpoint-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
}
h3 {
  margin: 0 0 8px;
  font-size: 15px;
}
.endpoint-heading p,
.field-help,
.muted {
  font-size: 11px;
  color: #929db2;
  line-height: 1.9;
  margin: 0;
}
.endpoint-row {
  border-bottom: 1px solid var(--line);
  padding: 17px 0;
  font-size: 12px;
}
.endpoint-row > div {
  display: flex;
  gap: 10px;
  align-items: center;
  margin-bottom: 8px;
}
.endpoint-row b {
  overflow-wrap: anywhere;
}
.endpoint-row span {
  font-size: 10px;
  color: #7184b1;
  background: #eff3fc;
  padding: 3px 7px;
  border-radius: 4px;
  flex-shrink: 0;
}
.endpoint-row code {
  font-size: 11px;
  overflow-wrap: anywhere;
  color: #647697;
}
.endpoint-row p {
  font-size: 10px;
  color: #9ca5b6;
  margin: 7px 0 0;
  overflow-wrap: anywhere;
}
.endpoint-form {
  margin-top: 24px;
  padding: 22px;
  background: #fafbfe;
  border: 1px solid var(--line);
  border-radius: 8px;
}
h4 {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  margin: 0 0 20px;
}
.columns {
  display: grid;
  grid-template-columns: 1.2fr 1fr;
  gap: 15px;
}
label {
  font-size: 12px;
}
input,
select,
textarea {
  width: 100%;
  font-size: 12px;
}
.field-help {
  margin: -7px 0 16px;
}
details {
  margin: 18px 0;
  font-size: 11px;
  color: #8290a9;
}
details label {
  margin-top: 16px;
}
details .field-help {
  margin-bottom: 0;
}
summary {
  cursor: pointer;
}
.more {
  margin-top: 16px;
}
@media (max-width: 550px) {
  .columns {
    grid-template-columns: 1fr;
    gap: 0;
  }
  .endpoint-form {
    padding: 16px;
  }
  .endpoint-heading {
    gap: 8px;
  }
}
</style>
