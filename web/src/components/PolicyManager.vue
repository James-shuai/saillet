<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { post, request } from "../api/client";
import { useSession } from "../stores/session";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tRole, tRuntime, tStatus } from "../utils/labels";
import { t } from "../utils/i18n";

type TeamItem = {
  id: string;
  project_id?: string;
  name: string;
  created_at?: string;
};

type PolicyItem = {
  id: string;
  project_id?: string;
  subject_type: string;
  subject_id: string;
  effect: string;
  action: string;
  resource_type: string;
  cluster_id: string;
  namespace: string;
  match_labels?: string | Record<string, string>;
  status: string;
  created_at?: string;
};

type PolicyEvalResult = {
  allowed: boolean;
  reason: string;
};

const s = useSession();
const tab = ref<"teams" | "policies">("policies");
const policies = ref<PolicyItem[]>([]);
const teams = ref<TeamItem[]>([]);
const loading = ref(false);
const error = ref("");

// Create Team dialog
const teamDialogOpen = ref(false);
const teamSaving = ref(false);
const teamFormError = ref("");
const teamName = ref("");

// Create Policy dialog
const policyDialogOpen = ref(false);
const policySaving = ref(false);
const policyFormError = ref("");
const subjectType = ref("role");
const subjectId = ref("developer");
const effect = ref("allow");
const action = ref("read");
const resourceType = ref("k8s_pod");
const clusterId = ref("*");
const namespace = ref("default");
const labelKey = ref("app");
const labelVal = ref("web");

// Policy Evaluation dialog
const evalDialogOpen = ref(false);
const evalBusy = ref(false);
const evalError = ref("");
const evalResult = ref<PolicyEvalResult | null>(null);
const revokingId = ref("");

const subjectTypeOptions = computed(() => [
  { value: "role", label: t("项目角色", "Project Role") },
  { value: "user", label: t("指定用户", "Specific User") },
  { value: "team", label: t("项目团队", "Project Team") },
  { value: "group", label: t("全局用户组", "Global Group") },
]);

const effectOptions = computed(() => [
  { value: "allow", label: t("允许访问", "Allow") },
  { value: "deny", label: t("显式拒绝（优先级最高）", "Explicit Deny (Highest Priority)") },
]);

const SUBJECT_TYPE_LABELS: Record<string, [string, string]> = {
  role: ["项目角色", "Project Role"],
  user: ["指定用户", "Specific User"],
  team: ["项目团队", "Project Team"],
  group: ["全局用户组", "Global Group"],
};

const ACTION_LABELS: Record<string, [string, string]> = {
  read: ["只读查看", "Read"],
  write: ["写入修改", "Write"],
  deploy: ["执行发布", "Deploy"],
  exec: ["容器终端 (Exec)", "Container Exec"],
  delete: ["删除资源", "Delete"],
  approve: ["审批放行", "Approve"],
  manage: ["管理配置", "Manage"],
  "*": ["全部动作", "All Actions"],
};

const RESOURCE_TYPE_LABELS: Record<string, [string, string]> = {
  k8s_pod: ["K8s 容器组 (Pod)", "K8s Pod"],
  k8s_deployment: ["K8s 工作负载", "K8s Deployment"],
  k8s_service: ["K8s 服务", "K8s Service"],
  k8s: ["Kubernetes 集群", "Kubernetes Cluster"],
  kubernetes: ["Kubernetes 集群", "Kubernetes Cluster"],
  docker: ["Docker 容器", "Docker Container"],
  container: ["Docker 容器", "Docker Container"],
  docker_container: ["Docker 容器", "Docker Container"],
  pipeline: ["流水线", "Pipeline"],
  repository: ["代码仓库", "Repository"],
  registry: ["镜像仓库", "OCI Registry"],
  environment: ["部署环境", "Environment"],
  "*": ["全部资源", "All Resources"],
};

const EVAL_REASON_LABELS: Record<string, [string, string]> = {
  explicit_deny: ["命中显式拒绝策略，请求已拦截", "Blocked by explicit deny policy"],
  denied_by_policy: ["命中显式拒绝策略，请求已拦截", "Blocked by explicit deny policy"],
  allowed_by_policy: ["命中允许访问策略，请求已放行", "Allowed by matching policy"],
  matched_allow: ["命中允许访问策略，请求已放行", "Allowed by matching policy"],
  default_deny: ["未命中允许规则，按默认拒绝原则拦截", "Blocked by default deny (no matching allow rule)"],
  no_matching_policy: ["未命中允许规则，按默认拒绝原则拦截", "Blocked by default deny (no matching policy)"],
  system_admin: ["系统管理员全局放行", "Allowed by system admin role"],
  passed: ["校验通过", "Validation passed"],
  violation: ["触发安全违规拦截", "Blocked by security violation"],
  blocked: ["触发准入拦截", "Blocked by admission policy"],
};

function formatSubjectType(subType?: string): string {
  if (!subType) return "—";
  const pair = SUBJECT_TYPE_LABELS[subType.toLowerCase()];
  return pair ? t(pair[0], pair[1]) : subType;
}

function formatSubjectId(type: string, id: string): string {
  if (!id) return "—";
  if (type === "role") {
    if (id === "project_owner") return t("项目负责人", "Project Owner");
    if (id === "reporter") return t("只读成员", "Reporter");
    return tRole(id);
  }
  return id;
}

function formatAction(a?: string): string {
  if (!a) return "—";
  const pair = ACTION_LABELS[a.toLowerCase()];
  return pair ? t(pair[0], pair[1]) : a;
}

function formatResourceType(r?: string): string {
  if (!r) return "—";
  const key = r.toLowerCase();
  const pair = RESOURCE_TYPE_LABELS[key];
  return pair ? t(pair[0], pair[1]) : tRuntime(key);
}

function formatEvalReason(reason?: string): string {
  if (!reason) return t("无附加说明", "No additional notes");
  const key = reason.trim().toLowerCase();
  const pair = EVAL_REASON_LABELS[key];
  return pair ? t(pair[0], pair[1]) : reason;
}

function formatLabels(raw?: string | Record<string, string>): string[] {
  if (!raw) return [];
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw) as Record<string, string>;
      return Object.entries(parsed).map(([k, v]) => `${k}=${v}`);
    } catch {
      return raw.trim() && raw.trim() !== "{}" ? [raw] : [];
    }
  }
  return Object.entries(raw).map(([k, v]) => `${k}=${v}`);
}

function openTeamDialog() {
  teamFormError.value = "";
  teamName.value = "";
  teamDialogOpen.value = true;
}

function openPolicyDialog() {
  policyFormError.value = "";
  policyDialogOpen.value = true;
}

function openEvalDialog() {
  evalError.value = "";
  evalResult.value = null;
  evalDialogOpen.value = true;
}

async function load() {
  if (!s.projectId) {
    policies.value = [];
    teams.value = [];
    return;
  }
  loading.value = true;
  error.value = "";
  try {
    const [pRes, tRes] = await Promise.all([
      request<{ items: PolicyItem[] }>(
        `/projects/${encodeURIComponent(s.projectId)}/policies`,
      ),
      request<{ items: TeamItem[] }>(
        `/projects/${encodeURIComponent(s.projectId)}/teams`,
      ),
    ]);
    policies.value = pRes.items || [];
    teams.value = tRes.items || [];
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function createTeam() {
  if (!s.projectId) return;
  if (!teamName.value.trim()) {
    teamFormError.value = t("请输入团队名称。", "Please enter a team name.");
    return;
  }
  teamSaving.value = true;
  teamFormError.value = "";
  error.value = "";
  try {
    await post(`/projects/${encodeURIComponent(s.projectId)}/teams`, {
      name: teamName.value,
    });
    teamName.value = "";
    teamDialogOpen.value = false;
    ElMessage.success(t("项目团队已创建", "Project team created"));
    await load();
  } catch (e) {
    teamFormError.value = (e as Error).message;
  } finally {
    teamSaving.value = false;
  }
}

async function createPolicy() {
  if (!s.projectId) return;
  if (
    !subjectId.value.trim() ||
    !action.value.trim() ||
    !resourceType.value.trim()
  ) {
    policyFormError.value = t(
      "请填写主体标识、动作与资源类型。",
      "Please enter subject ID, action, and resource type.",
    );
    return;
  }
  policySaving.value = true;
  policyFormError.value = "";
  error.value = "";
  try {
    const labels: Record<string, string> = {};
    if (labelKey.value.trim())
      labels[labelKey.value.trim()] = labelVal.value.trim();
    await post(`/projects/${encodeURIComponent(s.projectId)}/policies`, {
      subject_type: subjectType.value,
      subject_id: subjectId.value,
      effect: effect.value,
      action: action.value,
      resource_type: resourceType.value,
      cluster_id: clusterId.value,
      namespace: namespace.value,
      match_labels: labels,
    });
    policyDialogOpen.value = false;
    ElMessage.success(t("五维资源策略已添加", "5D resource policy added"));
    await load();
  } catch (e) {
    policyFormError.value = (e as Error).message;
  } finally {
    policySaving.value = false;
  }
}

async function revokePolicy(id: string) {
  revokingId.value = id;
  error.value = "";
  try {
    await post(`/policies/${encodeURIComponent(id)}/revoke`, {});
    ElMessage.success(t("策略已撤销", "Policy revoked"));
    await load();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    revokingId.value = "";
  }
}

async function evaluateSample() {
  if (!s.projectId) return;
  evalBusy.value = true;
  evalError.value = "";
  try {
    evalResult.value = await post<PolicyEvalResult>("/policies/evaluate", {
      project_id: s.projectId,
      action: action.value,
      resource_type: resourceType.value,
      cluster_id: clusterId.value,
      namespace: namespace.value,
      labels: labelKey.value.trim()
        ? { [labelKey.value.trim()]: labelVal.value.trim() }
        : {},
    });
  } catch (e) {
    evalError.value = (e as Error).message;
  } finally {
    evalBusy.value = false;
  }
}

watch(() => s.projectId, load);
onMounted(load);
</script>

<template>
  <div class="policy-mgr">
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <Empty
      v-if="!s.projectId"
      :title="t('请先选择项目', 'Select a Project First')"
      :description="t('在顶部切换目标项目上下文后，即可管理项目团队与 5 维资源策略。', 'Switch project context in the top bar to manage teams and 5D resource policies.')"
      icon="Shield"
    />

    <template v-else>
      <div class="policy-topbar">
        <div class="tabs policy-tabs">
          <button
            :class="{ active: tab === 'policies' }"
            @click="tab = 'policies'"
          >
            {{ t("5 维资源策略", "5D Resource Policies") }}
            <span class="tab-count">{{ policies.length }}</span>
          </button>
          <button :class="{ active: tab === 'teams' }" @click="tab = 'teams'">
            {{ t("项目团队", "Teams") }}
            <span class="tab-count">{{ teams.length }}</span>
          </button>
        </div>

        <div class="actions">
          <el-tooltip
            :content="t('重新拉取当前项目的 5 维资源策略与团队列表', 'Reload 5D policies and project teams')"
            placement="top"
          >
            <button class="btn small" :disabled="loading" @click="load">
              <Icon name="RefreshCw" :size="14" />{{ t("刷新", "Refresh") }}
            </button>
          </el-tooltip>
          <template v-if="tab === 'policies'">
            <el-tooltip
              :content="
                t(
                  '模拟当前账号在指定动作、资源类型、集群、命名空间与标签条件下的授权结果，验证策略是否按预期放行或拦截',
                  'Simulate authorization for the current user across action, resource, cluster, namespace, and labels',
                )
              "
              placement="top"
            >
              <button class="btn small" @click="openEvalDialog">
                <Icon name="ShieldCheck" :size="14" />{{ t("策略试算", "Evaluate") }}
              </button>
            </el-tooltip>
            <el-tooltip
              :content="
                t(
                  '新增 5 维安全与资源访问策略，限制特定主体对集群、命名空间或标签资源的读写与发布权限',
                  'Add a 5D security policy to scope read, write, or deploy access by subject, cluster, namespace, and labels',
                )
              "
              placement="top"
            >
              <button class="btn primary small" @click="openPolicyDialog">
                <Icon name="Plus" :size="14" />{{ t("新增资源策略", "New Policy") }}
              </button>
            </el-tooltip>
          </template>
          <el-tooltip
            v-else
            :content="t('在当前项目内新建稳定归属团队，可作为 5 维策略的授权主体批量管理权限', 'Create a project team that can be used as a 5D policy subject')"
            placement="top"
          >
            <button class="btn primary small" @click="openTeamDialog">
              <Icon name="Plus" :size="14" />{{ t("新建团队", "New Team") }}
            </button>
          </el-tooltip>
        </div>
      </div>

      <template v-if="tab === 'policies'">
        <div class="notice info mb">
          <strong>{{ t("5 维安全策略与发布准入校验说明：", "5D Security Policies & Admission Control:") }}</strong>
          {{
            t(
              "按「授权主体、操作动作、资源类型（K8s / Docker）、集群与命名空间、标签条件」五维评估访问边界；配合平台准入校验，在发布前自动拦截特权容器、非安全镜像源、越权挂载等高危配置。策略评估遵循「默认拒绝 · 显式拒绝优先 · 允许规则取并集」。",
              "Evaluates boundaries across Subject, Action, Resource Type (K8s / Docker), Cluster & Namespace, and Labels, paired with pre-release admission checks. Evaluation follows: Default Deny · Explicit Deny Wins · Allow Rules Union.",
            )
          }}
        </div>

        <div
          v-if="evalResult"
          class="notice mb"
          :class="evalResult.allowed ? 'success' : 'warning'"
        >
          {{ t("最近一次策略试算结果：", "Latest Evaluation Result: ") }}
          <b>{{ evalResult.allowed ? t("通过（允许访问）", "Allowed") : t("拦截（拒绝访问）", "Denied") }}</b>
          — {{ formatEvalReason(evalResult.reason) }}
        </div>

        <div v-if="policies.length" class="table-wrap policy-table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("效果", "Effect") }}</th>
                <th>{{ t("授权主体", "Subject") }}</th>
                <th>{{ t("动作 / 资源", "Action / Resource") }}</th>
                <th>{{ t("集群与命名空间范围", "Cluster & Namespace") }}</th>
                <th>{{ t("标签条件", "Labels") }}</th>
                <th>{{ t("状态", "Status") }}</th>
                <th>{{ t("操作", "Actions") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in policies" :key="p.id">
                <td>
                  <el-tooltip
                    :content="t('原始策略效果: ', 'Effect code: ') + p.effect"
                    placement="top"
                  >
                    <Badge
                      :text="p.effect === 'allow' ? t('允许访问', 'Allow') : t('显式拒绝', 'Deny')"
                      :tone="p.effect === 'allow' ? 'success' : 'danger'"
                    />
                  </el-tooltip>
                </td>
                <td>
                  <span class="subject-cell">
                    <el-tooltip
                      :content="t('主体类型: ', 'Subject type: ') + p.subject_type"
                      placement="top"
                    >
                      <span class="code-chip">{{
                        formatSubjectType(p.subject_type)
                      }}</span>
                    </el-tooltip>
                    <el-tooltip
                      :content="t('原始主体标识: ', 'Subject ID: ') + p.subject_id"
                      placement="top"
                    >
                      <b>{{ formatSubjectId(p.subject_type, p.subject_id) }}</b>
                    </el-tooltip>
                  </span>
                </td>
                <td>
                  <el-tooltip :content="t('动作码: ', 'Action code: ') + p.action" placement="top">
                    <span class="code-chip">{{ formatAction(p.action) }}</span>
                  </el-tooltip>
                  <span class="sep">/</span>
                  <el-tooltip
                    :content="t('资源类型码: ', 'Resource type code: ') + p.resource_type"
                    placement="top"
                  >
                    <span class="code-chip">{{
                      formatResourceType(p.resource_type)
                    }}</span>
                  </el-tooltip>
                </td>
                <td>
                  <div class="scope-chips">
                    <span class="code-chip"
                      >{{ t("集群：", "Cluster: ") }}{{
                        !p.cluster_id || p.cluster_id === "*"
                          ? t("全部集群", "All")
                          : p.cluster_id
                      }}</span
                    >
                    <span class="code-chip"
                      >{{ t("命名空间：", "NS: ") }}{{
                        !p.namespace || p.namespace === "*"
                          ? t("全部命名空间", "All")
                          : p.namespace
                      }}</span
                    >
                  </div>
                </td>
                <td>
                  <div
                    v-if="formatLabels(p.match_labels).length"
                    class="scope-chips"
                  >
                    <code
                      v-for="lb in formatLabels(p.match_labels)"
                      :key="lb"
                      class="code-chip"
                    >
                      {{ lb }}
                    </code>
                  </div>
                  <span v-else class="muted">{{ t("不限", "Any") }}</span>
                </td>
                <td>
                  <Badge
                    :text="p.status === 'active' ? t('生效中', 'Active') : tStatus(p.status)"
                    :tone="p.status === 'active' ? 'success' : 'muted'"
                  />
                </td>
                <td>
                  <el-tooltip
                    v-if="p.status === 'active'"
                    :content="t('立即停用该条策略，停用后不再参与权限与准入评估（不可恢复）', 'Revoke this policy immediately (irreversible)')"
                    placement="top"
                  >
                    <button
                      class="link danger"
                      :disabled="revokingId === p.id"
                      @click="revokePolicy(p.id)"
                    >
                      {{ revokingId === p.id ? t("撤销中…", "Revoking…") : t("撤销", "Revoke") }}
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
          :title="t('暂无 5 维资源策略', 'No 5D Resource Policies')"
          :description="t('新增细粒度资源策略以控制特定角色、用户或团队对集群、命名空间和标签资源的访问。', 'Add fine-grained policies to scope role, user, or team access across clusters, namespaces, and labels.')"
          icon="ShieldCheck"
        >
          <button class="btn primary small mt-cta" @click="openPolicyDialog">
            <Icon name="Plus" :size="14" />{{ t("新增资源策略", "New Policy") }}
          </button>
        </Empty>
      </template>

      <template v-else>
        <p class="form-hint mb">
          {{
            t(
              "项目团队是项目内的稳定归属实体，可作为 5 维资源策略的授权主体（项目团队）。",
              "Project teams are stable entities within a project and can serve as subjects in 5D resource policies.",
            )
          }}
        </p>

        <div v-if="teams.length" class="table-wrap policy-table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ t("团队名称", "Team Name") }}</th>
                <th>{{ t("团队 ID", "Team ID") }}</th>
                <th>{{ t("状态", "Status") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="team in teams" :key="team.id">
                <td>
                  <b>{{ team.name }}</b>
                </td>
                <td>
                  <code class="code-chip">{{ team.id }}</code>
                </td>
                <td>
                  <Badge :text="t('正常', 'Active')" tone="success" />
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <Empty
          v-else-if="!loading"
          :title="t('暂无项目团队', 'No Project Teams')"
          :description="t('创建项目团队以便按业务域归属成员并绑定细粒度资源权限策略。', 'Create teams to organize members and assign fine-grained resource policies.')"
          icon="Users"
        >
          <button class="btn primary small mt-cta" @click="openTeamDialog">
            <Icon name="Plus" :size="14" />{{ t("新建团队", "New Team") }}
          </button>
        </Empty>
      </template>
    </template>

    <el-dialog
      v-model="teamDialogOpen"
      :title="t('新建项目团队', 'New Project Team')"
      width="460px"
      destroy-on-close
    >
      <div v-if="teamFormError" class="notice danger mb">
        {{ teamFormError }}
      </div>
      <form class="form-grid cols-1" @submit.prevent="createTeam">
        <div class="form-field">
          <span>{{ t("团队名称", "Team Name") }}</span>
          <el-input
            v-model="teamName"
            :placeholder="t('例如 订单核心研发组 / SRE 运维组', 'e.g. Order Core Team / SRE')"
            maxlength="80"
          />
          <span class="form-hint">
            {{ t("创建后可在 5 维资源策略中选择主体类型为「项目团队」并引用团队 ID。", "Once created, select Project Team as subject type in 5D policies and reference the team ID.") }}
          </span>
        </div>
        <div class="dialog-footer-bar">
          <button
            type="button"
            class="btn"
            :disabled="teamSaving"
            @click="teamDialogOpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="teamSaving">
            {{ teamSaving ? t("创建中…", "Creating…") : t("新建团队", "Create Team") }}
          </button>
        </div>
      </form>
    </el-dialog>

    <el-dialog
      v-model="policyDialogOpen"
      :title="t('新增 5 维资源策略', 'New 5D Resource Policy')"
      width="620px"
      destroy-on-close
    >
      <div v-if="policyFormError" class="notice danger mb">
        {{ policyFormError }}
      </div>
      <form class="form-grid" @submit.prevent="createPolicy">
        <div class="form-field">
          <span>{{ t("授权主体类型", "Subject Type") }}</span>
          <el-select v-model="subjectType" :placeholder="t('选择主体类型', 'Select subject type')">
            <el-option
              v-for="opt in subjectTypeOptions"
              :key="opt.value"
              :label="opt.label"
              :value="opt.value"
            />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("主体标识 / 角色", "Subject ID / Role") }}</span>
          <el-input
            v-model="subjectId"
            :placeholder="t('例如 developer、用户 ID 或团队 ID', 'e.g. developer, user ID, or team ID')"
          />
        </div>

        <div class="form-field">
          <span>{{ t("策略效果", "Effect") }}</span>
          <el-select v-model="effect" :placeholder="t('选择策略效果', 'Select effect')">
            <el-option
              v-for="opt in effectOptions"
              :key="opt.value"
              :label="opt.label"
              :value="opt.value"
            />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("操作动作", "Action") }}</span>
          <el-input
            v-model="action"
            :placeholder="t('例如 read（只读）/ write（写入）/ deploy（发布）/ exec（终端）', 'e.g. read / write / deploy / exec')"
          />
        </div>

        <div class="form-field">
          <span>{{ t("目标资源类型", "Resource Type") }}</span>
          <el-input
            v-model="resourceType"
            :placeholder="t('例如 k8s_pod（K8s容器组）/ docker（Docker容器）/ pipeline', 'e.g. k8s_pod / docker / pipeline')"
          />
        </div>
        <div class="form-field">
          <span>{{ t("目标集群范围", "Target Cluster") }}</span>
          <el-input v-model="clusterId" :placeholder="t('指定集群 ID，或填写 * 表示全部集群', 'Cluster ID or * for all clusters')" />
        </div>

        <div class="form-field span-2">
          <span>{{ t("目标命名空间", "Target Namespace") }}</span>
          <el-input v-model="namespace" :placeholder="t('例如 default，或填写 * 表示全部命名空间', 'e.g. default or * for all namespaces')" />
        </div>

        <div class="form-field">
          <span>{{ t("标签键（可选）", "Label Key (Optional)") }}</span>
          <el-input v-model="labelKey" :placeholder="t('例如 app', 'e.g. app')" />
        </div>
        <div class="form-field">
          <span>{{ t("标签值（可选）", "Label Value (Optional)") }}</span>
          <el-input v-model="labelVal" :placeholder="t('例如 web', 'e.g. web')" />
        </div>
        <span class="form-hint span-2">
          {{ t("填写标签键值对后，仅当目标资源携带对应标签时命中该规则；留空则不限制标签。", "When specified, matches only resources carrying this label pair; leave blank for unrestricted.") }}
        </span>

        <div class="dialog-footer-bar span-2">
          <button
            type="button"
            class="btn"
            :disabled="policySaving"
            @click="policyDialogOpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="policySaving">
            {{ policySaving ? t("保存中…", "Saving…") : t("确认新增策略", "Save Policy") }}
          </button>
        </div>
      </form>
    </el-dialog>

    <el-dialog
      v-model="evalDialogOpen"
      :title="t('5 维资源策略试算', 'Evaluate 5D Resource Policy')"
      width="560px"
      destroy-on-close
    >
      <div v-if="evalError" class="notice danger mb">{{ evalError }}</div>
      <div
        v-if="evalResult"
        class="notice mb"
        :class="evalResult.allowed ? 'success' : 'danger'"
      >
        {{ t("当前用户试算结果：", "Evaluation Result: ") }}
        <b>{{ evalResult.allowed ? t("通过（允许访问）", "Allowed") : t("拦截（拒绝访问）", "Denied") }}</b>
        — {{ formatEvalReason(evalResult.reason) }}
      </div>
      <form class="form-grid" @submit.prevent="evaluateSample">
        <div class="form-field">
          <span>{{ t("操作动作", "Action") }}</span>
          <el-input v-model="action" :placeholder="t('例如 read / deploy', 'e.g. read / deploy')" />
        </div>
        <div class="form-field">
          <span>{{ t("目标资源类型", "Resource Type") }}</span>
          <el-input v-model="resourceType" :placeholder="t('例如 k8s_pod / docker', 'e.g. k8s_pod / docker')" />
        </div>
        <div class="form-field">
          <span>{{ t("目标集群", "Cluster") }}</span>
          <el-input v-model="clusterId" :placeholder="t('集群 ID 或 *', 'Cluster ID or *')" />
        </div>
        <div class="form-field">
          <span>{{ t("目标命名空间", "Namespace") }}</span>
          <el-input v-model="namespace" :placeholder="t('命名空间或 *', 'Namespace or *')" />
        </div>
        <div class="form-field">
          <span>{{ t("标签键（可选）", "Label Key (Optional)") }}</span>
          <el-input v-model="labelKey" :placeholder="t('例如 app', 'e.g. app')" />
        </div>
        <div class="form-field">
          <span>{{ t("标签值（可选）", "Label Value (Optional)") }}</span>
          <el-input v-model="labelVal" :placeholder="t('例如 web', 'e.g. web')" />
        </div>
        <div class="dialog-footer-bar span-2">
          <button
            type="button"
            class="btn"
            :disabled="evalBusy"
            @click="evalDialogOpen = false"
          >
            {{ t("关闭", "Close") }}
          </button>
          <button type="submit" class="btn primary" :disabled="evalBusy">
            {{ evalBusy ? t("试算中…", "Evaluating…") : t("执行策略试算", "Evaluate") }}
          </button>
        </div>
      </form>
    </el-dialog>
  </div>
</template>

<style scoped>
.policy-mgr {
  min-width: 0;
}
.policy-topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 14px;
  padding-bottom: 4px;
}
.policy-tabs {
  border-bottom: 0;
  padding: 0;
  min-height: 36px;
}
.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-left: 5px;
  padding: 0 6px;
  min-width: 18px;
  height: 17px;
  border-radius: 999px;
  background: #eef0f7;
  color: #6b7489;
  font-size: 10px;
  font-weight: 600;
}
.policy-tabs > button.active .tab-count {
  background: #e5e7ff;
  color: var(--primary);
}
.policy-table-wrap {
  padding: 0;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fff;
}
.subject-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.scope-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}
.sep {
  margin: 0 5px;
  color: #a0a7b8;
}
.muted {
  color: #8a91a1;
}
.mt-cta {
  margin-top: 12px;
}
</style>
