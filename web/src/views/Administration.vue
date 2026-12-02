<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, del, type Project, type User } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "../components/Icon.vue";
import Badge from "../components/Badge.vue";
import Empty from "../components/Empty.vue";
import ExternalIntegrations from "../components/ExternalIntegrations.vue";
import RunnerManagement from "../components/RunnerManagement.vue";
import PolicyManager from "../components/PolicyManager.vue";
import WebhookManager from "../components/WebhookManager.vue";
import BackupsOffline from "../components/BackupsOffline.vue";
import { tone, type Row } from "../data";
import {
  tAuditAction,
  tCategory,
  tRole,
  tStatus,
} from "../utils/labels";
import { locale, t } from "../utils/i18n";
type MembershipItem = {
  project_id: string;
  user_id?: string;
  role: string;
  project_name?: string;
  project_slug?: string;
};
type RoleCapLevel = "allow" | "scoped" | "deny";
type RoleCapRow = {
  capability: string;
  code: string;
  system_admin: RoleCapLevel;
  project_member: RoleCapLevel;
};
const props = defineProps<{ page: string; demo: boolean; search: string }>();
const emit = defineEmits<{ updated: [] }>();
const s = useSession();
const projectRows = ref<Row[]>(
    props.demo
      ? [
          {
            id: "order",
            name: "订单中心",
            slug: "order",
            description: "订单、支付与前端控制台的研发交付空间",
            revision: 1,
          },
          {
            id: "base",
            name: "基础服务",
            slug: "platform",
            description: "共享组件与平台基础设施",
            revision: 1,
          },
        ]
      : [],
  ),
  audits = ref<Row[]>([]),
  users = ref<User[]>([]),
  userMemberships = ref<Record<string, MembershipItem[]>>({}),
  members = ref<Row[]>([]),
  loading = ref(false),
  error = ref(""),
  formError = ref(""),
  modal = ref(""),
  selected = ref<Row>({}),
  name = ref(""),
  slug = ref(""),
  description = ref(""),
  permTab = ref<"users" | "policies" | "roles">("users"),
  tab = ref("git"),
  role = ref("project_owner"),
  username = ref(""),
  initialPassword = ref(""),
  displayName = ref(""),
  createUserRole = ref<"user" | "system_admin">("user"),
  createProjectRoles = ref<Record<string, string>>({}),
  editingUser = ref<User | null>(null),
  editDisplayName = ref(""),
  editUserRole = ref<"user" | "system_admin">("user"),
  editPassword = ref(""),
  editProjectRoles = ref<Record<string, string>>({}),
  savingUser = ref(false),
  memberUser = ref(""),
  memberRole = ref("project_owner"),
  memberBusyId = ref(""),
  nextCursor = ref(""),
  key = ref(crypto.randomUUID()),
  permissions = ref<Record<string, boolean>>({
    dashboard: true,
    projects: true,
    repositories: true,
    pipelines: true,
    registry: true,
    applications: true,
    docker: false,
    kubernetes: false,
    alerts: true,
    permissions: false,
    audits: false,
    settings: false,
  }),
  settingsTab = ref("general"),
  exporting = ref(false),
  capabilities = ref<Record<string, any> | null>(null),
  compatibility = ref<any>(null);
const projectRoleSelectOptions = computed(() => [
  { value: "project_owner", label: t("加入项目（全部权限）", "Full Project Access") },
]);
const roleCapabilityMatrix = computed<RoleCapRow[]>(() => [
  {
    capability: t("查看平台所有项目、管理用户账号与系统设置", "View all projects platform-wide, manage users & system settings"),
    code: "system_admin",
    system_admin: "allow",
    project_member: "deny",
  },
  {
    capability: t("自主创建新项目（自动成为项目全部权限成员）", "Create own projects (auto-granted full project access)"),
    code: "project:create",
    system_admin: "allow",
    project_member: "allow",
  },
  {
    capability: t("管理所属项目信息与添加/移除项目成员", "Edit owned/joined projects & add/remove project members"),
    code: "project:edit / member:manage",
    system_admin: "allow",
    project_member: "allow",
  },
  {
    capability: t("所属项目代码仓库、MR 合并、流水线、镜像中心", "Project Git repos, MRs, pipelines & OCI registry"),
    code: "repo:* / pipeline:* / registry:*",
    system_admin: "allow",
    project_member: "allow",
  },
  {
    capability: t("所属项目应用发布、运维与回滚", "App deploy, runtime ops & rollback in project"),
    code: "deploy / rollback",
    system_admin: "allow",
    project_member: "allow",
  },
  {
    capability: t("所属项目 Docker 主机、K8s 集群与监控告警操作", "Project Docker hosts, Kubernetes clusters & monitoring"),
    code: "cluster:* / node:*",
    system_admin: "allow",
    project_member: "allow",
  },
]);
const permissionMenuOptions = computed(() => [
  { key: "dashboard", label: t("工作台", "Dashboard") },
  { key: "projects", label: t("项目管理", "Projects") },
  { key: "repositories", label: t("代码仓库", "Repositories") },
  { key: "pipelines", label: t("流水线", "Pipelines") },
  { key: "registry", label: t("镜像中心", "Image Registry") },
  { key: "applications", label: t("应用发布", "Applications") },
  { key: "docker", label: t("Docker 主机", "Docker Hosts") },
  { key: "kubernetes", label: "Kubernetes" },
  { key: "alerts", label: t("监控告警", "Monitoring & Alerts") },
  { key: "permissions", label: t("权限管理", "Permissions") },
  { key: "audits", label: t("审计日志", "Audit Logs") },
  { key: "settings", label: t("系统设置", "Settings") },
]);
const roleOptions = computed(() => [
  ["project_owner", t("项目创建者 / 成员（全部权限）", "Project Creator / Member (Full Access)"), t("拥有所加入项目的全部操作与成员管理权", "Full permissions and member management inside joined projects")],
]);
const permissionTabs = computed(() => [
  ["git", t("Git 仓库", "Git Repositories")],
  ["image", t("镜像仓库", "Image Registry")],
  ["kubernetes", "Kubernetes"],
  ["docker", t("Docker 资源", "Docker Resources")],
]);
const demoPermChecklists = computed<Record<string, string[]>>(() => ({
  git: [
    t("读取仓库", "Read repository"),
    t("开发分支推送", "Push dev branches"),
    t("创建合并请求", "Create merge request"),
    t("保护分支合并", "Merge protected branches"),
  ],
  image: [
    t("拉取镜像", "Pull images"),
    t("推送镜像", "Push images"),
    t("漏洞报告", "Vulnerability reports"),
    t("保留策略管理", "Manage retention policy"),
  ],
  kubernetes: [
    "Namespace: order",
    "Label: team=order",
    t("Pod 日志", "Pod logs"),
    t("Pod Exec（独立授权）", "Pod Exec (separate auth)"),
  ],
  docker: [
    t("docker-a / 项目容器", "docker-a / project containers"),
    t("读取容器日志", "Read container logs"),
    t("容器启停", "Start/stop containers"),
    t("容器终端（独立授权）", "Container exec (separate auth)"),
  ],
}));
const settingsTabs = computed(() => [
  ["general", t("平台信息", "Platform Info")],
  ["integrations", t("代码源接入", "External Sources")],
  ...(!props.demo ? [["webhooks", t("Webhooks 事件", "Webhooks")]] : []),
  ...(!props.demo && admin.value ? [["runners", t("Runner 管理", "Runners")]] : []),
  ...(!props.demo && admin.value ? [["delivery_mgmt", t("备份与离线包", "Backups & Offline")]] : []),
  ["compatibility", t("版本与兼容性", "Compatibility")],
  ["delivery", t("交付状态", "Delivery Status")],
]);
const deliveryMilestones = computed(() => {
  if (props.demo) {
    return [
      {
        code: "G0",
        title: t("工程基线", "Engineering Baseline"),
        status: t("示例模式", "Demo Mode"),
        tone: "muted",
        detail: t("基础协议、迁移、状态与版本锁（演示数据）", "Protocols, migrations, state machine & version locks (demo data)"),
      },
      {
        code: "G1",
        title: t("平台基础", "Platform Foundation"),
        status: t("示例模式", "Demo Mode"),
        tone: "success",
        detail: t("本地身份、OIDC、项目成员、5 维策略、审计与内置 Git", "Local auth, OIDC, members, 5D policies, audits & built-in Git"),
      },
      {
        code: "G2",
        title: t("业务模块", "Core Modules"),
        status: t("示例模式", "Demo Mode"),
        tone: "primary",
        detail: t("Git 协议 / MR、Webhooks、OCI 网关、Runner、Agent 与三模管理", "Git protocol / MR, Webhooks, OCI gateway, Runner, Agent & cluster governance"),
      },
      {
        code: "G3",
        title: t("全链路联调", "E2E Integration"),
        status: t("示例模式", "Demo Mode"),
        tone: "warning",
        detail: t("真实构建、扫描、按 digest 直接发布、健康检查与回滚", "Real build, scan, direct digest release, health check & rollback"),
      },
      {
        code: "G4",
        title: t("交付验收", "Delivery Acceptance"),
        status: t("示例模式", "Demo Mode"),
        tone: "warning",
        detail: t("离线安装、HA、故障注入、恢复演练与容量测试", "Offline install, HA, fault injection, recovery drill & capacity test"),
      },
    ];
  }
  const c = capabilities.value || {};
  const flags = compatibility.value?.flags || {};
  const g1Ready = !!(
    c.local_auth &&
    c.project_management &&
    c.audit &&
    c.oidc &&
    c.five_dim_policies &&
    c.git_smart_http
  );
  const g2Ready = !!(
    c.merge_requests &&
    c.external_webhooks &&
    c.pipeline_dag_v2 &&
    c.registry_governance &&
    c.applications_releases &&
    c.clusters_governance
  );
  return [
    {
      code: "G0",
      title: t("工程基线", "Engineering Baseline"),
      status: flags.G0_frozen ? t("已冻结", "Frozen") : t("代码基线完成", "Code Baseline Ready"),
      tone: flags.G0_frozen ? "success" : "primary",
      detail: flags.G0_frozen
        ? t("协议、迁移、版本锁与外部依赖摘要均已冻结", "Protocols, migrations, version locks, and external digests are frozen")
        : t(
            "已完成双库迁移、OpenAPI 接口规范与 Go/npm 依赖锁定",
            "Dual-DB migrations, OpenAPI schema, and Go/npm dependency locks complete",
          ),
    },
    {
      code: "G1",
      title: t("平台基础", "Platform Foundation"),
      status: flags.G1_complete
        ? t("已完成", "Completed")
        : g1Ready
          ? t("功能已就绪", "Ready")
          : t("进行中", "In Progress"),
      tone: flags.G1_complete || g1Ready ? "success" : "warning",
      detail: t(
        "已完成本地身份、OIDC、团队与 5 维资源策略、准入校验、审计日志及内置 Git（HTTP / SSH）",
        "Local auth, OIDC, teams, 5D policies, admission checks, audits, and built-in Git (HTTP / SSH) implemented",
      ),
    },
    {
      code: "G2",
      title: t("业务模块", "Core Modules"),
      status: flags.F01_to_F12_complete
        ? t("已完成", "Completed")
        : g2Ready
          ? t("控制面已完成", "Control Plane Ready")
          : t("进行中", "In Progress"),
      tone: flags.F01_to_F12_complete
        ? "success"
        : g2Ready
          ? "primary"
          : "warning",
      detail: t(
        "已完成 MR / 分支保护、Webhooks、模板与 v2 DAG、OCI 网关与配额账本、Runner / Agent mTLS 协议及 Docker / K8s 三模治理",
        "MRs / branch rules, Webhooks, v2 DAG templates, OCI gateway & quota, Runner/Agent mTLS, and Docker/K8s governance complete",
      ),
    },
    {
      code: "G3",
      title: t("全链路联调", "E2E Integration"),
      status: flags.F01_to_F12_complete
        ? t("已通过", "Passed")
        : t("控制面就绪", "Control Plane Ready"),
      tone: flags.F01_to_F12_complete ? "success" : "primary",
      detail: t(
        "已打通代码托管、流水线构建（BuildKit）、OCI 镜像仓库、按 digest 直接发布 / 回滚与 K8s / Docker 运行态运维及日志",
        "End-to-end Git hosting, BuildKit pipelines, OCI registry, direct digest release/rollback, and K8s/Docker live ops & logs",
      ),
    },
    {
      code: "G4",
      title: t("交付验收", "Delivery Acceptance"),
      status: flags.A01_to_A21_verified
        ? t("已放行", "Released")
        : c.backup_restore && c.offline_package_verify
          ? t("核心能力就绪 · 支持目标机验收", "Core Ready · Target Verification Supported")
          : t("待完成", "Pending"),
      tone: flags.A01_to_A21_verified ? "success" : "warning",
      detail: t(
        "已支持单机快照备份 / 恢复演练、Ed25519 离线包验签与密钥轮换重加密",
        "Snapshot backup/restore drill, Ed25519 offline package verification, and key rotation re-encryption supported",
      ),
    },
  ];
});
function displayRole(r?: string | null): string {
  if (!r) return "—";
  const key = String(r).trim().toLowerCase();
  if (["project_owner", "maintainer", "developer", "reporter"].includes(key)) {
    return t("项目全部权限", "Full Project Access");
  }
  if (key === "user") return t("普通用户", "User");
  return tRole(r);
}
function displayAuditAction(action?: string | null): string {
  if (!action) return "—";
  const key = String(action).trim();
  if (key === "release.request") return t("发起应用发布申请", "Request Release");
  if (key === "retention.execute") return t("执行镜像保留清理", "Execute Retention Cleanup");
  return tAuditAction(key);
}
function displayAuditActor(actorId?: string | null): string {
  if (!actorId) return t("系统 / 未认证", "System / Unauthenticated");
  if (props.demo) {
    if (actorId === "张明") return t("张明", "Zhang Ming");
    if (actorId === "李然") return t("李然", "Li Ran");
    if (actorId === "系统协调器") return t("系统协调器", "System Reconciler");
    return actorId;
  }
  const matched = users.value.find(
    (u) => u.id === actorId || u.username === actorId,
  );
  if (matched) {
    return matched.display_name
      ? `${matched.display_name} (${matched.username})`
      : matched.username;
  }
  if (s.user && (s.user.id === actorId || s.user.username === actorId)) {
    return s.user.display_name
      ? `${s.user.display_name} (${s.user.username})`
      : s.user.username;
  }
  return t(
    `执行器/系统 (${actorId.slice(0, 8)})`,
    `Executor/System (${actorId.slice(0, 8)})`,
  );
}
function displayAuditResult(result?: string | null): string {
  if (!result) return "—";
  const key = String(result).trim().toLowerCase();
  if (key === "allowed") return t("已允许", "Allowed");
  if (key === "denied") return t("已拒绝", "Denied");
  if (key === "success") return t("已成功", "Succeeded");
  return tStatus(result);
}
function demoProjectText(val?: string) {
  if (!val) return "";
  const map: Record<string, [string, string]> = {
    "订单中心": ["订单中心", "Order Center"],
    "订单、支付与前端控制台的研发交付空间": ["订单、支付与前端控制台的研发交付空间", "R&D delivery space for orders, payments, and web console"],
    "基础服务": ["基础服务", "Platform Core"],
    "共享组件与平台基础设施": ["共享组件与平台基础设施", "Shared components and platform infrastructure"],
    "order-api / 生产": ["order-api / 生产", "order-api / Prod"],
  };
  const pair = map[val];
  return pair ? t(pair[0], pair[1]) : val;
}
function displayMemberName(memberOrId: Row | string) {
  if (typeof memberOrId === "object" && memberOrId) {
    if (memberOrId.display_name || memberOrId.username) {
      return memberOrId.display_name
        ? memberOrId.username
          ? `${memberOrId.display_name} (@${memberOrId.username})`
          : memberOrId.display_name
        : memberOrId.username;
    }
    return displayMemberName(String(memberOrId.user_id || ""));
  }
  const id = String(memberOrId || "");
  const matched = users.value.find((u) => u.id === id);
  if (matched) {
    return matched.display_name
      ? `${matched.display_name} (@${matched.username})`
      : matched.username;
  }
  if (props.demo) {
    if (id === "张明") return t("张明", "Zhang Ming");
    if (id === "李然") return t("李然", "Li Ran");
    if (id === "王小东") return t("王小东", "Wang Xiaodong");
  }
  return id;
}
function projectLabelById(projectId: string, item?: MembershipItem): string {
  const matched =
    projectRows.value.find((p) => p.id === projectId) ||
    s.projects.find((p) => p.id === projectId);
  if (matched) {
    return demoProjectText(matched.name) || matched.slug || projectId;
  }
  if (item?.project_name) return demoProjectText(item.project_name);
  if (item?.project_slug) return item.project_slug;
  return projectId.slice(0, 8);
}
function membershipTone(roleVal?: string | null): string {
  if (roleVal === "project_owner") return "primary";
  if (roleVal === "maintainer") return "success";
  if (roleVal === "developer") return "warning";
  return "muted";
}
function roleCapBadgeText(level: RoleCapLevel): string {
  if (level === "allow") return t("允许", "Allow");
  if (level === "scoped") return t("按策略授权", "Policy-Scoped");
  return t("默认拒绝", "Deny");
}
function roleCapBadgeTone(level: RoleCapLevel): string {
  if (level === "allow") return "success";
  if (level === "scoped") return "warning";
  return "muted";
}
function auditResultTone(result?: string | null): string {
  const key = String(result || "").trim().toLowerCase();
  if (["allowed", "ok", "success", "succeeded"].includes(key)) return "success";
  if (["denied", "blocked", "failed", "error", "rejected"].includes(key))
    return "danger";
  if (["pending", "running", "unknown"].includes(key)) return "warning";
  return tone(String(result || ""));
}
const roleName = computed(() => displayRole(role.value));
const dialogOpen = computed({
    get: () => !!modal.value,
    set: (v) => {
      if (!v) modal.value = "";
    },
  }),
  admin = computed(() => props.demo || s.user?.role === "system_admin"),
  canManageProjectMembers = computed(() => {
    if (props.demo || admin.value) return true;
    const uid = s.user?.id;
    if (!uid) return false;
    return members.value.some((m) => m.user_id === uid);
  }),
  assignableProjects = computed(() =>
    projectRows.value.length ? projectRows.value : (s.projects as unknown as Row[]),
  ),
  editableProjects = computed(() => {
    const base = [...assignableProjects.value];
    const known = new Set(base.map((p) => p.id));
    if (editingUser.value) {
      for (const m of userMemberships.value[editingUser.value.id] || []) {
        if (!known.has(m.project_id)) {
          known.add(m.project_id);
          base.push({
            id: m.project_id,
            name: m.project_name || m.project_slug || m.project_id,
            slug: m.project_slug || m.project_id.slice(0, 8),
          });
        }
      }
    }
    return base;
  }),
  visibleProjects = computed(() =>
    projectRows.value.filter((p) =>
      (p.name + " " + p.slug)
        .toLowerCase()
        .includes(props.search.toLowerCase()),
    ),
  ),
  visibleUsers = computed(() => {
    const q = props.search.trim().toLowerCase();
    if (!q) return users.value;
    return users.value.filter((u) => {
      const mText = (userMemberships.value[u.id] || [])
        .map((m) => `${projectLabelById(m.project_id, m)} ${displayRole(m.role)}`)
        .join(" ");
      return `${u.display_name || ""} ${u.username} ${u.role} ${displayRole(u.role)} ${mText}`
        .toLowerCase()
        .includes(q);
    });
  }),
  visibleAudits = computed(() =>
    audits.value
      .filter((a) =>
        (
          a.action +
          " " +
          displayAuditAction(a.action) +
          " " +
          a.actor_id +
          " " +
          displayAuditActor(a.actor_id) +
          " " +
          (a.target_id || "")
        )
          .toLowerCase()
          .includes(props.search.toLowerCase()),
      )
      .sort((a, b) => b.created_at.localeCompare(a.created_at)),
  ),
  title = computed(
    () =>
      (
        {
          projects: t("项目管理", "Projects"),
          permissions: t("权限管理", "Permissions"),
          audits: t("审计日志", "Audit Logs"),
          settings: t("系统设置", "Settings"),
        } as Record<string, string>
      )[props.page] || t("工作台", "Dashboard"),
  );
async function loadAllProjects(): Promise<Row[]> {
  const all: Row[] = [];
  let cur = "";
  for (let i = 0; i < 10; i++) {
    const r = await request<{ items: Row[]; next_cursor?: string }>(
      "/projects" + (cur ? "?cursor=" + encodeURIComponent(cur) : ""),
    );
    all.push(...(r.items || []));
    if (!r.next_cursor) break;
    cur = r.next_cursor;
  }
  return all;
}
async function loadUsersAndMemberships() {
  const [usersRes, projectsList] = await Promise.all([
    request<{ items: User[] }>("/users"),
    loadAllProjects(),
  ]);
  users.value = usersRes.items || [];
  projectRows.value = projectsList;
  const entries = await Promise.all(
    users.value.map(async (u) => {
      try {
        const res = await request<{ items?: MembershipItem[] } | MembershipItem[]>(
          `/users/${encodeURIComponent(u.id)}/memberships`,
        );
        const items = Array.isArray(res) ? res : res?.items || [];
        return [u.id, items] as const;
      } catch {
        return [u.id, [] as MembershipItem[]] as const;
      }
    }),
  );
  userMemberships.value = Object.fromEntries(entries);
}
async function load(cursor = "") {
  if (props.demo) {
    if (props.page === "permissions" && !users.value.length) {
      users.value = [
        {
          id: "demo_zhang",
          username: "zhangming",
          display_name: "张明",
          role: "system_admin",
          status: "active",
          must_change_password: false,
        },
        {
          id: "demo_li",
          username: "liran",
          display_name: "李然",
          role: "user",
          status: "active",
          must_change_password: false,
        },
        {
          id: "demo_wang",
          username: "wangxiaodong",
          display_name: "王小东",
          role: "user",
          status: "active",
          must_change_password: true,
        },
      ];
      userMemberships.value = {
        demo_zhang: [
          { project_id: "order", role: "project_owner" },
          { project_id: "base", role: "project_owner" },
        ],
        demo_li: [
          { project_id: "order", role: "maintainer" },
          { project_id: "base", role: "developer" },
        ],
        demo_wang: [{ project_id: "order", role: "developer" }],
      };
    }
    audits.value = [
      {
        id: "evt1",
        actor_id: "张明",
        action: "release.request",
        target_id: "order-api / 生产",
        result: "pending",
        created_at: "2026-11-12T02:24:00Z",
        request_id: "req_demo_128",
      },
      {
        id: "evt2",
        actor_id: "李然",
        action: "repository.create",
        target_id: "payment-service",
        result: "succeeded",
        created_at: "2026-11-12T02:18:00Z",
        request_id: "req_demo_94",
      },
      {
        id: "evt3",
        actor_id: "系统协调器",
        action: "retention.execute",
        target_id: "order/order-api",
        result: "succeeded",
        created_at: "2026-11-12T02:02:00Z",
        request_id: "op_demo_23",
      },
    ];
    return;
  }
  loading.value = true;
  error.value = "";
  try {
    if (props.page === "projects") {
      const r = await request(
        "/projects" + (cursor ? "?cursor=" + cursor : ""),
      );
      projectRows.value = cursor ? [...projectRows.value, ...r.items] : r.items;
      nextCursor.value = r.next_cursor;
    } else if (props.page === "audits") {
      const [r, usersRes] = await Promise.all([
        request(
          "/audits?" +
            new URLSearchParams({
              ...(s.projectId ? { project_id: s.projectId } : {}),
              ...(cursor ? { cursor } : {}),
            }).toString(),
        ),
        admin.value && !users.value.length
          ? request<{ items: User[] }>("/users").catch(() => null)
          : Promise.resolve(null),
      ]);
      if (usersRes?.items) {
        users.value = usersRes.items;
      }
      audits.value = cursor ? [...audits.value, ...r.items] : r.items;
      nextCursor.value = r.next_cursor;
    } else if (props.page === "permissions") {
      if (admin.value) {
        await loadUsersAndMemberships();
      } else {
        projectRows.value = await loadAllProjects().catch(() => []);
      }
    } else if (props.page === "settings") {
      const [caps, compat] = await Promise.all([
        request("/system/capabilities").catch(() => null),
        admin.value
          ? request("/system/compatibility").catch(() => null)
          : Promise.resolve(null),
      ]);
      capabilities.value = caps;
      compatibility.value = compat;
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
function open(kind: string, row: Row = {}) {
  modal.value = kind;
  selected.value = row;
  name.value = row.name || "";
  slug.value = row.slug || "";
  description.value = row.description || "";
  username.value = "";
  initialPassword.value = "";
  displayName.value = "";
  createUserRole.value = "user";
  const nextRoles: Record<string, string> = {};
  for (const p of assignableProjects.value) {
    nextRoles[p.id] = "";
  }
  createProjectRoles.value = nextRoles;
  editingUser.value = null;
  formError.value = "";
  key.value = crypto.randomUUID();
}
function openEditUser(u: User) {
  modal.value = "editUser";
  editingUser.value = u;
  editDisplayName.value = u.display_name || "";
  editUserRole.value = u.role === "system_admin" ? "system_admin" : "user";
  editPassword.value = "";
  const map: Record<string, string> = {};
  for (const p of assignableProjects.value) {
    map[p.id] = "";
  }
  for (const m of userMemberships.value[u.id] || []) {
    map[m.project_id] = m.role ? "project_owner" : "";
  }
  editProjectRoles.value = map;
  formError.value = "";
  key.value = crypto.randomUUID();
}
async function saveProject() {
  formError.value = "";
  if (
    !name.value.trim() ||
    (!selected.value.id && !/^[a-z][a-z0-9-]{1,47}$/.test(slug.value))
  ) {
    formError.value = t(
      "填写项目名称与 2–48 位小写标识",
      "Enter project name and a 2–48 char lowercase slug",
    );
    return;
  }
  loading.value = true;
  try {
    if (props.demo) {
      if (selected.value.id)
        Object.assign(selected.value, {
          name: name.value,
          description: description.value,
        });
      else
        projectRows.value.push({
          id: crypto.randomUUID(),
          name: name.value,
          slug: slug.value,
          description: description.value,
          revision: 1,
        });
    } else if (selected.value.id) {
      await request("/projects/" + selected.value.id, {
        method: "PATCH",
        headers: {
          "If-Match": String(selected.value.revision),
          "Idempotency-Key": key.value,
        },
        body: JSON.stringify({
          name: name.value,
          description: description.value,
        }),
      });
      await load();
      emit("updated");
    } else {
      await post(
        "/projects",
        { name: name.value, slug: slug.value, description: description.value },
        key.value,
      );
      await load();
      emit("updated");
    }
    modal.value = "";
    ElMessage.success(
      props.demo
        ? t("示例项目已保存", "Sample project saved")
        : t("项目已保存", "Project saved"),
    );
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
async function deleteProject(p: Row) {
  if (props.demo) {
    projectRows.value = projectRows.value.filter((x) => x.id !== p.id);
    ElMessage.success(t("示例项目已删除", "Sample project deleted"));
    return;
  }
  try {
    await ElMessageBox.confirm(
      t(
        `确认删除项目「${p.name}」吗？若项目下仍有代码仓库、流水线、应用、镜像或集群，须先清理后再删除项目。`,
        `Delete project "${p.name}"? Remove repositories, pipelines, applications, registries, and clusters first if any exist.`,
      ),
      t("删除项目", "Delete Project"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/projects/${encodeURIComponent(p.id)}`);
    ElMessage.success(t("项目已删除", "Project deleted"));
    await s.loadProjects();
    await load();
    emit("updated");
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
async function showMembers(p: Row) {
  open("members", p);
  members.value = [];
  if (props.demo) {
    members.value = [
      { user_id: "张明", role: "project_owner" },
      { user_id: "李然", role: "developer" },
    ];
    return;
  }
  try {
    const [membersRes, usersRes] = await Promise.all([
      request<{ items: Row[] }>(`/projects/${encodeURIComponent(p.id)}/members`),
      request<{ items: User[] }>("/users").catch(() => null),
    ]);
    members.value = membersRes.items || [];
    if (usersRes?.items) users.value = usersRes.items;
  } catch (e) {
    formError.value = (e as Error).message;
  }
}
async function addMember() {
  formError.value = "";
  if (!memberUser.value) {
    formError.value = t("请选择用户", "Please select a user");
    return;
  }
  try {
    if (props.demo) {
      if (members.value.some((m) => m.user_id === memberUser.value)) {
        formError.value = t("该用户已是项目成员", "User is already a project member");
        return;
      }
      members.value.push({ user_id: memberUser.value, role: memberRole.value });
    } else {
      await post(
        `/projects/${encodeURIComponent(selected.value.id)}/members`,
        { user_id: memberUser.value, role: memberRole.value },
        key.value,
      );
      members.value = (
        await request(
          `/projects/${encodeURIComponent(selected.value.id)}/members`,
        )
      ).items;
    }
    memberUser.value = "";
    key.value = crypto.randomUUID();
    ElMessage.success(t("成员已添加", "Member added"));
  } catch (e) {
    formError.value = (e as Error).message;
  }
}
async function updateMemberRole(m: Row, newRole: string) {
  if (!newRole || newRole === m.role) return;
  formError.value = "";
  if (props.demo) {
    m.role = newRole;
    ElMessage.success(t("成员角色已更新（示例）", "Member role updated (demo)"));
    return;
  }
  memberBusyId.value = m.user_id;
  try {
    await request(
      `/projects/${encodeURIComponent(selected.value.id)}/members/${encodeURIComponent(m.user_id)}`,
      {
        method: "PATCH",
        body: JSON.stringify({ role: newRole }),
      },
    );
    members.value = (
      await request(
        `/projects/${encodeURIComponent(selected.value.id)}/members`,
      )
    ).items;
    ElMessage.success(t("成员角色已更新", "Member role updated"));
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    memberBusyId.value = "";
  }
}
async function removeMember(m: Row) {
  formError.value = "";
  if (props.demo) {
    members.value = members.value.filter((x) => x.user_id !== m.user_id);
    ElMessage.success(t("成员已移除（示例）", "Member removed (demo)"));
    return;
  }
  memberBusyId.value = m.user_id;
  try {
    await request(
      `/projects/${encodeURIComponent(selected.value.id)}/members/${encodeURIComponent(m.user_id)}`,
      { method: "DELETE" },
    );
    members.value = (
      await request(
        `/projects/${encodeURIComponent(selected.value.id)}/members`,
      )
    ).items;
    ElMessage.success(t("已将该成员从项目中移除", "Member removed from project"));
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    memberBusyId.value = "";
  }
}
async function createUser() {
  formError.value = "";
  const uname = username.value.trim();
  const dname = displayName.value.trim();
  const projectRoles = Object.entries(createProjectRoles.value)
    .filter(([, r]) => !!r)
    .map(([project_id, role]) => ({ project_id, role }));
  if (props.demo) {
    const id = "demo_" + crypto.randomUUID().slice(0, 8);
    users.value.push({
      id,
      username: uname || "demo-user",
      display_name: dname || uname || "示例用户",
      role: createUserRole.value,
      status: "active",
      must_change_password: true,
    });
    userMemberships.value = {
      ...userMemberships.value,
      [id]: projectRoles,
    };
    initialPassword.value = "";
    modal.value = "";
    ElMessage.success(t("仅预览，未创建真实账号", "Preview only; no real user created"));
    return;
  }
  if (!/^[a-z][a-z0-9-]{1,47}$/.test(uname)) {
    formError.value = t(
      "用户名须为 2–48 位小写字母开头（仅含小写字母、数字和连字符）",
      "Username must be 2–48 lowercase chars starting with a letter (a-z, 0-9, -)",
    );
    return;
  }
  if (initialPassword.value.length < 12 || initialPassword.value.length > 128) {
    formError.value = t(
      "初始密码长度须为 12–128 个字符",
      "Initial password must be 12–128 characters",
    );
    return;
  }
  loading.value = true;
  try {
    await post(
      "/users",
      {
        username: uname,
        display_name: dname,
        password: initialPassword.value,
        role: createUserRole.value,
        project_roles: projectRoles,
      },
      key.value,
    );
    initialPassword.value = "";
    modal.value = "";
    await load();
    ElMessage.success(
      projectRoles.length
        ? t(
            "用户已创建并完成项目权限分配，首次登录需修改密码",
            "User created with project permissions; password change required on first login",
          )
        : t(
            "用户已创建，首次登录需修改密码",
            "User created; password change required on first login",
          ),
    );
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
async function saveUserAndPermissions() {
  if (!editingUser.value) return;
  formError.value = "";
  const u = editingUser.value;
  const resetPwd = editPassword.value;
  const memberships = Object.entries(editProjectRoles.value)
    .filter(([, r]) => !!r)
    .map(([project_id, role]) => ({ project_id, role }));
  if (props.demo) {
    u.display_name = editDisplayName.value.trim() || u.username;
    if (u.id !== s.user?.id) u.role = editUserRole.value;
    userMemberships.value = {
      ...userMemberships.value,
      [u.id]: memberships,
    };
    editPassword.value = "";
    modal.value = "";
    ElMessage.success(t("示例用户权限已更新（仅预览）", "Sample user permissions updated (preview only)"));
    return;
  }
  if (resetPwd && (resetPwd.length < 12 || resetPwd.length > 128)) {
    formError.value = t(
      "重置密码长度须为 12–128 个字符",
      "New password must be 12–128 characters",
    );
    return;
  }
  savingUser.value = true;
  let userPatched = false;
  try {
    await request(`/users/${encodeURIComponent(u.id)}`, {
      method: "PATCH",
      body: JSON.stringify({
        display_name: editDisplayName.value.trim(),
        role: editUserRole.value,
        ...(resetPwd ? { password: resetPwd } : {}),
      }),
    });
    userPatched = true;
    await request(`/users/${encodeURIComponent(u.id)}/memberships`, {
      method: "PUT",
      body: JSON.stringify({ memberships }),
    });
    editPassword.value = "";
    modal.value = "";
    await load();
    if (u.id === s.user?.id) {
      await s.me().catch(() => {});
    }
    ElMessage.success(
      t(
        "用户信息与项目权限已保存",
        "User profile and project permissions saved",
      ),
    );
  } catch (e) {
    formError.value = (e as Error).message;
    if (userPatched) {
      await load().catch(() => {});
    }
  } finally {
    savingUser.value = false;
  }
}
async function disableUser(u: User) {
  if (props.demo) {
    u.status = u.status === "active" ? "disabled" : "active";
    ElMessage.success(
      u.status === "disabled"
        ? t("用户已停用（示例预览）", "User disabled (demo preview)")
        : t("用户已启用（示例预览）", "User enabled (demo preview)"),
    );
    return;
  }
  loading.value = true;
  try {
    await request("/users/" + encodeURIComponent(u.id), {
      method: "PATCH",
      body: JSON.stringify({
        status: u.status === "active" ? "disabled" : "active",
      }),
    });
    await load();
    ElMessage.success(
      u.status === "active"
        ? t("用户已停用，现有会话已撤销", "User disabled and active sessions revoked")
        : t("用户已启用", "User enabled"),
    );
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}
function savePreview() {
  ElMessage.success(t("权限配置已在设计预览中更新", "Permissions updated in design preview"));
  modal.value = "";
}
function exportAudit() {
  exporting.value = true;
  const blob = new Blob([JSON.stringify(visibleAudits.value, null, 2)], {
    type: "application/json",
  });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "saillet-audit-visible.json";
  a.click();
  URL.revokeObjectURL(a.href);
  exporting.value = false;
}
function time(value: string) {
  return new Date(value).toLocaleString(locale.value, {
    timeZone: "Asia/Shanghai",
    hour12: false,
  });
}
onMounted(() => load());
</script>
<template>
  <div class="page-heading">
    <div>
      <h1>{{ title }}</h1>
      <p>
        {{
          page === "projects"
            ? t("以项目组织代码、团队与交付资源", "Organize repositories, teams, and delivery resources by project")
            : page === "permissions"
              ? t(
                  "管理平台用户、系统角色、项目访问权限及 5 维资源策略",
                  "Manage platform users, system roles, project permissions, and 5D resource policies",
                )
              : page === "audits"
                ? t("每一次变更，都有迹可循", "Every change is recorded and traceable")
                : t("平台配置、接入能力与运行信息", "Platform configuration, capabilities, and runtime information")
        }}
      </p>
    </div>
    <div class="actions">
      <el-tooltip
        v-if="page === 'projects'"
        :content="
          t(
            '创建新的项目空间，创建者自动拥有全部权限并可分配成员',
            'Create a new project space with full creator access and member assignment',
          )
        "
        placement="bottom"
      >
        <button class="btn primary" @click="open('project')">
          <Icon name="Plus" :size="16" />{{ t("新建项目", "New Project") }}
        </button>
      </el-tooltip>
      <template v-if="page === 'audits'">
        <el-tooltip
          :content="t('重新拉取当前授权范围内的最新操作审计记录', 'Reload latest audit events within your authorized scope')"
          placement="bottom"
        >
          <button class="btn" @click="load()">
            <Icon name="RefreshCw" :size="16" />{{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '将当前列表可见的审计记录导出为 JSON 文件用于留档与合规审查',
              'Export currently visible audit events as a JSON file for archiving and compliance',
            )
          "
          placement="bottom"
        >
          <button
            class="btn"
            :disabled="exporting || !visibleAudits.length"
            @click="exportAudit"
          >
            <Icon name="Download" :size="16" />{{ t("导出当前可见记录", "Export Visible") }}
          </button>
        </el-tooltip>
      </template>
      <template v-if="page === 'permissions' && admin">
        <el-tooltip
          :content="
            t(
              '刷新平台用户列表、项目列表与已分配项目权限',
              'Reload users, projects, and assigned project memberships',
            )
          "
          placement="bottom"
        >
          <button class="btn" :disabled="loading" @click="load()">
            <Icon name="RefreshCw" :size="16" />{{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="
            t(
              '新建平台本地用户账号，并直接设置系统角色、项目访问权限与一次性初始密码',
              'Create a local user account with system role, project permissions, and one-time initial password',
            )
          "
          placement="bottom"
        >
          <button class="btn primary" @click="open('user')">
            <Icon name="UserPlus" :size="16" />{{ t("新建用户", "New User") }}
          </button>
        </el-tooltip>
      </template>
    </div>
  </div>
  <div v-if="error" class="notice danger" role="alert">
    {{ error }} <button class="text-button" @click="load()">{{ t("重试", "Retry") }}</button>
  </div>
  <div v-if="loading" class="loading-line">{{ t("正在读取数据…", "Loading data…") }}</div>
  <template v-if="page === 'projects'"
    ><div v-if="visibleProjects.length" class="project-grid">
      <article
        v-for="p in visibleProjects"
        :key="p.id"
        class="panel project-card"
      >
        <div class="inline">
          <div class="project-symbol">{{ demoProjectText(p.name).slice(0, 1) }}</div>
          <div>
            <h2>{{ demoProjectText(p.name) }}</h2>
            <code class="muted">{{ p.slug }}</code>
          </div>
          <el-dropdown class="push-right" trigger="click"
            ><button class="icon-button" :aria-label="demoProjectText(p.name) + ' ' + t('操作', 'actions')">
              <Icon name="Ellipsis" /></button
            ><template #dropdown
              ><el-dropdown-menu
                ><el-dropdown-item @click="open('project', p)"
                  >{{ t("编辑项目", "Edit Project") }}</el-dropdown-item
                ><el-dropdown-item @click="showMembers(p)"
                  >{{ t("查看成员", "View Members") }}</el-dropdown-item
                ><el-dropdown-item divided @click="deleteProject(p)"
                  >{{ t("删除项目", "Delete Project") }}</el-dropdown-item
                ></el-dropdown-menu
              ></template
            ></el-dropdown
          >
        </div>
        <p>{{ demoProjectText(p.description) || t("暂无项目描述", "No project description") }}</p>
        <div class="project-tags">
          <Badge :text="t('项目空间', 'Project Space')" tone="primary" /><Badge :text="t('默认团队', 'Default Team')" />
        </div>
        <div class="project-bottom">
          <span class="muted">{{ t("修订版本", "Revision") }} v{{ p.revision }}</span
          ><el-tooltip
            :content="t('查看当前项目成员并分配项目角色权限', 'View project members and assign project role permissions')"
            placement="top"
          >
            <button class="link" @click="showMembers(p)">
              <Icon name="Users" :size="15" />{{ t("项目成员", "Members") }}
            </button>
          </el-tooltip>
        </div>
      </article>
    </div>
    <section v-else class="panel">
      <Empty
        :title="search ? t('未找到匹配的项目', 'No Matching Projects') : t('创建你的第一个项目', 'Create Your First Project')"
        :description="
          t(
            '项目是代码、成员、应用和运行环境的共同归属。每个项目自动创建默认团队。',
            'Projects scope code, members, apps, and runtime environments. Each project gets a default team automatically.',
          )
        "
        icon="FolderPlus"
        ><button
          v-if="!search"
          class="btn primary"
          @click="open('project')"
        >
          {{ t("新建项目", "New Project") }}
        </button></Empty
      >
    </section>
    <button v-if="nextCursor" class="btn mt" @click="load(nextCursor)">
      {{ t("加载更多项目", "Load More Projects") }}
    </button></template
  >
  <template v-else-if="page === 'permissions'">
    <div class="tabs standalone perm-tabs">
      <button
        :class="{ active: permTab === 'users' }"
        @click="permTab = 'users'"
      >
        {{ t("用户与权限分配", "Users & Permissions") }}
        <span v-if="admin && users.length" class="perm-tab-count">{{
          users.length
        }}</span>
      </button>
      <button
        :class="{ active: permTab === 'policies' }"
        @click="permTab = 'policies'"
      >
        {{ t("细粒度资源策略 (5 维)", "5D Resource Policies") }}
      </button>
      <button
        :class="{ active: permTab === 'roles' }"
        @click="permTab = 'roles'"
      >
        {{ t("内置角色能力参考", "Role Capability Matrix") }}
      </button>
    </div>

    <template v-if="permTab === 'users'">
      <template v-if="admin">
        <div class="notice info mb">
          <Icon name="Info" :size="15" />
          <span>{{
            t(
              "创建或编辑用户时可直接设置其系统角色与各项目的访问角色；下方同步支持细粒度 5 维资源策略控制。",
              "Set a user's system role and per-project access roles directly when creating or editing; fine-grained 5D resource policies are available in the adjacent tab.",
            )
          }}</span>
          <button
            type="button"
            class="text-button push-right nowrap"
            @click="permTab = 'policies'"
          >
            {{ t("前往 5 维策略 →", "5D Policies →") }}
          </button>
        </div>

        <section class="panel">
          <div class="panel-title">
            <h2>
              {{ t("平台用户与项目权限", "Platform Users & Permissions") }}
              <Badge
                :text="
                  t(
                    `${visibleUsers.length} 位用户`,
                    `${visibleUsers.length} user(s)`,
                  )
                "
                tone="muted"
              />
            </h2>
            <small>{{
              t(
                "停用账号将立即撤销该用户所有刷新与访问会话",
                "Disabling an account immediately revokes all refresh and access sessions",
              )
            }}</small>
          </div>

          <div v-if="visibleUsers.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t("用户", "User") }}</th>
                  <th>{{ t("系统角色", "System Role") }}</th>
                  <th>{{ t("已分配项目权限", "Assigned Project Permissions") }}</th>
                  <th>{{ t("状态", "Status") }}</th>
                  <th>{{ t("操作", "Actions") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="u in visibleUsers" :key="u.id">
                  <td>
                    <div class="inline">
                      <b>{{ u.display_name || u.username }}</b>
                      <Badge
                        v-if="u.id === s.user?.id"
                        :text="t('当前账号', 'You')"
                        tone="primary"
                      />
                      <Badge
                        v-if="u.must_change_password"
                        :text="t('待改密', 'Must Reset Pwd')"
                        tone="warning"
                      />
                    </div>
                    <small class="block muted">@{{ u.username }}</small>
                  </td>
                  <td>
                    <el-tooltip
                      :content="t('系统角色码: ', 'System role code: ') + u.role"
                      placement="top"
                    >
                      <Badge
                        :text="displayRole(u.role)"
                        :tone="u.role === 'system_admin' ? 'primary' : 'muted'"
                      />
                    </el-tooltip>
                  </td>
                  <td>
                    <div class="perm-tags">
                      <template v-if="(userMemberships[u.id] || []).length">
                        <Badge
                          v-for="m in userMemberships[u.id]"
                          :key="m.project_id"
                          :text="`${projectLabelById(m.project_id, m)} · ${displayRole(m.role)}`"
                          :tone="membershipTone(m.role)"
                        />
                      </template>
                      <Badge
                        v-else-if="u.role === 'system_admin'"
                        :text="
                          t(
                            '全局所有项目（系统管理员）',
                            'All Projects (System Admin)',
                          )
                        "
                        tone="primary"
                      />
                      <span v-else class="muted">{{
                        t("暂无项目权限", "No project access")
                      }}</span>
                    </div>
                  </td>
                  <td>
                    <Badge
                      :text="
                        u.status === 'active'
                          ? t('正常', 'Active')
                          : tStatus(u.status)
                      "
                      :tone="u.status === 'active' ? 'success' : 'danger'"
                    />
                  </td>
                  <td class="nowrap">
                    <div class="actions">
                      <el-tooltip
                        :content="
                          t(
                            '修改显示名称、系统角色、重置密码及直接分配/调整各项目访问角色',
                            'Edit display name, system role, reset password, and assign project roles',
                          )
                        "
                        placement="top"
                      >
                        <button
                          type="button"
                          class="link"
                          @click="openEditUser(u)"
                        >
                          <Icon name="Pencil" :size="13" />{{
                            t("编辑 / 分配权限", "Edit / Permissions")
                          }}
                        </button>
                      </el-tooltip>
                      <el-tooltip
                        :content="
                          u.id === s.user?.id
                            ? t(
                                '无法停用当前登录账号',
                                'Cannot disable the currently signed-in account',
                              )
                            : u.status === 'active'
                              ? t(
                                  '停用账号并立即吊销该用户所有登录会话与访问令牌',
                                  'Disable account and immediately revoke all active sessions and tokens',
                                )
                              : t(
                                  '重新启用该用户账号，恢复正常登录与资源访问',
                                  'Re-enable account to restore sign-in and resource access',
                                )
                        "
                        placement="top"
                      >
                        <button
                          type="button"
                          :class="[
                            'link',
                            {
                              danger:
                                u.status === 'active' && u.id !== s.user?.id,
                            },
                          ]"
                          :disabled="u.id === s.user?.id || loading"
                          @click="disableUser(u)"
                        >
                          {{
                            u.status === "active"
                              ? t("停用", "Disable")
                              : t("启用", "Enable")
                          }}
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
            :title="
              search
                ? t('未找到匹配的用户', 'No Matching Users')
                : t('暂无平台用户', 'No Platform Users')
            "
            :description="
              t(
                '点击右上角“新建用户”创建平台账号并直接分配项目角色权限。',
                'Click “New User” to create a user account and assign project roles.',
              )
            "
            icon="Users"
          >
            <button
              v-if="!search"
              type="button"
              class="btn primary"
              @click="open('user')"
            >
              {{ t("新建用户", "New User") }}
            </button>
          </Empty>
        </section>
      </template>
      <section v-else class="panel detail-body">
        <Empty
          :title="t('需要系统管理员权限', 'System Admin Required')"
          :description="
            t(
              '只有系统管理员可创建全平台账号；普通用户可直接在“项目管理”中自建项目并管理该项目的成员与全部资源。',
              'Only System Admins create platform accounts; standard users can create projects in Projects and manage all project members & resources.',
            )
          "
          icon="ShieldCheck"
        >
          <button
            type="button"
            class="btn primary"
            @click="permTab = 'policies'"
          >
            {{ t("前往 5 维资源策略", "Go to 5D Policies") }}
          </button>
        </Empty>
      </section>
    </template>

    <section v-else-if="permTab === 'policies'" class="panel detail-body">
      <div class="notice info mb">
        <Icon name="ShieldCheck" :size="15" />
        <span>{{
          t(
            "5 维资源策略用于在项目基础角色之上，按「主体 + 动作 + 资源类型 + 集群 + Namespace/标签」精细限制集群、Namespace、Git 仓库与 OCI 镜像操作；显式拒绝始终优先于允许。",
            "5D resource policies restrict cluster, namespace, Git, and OCI actions beyond base project roles by Subject + Action + Resource + Cluster + Namespace/Labels. Explicit Deny always overrides Allow.",
          )
        }}</span>
      </div>

      <PolicyManager v-if="!demo" />

      <template v-else>
        <div class="tabs" style="padding: 0; margin-bottom: 16px">
          <button
            v-for="tabItem in permissionTabs"
            :key="tabItem[0]"
            :class="{ active: tab === tabItem[0] }"
            @click="tab = tabItem[0]"
          >
            {{ tabItem[1] }}
          </button>
        </div>
        <h3>
          {{
            tab === "git"
              ? t("Git 仓库授权", "Git Repository Authorization")
              : tab === "image"
                ? t("镜像资源授权", "Image Registry Authorization")
                : tab === "kubernetes"
                  ? t(
                      "集群 / Namespace / Label 范围",
                      "Cluster / Namespace / Label Scope",
                    )
                  : t("Docker 主机与资源范围", "Docker Host & Resource Scope")
          }}
        </h3>
        <dl>
          <dt>{{ t("项目", "Project") }}</dt>
          <dd>{{ t("订单中心", "Order Center") }}</dd>
          <dt>{{ t("授权方式", "Authorization") }}</dt>
          <dd>
            {{ t("主体 + 动作 + 资源范围", "Subject + Action + Resource Scope") }}
          </dd>
          <dt>{{ t("显式拒绝", "Explicit Deny") }}</dt>
          <dd>{{ t("优先于允许", "Takes precedence over Allow") }}</dd>
        </dl>
        <div class="permission-grid">
          <label v-for="v in demoPermChecklists[tab] || []" :key="v">
            <input type="checkbox" checked />{{ v }}
          </label>
        </div>
        <button class="btn primary" @click="savePreview">
          {{ t("保存示例策略", "Save Sample Policies") }}
        </button>
      </template>
    </section>

    <section v-else class="panel detail-body">
      <div class="ui-toolbar">
        <div>
          <h2>{{ t("权限模型与角色能力矩阵", "Permission Model & Role Capability Matrix") }}</h2>
          <p class="form-hint" style="margin: 4px 0 0">
            {{
              t(
                "系统管理员可查看与操作全平台所有项目及用户；普通用户可自建项目或由项目成员邀请加入，加入项目后即拥有该项目的全部操作与成员分配权，未加入的项目默认严格隔离。",
                "System Admins access all projects & user management. Project creators and joined members hold full permissions within their project while non-members remain strictly isolated.",
              )
            }}
          </p>
        </div>
        <Badge :text="t('简洁全权模型', 'Simplified Model')" tone="primary" />
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t("能力与资源域", "Capability & Resource") }}</th>
              <th>{{ t("系统管理员 (system_admin)", "System Admin") }}</th>
              <th>{{ t("项目创建者与成员", "Project Creator & Members") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in roleCapabilityMatrix" :key="row.code">
              <td>
                <b>{{ row.capability }}</b>
                <small class="block muted"
                  ><code>{{ row.code }}</code></small
                >
              </td>
              <td>
                <Badge
                  :text="roleCapBadgeText(row.system_admin)"
                  :tone="roleCapBadgeTone(row.system_admin)"
                />
              </td>
              <td>
                <Badge
                  :text="roleCapBadgeText(row.project_member)"
                  :tone="roleCapBadgeTone(row.project_member)"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="demo" class="ui-subcard mt">
        <div class="ui-toolbar">
          <div>
            <h3>
              {{
                t(
                  "设计预览 · 角色界面菜单可见性参考",
                  "Design Preview · Role Menu Visibility Reference",
                )
              }}
              <Badge :text="roleName" tone="primary" />
            </h3>
            <p class="form-hint" style="margin: 4px 0 0">
              {{
                t(
                  "仅用于交互演示；真实环境后端依据主体、项目、动作独立鉴权，默认拒绝。",
                  "For design preview only; live backend enforces default-deny per subject, project, and action.",
                )
              }}
            </p>
          </div>
          <div class="actions">
            <el-select v-model="role" style="width: 180px">
              <el-option
                v-for="r in roleOptions"
                :key="r[0]"
                :label="r[1]"
                :value="r[0]"
              />
            </el-select>
            <button class="btn primary small" @click="savePreview">
              {{ t("保存示例预览", "Save Preview") }}
            </button>
          </div>
        </div>
        <div class="permission-grid">
          <label v-for="opt in permissionMenuOptions" :key="opt.key">
            <input v-model="permissions[opt.key]" type="checkbox" />
            {{ opt.label }}
          </label>
        </div>
      </div>
    </section>
  </template>
  <template v-else-if="page === 'audits'"
    ><section class="panel">
      <div class="panel-title">
        <h2>{{ t("操作记录", "Audit Trail") }}</h2>
        <small>{{ t("时间：Asia/Shanghai · 仅包含当前授权范围", "Timezone: Asia/Shanghai · Authorized scope only") }}</small>
      </div>
      <div class="table-wrap">
        <table v-if="visibleAudits.length">
          <thead>
            <tr>
              <th>{{ t("时间", "Time") }}</th>
              <th>{{ t("操作者", "Actor") }}</th>
              <th>{{ t("动作", "Action") }}</th>
              <th>{{ t("目标", "Target") }}</th>
              <th>{{ t("结果", "Result") }}</th>
              <th>{{ t("关联 ID", "Request ID") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in visibleAudits" :key="a.id">
              <td class="nowrap">{{ time(a.created_at) }}</td>
              <td>
                <el-tooltip
                  :content="
                    a.actor_id
                      ? t('操作主体标识: ', 'Actor ID: ') + a.actor_id
                      : t('系统内部任务或未认证请求', 'Internal system task or unauthenticated request')
                  "
                  placement="top"
                >
                  <span>{{ displayAuditActor(a.actor_id) }}</span>
                </el-tooltip>
              </td>
              <td>
                <el-tooltip :content="t('原始事件码: ', 'Action code: ') + a.action" placement="top">
                  <span>{{ displayAuditAction(a.action) }}</span>
                </el-tooltip>
              </td>
              <td>
                <el-tooltip
                  v-if="a.target_id"
                  :content="a.target_id"
                  placement="top"
                >
                  <code>{{
                    demoProjectText(a.target_id).length > 22
                      ? demoProjectText(a.target_id).slice(0, 22) + "…"
                      : demoProjectText(a.target_id)
                  }}</code>
                </el-tooltip>
                <span v-else class="muted">—</span>
              </td>
              <td>
                <Badge
                  :text="displayAuditResult(a.result)"
                  :tone="auditResultTone(a.result)"
                />
              </td>
              <td>
                <el-tooltip
                  :content="
                    a.request_id
                      ? t('请求关联 ID: ', 'Request ID: ') + a.request_id + t('（点击查看完整详情）', ' (click for full details)')
                      : t('无关联请求 ID（点击查看完整事件详情）', 'No request ID (click for full event details)')
                  "
                  placement="top"
                >
                  <button class="link" @click="open('audit', a)">
                    {{
                      a.request_id
                        ? a.request_id.length > 14
                          ? a.request_id.slice(0, 14) + "…"
                          : a.request_id
                        : "—"
                    }}
                  </button>
                </el-tooltip>
              </td>
            </tr>
          </tbody>
        </table>
        <Empty
          v-else
          :title="search ? t('未找到匹配的审计事件', 'No Matching Audit Events') : t('暂无操作记录', 'No Audit Records Yet')"
          :description="
            t(
              '登录、成员与资源变更会记录操作者、动作、结果及关联 ID。',
              'Logins, membership updates, and resource changes record actor, action, result, and request ID.',
            )
          "
          icon="ScrollText"
        />
      </div>
      <div class="table-footer">
        <span>{{ t(`${visibleAudits.length} 条可见记录`, `${visibleAudits.length} visible records`) }}</span
        ><button v-if="nextCursor" class="link" @click="load(nextCursor)">
          {{ t("加载更多", "Load More") }}
        </button>
      </div>
    </section></template
  >
  <template v-else
    ><div class="tabs standalone">
      <button
        v-for="tabItem in settingsTabs"
        :key="tabItem[0]"
        :class="{ active: settingsTab === tabItem[0] }"
        @click="settingsTab = tabItem[0]"
      >
        {{ tabItem[1] }}
      </button>
    </div>
    <section
      class="panel detail-body settings-panel"
      v-if="settingsTab === 'general'"
    >
      <h2>{{ t("平台信息", "Platform Information") }}</h2>
      <dl>
        <dt>{{ t("平台名称", "Platform Name") }}</dt>
        <dd>Saillet · {{ t("轻帆", "Light Sail") }}</dd>
        <dt>{{ t("品牌读法", "Pronunciation") }}</dt>
        <dd>Sail-let{{ t("（赛利特）", "") }}</dd>
        <dt>{{ t("品牌副标题", "Tagline") }}</dt>
        <dd>{{ t("让交付更轻松。 / A lighter way to ship.", "A lighter way to ship.") }}</dd>
        <dt>{{ t("产品说明", "Description") }}</dt>
        <dd>
          Build, deploy, and manage your apps.<br />{{ t("构建、部署与管理应用，一处完成。", "Build, deploy, and manage your apps in one place.") }}
        </dd>
        <dt>{{ t("开发版本", "Version") }}</dt>
        <dd><code>0.1.0-foundation</code></dd>
        <dt>{{ t("数据库", "Database") }}</dt>
        <dd>{{ t("PostgreSQL / SQLite（单实例）", "PostgreSQL / SQLite (Single Instance)") }}</dd>
        <dt>{{ t("主控模式", "Architecture") }}</dt>
        <dd>{{ t("模块化单体 · 单实例", "Modular Monolith · Single Instance") }}</dd>
        <dt>{{ t("前端技术", "Frontend") }}</dt>
        <dd>Vue 3 · TypeScript · Element Plus</dd>
        <dt>{{ t("后端技术", "Backend") }}</dt>
        <dd>Go · Gin · GORM · Casbin</dd>
        <dt>{{ t("时间展示", "Timezone") }}</dt>
        <dd>{{ t("Asia/Shanghai（存储为 UTC）", "Asia/Shanghai (stored as UTC)") }}</dd>
      </dl>
      <div class="notice info">
        {{ t("运行配置通过环境变量和受限文件提供。秘密不在控制台普通接口中返回。", "Runtime config is provided via environment variables and restricted files. Secrets are never returned by regular console APIs.") }}
      </div>
    </section>
    <section
      v-else-if="settingsTab === 'integrations'"
      class="panel detail-body"
    >
      <h2 v-if="demo">{{ t("外部代码源凭证", "External Source Credentials") }}</h2>
      <template v-if="demo"
        ><div class="detail-line">
          <b>{{ t("云效研发团队", "Codeup R&D Team") }}</b
          ><Badge :text="t('已配置', 'Configured')" tone="success" /><span
            >Codeup · token_••••••••</span
          >
        </div>
        <div class="detail-line">
          <b>{{ t("绑定项目", "Bound Project") }}</b
          ><span>{{ t("订单中心", "Order Center") }}</span
          ><span>{{ t("作用域：仓库读取 / Webhook", "Scope: Repo Read / Webhook") }}</span>
        </div>
        <div class="notice success">{{ t("连接测试通过（示例）", "Connection test passed (demo)") }}</div>
        <p class="muted">
          {{ t("只展示凭证状态与用途，原值仅在创建时按用途展示。", "Only credential status and purpose are shown; raw values are never displayed after creation.") }}
        </p></template
      ><ExternalIntegrations v-else />
    </section>
    <section
      v-else-if="settingsTab === 'webhooks' && !demo"
      class="panel detail-body"
    >
      <h2>{{ t("Webhook 接收器与事件收件箱", "Webhook Receivers & Event Inbox") }}</h2>
      <WebhookManager />
    </section>
    <section
      v-else-if="settingsTab === 'runners' && !demo && admin"
      class="panel detail-body"
    >
      <RunnerManagement />
    </section>
    <section
      v-else-if="settingsTab === 'delivery_mgmt' && !demo && admin"
      class="panel detail-body"
    >
      <BackupsOffline />
    </section>
    <section
      v-else-if="settingsTab === 'compatibility'"
      class="panel detail-body"
    >
      <div class="ui-toolbar">
        <div>
          <h2>{{ t("开发与验收基线", "Development & Acceptance Baseline") }}</h2>
          <p class="form-hint" v-if="compatibility?.runtime">
            {{ t("当前运行时：", "Current Runtime: ") }}{{ compatibility.runtime.os }} /
            {{ compatibility.runtime.arch }} ·
            {{ compatibility.runtime.go_version }}
          </p>
        </div>
        <Badge
          :text="tStatus(compatibility?.release_status || 'development_only')"
          :tone="
            compatibility?.release_status === 'ready' ? 'success' : 'warning'
          "
        />
      </div>
      <div class="table-wrap">
        <table v-if="!demo && compatibility?.entries?.length">
          <thead>
            <tr>
              <th>{{ t("组件", "Component") }}</th>
              <th>{{ t("分类", "Category") }}</th>
              <th>{{ t("版本 / 基线", "Version / Baseline") }}</th>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("说明", "Notes") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in compatibility.entries" :key="e.component">
              <td>
                <b>{{ e.component }}</b>
              </td>
              <td>{{ tCategory(e.category) }}</td>
              <td>
                <code>{{
                  e.version ||
                  e.target_major ||
                  e.initial_baseline ||
                  (e.digest ? e.digest.slice(0, 12) : "—")
                }}</code>
              </td>
              <td>
                <Badge
                  :text="tStatus(e.status)"
                  :tone="e.verified ? 'success' : 'warning'"
                />
              </td>
              <td>{{ e.notes }}</td>
            </tr>
          </tbody>
        </table>
        <table v-else>
          <thead>
            <tr>
              <th>{{ t("组件", "Component") }}</th>
              <th>{{ t("版本来源", "Version Source") }}</th>
              <th>{{ t("状态", "Status") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>{{ t("Go / 前端依赖", "Go / Frontend Deps") }}</td>
              <td>go.mod / package-lock.json</td>
              <td><Badge :text="t('精确版本锁定', 'Exact Lock')" tone="success" /></td>
            </tr>
            <tr>
              <td>SQLite</td>
              <td>go-sqlite3 / WAL</td>
              <td><Badge :text="t('本机验证', 'Local Verified')" tone="primary" /></td>
            </tr>
            <tr>
              <td>PostgreSQL 16</td>
              <td>{{ t("版本化 SQL 迁移", "Versioned SQL Migrations") }}</td>
              <td><Badge :text="t('待真实实例验收', 'Pending Live Instance')" tone="warning" /></td>
            </tr>
            <tr>
              <td>K3s / Kubernetes / Zot / BuildKit</td>
              <td>deploy/versions.lock.yaml</td>
              <td><Badge :text="t('待集成与锁定', 'Pending Integration & Lock')" tone="warning" /></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="notice warning mt">
        {{ t("开发依赖锁定不等于生产兼容性认证。未执行的外部环境验收不会显示为已通过。", "Dev dependency locks are not production compatibility certification. Unverified external acceptance tests are never marked as passed.") }}
      </div>
    </section>
    <section v-else class="panel detail-body">
      <div class="ui-toolbar">
        <div>
          <h2>{{ t("交付状态", "Delivery Status") }}</h2>
          <p class="form-hint">
            {{ t("以下里程碑状态依据实时", "Milestone statuses are computed live from") }}
            <code>/api/v1/system/capabilities</code> {{ t("与", "and") }}
            <code>deploy/release-status.json</code>{{ t(" 计算展示。", ".") }}
          </p>
        </div>
        <button v-if="!demo" class="btn small" @click="load()">
          <Icon name="RefreshCw" :size="14" />{{ t("刷新状态", "Refresh Status") }}
        </button>
      </div>
      <div class="milestones">
        <div v-for="m in deliveryMilestones" :key="m.code">
          <span>{{ m.code }}</span>
          <div style="flex: 1">
            <div class="milestone-row">
              <b>{{ m.title }}</b>
              <Badge :text="m.status" :tone="m.tone" />
            </div>
            <p>{{ m.detail }}</p>
          </div>
        </div>
      </div>
    </section></template
  >
  <el-dialog
    v-model="dialogOpen"
    :title="
      (
        {
          project: selected.id ? t('编辑项目', 'Edit Project') : t('新建项目', 'New Project'),
          members: t('项目成员', 'Project Members'),
          user: t('新建用户并分配权限', 'New User & Permissions'),
          editUser: t('编辑用户与分配权限', 'Edit User & Permissions'),
          audit: t('审计事件详情', 'Audit Event Details'),
        } as Record<string, string>
      )[modal]
    "
    :width="
      ['user', 'editUser', 'members'].includes(modal)
        ? 'min(680px, 94vw)'
        : 'min(610px, 94vw)'
    "
    destroy-on-close
    ><form v-if="modal === 'project'" @submit.prevent="saveProject">
      <label class="form-label"
        >{{ t("项目名称", "Project Name") }}<input
          v-model="name"
          required
          maxlength="100"
          :placeholder="t('例如 订单中心', 'e.g. Order Center')" /></label
      ><label class="form-label"
        >{{ t("项目标识", "Project Slug") }}<input
          v-model="slug"
          :disabled="!!selected.id"
          required
          maxlength="48"
          :placeholder="t('例如 order-center', 'e.g. order-center')" /></label
      ><label class="form-label"
        >{{ t("项目描述", "Description") }}<textarea
          v-model="description"
          rows="3"
          maxlength="1000"
          :placeholder="t('描述项目的职责与资源范围', 'Describe the project scope and responsibilities')"
        />
      </label>
      <div class="notice info">
        {{ t("自动创建稳定 ID 的默认团队。项目资源不会跟随显示名称更改归属。", "A default team with a stable ID is created automatically. Resources stay bound by ID, not display name.") }}
      </div>
      <div v-if="formError" class="notice danger">{{ formError }}</div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="modal = ''">{{ t("取消", "Cancel") }}</button
        ><button class="btn primary" :disabled="loading">
          {{ loading ? t("保存中…", "Saving…") : t("保存项目", "Save Project") }}
        </button>
      </div>
    </form>
    <template v-else-if="modal === 'members'">
      <h3 class="mb">{{ demoProjectText(selected.name) }}</h3>
      <div class="table-wrap" style="padding: 0">
        <table>
          <thead>
            <tr>
              <th>{{ t("用户", "User") }}</th>
              <th>{{ t("项目角色", "Project Role") }}</th>
              <th v-if="canManageProjectMembers">{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in members" :key="m.user_id">
              <td>
                {{ displayMemberName(m) }}
              </td>
              <td>
                <Badge
                  :text="t('项目全部权限', 'Full Project Access')"
                  tone="primary"
                />
              </td>
              <td v-if="canManageProjectMembers" class="nowrap">
                <el-tooltip
                  :content="
                    t(
                      '将该成员从当前项目中移除（撤销其该项目访问权限）',
                      'Remove this member from the project and revoke project access',
                    )
                  "
                  placement="top"
                >
                  <button
                    type="button"
                    class="link danger"
                    :disabled="memberBusyId === m.user_id"
                    @click="removeMember(m)"
                  >
                    {{ t("移除", "Remove") }}
                  </button>
                </el-tooltip>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <form v-if="canManageProjectMembers" @submit.prevent="addMember" class="mt form-grid">
        <label class="form-field span-2"
          ><span>{{ t("添加用户到当前项目（加入后即拥有本项目全部权限）", "Add User to Project (Full Project Access)") }}</span>
          <el-select v-model="memberUser" filterable :placeholder="t('选择平台已有用户', 'Select platform user')">
            <el-option v-if="demo" :label="t('王小东（示例）', 'Wang Xiaodong (Demo)')" value="王小东" />
            <el-option
              v-for="u in users.filter(
                (u) =>
                  u.status === 'active' &&
                  !members.some((m) => m.user_id === u.id),
              )"
              :key="u.id"
              :label="u.display_name ? `${u.display_name} (@${u.username})` : u.username"
              :value="u.id"
            />
          </el-select>
        </label>
        <div class="span-2">
          <el-tooltip
            :content="t('将所选用户加入当前项目，加入后即可管理与操作此项目全部功能', 'Add selected user to this project with full access to all project features')"
            placement="top"
          >
            <button class="btn primary" type="submit">{{ t("添加成员（授予项目全部权限）", "Add Member (Full Access)") }}</button>
          </el-tooltip>
        </div>
      </form>
      <div v-if="formError" class="notice danger mt">
        {{ formError }}
      </div>
    </template>
    <form v-else-if="modal === 'user'" @submit.prevent="createUser">
      <div class="form-grid">
        <label class="form-field">
          <span>{{ t("用户名", "Username") }}</span>
          <el-input
            v-model="username"
            maxlength="48"
            autocomplete="off"
            :placeholder="t('2–48 位小写字母、数字或连字符', '2–48 lowercase chars (a-z, 0-9, -)')"
          />
        </label>
        <label class="form-field">
          <span>{{ t("显示名称", "Display Name") }}</span>
          <el-input
            v-model="displayName"
            maxlength="100"
            :placeholder="t('例如 张三', 'e.g. Alice Wang')"
          />
        </label>
        <label class="form-field">
          <span>{{ t("初始密码", "Initial Password") }}</span>
          <el-input
            v-model="initialPassword"
            type="password"
            show-password
            maxlength="128"
            autocomplete="new-password"
            :placeholder="t('12–128 个字符', '12–128 characters')"
          />
        </label>
        <label class="form-field">
          <span>{{ t("系统角色", "System Role") }}</span>
          <el-select v-model="createUserRole">
            <el-option
              :label="t('普通用户 (user)', 'Standard User (user)')"
              value="user"
            />
            <el-option
              :label="t('系统管理员 (system_admin)', 'System Admin (system_admin)')"
              value="system_admin"
            />
          </el-select>
          <span class="form-hint">
            {{
              t(
                "系统管理员可管理全平台所有项目、用户与系统设置；普通用户仅访问已分配的项目。",
                "System Admins manage all projects, users & settings; standard users only access assigned projects.",
              )
            }}
          </span>
        </label>
      </div>

      <div class="perm-matrix-section">
        <div class="perm-matrix-header">
          <div>
            <strong>{{ t("直接分配项目权限", "Assign Project Permissions") }}</strong>
            <p class="form-hint">
              {{
                t(
                  "可选：创建用户时一步授予各项目的访问角色；选择“不加入”的项目将不会添加成员关系。",
                  "Optional: grant project roles immediately upon creation; projects left as “None” are omitted.",
                )
              }}
            </p>
          </div>
          <Badge
            :text="
              t(
                `已选 ${Object.values(createProjectRoles).filter(Boolean).length} 个项目`,
                `${Object.values(createProjectRoles).filter(Boolean).length} assigned`,
              )
            "
            tone="primary"
          />
        </div>
        <div v-if="assignableProjects.length" class="perm-matrix-list">
          <div
            v-for="p in assignableProjects"
            :key="p.id"
            class="perm-matrix-row"
          >
            <div class="perm-matrix-project">
              <b>{{ demoProjectText(p.name) }}</b>
              <code class="code-chip">{{ p.slug }}</code>
            </div>
            <el-select
              v-model="createProjectRoles[p.id]"
              style="width: 210px"
            >
              <el-option
                :label="t('不加入（无权限）', 'None (Do not add)')"
                value=""
              />
              <el-option
                v-for="opt in projectRoleSelectOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </el-select>
          </div>
        </div>
        <div v-else class="perm-matrix-empty">
          {{
            t(
              "暂无项目。请先在“项目管理”中创建项目，或创建用户后再从列表中分配权限。",
              "No projects found yet. Create a project first or edit the user later to assign project roles.",
            )
          }}
        </div>
      </div>

      <div class="notice info mt">
        {{
          t(
            "首次登录时将要求用户修改一次性初始密码。",
            "The user will be required to change their initial password on first login.",
          )
        }}
      </div>
      <div v-if="formError" class="notice danger">{{ formError }}</div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="modal = ''">
          {{ t("取消", "Cancel") }}
        </button>
        <button class="btn primary" :disabled="loading">
          {{ loading ? t("创建中…", "Creating…") : t("创建用户", "Create User") }}
        </button>
      </div>
    </form>
    <form
      v-else-if="modal === 'editUser' && editingUser"
      @submit.prevent="saveUserAndPermissions"
    >
      <div class="perm-edit-header">
        <div>
          <strong>{{ editingUser.display_name || editingUser.username }}</strong>
          <code class="code-chip">@{{ editingUser.username }}</code>
        </div>
        <Badge
          :text="
            editingUser.status === 'active'
              ? t('正常', 'Active')
              : tStatus(editingUser.status)
          "
          :tone="editingUser.status === 'active' ? 'success' : 'danger'"
        />
      </div>

      <div class="form-grid">
        <label class="form-field">
          <span>{{ t("显示名称", "Display Name") }}</span>
          <el-input
            v-model="editDisplayName"
            maxlength="100"
            :placeholder="t('用户显示名称', 'User display name')"
          />
        </label>
        <label class="form-field">
          <span>{{ t("系统角色", "System Role") }}</span>
          <el-tooltip
            :disabled="editingUser.id !== s.user?.id"
            :content="
              t(
                '无法修改当前登录管理员账号自身的系统角色，防止管理权限锁定',
                'Cannot modify the system role of your own currently signed-in account',
              )
            "
            placement="top"
          >
            <el-select
              v-model="editUserRole"
              :disabled="editingUser.id === s.user?.id"
            >
              <el-option
                :label="t('普通用户 (user)', 'Standard User (user)')"
                value="user"
              />
              <el-option
                :label="t('系统管理员 (system_admin)', 'System Admin (system_admin)')"
                value="system_admin"
              />
            </el-select>
          </el-tooltip>
        </label>
        <label class="form-field span-2">
          <span>{{ t("重置密码（可选）", "Reset Password (Optional)") }}</span>
          <el-input
            v-model="editPassword"
            type="password"
            show-password
            maxlength="128"
            autocomplete="new-password"
            :placeholder="
              t(
                '留空则保持原密码不变（如设置需 12–128 个字符）',
                'Leave blank to keep current password (12–128 chars if set)',
              )
            "
          />
          <span class="form-hint">
            {{
              t(
                "留空则保持原密码不变；设置后该用户下次登录需修改密码",
                "Leave blank to keep existing password; if set, user must change password on next login",
              )
            }}
          </span>
        </label>
      </div>

      <div class="perm-matrix-section">
        <div class="perm-matrix-header">
          <div>
            <strong>{{ t("项目权限分配矩阵", "Project Permission Matrix") }}</strong>
            <p class="form-hint">
              {{
                editUserRole === "system_admin"
                  ? t(
                      "系统管理员已具备全部项目的全局管理权；下方可额外登记或调整显式项目成员角色。",
                      "System Admins already hold global access to all projects; explicit project memberships below are optional.",
                    )
                  : t(
                      "为该用户逐一设置各项目的访问角色；设为“无权限”将移除对应项目成员身份。",
                      "Set the user's role per project; selecting “None” removes membership from that project.",
                    )
              }}
            </p>
          </div>
          <Badge
            :text="
              t(
                `已授权 ${Object.values(editProjectRoles).filter(Boolean).length} 个项目`,
                `${Object.values(editProjectRoles).filter(Boolean).length} assigned`,
              )
            "
            tone="primary"
          />
        </div>
        <div v-if="editableProjects.length" class="perm-matrix-list">
          <div
            v-for="p in editableProjects"
            :key="p.id"
            class="perm-matrix-row"
          >
            <div class="perm-matrix-project">
              <b>{{ demoProjectText(p.name) }}</b>
              <code class="code-chip">{{ p.slug }}</code>
            </div>
            <el-select v-model="editProjectRoles[p.id]" style="width: 210px">
              <el-option
                :label="t('无权限（未加入）', 'None (No access)')"
                value=""
              />
              <el-option
                v-for="opt in projectRoleSelectOptions"
                :key="opt.value"
                :label="opt.label"
                :value="opt.value"
              />
            </el-select>
          </div>
        </div>
        <div v-else class="perm-matrix-empty">
          {{ t("暂无项目可分配权限。", "No projects available to assign.") }}
        </div>
      </div>

      <div v-if="formError" class="notice danger mt">{{ formError }}</div>
      <div class="dialog-actions">
        <button type="button" class="btn" @click="modal = ''">
          {{ t("取消", "Cancel") }}
        </button>
        <button class="btn primary" :disabled="savingUser">
          {{
            savingUser
              ? t("保存中…", "Saving…")
              : t("保存用户与权限", "Save User & Permissions")
          }}
        </button>
      </div>
    </form>
    <div v-else-if="modal === 'audit'">
      <dl class="mb">
        <dt>{{ t("操作时间", "Timestamp") }}</dt>
        <dd>{{ selected.created_at ? time(selected.created_at) : "—" }}</dd>
        <dt>{{ t("操作者", "Actor") }}</dt>
        <dd>
          {{ displayAuditActor(selected.actor_id) }}
          <code v-if="selected.actor_id" class="code-chip">{{
            selected.actor_id
          }}</code>
        </dd>
        <dt>{{ t("操作动作", "Action") }}</dt>
        <dd>
          {{ displayAuditAction(selected.action) }}
          <code v-if="selected.action" class="code-chip">{{
            selected.action
          }}</code>
        </dd>
        <dt>{{ t("目标资源", "Target") }}</dt>
        <dd>{{ selected.target_id || "—" }}</dd>
        <dt>{{ t("执行结果", "Result") }}</dt>
        <dd>
          <Badge
            :text="displayAuditResult(selected.result)"
            :tone="auditResultTone(selected.result)"
          />
        </dd>
        <dt>{{ t("关联请求 ID", "Request ID") }}</dt>
        <dd>{{ selected.request_id || "—" }}</dd>
      </dl>
      <pre class="json-output">{{ JSON.stringify(selected, null, 2) }}</pre>
    </div>
  </el-dialog>
</template>
<style scoped>
.perm-tabs {
  margin-bottom: 16px;
}
.perm-tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-left: 6px;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 10px;
  background: #edf0f7;
  color: #5c667d;
}
.tabs > button.active .perm-tab-count {
  background: #e6e8ff;
  color: var(--primary);
}
.perm-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.perm-edit-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  background: #f8faff;
  border: 1px solid #e6ebf5;
  border-radius: 8px;
  margin-bottom: 16px;
}
.perm-edit-header > div {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.perm-matrix-section {
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid #eef1f7;
}
.perm-matrix-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
}
.perm-matrix-header strong {
  display: block;
  font-size: 13px;
  color: #2c3549;
}
.perm-matrix-header .form-hint {
  margin: 3px 0 0;
}
.perm-matrix-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 230px;
  overflow-y: auto;
  scrollbar-width: thin;
  padding: 10px;
  border: 1px solid #e4e9f4;
  border-radius: 8px;
  background: #fafbfe;
}
.perm-matrix-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px;
  background: #fff;
  border: 1px solid #ebeff7;
  border-radius: 7px;
}
.perm-matrix-project {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex-wrap: wrap;
}
.perm-matrix-project b {
  font-size: 12.5px;
  color: #2f384b;
}
.perm-matrix-empty {
  padding: 14px;
  border: 1px dashed #dce2ee;
  border-radius: 8px;
  color: #8b94a6;
  font-size: 12px;
  text-align: center;
}
@media (max-width: 640px) {
  .perm-matrix-row {
    flex-direction: column;
    align-items: stretch;
  }
  .perm-matrix-row :deep(.el-select) {
    width: 100% !important;
  }
}
</style>
