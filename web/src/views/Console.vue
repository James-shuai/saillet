<script setup lang="ts">
import {
  ref,
  computed,
  watch,
  onMounted,
  onUnmounted,
  defineAsyncComponent,
} from "vue";
import { useRoute, useRouter } from "vue-router";
import { ElMessage } from "element-plus";
import { useSession } from "../stores/session";
import { request, post } from "../api/client";
import Icon from "../components/Icon.vue";
import BrandMark from "../components/BrandMark.vue";
import Badge from "../components/Badge.vue";
import { isZh, t, toggleLocale } from "../utils/i18n";
import { tRole } from "../utils/labels";
const PersonalTokens = defineAsyncComponent(
  () => import("../components/PersonalTokens.vue"),
);
const Dashboard = defineAsyncComponent(() => import("./Dashboard.vue")),
  Delivery = defineAsyncComponent(() => import("./Delivery.vue")),
  Infrastructure = defineAsyncComponent(() => import("./Infrastructure.vue")),
  Administration = defineAsyncComponent(() => import("./Administration.vue"));
const route = useRoute(),
  router = useRouter(),
  s = useSession(),
  demo = computed(() => route.path.startsWith("/demo")),
  page = computed(
    () => route.path.replace(/^\/demo/, "").split("/")[1] || "dashboard",
  ),
  query = ref(""),
  environment = ref("all"),
  resource = ref("all"),
  collapsed = ref(false),
  online = ref(navigator.onLine),
  error = ref(""),
  stats = ref<any>({}),
  busy = ref(false),
  projectName = ref("订单中心"),
  notifications = ref(false),
  personalTokensOpen = ref(false),
  globalSearch = ref<HTMLInputElement | null>(null),
  mobile = ref(window.innerWidth <= 760);
const groups = computed(() => [
  {
    name: t("工作空间", "Workspace"),
    items: [
      ["dashboard", t("工作台", "Dashboard"), "House"],
      ["projects", t("项目管理", "Projects"), "FolderClosed"],
    ],
  },
  {
    name: t("研发交付", "Delivery"),
    items: [
      ["repositories", t("代码仓库", "Repositories"), "CodeXml"],
      ["pipelines", t("流水线", "Pipelines"), "Workflow"],
      ["registry", t("镜像中心", "Registry"), "Layers"],
      ["applications", t("应用发布", "Releases"), "Rocket"],
    ],
  },
  {
    name: t("基础设施", "Infrastructure"),
    items: [
      ["docker", t("Docker 主机", "Docker Hosts"), "Server"],
      ["kubernetes", "Kubernetes", "Network"],
      ["monitoring", t("监控告警", "Monitoring"), "ChartNoAxesCombined"],
    ],
  },
  {
    name: t("平台管理", "Platform"),
    items: [
      ["permissions", t("权限管理", "Permissions"), "UserRoundCog"],
      ["audits", t("审计日志", "Audit Logs"), "ScrollText"],
      ["settings", t("系统设置", "Settings"), "Settings"],
    ],
  },
]);
const currentTitle = computed(
    () =>
      groups.value.flatMap((g) => g.items).find((i) => i[0] === page.value)?.[1] ||
      t("工作台", "Dashboard"),
  ),
  currentGroup = computed(
    () =>
      groups.value.find((g) => g.items.some((i) => i[0] === page.value))?.name ||
      t("工作空间", "Workspace"),
  ),
  currentUserRoleLabel = computed(() => {
    if (demo.value) return t("系统管理员", "System Admin");
    const r = s.user?.role;
    if (!r) return t("平台成员", "Member");
    return tRole(r);
  });
function go(target: string) {
  router.push(
    (demo.value ? "/demo" : "") + (target === "dashboard" ? "/" : "/" + target),
  );
}
async function load() {
  if (demo.value) return;
  busy.value = true;
  error.value = "";
  try {
    await s.loadProjects();
    await loadStats();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
async function loadStats() {
  if (demo.value) return;
  try {
    stats.value = await request(
      "/dashboard" + (s.projectId ? "?project_id=" + s.projectId : ""),
    );
  } catch (e) {
    error.value = (e as Error).message;
  }
}
async function logout() {
  try {
    await s.logout();
    await router.push("/login");
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}
function switchMode() {
  router.push(demo.value ? "/" : "/demo");
}
function sessionExpired() {
  s.user = null;
  router.push("/login");
}
function shortcut(event: KeyboardEvent) {
  if (
    event.key === "/" &&
    !["INPUT", "TEXTAREA", "SELECT"].includes(
      (event.target as HTMLElement)?.tagName,
    )
  ) {
    event.preventDefault();
    globalSearch.value?.focus();
  }
}
function resize() {
  mobile.value = window.innerWidth <= 760;
}
function network() {
  online.value = navigator.onLine;
}
watch(
  () => s.projectId,
  () => {
    query.value = "";
    environment.value = "all";
    resource.value = "all";
    loadStats();
  },
);
watch(page, () => {
  query.value = "";
  notifications.value = false;
  collapsed.value = false;
});
watch(demo, () => {
  personalTokensOpen.value = false;
  load();
});
onMounted(() => {
  load();
  window.addEventListener("resize", resize);
  window.addEventListener("keydown", shortcut);
  window.addEventListener("saillet:unauthenticated", sessionExpired);
  window.addEventListener("online", network);
  window.addEventListener("offline", network);
});
onUnmounted(() => {
  window.removeEventListener("resize", resize);
  window.removeEventListener("keydown", shortcut);
  window.removeEventListener("saillet:unauthenticated", sessionExpired);
  window.removeEventListener("online", network);
  window.removeEventListener("offline", network);
});
</script>
<template>
  <div :class="['console', { collapsed }]">
    <header class="topbar">
      <router-link class="brand" :to="demo ? '/demo' : '/'"
        ><span class="brand-mark"><BrandMark /></span
        ><span
          >Saillet<small>{{
            t("轻帆 · 应用交付平台", "App Delivery Platform")
          }}</small></span
        ></router-link
      ><button
        class="icon-button mobile-menu"
        :aria-label="t('展开导航', 'Toggle navigation')"
        @click="collapsed = !collapsed"
      >
        <Icon name="Menu" />
      </button>
      <div class="context-selects">
        <el-select
          v-if="demo"
          v-model="projectName"
          class="topbar-select"
          :aria-label="t('当前项目', 'Current Project')"
        >
          <el-option :label="t('订单中心', 'Order Center')" value="订单中心" />
        </el-select>
        <el-select
          v-else
          v-model="s.projectId"
          class="topbar-select"
          :placeholder="t('请选择项目', 'Select project')"
          :aria-label="t('当前项目', 'Current Project')"
        >
          <el-option
            v-for="p in s.projects"
            :key="p.id"
            :label="p.name"
            :value="p.id"
          />
        </el-select>
        <el-select
          v-model="environment"
          class="topbar-select"
          :aria-label="t('环境范围', 'Environment scope')"
        >
          <el-option :label="t('全部环境', 'All Environments')" value="all" />
          <el-option :label="t('测试环境', 'Testing')" value="test" />
          <el-option :label="t('生产环境', 'Production')" value="production" />
        </el-select>
        <el-select
          v-model="resource"
          class="topbar-select"
          :aria-label="t('资源范围', 'Resource scope')"
        >
          <el-option :label="t('全部资源', 'All Resources')" value="all" />
          <el-option
            :label="t('Docker 容器', 'Docker Containers')"
            value="docker"
          />
          <el-option
            :label="t('Kubernetes 集群', 'Kubernetes Clusters')"
            value="kubernetes"
          />
        </el-select>
      </div>
      <div class="global-search">
        <Icon name="Search" :size="16" /><input
          ref="globalSearch"
          v-model="query"
          :placeholder="t('搜索当前页面资源', 'Search current page')"
          :aria-label="t('搜索当前页面资源', 'Search current page')"
        /><kbd>/</kbd>
      </div>
      <el-tooltip
        :content="
          t(
            '前往应用发布查看应用部署与运行状态',
            'Go to Releases for deployments & app status',
          )
        "
        placement="bottom"
      >
        <button
          class="icon-button"
          :aria-label="t('应用发布', 'Releases')"
          @click="go('applications')"
        >
          <Icon name="ClipboardCheck" />
        </button>
      </el-tooltip>
      <el-tooltip
        :content="
          t(
            'Switch to English / 切换到英文',
            '切换到简体中文 / Switch to Chinese',
          )
        "
        placement="bottom"
      >
        <button
          type="button"
          class="icon-button"
          style="
            width: auto;
            min-width: 30px;
            padding: 0 8px;
            gap: 4px;
            font-size: 11px;
            font-weight: 600;
          "
          :aria-label="
            t(
              'Switch to English / 切换到英文',
              '切换到简体中文 / Switch to Chinese',
            )
          "
          @click="toggleLocale"
        >
          <Icon name="Globe" :size="14" />
          <span>{{ isZh ? "EN" : "中" }}</span>
        </button>
      </el-tooltip>
      <div class="notification-wrap">
        <el-tooltip
          :content="
            t(
              '查看平台通知与待处理提醒',
              'View notifications & pending alerts',
            )
          "
          placement="bottom"
        >
          <button
            class="icon-button"
            :aria-label="t('通知', 'Notifications')"
            @click="notifications = !notifications"
          >
            <Icon name="Bell" /><i v-if="demo" class="notification-dot" />
          </button>
        </el-tooltip>
        <div v-if="notifications" class="notification-panel panel">
          <h3>{{ t("通知中心", "Notifications") }}</h3>
          <p>{{ t("暂无新通知", "No notifications") }}</p>
          <button
            class="text-button"
            @click="go('audits')"
          >
            {{ t("查看操作记录", "View Audit Logs") }}
            →
          </button>
        </div>
      </div>
      <el-dropdown trigger="click">
        <el-tooltip
          :content="
            (demo
              ? t('示例管理员', 'Demo Admin')
              : s.user?.display_name ||
                s.user?.username ||
                t('当前用户', 'Current User')) +
            ' · ' +
            currentUserRoleLabel
          "
          placement="bottom"
        >
          <button class="avatar" :aria-label="t('用户菜单', 'User menu')">
            {{ demo ? "Y" : s.user?.display_name?.slice(0, 1) || "A" }}
          </button>
        </el-tooltip>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item disabled>
              <span class="inline" style="gap: 8px">
                <strong>{{
                  demo
                    ? t("示例管理员", "Demo Admin")
                    : s.user?.display_name ||
                      s.user?.username ||
                      t("当前用户", "Current User")
                }}</strong>
                <Badge
                  :text="currentUserRoleLabel"
                  :tone="
                    demo || s.user?.role === 'system_admin'
                      ? 'primary'
                      : 'muted'
                  "
                />
              </span>
            </el-dropdown-item>
            <el-dropdown-item divided @click="switchMode">{{
              demo
                ? t("进入实际控制台", "Enter Live Console")
                : t("浏览设计预览", "Explore Demo Preview")
            }}</el-dropdown-item>
            <el-dropdown-item v-if="!demo" @click="personalTokensOpen = true">{{
              t("个人访问令牌与 SSH 公钥", "Access Tokens & SSH Keys")
            }}</el-dropdown-item>
            <el-dropdown-item v-if="!demo" @click="logout">{{
              t("退出登录", "Sign Out")
            }}</el-dropdown-item>
            <el-dropdown-item v-else @click="router.push('/login')">{{
              t("返回登录", "Back to Sign In")
            }}</el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
    </header>
    <aside class="sidebar" :inert="mobile && !collapsed">
      <nav :aria-label="t('主导航', 'Primary navigation')">
        <div v-for="group in groups" :key="group.name" class="nav-group">
          <div class="nav-label">{{ group.name }}</div>
          <router-link
            v-for="item in group.items"
            :key="item[0]"
            :to="
              (demo ? '/demo' : '') +
              (item[0] === 'dashboard' ? '/' : '/' + item[0])
            "
            :class="['nav-item', { active: page === item[0] }]"
            ><Icon :name="item[2]" /><span>{{ item[1] }}</span
            ><i v-if="demo && item[0] === 'applications'" class="nav-count"
              >2</i
            ></router-link
          >
        </div>
      </nav>
      <div class="sidebar-footer">
        <span class="status-dot" :class="online ? 'green' : 'red'" />{{
          online
            ? t("平台工作空间", "Platform Online")
            : t("网络已断开", "Network Offline")
        }}<span class="version">v0.1</span>
      </div>
    </aside>
    <main class="main">
      <div v-if="!online" class="notice danger offline-banner">
        {{
          t(
            "网络已断开。后台操作不会因关闭或刷新页面而取消；恢复连接后请重新查询状态。",
            "Network disconnected. Background operations continue on the server; re-query status after reconnecting.",
          )
        }}
      </div>
      <div class="breadcrumb">
        <span>{{ currentGroup }}</span
        ><Icon name="ChevronRight" :size="12" /><span>{{ currentTitle }}</span
        ><el-tooltip
          :content="
            demo
              ? t(
                  '当前为设计预览（内置示例数据），点击进入实际控制台',
                  'Currently in Demo Preview (sample data). Click to switch to Live Console',
                )
              : t(
                  '当前为实际控制台，点击切换至设计预览模式（不影响真实数据）',
                  'Currently in Live Console. Click to switch to Demo Preview (does not affect real data)',
                )
          "
          placement="bottom"
        >
          <button :class="['mode-label', { preview: demo }]" @click="switchMode">
            <span class="status-dot" />{{
              demo
                ? t("设计预览 · 示例数据", "Demo Preview · Sample Data")
                : t("实际控制台", "Live Console")
            }}
          </button>
        </el-tooltip>
      </div>
      <div v-if="error" class="notice danger" role="alert">
        {{ error }}
        <button class="text-button" @click="load">
          {{ t("重试", "Retry") }}
        </button>
      </div>
      <div v-if="demo" class="preview-note">
        <Icon name="Info" :size="14" />{{
          t(
            "当前为设计交互预览，操作仅影响本次页面中的示例数据。",
            "Interactive design preview: actions only affect sample data in this session.",
          )
        }}<button @click="router.push('/')">
          {{ t("进入实际控制台", "Enter Live Console") }}
          <Icon name="ArrowUpRight" :size="12" />
        </button>
      </div>
      <div
        v-if="environment !== 'all' || resource !== 'all'"
        class="scope-note"
      >
        {{ t("当前范围：", "Scope: ")
        }}{{
          environment === "all"
            ? t("全部环境", "All Environments")
            : environment === "production"
              ? t("生产环境", "Production")
              : t("测试环境", "Testing")
        }}
        ·
        {{
          resource === "all"
            ? t("全部资源", "All Resources")
            : resource === "docker"
              ? t("Docker 容器", "Docker Containers")
              : t("Kubernetes 集群", "Kubernetes Clusters")
        }}<button
          class="text-button"
          @click="
            environment = 'all';
            resource = 'all';
          "
        >
          {{ t("重置", "Reset") }}
        </button>
      </div>
      <Dashboard
        v-if="page === 'dashboard'"
        :demo="demo"
        :stats="stats"
        :search="query"
        :environment="environment"
        :resource="resource"
        @navigate="go"
      /><Delivery
        v-else-if="
          ['repositories', 'pipelines', 'registry', 'applications'].includes(
            page,
          )
        "
        :key="page + (demo ? 'demo' : s.projectId)"
        :page="page"
        :demo="demo"
        :search="query"
        :environment="environment"
        @navigate="go"
        @tokens="personalTokensOpen = true"
      /><Infrastructure
        v-else-if="['docker', 'kubernetes', 'monitoring'].includes(page)"
        :key="page + demo"
        :page="page"
        :demo="demo"
        :search="query"
        :resource="resource"
        @navigate="go"
      /><Administration
        v-else
        :key="page + demo + s.projectId"
        :page="page"
        :demo="demo"
        :search="query"
        @updated="load"
      />
    </main>
    <el-drawer
      v-model="personalTokensOpen"
      :title="t('个人访问令牌', 'Personal Access Tokens')"
      size="min(640px, 100vw)"
      destroy-on-close
    >
      <PersonalTokens v-if="personalTokensOpen && !demo" />
    </el-drawer>
  </div>
</template>
