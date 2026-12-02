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
import { Sun, Moon } from "lucide-vue-next";
import { useSession } from "../stores/session";
import { request } from "../api/client";
import Icon from "../components/Icon.vue";
import BrandMark from "../components/BrandMark.vue";
import Badge from "../components/Badge.vue";
import { isZh, t, toggleLocale } from "../utils/i18n";
import { theme, toggleTheme } from "../utils/theme";
import { tRole } from "../utils/labels";

const ENV_STORAGE_KEY = "saillet_selected_env";
const RESOURCE_STORAGE_KEY = "saillet_selected_resource";
const VALID_ENVS = ["all", "test", "production"] as const;
const VALID_RESOURCES = ["all", "docker", "kubernetes"] as const;

type EnvFilter = (typeof VALID_ENVS)[number];
type ResourceFilter = (typeof VALID_RESOURCES)[number];

function readSavedFilter<T extends string>(
  key: string,
  allowed: readonly T[],
  fallback: T,
): T {
  if (typeof window === "undefined") return fallback;
  try {
    const saved = window.localStorage.getItem(key);
    if (saved && (allowed as readonly string[]).includes(saved)) {
      return saved as T;
    }
  } catch {
    // ignore storage errors
  }
  return fallback;
}

function writeSavedFilter(key: string, value: string) {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // ignore storage errors
  }
}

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
  page = computed(() => route.path.split("/")[1] || "dashboard"),
  query = ref(""),
  environment = ref<EnvFilter>(
    readSavedFilter(ENV_STORAGE_KEY, VALID_ENVS, "all"),
  ),
  resource = ref<ResourceFilter>(
    readSavedFilter(RESOURCE_STORAGE_KEY, VALID_RESOURCES, "all"),
  ),
  collapsed = ref(false),
  online = ref(navigator.onLine),
  error = ref(""),
  stats = ref<any>({}),
  busy = ref(false),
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
    const r = s.user?.role;
    if (!r) return t("平台成员", "Member");
    return tRole(r);
  });
function go(target: string) {
  router.push(target === "dashboard" ? "/" : "/" + target);
}
async function load() {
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
  environment,
  (val) => {
    writeSavedFilter(ENV_STORAGE_KEY, val);
  },
  { flush: "sync" },
);
watch(
  resource,
  (val) => {
    writeSavedFilter(RESOURCE_STORAGE_KEY, val);
  },
  { flush: "sync" },
);
watch(
  () => s.projectId,
  (next, prev) => {
    if (prev && next && prev !== next) {
      query.value = "";
    }
    loadStats();
  },
);
watch(page, () => {
  query.value = "";
  collapsed.value = false;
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
      <router-link class="brand" to="/"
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
            theme === 'dark' ? '切换至浅色模式' : '切换至深色模式',
            theme === 'dark'
              ? 'Switch to light theme'
              : 'Switch to dark theme',
          )
        "
        placement="bottom"
      >
        <button
          type="button"
          class="icon-button"
          :aria-label="
            t(
              theme === 'dark' ? '切换至浅色模式' : '切换至深色模式',
              theme === 'dark'
                ? 'Switch to light theme'
                : 'Switch to dark theme',
            )
          "
          @click="toggleTheme"
        >
          <Sun
            v-if="theme === 'dark'"
            :size="16"
            :stroke-width="1.65"
            aria-hidden="true"
          />
          <Moon v-else :size="16" :stroke-width="1.65" aria-hidden="true" />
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
      <el-dropdown trigger="click">
        <el-tooltip
          :content="
            (s.user?.display_name ||
              s.user?.username ||
              t('当前用户', 'Current User')) +
            ' · ' +
            currentUserRoleLabel
          "
          placement="bottom"
        >
          <button class="avatar" :aria-label="t('用户菜单', 'User menu')">
            {{
              s.user?.display_name?.slice(0, 1) ||
              s.user?.username?.slice(0, 1)?.toUpperCase() ||
              "A"
            }}
          </button>
        </el-tooltip>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item disabled>
              <span class="inline" style="gap: 8px">
                <strong>{{
                  s.user?.display_name ||
                  s.user?.username ||
                  t("当前用户", "Current User")
                }}</strong>
                <Badge
                  :text="currentUserRoleLabel"
                  :tone="s.user?.role === 'system_admin' ? 'primary' : 'muted'"
                />
              </span>
            </el-dropdown-item>
            <el-dropdown-item divided @click="personalTokensOpen = true">{{
              t("个人访问令牌与 SSH 公钥", "Access Tokens & SSH Keys")
            }}</el-dropdown-item>
            <el-dropdown-item>
              <a
                href="https://github.com/James-shuai/saillet"
                target="_blank"
                rel="noopener noreferrer"
                class="dropdown-ext-link"
              >
                <Icon name="Github" :size="14" />
                <span>{{ t("GitHub 仓库", "GitHub Repository") }}</span>
                <Icon name="ArrowUpRight" :size="13" />
              </a>
            </el-dropdown-item>
            <el-dropdown-item divided @click="logout">{{
              t("退出登录", "Sign Out")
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
            :to="item[0] === 'dashboard' ? '/' : '/' + item[0]"
            :class="['nav-item', { active: page === item[0] }]"
            ><Icon :name="item[2]" /><span>{{ item[1] }}</span></router-link
          >
        </div>
      </nav>
      <div class="sidebar-footer">
        <span class="status-dot" :class="online ? 'green' : 'red'" />{{
          online
            ? t("平台工作空间", "Platform Online")
            : t("网络已断开", "Network Offline")
        }}<span class="version">v0.1.1</span>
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
        ><Icon name="ChevronRight" :size="12" /><span>{{ currentTitle }}</span>
        <span class="mode-label">
          <span class="status-dot" />{{ t("实际控制台", "Live Console") }}
        </span>
      </div>
      <div v-if="error" class="notice danger" role="alert">
        {{ error }}
        <button class="text-button" @click="load">
          {{ t("重试", "Retry") }}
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
        :key="page + s.projectId"
        :page="page"
        :search="query"
        :environment="environment"
        @navigate="go"
        @tokens="personalTokensOpen = true"
      /><Infrastructure
        v-else-if="['docker', 'kubernetes', 'monitoring'].includes(page)"
        :key="page"
        :page="page"
        :search="query"
        :resource="resource"
        @navigate="go"
      /><Administration
        v-else
        :key="page + s.projectId"
        :page="page"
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
      <PersonalTokens v-if="personalTokensOpen" />
    </el-drawer>
  </div>
</template>
