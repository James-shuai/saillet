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
import {
  ChevronDown,
  Globe,
  KeyRound,
  LogOut,
  Moon,
  Sun,
} from "lucide-vue-next";
import { useSession } from "../stores/session";
import { request } from "../api/client";
import Icon from "../components/Icon.vue";
import BrandMark from "../components/BrandMark.vue";
import Badge from "../components/Badge.vue";
import { isZh, setLocale, t } from "../utils/i18n";
import { setTheme, theme } from "../utils/theme";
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
  page = computed(() => route.path.split("/")[1] || "dashboard"),
  query = ref(""),
  collapsed = ref(false),
  online = ref(navigator.onLine),
  error = ref(""),
  stats = ref<any>({}),
  busy = ref(false),
  personalTokensOpen = ref(false),
  userMenuOpen = ref(false),
  userMenuRef = ref<HTMLElement | null>(null),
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
  }),
  avatarInitial = computed(
    () =>
      s.user?.display_name?.slice(0, 1) ||
      s.user?.username?.slice(0, 1)?.toUpperCase() ||
      "A",
  );
function handleUserMenuOutside(event: MouseEvent) {
  if (
    userMenuOpen.value &&
    userMenuRef.value &&
    !userMenuRef.value.contains(event.target as Node)
  ) {
    userMenuOpen.value = false;
  }
}
function handleUserMenuEscape(event: KeyboardEvent) {
  if (event.key === "Escape" && userMenuOpen.value) {
    userMenuOpen.value = false;
  }
}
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
  userMenuOpen.value = false;
});
onMounted(() => {
  load();
  window.addEventListener("resize", resize);
  window.addEventListener("keydown", shortcut);
  window.addEventListener("saillet:unauthenticated", sessionExpired);
  window.addEventListener("online", network);
  window.addEventListener("offline", network);
  document.addEventListener("click", handleUserMenuOutside);
  document.addEventListener("keydown", handleUserMenuEscape);
});
onUnmounted(() => {
  window.removeEventListener("resize", resize);
  window.removeEventListener("keydown", shortcut);
  window.removeEventListener("saillet:unauthenticated", sessionExpired);
  window.removeEventListener("online", network);
  window.removeEventListener("offline", network);
  document.removeEventListener("click", handleUserMenuOutside);
  document.removeEventListener("keydown", handleUserMenuEscape);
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
      <div ref="userMenuRef" class="user-menu-wrap">
        <button
          type="button"
          class="avatar-pill"
          :class="{ open: userMenuOpen }"
          :aria-expanded="userMenuOpen"
          aria-haspopup="menu"
          :aria-label="t('用户菜单', 'User menu')"
          @click.stop="userMenuOpen = !userMenuOpen"
        >
          <span class="avatar-pill-circle">{{ avatarInitial }}</span>
          <span class="avatar-pill-name">{{
            s.user?.username || s.user?.display_name || "admin"
          }}</span>
          <ChevronDown
            :size="13"
            class="avatar-pill-chevron"
            aria-hidden="true"
          />
        </button>
        <div
          v-if="userMenuOpen"
          class="user-menu-panel"
          role="menu"
          @click.stop
        >
          <div class="user-menu-header">
            <div class="user-menu-identity">
              <strong>{{
                s.user?.display_name ||
                s.user?.username ||
                t("当前用户", "Current User")
              }}</strong>
              <span v-if="s.user?.username">{{ s.user.username }}</span>
            </div>
            <Badge
              :text="currentUserRoleLabel"
              :tone="s.user?.role === 'system_admin' ? 'primary' : 'muted'"
            />
          </div>
          <div class="user-menu-divider" />
          <div class="user-menu-row">
            <span class="user-menu-row-label">
              <Moon :size="13" aria-hidden="true" />
              <span>{{ t("主题", "Theme") }}</span>
            </span>
            <div class="user-menu-segmented" role="group" :aria-label="t('主题切换', 'Theme selector')">
              <button
                type="button"
                class="user-menu-seg-btn"
                :class="{ active: theme === 'light' }"
                @click="setTheme('light')"
              >
                <Sun :size="12" aria-hidden="true" />
                <span>{{ t("浅色", "Light") }}</span>
              </button>
              <button
                type="button"
                class="user-menu-seg-btn"
                :class="{ active: theme === 'dark' }"
                @click="setTheme('dark')"
              >
                <Moon :size="12" aria-hidden="true" />
                <span>{{ t("深色", "Dark") }}</span>
              </button>
            </div>
          </div>
          <div class="user-menu-row">
            <span class="user-menu-row-label">
              <Globe :size="13" aria-hidden="true" />
              <span>{{ t("语言", "Language") }}</span>
            </span>
            <div class="user-menu-segmented" role="group" :aria-label="t('语言切换', 'Language selector')">
              <button
                type="button"
                class="user-menu-seg-btn"
                :class="{ active: isZh }"
                @click="setLocale('zh-CN')"
              >
                中文
              </button>
              <button
                type="button"
                class="user-menu-seg-btn"
                :class="{ active: !isZh }"
                @click="setLocale('en-US')"
              >
                EN
              </button>
            </div>
          </div>
          <div class="user-menu-divider" />
          <button
            type="button"
            class="user-menu-item"
            role="menuitem"
            @click="
              userMenuOpen = false;
              personalTokensOpen = true;
            "
          >
            <KeyRound :size="14" aria-hidden="true" />
            <span>{{
              t("个人访问令牌与 SSH 公钥", "Access Tokens & SSH Keys")
            }}</span>
          </button>
          <a
            href="https://github.com/James-shuai/saillet"
            target="_blank"
            rel="noopener noreferrer"
            class="user-menu-item user-menu-ext"
            role="menuitem"
            @click="userMenuOpen = false"
          >
            <span class="user-menu-ext-left">
              <Icon name="Github" :size="14" />
              <span>{{ t("GitHub 仓库", "GitHub Repository") }}</span>
            </span>
            <Icon name="ArrowUpRight" :size="13" />
          </a>
          <div class="user-menu-divider" />
          <button
            type="button"
            class="user-menu-item danger"
            role="menuitem"
            @click="
              userMenuOpen = false;
              logout();
            "
          >
            <LogOut :size="14" aria-hidden="true" />
            <span>{{ t("退出登录", "Sign Out") }}</span>
          </button>
        </div>
      </div>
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
        }}<span class="version">v0.1.2</span>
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
      </div>
      <div v-if="error" class="notice danger" role="alert">
        {{ error }}
        <button class="text-button" @click="load">
          {{ t("重试", "Retry") }}
        </button>
      </div>
      <Dashboard
        v-if="page === 'dashboard'"
        :stats="stats"
        :search="query"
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
        @navigate="go"
        @tokens="personalTokensOpen = true"
      /><Infrastructure
        v-else-if="['docker', 'kubernetes', 'monitoring'].includes(page)"
        :key="page"
        :page="page"
        :search="query"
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
