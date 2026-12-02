<script setup lang="ts">
import { ref } from "vue";
import { useRouter } from "vue-router";
import { Sun, Moon } from "lucide-vue-next";
import { useSession } from "../stores/session";
import { post } from "../api/client";
import { isZh, t, toggleLocale } from "../utils/i18n";
import { theme, toggleTheme } from "../utils/theme";
import Icon from "../components/Icon.vue";
import BrandMark from "../components/BrandMark.vue";
const s = useSession(),
  router = useRouter(),
  username = ref(""),
  password = ref(""),
  next = ref(""),
  confirm = ref(""),
  busy = ref(false),
  error = ref(""),
  message = ref("");
async function submit() {
  error.value = "";
  busy.value = true;
  try {
    if (s.user?.must_change_password) {
      if (next.value !== confirm.value) {
        throw Error(
          t(
            "两次输入的新密码不一致",
            "The two new passwords do not match",
          ),
        );
      }
      await post("/auth/password", {
        current_password: password.value,
        new_password: next.value,
      });
      s.user = null;
      password.value = "";
      next.value = "";
      confirm.value = "";
      message.value = t(
        "密码已更新，请使用新密码登录。",
        "Password updated. Please sign in with your new password.",
      );
    } else {
      await s.login(username.value, password.value);
      if (!s.user?.must_change_password) await router.push("/");
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    busy.value = false;
  }
}
</script>
<template>
  <div class="login-page">
    <div class="login-story">
      <div class="brand">
        <span class="brand-mark"><BrandMark /></span>
        <span>Saillet<small v-if="isZh">轻帆</small></span>
      </div>
      <div class="story-content">
        <div class="eyebrow">A lighter way to ship.</div>
        <h1>
          <template v-if="isZh">让交付<br />更轻松。</template>
          <template v-else>Ship<br />lighter.</template>
        </h1>
        <p v-if="isZh">
          <span lang="en">Build, deploy, and manage your apps.</span><br />
          构建、部署与管理应用，一处完成。
        </p>
        <p v-else>Build, deploy, and manage your apps in one place.</p>
        <div class="story-flow">
          <span><Icon name="GitBranch" />{{ t("代码", "Code") }}</span><i>—</i
          ><span><Icon name="Workflow" />{{ t("构建", "Build") }}</span><i>—</i
          ><span><Icon name="Container" />{{ t("镜像", "Images") }}</span><i>—</i
          ><span><Icon name="Rocket" />{{ t("发布", "Release") }}</span>
        </div>
      </div>
      <small>{{
        t(
          "SAILLET / 轻帆 · 应用交付平台",
          "SAILLET · APPLICATION DELIVERY PLATFORM",
        )
      }}</small>
    </div>
    <div class="login-form">
      <div class="login-card">
        <div class="login-card-header">
          <span class="eyebrow">{{
            t("WELCOME TO SAILLET · 轻帆", "WELCOME TO SAILLET")
          }}</span>
          <div class="login-header-actions">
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
                class="btn ghost small icon-only"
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
                  :size="14"
                  :stroke-width="1.65"
                  aria-hidden="true"
                />
                <Moon
                  v-else
                  :size="14"
                  :stroke-width="1.65"
                  aria-hidden="true"
                />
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
                class="btn ghost small"
                :aria-label="t('切换到英文', 'Switch to Simplified Chinese')"
                @click="toggleLocale"
              >
                <Icon name="Globe" :size="13" />
                {{ isZh ? "EN" : "中" }}
              </button>
            </el-tooltip>
          </div>
        </div>
        <p class="login-tagline">
          <template v-if="isZh">
            让交付更轻松。<span lang="en">A lighter way to ship.</span>
          </template>
          <template v-else>A lighter way to ship.</template>
        </p>
        <h2>
          {{
            s.user?.must_change_password
              ? t("设置新密码", "Set New Password")
              : t("登录工作空间", "Sign in to Workspace")
          }}
        </h2>
        <p>
          {{
            s.user?.must_change_password
              ? t(
                  "首次登录需要更新一次性密码。",
                  "You must update your one-time password on first sign-in.",
                )
              : t(
                  "使用平台账号，开始今天的研发工作。",
                  "Sign in with your platform account to start shipping.",
                )
          }}
        </p>
        <div v-if="message" class="notice success">{{ message }}</div>
        <form @submit.prevent="submit">
          <label v-if="!s.user?.must_change_password"
            >{{ t("账号", "Username")
            }}<input
              v-model="username"
              autocomplete="username"
              required
              :placeholder="t('请输入账号', 'Enter username')"
              maxlength="64" /></label
          ><label
            >{{
              s.user?.must_change_password
                ? t("当前一次性密码", "Current One-Time Password")
                : t("密码", "Password")
            }}<input
              v-model="password"
              type="password"
              autocomplete="current-password"
              required
              :placeholder="t('请输入密码', 'Enter password')"
              maxlength="128" /></label
          ><template v-if="s.user?.must_change_password"
            ><label
              >{{ t("新密码", "New Password")
              }}<input
                v-model="next"
                type="password"
                autocomplete="new-password"
                minlength="12"
                maxlength="128"
                required
                :placeholder="t('至少 12 个字符', 'At least 12 characters')" /></label
            ><label
              >{{ t("确认新密码", "Confirm New Password")
              }}<input
                v-model="confirm"
                type="password"
                autocomplete="new-password"
                required
                :placeholder="t('再次输入新密码', 'Re-enter new password')" /></label
          ></template>
          <div v-if="error" class="notice danger" role="alert">{{ error }}</div>
          <button class="btn primary full" :disabled="busy">
            {{
              busy
                ? t("请稍候…", "Please wait…")
                : s.user?.must_change_password
                  ? t("更新密码", "Update Password")
                  : t("登 录", "Sign In")
            }}<Icon name="ArrowRight" :size="16" />
          </button>
        </form>
        <details class="setup-help">
          <summary>{{
            t("首次启动与管理员初始化", "First-Time Setup & Admin Init")
          }}</summary>
          <p>{{ t("在项目目录执行：", "Run in the project directory:") }}</p>
          <code>make setup<br />make init-admin<br />make run</code>
          <p>{{
            t(
              "初始化仅在本机命令行执行，不提供默认密码。",
              "Initialization runs only via the local CLI; no default password is provided.",
            )
          }}</p>
        </details>
      </div>
    </div>
  </div>
</template>
<style scoped>
.login-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.login-header-actions {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.btn.ghost {
  background: transparent;
  border-color: var(--border);
  color: var(--ink-soft);
  min-height: 26px;
  padding: 3px 9px;
  font-size: 11px;
}
.btn.ghost.icon-only {
  padding: 3px 7px;
}
.btn.ghost:hover {
  background: var(--surface-hover);
  border-color: var(--border-input-hover);
  color: var(--ink);
}
</style>
