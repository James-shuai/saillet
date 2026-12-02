<script setup lang="ts">
import { ref, computed, onMounted } from "vue";
import { ElMessage } from "element-plus";
import { request, post } from "../api/client";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tStatus } from "../utils/labels";
import { isZh, t } from "../utils/i18n";

const templates = ref<any[]>([]);
const selectedTpl = ref("go");
const activeTemplate = ref<any>(null);
const commandText = ref("go build -o app ./cmd/app");
const mainPackage = ref("./cmd/app");
const artifactPath = ref("target/app.jar");
const distDir = ref("dist");
const entrypointModule = ref("app.main:app");
const renderedDockerfile = ref("");
const renderedResult = ref<any>(null);
const previewTab = ref<"dag" | "dockerfile">("dag");

const showRenderDialog = ref(false);

const loading = ref(false);
const rendering = ref(false);
const error = ref("");

const renderedDagJson = computed(() => {
  if (!renderedResult.value) return "";
  const tplName = renderedResult.value.template || selectedTpl.value;
  const inputHash = renderedResult.value.input_hash || "";
  const dagPreview = {
    schema_version: 2,
    template: tplName,
    input_hash: inputHash,
    build_image: renderedResult.value.build_image,
    runtime_image: renderedResult.value.runtime_image,
    steps: [
      { id: "checkout", kind: "checkout", needs: [] },
      {
        id: "build",
        kind: "build",
        needs: ["checkout"],
        template: tplName,
        build_command: commandText.value.trim(),
        input_hash: inputHash,
      },
      { id: "push", kind: "push", needs: ["build"] },
      { id: "scan", kind: "scan", needs: ["push"] },
      { id: "deploy", kind: "deploy", needs: ["scan"] },
      { id: "verify", kind: "verify", needs: ["deploy"] },
    ],
  };
  return JSON.stringify(dagPreview, null, 2);
});

const TEMPLATE_META = computed<Record<string, { title: string; desc: string }>>(
  () => ({
    go: {
      title: t("Go 原生服务", "Go Native Service"),
      desc: t(
        "多阶段编译 Go 静态二进制，自动锁定基础镜像 Digest 并以非 Root 用户运行",
        "Multi-stage Go static binary build with pinned base image digest and non-root runtime",
      ),
    },
    "java-jar": {
      title: t("Java JAR 服务", "Java JAR Service"),
      desc: t(
        "基于 Maven / JDK 多阶段打包可执行 JAR，精简 JRE 运行时并以非 Root 启动",
        "Maven/JDK multi-stage build for executable JAR with minimal JRE non-root runtime",
      ),
    },
    "java-war": {
      title: t("Java WAR 应用", "Java WAR Application"),
      desc: t(
        "编译打包标准 Servlet WAR 制品，集成安全基线非 Root 容器运行时",
        "Compile and package standard Servlet WAR artifact with hardened non-root container runtime",
      ),
    },
    "node-static": {
      title: t("Node 前端静态站点", "Node Static Site"),
      desc: t(
        "按锁文件构建前端静态产物，通过轻量非 Root 静态资源服务器托管",
        "Build frontend assets from lockfile and serve via lightweight non-root static server",
      ),
    },
    python: {
      title: t("Python WSGI / ASGI 服务", "Python WSGI / ASGI Service"),
      desc: t(
        "多阶段安装 Python 依赖并打包 WSGI / ASGI 服务，内置探针与非 Root 运行",
        "Multi-stage Python dependency install for WSGI/ASGI service with built-in probes and non-root user",
      ),
    },
    "java-gradle": {
      title: t("Java Gradle / Spring Boot", "Java Gradle / Spring Boot"),
      desc: t(
        "多阶段 Gradle 构建可执行 JAR 与 Temurin JRE 运行时",
        "Multi-stage Gradle build with Temurin non-root JRE runtime",
      ),
    },
    "node-server": {
      title: t("Node.js 后端 / SSR", "Node.js Backend / SSR"),
      desc: t(
        "构建 Express / NestJS / Next.js 等 Node.js 服务端应用",
        "Build Express, NestJS, or Next.js Node.js backend service",
      ),
    },
    dotnet: {
      title: t(".NET / C# ASP.NET Core", ".NET / C# ASP.NET Core"),
      desc: t(
        ".NET 8 SDK 多阶段编译发布至 Alpine ASP.NET Core 运行时",
        ".NET 8 SDK publish with lean ASP.NET Core Alpine runtime",
      ),
    },
    rust: {
      title: t("Rust Cargo 服务", "Rust Cargo Service"),
      desc: t(
        "Cargo Release 编译静态可执行二进制与极简 Alpine 运行时",
        "Cargo release static binary build with minimal Alpine runtime",
      ),
    },
    php: {
      title: t("PHP Web / Laravel", "PHP Web / Laravel"),
      desc: t(
        "Composer 安装生产依赖并运行在 PHP 8.3 Apache 容器",
        "Composer install with pinned PHP 8.3 Apache container runtime",
      ),
    },
    cpp: {
      title: t("C / C++ CMake 服务", "C / C++ CMake Service"),
      desc: t(
        "GCC + CMake Release 多阶段编译并运行于精简 Debian 容器",
        "CMake + GCC multi-stage release binary with slim Debian runtime",
      ),
    },
    ruby: {
      title: t("Ruby / Rails 服务", "Ruby / Rails Service"),
      desc: t(
        "Bundler 打包 Ruby / Rails 服务并锁定非 Root 容器运行时",
        "Bundler dependency build for Ruby / Rails with non-root runtime",
      ),
    },
  }),
);

function hasChinese(val?: string) {
  return Boolean(val && /[\u4e00-\u9fa5]/.test(val));
}

function templateTitle(tpl: any) {
  const meta = TEMPLATE_META.value[tpl?.name];
  if (isZh.value) {
    if (hasChinese(tpl?.display_name)) return tpl.display_name;
    return meta?.title || tpl?.display_name || tpl?.name || "标准模板";
  }
  if (tpl?.display_name && !hasChinese(tpl.display_name)) return tpl.display_name;
  return meta?.title || tpl?.name || "Standard Template";
}

function templateDescription(tpl: any) {
  const meta = TEMPLATE_META.value[tpl?.name];
  if (isZh.value) {
    if (hasChinese(tpl?.description)) return tpl.description;
    return meta?.desc || tpl?.description || "标准化多阶段不可变镜像构建模板";
  }
  if (tpl?.description && !hasChinese(tpl.description)) return tpl.description;
  return meta?.desc || "Standardized multi-stage immutable image build template";
}

function shortImageTag(image?: string) {
  if (!image) return t("已锁定摘要", "Digest Pinned");
  return image.split("@")[0] || image;
}

function shortHash(val?: string, len = 18) {
  if (!val) return "—";
  return val.length > len ? `${val.slice(0, len)}…` : val;
}

function templateIcon(name: string) {
  if (name === "java-jar" || name === "java-war") return "Coffee";
  if (name === "node-static") return "CodeXml";
  if (name === "python") return "FileCode2";
  return "Terminal";
}

function templateRuntimeLabel(tpl: any) {
  if (tpl.runtime) return tpl.runtime;
  return shortImageTag(tpl.runtime_image);
}

function applyTemplateDefaults(tpl: any) {
  selectedTpl.value = tpl.name;
  activeTemplate.value = tpl;
  if (tpl.name === "java-jar") {
    commandText.value = "mvn -B -DskipTests package";
    artifactPath.value = "target/app.jar";
  } else if (tpl.name === "java-war") {
    commandText.value = "mvn -B -DskipTests package";
    artifactPath.value = "target/app.war";
  } else if (tpl.name === "node-static") {
    commandText.value = "npm run build";
    distDir.value = "dist";
  } else if (tpl.name === "python") {
    commandText.value = "pip install --no-cache-dir -r requirements.txt";
    entrypointModule.value = "app.main:app";
  } else {
    commandText.value = "go build -o app ./cmd/app";
    mainPackage.value = "./cmd/app";
  }
}

async function openRenderDialog(tpl: any) {
  applyTemplateDefaults(tpl);
  renderedDockerfile.value = "";
  renderedResult.value = null;
  previewTab.value = "dag";
  showRenderDialog.value = true;
  await renderTemplate();
}

async function load() {
  loading.value = true;
  error.value = "";
  try {
    const tRes = await request<{ items: any[] }>("/pipeline-templates");
    templates.value = tRes.items || [];
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function renderTemplate() {
  rendering.value = true;
  error.value = "";
  try {
    const res = await post("/pipeline-templates/render", {
      template: selectedTpl.value,
      build_command: commandText.value.trim(),
      main_package: mainPackage.value.trim() || "./cmd/app",
      artifact_path: artifactPath.value.trim() || "target/app.jar",
      dist_dir: distDir.value.trim() || "dist",
      entrypoint_module: entrypointModule.value.trim() || "app:main",
    });
    renderedResult.value = res;
    renderedDockerfile.value = res.dockerfile || "";
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    rendering.value = false;
  }
}

onMounted(load);
</script>

<template>
  <div class="v2-templates">
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <section class="panel detail-body mb">
      <div class="ui-toolbar">
        <div>
          <h2>{{ t("标准构建模板（锁定基线 Digest · 非 Root）", "Standard Build Templates (Pinned Digests · Non-Root)") }}</h2>
          <p class="form-hint">
            {{ t("所有内置模板强制固定基础镜像", "All built-in templates pin base image") }} <code>@sha256</code>
            {{
              t(
                "摘要并运行于非 Root 用户，支持实时渲染 7 步交付 DAG 与多阶段 Dockerfile。",
                "digests and run as non-root, supporting live rendering of the 7-step delivery DAG and multi-stage Dockerfile.",
              )
            }}
          </p>
        </div>
        <button class="btn small" :disabled="loading" @click="load">
          <Icon name="RefreshCw" :size="13" />
          {{ t("刷新", "Refresh") }}
        </button>
      </div>

      <div v-if="templates.length" class="tpl-card-grid">
        <div v-for="tpl in templates" :key="tpl.name" class="tpl-card">
          <div class="tpl-card-head">
            <span class="tpl-icon">
              <Icon :name="templateIcon(tpl.name)" :size="18" />
            </span>
            <div class="tpl-title-wrap">
              <strong>{{ templateTitle(tpl) }}</strong>
              <code class="tpl-slug">{{ tpl.name }}</code>
            </div>
          </div>

          <p class="tpl-desc">
            {{ templateDescription(tpl) }}
          </p>

          <div class="tpl-meta-rows">
            <div class="tpl-meta-line">
              <span>{{ t("运行时", "Runtime") }}</span>
              <Badge :text="templateRuntimeLabel(tpl)" tone="primary" />
            </div>
            <div class="tpl-meta-line">
              <span>{{ t("构建镜像", "Builder") }}</span>
              <el-tooltip
                :content="tpl.build_image || tpl.builder_image || ''"
                placement="top"
              >
                <code class="code-chip tpl-chip">{{
                  shortImageTag(tpl.build_image || tpl.builder_image)
                }}</code>
              </el-tooltip>
            </div>
            <div v-if="tpl.default_port" class="tpl-meta-line">
              <span>{{ t("默认探针", "Healthcheck") }}</span>
              <code class="code-chip"
                >:{{ tpl.default_port
                }}{{ tpl.default_healthcheck_path || "/" }}</code
              >
            </div>
          </div>

          <el-tooltip
            :content="
              t(
                '渲染模板预览：配置构建命令与入口参数，实时生成 7 步交付流程与锁定基础镜像摘要的多阶段 Dockerfile',
                'Render Template Preview: configure build command and entry params to generate 7-step DAG & multi-stage Dockerfile',
              )
            "
            placement="top"
          >
            <button
              class="btn primary small full tpl-action"
              @click="openRenderDialog(tpl)"
            >
              <Icon name="CodeXml" :size="13" />
              {{ t("渲染模板预览", "Render Preview") }}
            </button>
          </el-tooltip>
        </div>
      </div>
      <Empty
        v-else
        :title="t('暂无构建模板', 'No Build Templates')"
        :description="t('未能加载平台内置构建模板列表，请点击刷新重试。', 'Unable to load built-in build templates. Click Refresh to retry.')"
        icon="Layers"
      />
    </section>

    <el-dialog
      v-model="showRenderDialog"
      :title="t(`渲染模板预览 · ${activeTemplate ? templateTitle(activeTemplate) : selectedTpl}`, `Render Template · ${activeTemplate ? templateTitle(activeTemplate) : selectedTpl}`)"
      width="740px"
      destroy-on-close
    >
      <div v-if="activeTemplate" class="ui-subcard mb">
        <div class="ui-item-row">
          <strong>{{ templateTitle(activeTemplate) }}</strong>
          <Badge :text="templateRuntimeLabel(activeTemplate)" tone="primary" />
        </div>
        <div class="ui-item-meta" style="margin-top: 6px">
          <span
            >{{ t("构建镜像：", "Builder Image: ") }}<code class="code-chip">{{
              shortImageTag(
                activeTemplate.build_image || activeTemplate.builder_image,
              )
            }}</code></span
          >
          <span v-if="renderedResult?.input_hash"
            >{{ t("输入校验摘要：", "Input Digest: ") }}<code class="code-chip">{{
              shortHash(renderedResult.input_hash, 16)
            }}</code></span
          >
        </div>
      </div>

      <div class="form-grid mb">
        <div class="form-field span-2">
          <span>{{ t("构建命令参数（禁止 Shell 元字符）", "Build Command Args (no shell metacharacters)") }}</span>
          <el-input
            v-model="commandText"
            class="mono-input"
            :placeholder="t('构建命令参数（空格分隔）', 'Build command arguments (space-separated)')"
          />
        </div>
        <div class="form-field" v-if="selectedTpl === 'go'">
          <span>{{ t("Go 主入口包路径", "Go Main Package") }}</span>
          <el-input
            v-model="mainPackage"
            class="mono-input"
            placeholder="./cmd/app"
          />
        </div>
        <div
          class="form-field"
          v-else-if="selectedTpl === 'java-jar' || selectedTpl === 'java-war'"
        >
          <span>{{ t("构建产物路径", "Artifact Path") }}</span>
          <el-input
            v-model="artifactPath"
            class="mono-input"
            placeholder="target/app.jar"
          />
        </div>
        <div class="form-field" v-else-if="selectedTpl === 'node-static'">
          <span>{{ t("静态产物目录", "Dist Directory") }}</span>
          <el-input v-model="distDir" class="mono-input" placeholder="dist" />
        </div>
        <div class="form-field" v-else-if="selectedTpl === 'python'">
          <span>{{ t("应用入口模块", "Entrypoint Module") }}</span>
          <el-input
            v-model="entrypointModule"
            class="mono-input"
            placeholder="app.main:app"
          />
        </div>
        <div class="form-field render-btn-wrap">
          <span>{{ t("操作", "Action") }}</span>
          <el-tooltip
            :content="
              t(
                '按当前填写的构建参数重新渲染 7 步交付流程与多阶段 Dockerfile 预览',
                'Re-render the 7-step delivery DAG and multi-stage Dockerfile with current parameters',
              )
            "
            placement="top"
          >
            <button
              class="btn primary"
              :disabled="rendering"
              @click="renderTemplate"
            >
              <Icon name="Play" :size="13" />
              {{ rendering ? t("渲染中...", "Rendering...") : t("重新渲染", "Re-render") }}
            </button>
          </el-tooltip>
        </div>
      </div>

      <template v-if="renderedResult">
        <div class="tabs preview-tabs">
          <button
            :class="{ active: previewTab === 'dag' }"
            @click="previewTab = 'dag'"
          >
            {{ t("7 步交付流程预览 (JSON)", "7-Step Delivery DAG (JSON)") }}
          </button>
          <button
            :class="{ active: previewTab === 'dockerfile' }"
            @click="previewTab = 'dockerfile'"
          >
            {{ t("多阶段 Dockerfile", "Multi-stage Dockerfile") }}
          </button>
        </div>
        <pre v-if="previewTab === 'dag'" class="json-output preview-pre">{{
          renderedDagJson
        }}</pre>
        <pre v-else class="terminal preview-pre">{{ renderedDockerfile }}</pre>
      </template>

      <div class="dialog-footer-bar">
        <button class="btn" @click="showRenderDialog = false">{{ t("关闭", "Close") }}</button>
      </div>
    </el-dialog>
  </div>
</template>

<style scoped>
.tpl-card-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 12px;
}
.tpl-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  background: #fff;
  border: 1px solid var(--line);
  border-radius: 9px;
  padding: 14px;
  transition:
    border-color 0.16s ease,
    box-shadow 0.16s ease;
}
.tpl-card:hover {
  border-color: #c1c7f6;
  box-shadow: 0 4px 14px rgba(72, 78, 233, 0.08);
}
.tpl-card-head {
  display: flex;
  align-items: center;
  gap: 10px;
}
.tpl-icon {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: #eff3ff;
  color: var(--primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.tpl-title-wrap {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.tpl-title-wrap strong {
  font-size: 13px;
  font-weight: 600;
  color: #202636;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tpl-slug {
  font-size: 11px;
  color: #7c859a;
}
.tpl-desc {
  margin: 0 !important;
  font-size: 11px !important;
  line-height: 1.55 !important;
  color: #6e788d !important;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  min-height: 34px;
}
.tpl-meta-rows {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-top: 6px;
  border-top: 1px solid #f0f2f7;
}
.tpl-meta-line {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11px;
  color: #828ca1;
}
.tpl-chip {
  max-width: 135px;
  overflow: hidden;
  text-overflow: ellipsis;
}
.tpl-action {
  margin-top: auto;
}
.render-btn-wrap {
  justify-content: flex-end;
}
.preview-tabs {
  padding-left: 0;
  margin-bottom: 10px;
}
.preview-pre {
  max-height: 320px;
  margin: 0;
  overflow: auto;
}
@media (max-width: 1280px) {
  .tpl-card-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
@media (max-width: 820px) {
  .tpl-card-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 540px) {
  .tpl-card-grid {
    grid-template-columns: 1fr;
  }
}
</style>
