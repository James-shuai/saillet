<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { post, request, del } from "../api/client";
import { useSession } from "../stores/session";
import Icon from "./Icon.vue";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import PipelineV2Templates from "./PipelineV2Templates.vue";
import { tStatus, tStepType } from "../utils/labels";
import { isZh, t } from "../utils/i18n";

type PipelineSpec = {
  schema_version: number;
  steps: Array<{
    id: string;
    type: string;
    depends_on: string[];
    context?: string;
    dockerfile?: string;
    dockerfile_content?: string;
    timeout_seconds?: number;
    template?: string;
    template_input?: Record<string, any>;
    build_config?: Record<string, any>;
    environment_id?: string;
    plan_from?: string;
    target?: string;
    image_ref?: string;
    inputs?: Record<string, any>;
  }>;
};
type Pipeline = {
  id: string;
  project_id: string;
  name: string;
  repository_id: string;
  revision: number;
  latest_version: number;
  schema_version?: number;
  created_at: string;
  updated_at: string;
};
type Version = {
  id: string;
  pipeline_id: string;
  version: number;
  schema_version?: number;
  definition: PipelineSpec;
  input_hash: string;
  created_at: string;
  created_by: string;
};
type Run = {
  id: string;
  project_id: string;
  pipeline_id: string;
  pipeline_version_id: string;
  repository_id: string;
  version: number;
  schema_version?: number;
  source_ref: string;
  commit_sha: string;
  status: string;
  queue_reason: string;
  revision: number;
  created_at: string;
  updated_at: string;
  canceled_at: string | null;
};
type Job = {
  id: string;
  step_id: string;
  type: string;
  template?: string;
  depends_on: string[];
  inputs_json?: string;
  outputs_json?: string;
  status: string;
  attempt: number;
  generation: number;
  input_hash: string;
};
type LogSegment = {
  id: string;
  sequence: number;
  stream: string;
  content: string;
  created_at: string;
};
type RunArtifact = {
  id: string;
  format: string;
  sha256: string;
  size_bytes: number;
};
type Repository = {
  id: string;
  name: string;
  status: string;
  default_branch: string;
};
type GitEntry = {
  name: string;
  path: string;
  type: string;
  size: number;
};
type Page<T> = { items: T[]; next_cursor: string };
type RunDetail = { run: Run; steps: Job[] };

const props = defineProps<{ search: string }>();
const session = useSession();

const topTab = ref<"list" | "runs" | "templates">("list");
const detailTab = ref<"config" | "runs" | "versions">("config");
const inDetail = ref(false);

const pipelines = ref<Pipeline[]>([]);
const pipelineSummaries = ref<Record<string, { langLabel: string; stepsCount: number }>>({});
const repositories = ref<Repository[]>([]);
const registryRepos = ref<any[]>([]);
const environments = ref<any[]>([]);
const projectRuns = ref<Run[]>([]);
const selected = ref<Pipeline | null>(null);
const versions = ref<Version[]>([]);
const versionId = ref("");
const role = ref("");

const loading = ref(false);
const saving = ref(false);
const triggering = ref(false);
const error = ref("");
const formError = ref("");
const localQuery = ref("");

// Create dialog
const createOpen = ref(false);
const createName = ref("");
const createRepoId = ref("");
const createPreset = ref("java-jar");
const createEnableScan = ref(false);

// Visual Pipeline Builder State (bound to selected pipeline)
const buildMode = ref<"template" | "git" | "inline">("template");
const cfgTemplate = ref("java-jar");
const cfgContext = ref(".");
const cfgDockerfilePath = ref("Dockerfile");
const cfgDockerfileContent = ref(
  "FROM maven:3.9.9-eclipse-temurin-21-alpine AS builder\nWORKDIR /src\nCOPY . /src/\nRUN mvn -B -DskipTests package\n\nFROM eclipse-temurin:21-jre-alpine\nWORKDIR /app\nCOPY --from=builder /src/target/*.jar /app/app.jar\nEXPOSE 8080\nENTRYPOINT [\"java\", \"-jar\", \"/app/app.jar\"]\n",
);
const cfgJDKVersion = ref("21");
const cfgMavenMirror = ref("aliyun");
const cfgGradleTask = ref("bootJar");
const cfgBuildCommand = ref("");
const cfgArtifactPath = ref("target/*.jar");
const cfgPackageManager = ref("npm");
const cfgDistDir = ref("dist");
const cfgStartCommand = ref("");
const cfgMainPackage = ref(".");
const cfgBinaryName = ref("app");
const cfgGoarch = ref("amd64");
const cfgGoProxy = ref("https://goproxy.cn,direct");
const cfgEntrypointModule = ref("app.main:app");
const cfgServerKind = ref("uvicorn");
const cfgPipIndexUrl = ref("");
const cfgNpmRegistry = ref("");
const cfgProjectFile = ref(".");
const cfgWebRoot = ref("public");
const cfgPort = ref(8080);
const cfgHealthPath = ref("");
const cfgJVMOptsText = ref("-Xms256m -Xmx512m");
const renderedPreview = ref("");
const renderingPreview = ref(false);

// Downstream steps toggles
const stepPushEnabled = ref(true);
const pushRepoId = ref("");
const pushTag = ref("v1.0.0");
const stepScanEnabled = ref(false);
const stepDeployEnabled = ref(false);
const deployEnvId = ref("prod");

// Git File Browser for choosing Dockerfile from repo
const gitRefs = ref<Array<{ name: string; commit: string }>>([]);
const gitBranch = ref("main");
const gitBrowsePath = ref("");
const gitTreeEntries = ref<GitEntry[]>([]);
const gitLoading = ref(false);
const gitPreviewPath = ref("");
const gitPreviewContent = ref("");

// Run trigger & inspection
const sourceRef = ref("main");
const runDrawerOpen = ref(false);
const currentRun = ref<RunDetail | null>(null);
const runDetailBusy = ref(false);
const runLogs = ref<LogSegment[]>([]);
const runArtifacts = ref<RunArtifact[]>([]);
const actionBusy = ref(false);
const logFilter = ref("");
const runLogAutoRefresh = ref(true);
let runPollTimer: number | null = null;

const LANGUAGE_STACKS = computed(() => [
  { id: "java-jar", label: "Java Maven (JAR)", tag: "Maven", port: 8080, cmd: "mvn -B -DskipTests package", artifact: "target/*.jar" },
  { id: "java-gradle", label: "Java Gradle (JAR)", tag: "Gradle", port: 8080, cmd: "gradle --no-daemon -x test bootJar", artifact: "build/libs/*.jar" },
  { id: "java-war", label: "Java WAR (Tomcat)", tag: "Servlet", port: 8080, cmd: "mvn -B -DskipTests package", artifact: "target/*.war" },
  { id: "go", label: "Go", tag: "Golang", port: 8080, cmd: "", artifact: "" },
  { id: "node-static", label: t("Node.js 前端 (Vue/React)", "Node Frontend"), tag: "Vite/Webpack", port: 8080, cmd: "", artifact: "" },
  { id: "node-server", label: t("Node.js 服务端 (Express/Nest)", "Node Backend/SSR"), tag: "Node 22", port: 3000, cmd: "", artifact: "" },
  { id: "python", label: "Python (FastAPI/Django)", tag: "Pip/UV", port: 8000, cmd: "", artifact: "" },
  { id: "dotnet", label: ".NET / C#", tag: "ASP.NET 8", port: 8080, cmd: "", artifact: "" },
  { id: "rust", label: "Rust (Cargo)", tag: "Cargo", port: 8080, cmd: "", artifact: "" },
  { id: "php", label: "PHP (Laravel/Web)", tag: "PHP 8.3", port: 8080, cmd: "", artifact: "" },
  { id: "cpp", label: "C / C++ (CMake)", tag: "GCC 14", port: 8080, cmd: "", artifact: "" },
  { id: "ruby", label: "Ruby / Rails", tag: "Ruby 3.3", port: 3000, cmd: "", artifact: "" },
]);

const canManage = computed(() =>
  Boolean(role.value) || session.user?.role === "system_admin",
);
const canTrigger = computed(() =>
  Boolean(role.value) || session.user?.role === "system_admin",
);

const currentVersion = computed(
  () => versions.value.find((v) => v.id === versionId.value) || versions.value[0],
);

const filteredPipelines = computed(() => {
  const q = (localQuery.value || props.search || "").trim().toLowerCase();
  if (!q) return pipelines.value;
  return pipelines.value.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      repoName(p.repository_id).toLowerCase().includes(q),
  );
});

const selectedPipelineRuns = computed(() => {
  if (!selected.value) return [];
  return projectRuns.value.filter((r) => r.pipeline_id === selected.value?.id);
});

const filteredLogs = computed(() => {
  const q = logFilter.value.trim().toLowerCase();
  if (!q) return runLogs.value;
  return runLogs.value.filter((l) => l.content.toLowerCase().includes(q));
});

const visualStepsPreview = computed(() => {
  const list: Array<{ id: string; type: string; badge?: string }> = [
    { id: "checkout", type: "checkout" },
    {
      id: "build",
      type: "build",
      badge:
        buildMode.value === "template"
          ? cfgTemplate.value
          : buildMode.value === "git"
            ? cfgDockerfilePath.value
            : t("在线 Dockerfile", "Inline Dockerfile"),
    },
  ];
  if (stepPushEnabled.value) list.push({ id: "push", type: "push" });
  if (stepScanEnabled.value) list.push({ id: "scan", type: "scan" });
  if (stepDeployEnabled.value) {
    list.push({ id: "deploy", type: "deploy", badge: deployEnvId.value });
    list.push({ id: "verify", type: "verify", badge: deployEnvId.value });
  }
  return list;
});

function repoName(id?: string) {
  return repositories.value.find((r) => r.id === id)?.name || id || "—";
}

function pipelineName(id?: string) {
  return pipelines.value.find((p) => p.id === id)?.name || id || "—";
}

function formatDate(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

function statusTone(status: string) {
  if (status === "succeeded" || status === "passed") return "success";
  if (status === "failed" || status === "canceled") return "danger";
  if (status === "running" || status === "waiting_approval") return "warning";
  return "muted";
}

function buildTemplateInputObject() {
  const input: Record<string, any> = {
    template: cfgTemplate.value,
    port: Number(cfgPort.value) || 8080,
  };
  if (cfgBuildCommand.value.trim()) input.build_command = cfgBuildCommand.value.trim();
  if (cfgHealthPath.value.trim()) input.healthcheck_path = cfgHealthPath.value.trim();
  if (cfgTemplate.value === "java-jar" || cfgTemplate.value === "java-war") {
    if (cfgJDKVersion.value) input.jdk_version = cfgJDKVersion.value;
    if (cfgMavenMirror.value) input.maven_mirror = cfgMavenMirror.value;
    if (cfgArtifactPath.value.trim()) input.artifact_path = cfgArtifactPath.value.trim();
    const opts = cfgJVMOptsText.value.split(/\s+/).map((x) => x.trim()).filter(Boolean);
    if (opts.length) input.jvm_opts = opts;
  } else if (cfgTemplate.value === "java-gradle") {
    if (cfgJDKVersion.value) input.jdk_version = cfgJDKVersion.value;
    if (cfgGradleTask.value.trim()) input.gradle_task = cfgGradleTask.value.trim();
    if (cfgArtifactPath.value.trim()) input.artifact_path = cfgArtifactPath.value.trim();
    const opts = cfgJVMOptsText.value.split(/\s+/).map((x) => x.trim()).filter(Boolean);
    if (opts.length) input.jvm_opts = opts;
  } else if (cfgTemplate.value === "go") {
    if (cfgMainPackage.value.trim()) input.main_package = cfgMainPackage.value.trim();
    if (cfgBinaryName.value.trim()) input.binary_name = cfgBinaryName.value.trim();
    if (cfgGoarch.value) input.goarch = cfgGoarch.value;
    if (cfgGoProxy.value.trim()) input.go_proxy = cfgGoProxy.value.trim();
  } else if (cfgTemplate.value === "node-static") {
    input.package_manager = cfgPackageManager.value || "npm";
    if (cfgDistDir.value.trim()) input.dist_dir = cfgDistDir.value.trim();
    if (cfgNpmRegistry.value.trim()) input.npm_registry = cfgNpmRegistry.value.trim();
  } else if (cfgTemplate.value === "node-server") {
    input.package_manager = cfgPackageManager.value || "npm";
    if (cfgStartCommand.value.trim()) input.start_command = cfgStartCommand.value.trim();
    if (cfgNpmRegistry.value.trim()) input.npm_registry = cfgNpmRegistry.value.trim();
  } else if (cfgTemplate.value === "python") {
    input.package_manager = cfgPackageManager.value === "uv" ? "uv" : "pip";
    input.server_kind = cfgServerKind.value || "uvicorn";
    if (cfgEntrypointModule.value.trim()) input.entrypoint_module = cfgEntrypointModule.value.trim();
    if (cfgPipIndexUrl.value.trim()) input.pip_index_url = cfgPipIndexUrl.value.trim();
  } else if (cfgTemplate.value === "dotnet") {
    if (cfgProjectFile.value.trim()) input.project_file = cfgProjectFile.value.trim();
    if (cfgBinaryName.value.trim()) input.binary_name = cfgBinaryName.value.trim();
  } else if (cfgTemplate.value === "rust" || cfgTemplate.value === "cpp") {
    if (cfgBinaryName.value.trim()) input.binary_name = cfgBinaryName.value.trim();
  } else if (cfgTemplate.value === "php") {
    if (cfgWebRoot.value.trim()) input.web_root = cfgWebRoot.value.trim();
  } else if (cfgTemplate.value === "ruby") {
    if (cfgStartCommand.value.trim()) input.start_command = cfgStartCommand.value.trim();
  }
  return input;
}

function buildSpecPayload(): PipelineSpec {
  const steps: PipelineSpec["steps"] = [
    { id: "checkout", type: "checkout", depends_on: [] },
  ];
  const buildStep: PipelineSpec["steps"][number] = {
    id: "build",
    type: "build",
    depends_on: ["checkout"],
    context: cfgContext.value.trim() || ".",
  };
  if (buildMode.value === "template") {
    buildStep.template = cfgTemplate.value;
    buildStep.template_input = buildTemplateInputObject();
  } else if (buildMode.value === "inline") {
    buildStep.dockerfile_content = cfgDockerfileContent.value;
  } else {
    buildStep.dockerfile = cfgDockerfilePath.value.trim() || "Dockerfile";
  }
  steps.push(buildStep);

  let prev = "build";
  if (stepPushEnabled.value) {
    const repoObj = registryRepos.value.find((r) => r.id === pushRepoId.value);
    const pushStep: PipelineSpec["steps"][number] = {
      id: "push",
      type: "push",
      depends_on: [prev],
      inputs: { artifact: "${{ steps.build.outputs.artifact_sha256 }}" },
    };
    if (repoObj) {
      pushStep.image_ref = `${location.host}/${repoObj.full_path}:${pushTag.value.trim() || "latest"}`;
    }
    steps.push(pushStep);
    prev = "push";
  }
  if (stepScanEnabled.value) {
    steps.push({
      id: "scan",
      type: "scan",
      depends_on: [prev],
      inputs: stepPushEnabled.value ? { digest: "${{ steps.push.outputs.digest }}" } : undefined,
    });
    prev = "scan";
  }
  if (stepDeployEnabled.value) {
    steps.push({
      id: "deploy",
      type: "deploy",
      depends_on: [prev],
      environment_id: deployEnvId.value.trim() || "prod",
      inputs: stepPushEnabled.value ? { digest: "${{ steps.push.outputs.digest }}" } : undefined,
    });
    steps.push({
      id: "verify",
      type: "verify",
      depends_on: ["deploy"],
      environment_id: deployEnvId.value.trim() || "prod",
    });
  }
  return { schema_version: 2, steps };
}

function hydrateBuilderFromVersion(ver?: Version) {
  const steps = ver?.definition?.steps || [];
  const b = steps.find((s) => s.type === "build");
  if (b) {
    cfgContext.value = b.context || ".";
    if (b.template) {
      buildMode.value = "template";
      cfgTemplate.value = b.template;
      const ti = b.template_input || {};
      cfgPort.value = Number(ti.port || 8080);
      cfgBuildCommand.value = ti.build_command || "";
      cfgArtifactPath.value = ti.artifact_path || (b.template === "java-gradle" ? "build/libs/*.jar" : b.template === "java-war" ? "target/*.war" : "target/*.jar");
      cfgJDKVersion.value = ti.jdk_version || "21";
      cfgMavenMirror.value = ti.maven_mirror || "aliyun";
      cfgGradleTask.value = ti.gradle_task || "bootJar";
      cfgJVMOptsText.value = Array.isArray(ti.jvm_opts) ? ti.jvm_opts.join(" ") : "-Xms256m -Xmx512m";
      cfgPackageManager.value = ti.package_manager || "npm";
      cfgDistDir.value = ti.dist_dir || "dist";
      cfgMainPackage.value = ti.main_package || ".";
      cfgBinaryName.value = ti.binary_name || "app";
      cfgGoarch.value = ti.goarch || "amd64";
      cfgGoProxy.value = ti.go_proxy || "https://goproxy.cn,direct";
      cfgEntrypointModule.value = ti.entrypoint_module || "app.main:app";
      cfgServerKind.value = ti.server_kind || "uvicorn";
      cfgProjectFile.value = ti.project_file || ".";
      cfgWebRoot.value = ti.web_root || "public";
      cfgStartCommand.value = ti.start_command || "";
    } else if (b.dockerfile_content) {
      buildMode.value = "inline";
      cfgDockerfileContent.value = b.dockerfile_content;
    } else {
      buildMode.value = "git";
      cfgDockerfilePath.value = b.dockerfile || "Dockerfile";
    }
  }
  const pStep = steps.find((s) => s.type === "push");
  stepPushEnabled.value = !!pStep;
  if (pStep?.image_ref) {
    const colonIdx = pStep.image_ref.lastIndexOf(":");
    const tagPart = colonIdx > 0 ? pStep.image_ref.slice(colonIdx + 1) : "v1.0.0";
    pushTag.value = tagPart;
    const matchRepo = registryRepos.value.find((r) => pStep.image_ref?.includes(r.full_path));
    if (matchRepo) pushRepoId.value = matchRepo.id;
  }
  stepScanEnabled.value = steps.some((s) => s.type === "scan");
  const depStep = steps.find((s) => s.type === "deploy");
  stepDeployEnabled.value = !!depStep;
  if (depStep?.environment_id) deployEnvId.value = depStep.environment_id;
  renderedPreview.value = "";
}

function selectLanguageStack(stackId: string) {
  cfgTemplate.value = stackId;
  const meta = LANGUAGE_STACKS.value.find((s) => s.id === stackId);
  if (meta) {
    cfgPort.value = meta.port;
    cfgBuildCommand.value = meta.cmd;
    if (meta.artifact) cfgArtifactPath.value = meta.artifact;
  }
  if (stackId === "python" && cfgPackageManager.value === "npm") {
    cfgPackageManager.value = "pip";
  } else if ((stackId === "node-static" || stackId === "node-server") && !["npm", "pnpm", "yarn"].includes(cfgPackageManager.value)) {
    cfgPackageManager.value = "npm";
  }
}

async function generateDockerfilePreview(copyToInline = false) {
  renderingPreview.value = true;
  try {
    const res = await post<any>("/pipeline-templates/render", buildTemplateInputObject());
    renderedPreview.value = res.dockerfile || "";
    if (copyToInline && res.dockerfile) {
      cfgDockerfileContent.value = res.dockerfile;
      buildMode.value = "inline";
      ElMessage.success(t("已生成 Dockerfile 到在线编辑器，可自由修改", "Generated Dockerfile into online editor"));
    }
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    renderingPreview.value = false;
  }
}

async function loadGitBrowser(repoId: string, dirPath = "") {
  if (!repoId) return;
  gitLoading.value = true;
  try {
    const [refsRes, treeRes] = await Promise.all([
      request<{ items: Array<{ name: string; commit: string }> }>(`/repositories/${encodeURIComponent(repoId)}/refs`),
      request<{ entries: GitEntry[] }>(
        `/repositories/${encodeURIComponent(repoId)}/tree?ref=${encodeURIComponent(gitBranch.value)}&path=${encodeURIComponent(dirPath)}`,
      ),
    ]);
    gitRefs.value = refsRes.items || [];
    if (gitRefs.value.length && !gitRefs.value.some((r) => r.name === gitBranch.value)) {
      gitBranch.value = gitRefs.value[0].name;
    }
    gitBrowsePath.value = dirPath;
    gitTreeEntries.value = (treeRes.entries || []).slice().sort((a, b) => {
      if (a.type !== b.type) return a.type === "tree" ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
  } catch {
    gitTreeEntries.value = [];
  } finally {
    gitLoading.value = false;
  }
}

async function clickGitEntry(entry: GitEntry) {
  if (!selected.value) return;
  if (entry.type === "tree") {
    await loadGitBrowser(selected.value.repository_id, entry.path);
    return;
  }
  cfgDockerfilePath.value = entry.path;
  gitPreviewPath.value = entry.path;
  try {
    const b = await request<{ content?: string; binary?: boolean }>(
      `/repositories/${encodeURIComponent(selected.value.repository_id)}/blob?ref=${encodeURIComponent(gitBranch.value)}&path=${encodeURIComponent(entry.path)}&partial=1`,
    );
    gitPreviewContent.value = b.binary ? t("[二进制文件]", "[Binary file]") : b.content || "";
  } catch {
    gitPreviewContent.value = "";
  }
  ElMessage.success(t(`已选中项目文件：${entry.path}`, `Selected Git file: ${entry.path}`));
}

async function loadProject() {
  if (!session.projectId) return;
  loading.value = true;
  error.value = "";
  try {
    const pid = encodeURIComponent(session.projectId);
    const [pRes, reposRes, regRes, runsRes, membersRes, appsRes] = await Promise.all([
      request<Page<Pipeline>>(`/projects/${pid}/pipelines`),
      request<Page<Repository>>(`/projects/${pid}/repositories`),
      request<{ items: any[] }>(`/projects/${pid}/registry/repositories`).catch(() => ({ items: [] })),
      request<Page<Run>>(`/projects/${pid}/runs`),
      request<{ items: Array<{ user_id: string; role: string }> }>(`/projects/${pid}/members`).catch(() => ({ items: [] })),
      request<{ items: any[] }>(`/projects/${pid}/applications`).catch(() => ({ items: [] })),
    ]);
    pipelines.value = pRes.items || [];
    repositories.value = (reposRes.items || []).filter((r) => r.status === "ready");
    registryRepos.value = regRes.items || [];
    projectRuns.value = runsRes.items || [];
    role.value = membersRes.items.find((m) => m.user_id === session.user?.id)?.role || "";
    if (!createRepoId.value && repositories.value[0]) {
      createRepoId.value = repositories.value[0].id;
    }

    // Load environments list for deploy/approval dropdowns.
    const envLists = await Promise.all(
      (appsRes.items || []).map((a) =>
        request<{ items: any[] }>(`/applications/${encodeURIComponent(a.id)}/environments`).then((r) => r.items || []).catch(() => []),
      ),
    );
    environments.value = envLists.flat();

    // Load latest version summaries for list rows.
    const sumEntries = await Promise.all(
      pipelines.value.map(async (pl) => {
        try {
          const det = await request<{ latest_version: Version }>(`/pipelines/${encodeURIComponent(pl.id)}`);
          const b = det.latest_version?.definition?.steps?.find((x) => x.type === "build");
          const label = b?.template || (b?.dockerfile_content ? t("在线 Dockerfile", "Inline Dockerfile") : b?.dockerfile || "Dockerfile");
          return [pl.id, { langLabel: label, stepsCount: det.latest_version?.definition?.steps?.length || 0 }] as const;
        } catch {
          return [pl.id, { langLabel: "—", stepsCount: 0 }] as const;
        }
      }),
    );
    const sumMap: Record<string, { langLabel: string; stepsCount: number }> = {};
    for (const [k, v] of sumEntries) sumMap[k] = v;
    pipelineSummaries.value = sumMap;

    if (selected.value) {
      const match = pipelines.value.find((p) => p.id === selected.value?.id);
      if (match) {
        selected.value = match;
        if (inDetail.value) await openPipelineDetail(match);
      } else {
        selected.value = null;
        inDetail.value = false;
      }
    }
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function openPipelineDetail(pl: Pipeline) {
  selected.value = pl;
  inDetail.value = true;
  topTab.value = "list";
  detailTab.value = "config";
  sourceRef.value = repositories.value.find((r) => r.id === pl.repository_id)?.default_branch || "main";
  gitBranch.value = sourceRef.value;
  try {
    const [det, vers] = await Promise.all([
      request<{ pipeline: Pipeline; latest_version: Version }>(`/pipelines/${encodeURIComponent(pl.id)}`),
      request<Page<Version>>(`/pipelines/${encodeURIComponent(pl.id)}/versions`),
    ]);
    selected.value = det.pipeline;
    versions.value = vers.items || (det.latest_version ? [det.latest_version] : []);
    versionId.value = det.latest_version?.id || versions.value[0]?.id || "";
    hydrateBuilderFromVersion(det.latest_version || versions.value[0]);
    if (pl.repository_id) {
      void loadGitBrowser(pl.repository_id, "");
    }
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

function openCreate() {
  createOpen.value = true;
  formError.value = "";
  createName.value = "";
  if (!createRepoId.value && repositories.value[0]) {
    createRepoId.value = repositories.value[0].id;
  }
}

async function submitCreatePipeline() {
  if (!session.projectId || !createName.value.trim() || !createRepoId.value) {
    formError.value = t("请填写流水线名称并选择 Git 代码仓库", "Enter pipeline name and select a Git repository");
    return;
  }
  saving.value = true;
  formError.value = "";
  try {
    const preset = createPreset.value;
    const steps: PipelineSpec["steps"] = [{ id: "checkout", type: "checkout", depends_on: [] }];
    if (preset === "inline") {
      steps.push({ id: "build", type: "build", depends_on: ["checkout"], context: ".", dockerfile_content: cfgDockerfileContent.value });
    } else if (preset === "git") {
      steps.push({ id: "build", type: "build", depends_on: ["checkout"], context: ".", dockerfile: "Dockerfile" });
    } else {
      const st = LANGUAGE_STACKS.value.find((x) => x.id === preset);
      steps.push({
        id: "build",
        type: "build",
        depends_on: ["checkout"],
        template: preset,
        template_input: { template: preset, port: st?.port || 8080 },
      });
    }
    steps.push({ id: "push", type: "push", depends_on: ["build"], inputs: { artifact: "${{ steps.build.outputs.artifact_sha256 }}" } });
    let prev = "push";
    if (createEnableScan.value) {
      steps.push({ id: "scan", type: "scan", depends_on: [prev], inputs: { digest: "${{ steps.push.outputs.digest }}" } });
      prev = "scan";
    }
    const res = await post<{ pipeline: Pipeline; version: Version }>(
      `/projects/${encodeURIComponent(session.projectId)}/pipelines/v2`,
      { name: createName.value.trim(), repository_id: createRepoId.value, definition: { schema_version: 2, steps } },
    );
    createOpen.value = false;
    ElMessage.success(t("流水线已创建，请在下方继续精细配置语言环境与 Dockerfile", "Pipeline created; customize build settings below"));
    await loadProject();
    if (res?.pipeline) await openPipelineDetail(res.pipeline);
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    saving.value = false;
  }
}

async function savePipelineConfig(andRun = false) {
  if (!selected.value) return;
  saving.value = true;
  try {
    const def = buildSpecPayload();
    const res = await request<{ pipeline: Pipeline; version: Version }>(
      `/pipelines/v2/${encodeURIComponent(selected.value.id)}/versions`,
      {
        method: "POST",
        headers: { "If-Match": String(selected.value.revision || 1) },
        body: JSON.stringify({ definition: def }),
      },
    );
    selected.value = res.pipeline;
    versions.value = [res.version, ...versions.value.filter((v) => v.id !== res.version.id)];
    versionId.value = res.version.id;
    ElMessage.success(t(`已保存为版本 v${res.version.version}`, `Published version v${res.version.version}`));
    await loadProject();
    if (andRun) await triggerRunForPipeline(selected.value, res.version.id);
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    saving.value = false;
  }
}

async function triggerRunForPipeline(pl: Pipeline, verId?: string) {
  const targetVer = verId || (pl.id === selected.value?.id ? versionId.value : "");
  const isV2 = (currentVersion.value?.schema_version || pl.schema_version) !== 1;
  triggering.value = true;
  try {
    let vid = targetVer;
    if (!vid) {
      const det = await request<{ latest_version: Version }>(`/pipelines/${encodeURIComponent(pl.id)}`);
      vid = det.latest_version?.id || "";
    }
    const refBranch = repositories.value.find((r) => r.id === pl.repository_id)?.default_branch || sourceRef.value || "main";
    const res = await post<RunDetail>(
      `${isV2 ? "/pipelines/v2/" : "/pipelines/"}${encodeURIComponent(pl.id)}/runs`,
      { version_id: vid, ref: refBranch },
    );
    ElMessage.success(t("流水线已触发排队运行", "Pipeline run queued"));
    projectRuns.value = [res.run, ...projectRuns.value.filter((r) => r.id !== res.run.id)];
    await openRunDrawer(res.run);
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    triggering.value = false;
  }
}

async function removePipeline(pl: Pipeline) {
  try {
    await ElMessageBox.confirm(
      t(`确认删除流水线「${pl.name}」及其版本和历史运行记录吗？`, `Delete pipeline "${pl.name}" and all versions/runs?`),
      t("删除流水线", "Delete Pipeline"),
      { type: "warning", confirmButtonText: t("确认删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  try {
    await del(`/pipelines/${encodeURIComponent(pl.id)}`);
    ElMessage.success(t("流水线已删除", "Pipeline deleted"));
    if (selected.value?.id === pl.id) {
      selected.value = null;
      inDetail.value = false;
    }
    await loadProject();
  } catch (e) {
    ElMessage.error((e as Error).message);
  }
}

function stopRunPolling() {
  if (runPollTimer !== null) {
    window.clearInterval(runPollTimer);
    runPollTimer = null;
  }
}

async function fetchRunDetailAndLogs(runId: string) {
  const det = await request<RunDetail>(`/runs/v2/${encodeURIComponent(runId)}`).catch(() =>
    request<RunDetail>(`/runs/${encodeURIComponent(runId)}`),
  );
  currentRun.value = det;
  const [logsRes, artRes] = await Promise.all([
    request<Page<LogSegment>>(`/runs/${encodeURIComponent(runId)}/logs?limit=500`).catch(() => ({ items: [] })),
    request<Page<RunArtifact>>(`/runs/${encodeURIComponent(runId)}/artifacts`).catch(() => ({ items: [] })),
  ]);
  runLogs.value = logsRes.items || [];
  runArtifacts.value = artRes.items || [];
  const status = det?.run?.status || "";
  if (status && !["queued", "pending", "running"].includes(status)) {
    stopRunPolling();
  }
}

function startRunPolling() {
  stopRunPolling();
  if (!runLogAutoRefresh.value || !runDrawerOpen.value) return;
  const status = currentRun.value?.run?.status || "";
  if (!["queued", "pending", "running"].includes(status)) return;
  runPollTimer = window.setInterval(() => {
    const id = currentRun.value?.run?.id;
    if (id && runDrawerOpen.value && runLogAutoRefresh.value) {
      void fetchRunDetailAndLogs(id);
    } else {
      stopRunPolling();
    }
  }, 3000);
}

watch([runDrawerOpen, runLogAutoRefresh], ([open, auto]) => {
  if (!open || !auto) {
    stopRunPolling();
  } else {
    startRunPolling();
  }
});

async function openRunDrawer(run: Run) {
  stopRunPolling();
  runDrawerOpen.value = true;
  runDetailBusy.value = true;
  runLogs.value = [];
  runArtifacts.value = [];
  try {
    await fetchRunDetailAndLogs(run.id);
    startRunPolling();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    runDetailBusy.value = false;
  }
}

async function cancelOrRetryRun(action: "cancel" | "retry") {
  if (!currentRun.value) return;
  actionBusy.value = true;
  try {
    const run = currentRun.value.run;
    const res = await request<RunDetail>(`/runs/v2/${encodeURIComponent(run.id)}/${action}`, {
      method: "POST",
      headers: action === "cancel" ? { "If-Match": String(run.revision) } : {},
      body: JSON.stringify({}),
    });
    currentRun.value = res;
    ElMessage.success(action === "cancel" ? t("运行已取消", "Run canceled") : t("已创建重试运行", "Retry queued"));
    startRunPolling();
    await loadProject();
  } catch (e) {
    ElMessage.error((e as Error).message);
  } finally {
    actionBusy.value = false;
  }
}

watch(
  () => session.projectId,
  () => {
    inDetail.value = false;
    selected.value = null;
    stopRunPolling();
    void loadProject();
  },
  { immediate: true },
);
onUnmounted(() => {
  stopRunPolling();
});
defineExpose({ openCreate });
</script>

<template>
  <div class="pipeline-workspace">
    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <section v-if="!session.projectId" class="panel detail-body">
      <Empty
        :title="t('请先选择项目', 'Select a Project First')"
        :description="t('请选择项目以列表化配置各语言构建流水线、Maven/镜像源、Git 或在线 Dockerfile。', 'Select a project to manage multi-language pipelines and Dockerfiles.')"
        icon="Workflow"
      />
    </section>

    <template v-else>
      <div v-if="!inDetail || !selected" class="workspace-tabs-bar mb">
        <div class="tabs">
          <button :class="{ active: topTab === 'list' }" @click="topTab = 'list'">
            {{ t("流水线列表", "Pipelines") }} ({{ pipelines.length }})
          </button>
          <button :class="{ active: topTab === 'runs' }" @click="topTab = 'runs'">
            {{ t("所有运行记录", "All Runs") }} ({{ projectRuns.length }})
          </button>
          <button :class="{ active: topTab === 'templates' }" @click="topTab = 'templates'">
            {{ t("标准构建模板", "Build Templates") }}
          </button>
        </div>
        <div class="row-actions">
          <button class="btn small" @click="loadProject" :disabled="loading">
            <Icon name="RefreshCw" :size="13" />
            {{ t("刷新", "Refresh") }}
          </button>
        </div>
      </div>

      <!-- TAB 1A: PIPELINES LIST TABLE -->
      <template v-if="topTab === 'list'">
        <section v-if="!inDetail || !selected" class="panel detail-body">
          <div class="ui-toolbar">
            <div>
              <h2>{{ t("交付流水线列表", "Delivery Pipelines") }}</h2>
              <p class="form-hint">
                {{
                  t(
                    "每条新建流水线显示为独立列表行；点击进入即可配置 Java (Maven/Gradle)、Go、Node.js、Python、.NET、Rust、PHP、C++、Ruby 打包参数或直接选用 Git 仓库/在线编写 Dockerfile。",
                    "Click any pipeline row to configure multi-language packaging (Java Maven/Gradle, Go, Node.js, Python, .NET, Rust, PHP, C++, Ruby) and select Git or inline Dockerfiles.",
                  )
                }}
              </p>
            </div>
            <div class="row-actions">
              <el-input
                v-model="localQuery"
                clearable
                :placeholder="t('搜索流水线或仓库…', 'Search pipelines…')"
                style="width: 230px"
              />
              <button v-if="canManage" class="btn primary small" @click="openCreate">
                <Icon name="Plus" :size="13" />
                {{ t("新建流水线", "New Pipeline") }}
              </button>
            </div>
          </div>

          <Empty
            v-if="!pipelines.length"
            :title="t('暂无流水线', 'No Pipelines Yet')"
            :description="t('点击右上角「新建流水线」，选择关联 Git 仓库与开发语言即可开始。', 'Click New Pipeline above to bind a Git repository and language stack.')"
            icon="Workflow"
          />

          <div v-else class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ t("流水线名称", "Pipeline Name") }}</th>
                  <th>{{ t("关联 Git 仓库", "Git Repository") }}</th>
                  <th>{{ t("构建语言 / Dockerfile", "Language / Build") }}</th>
                  <th>{{ t("最新版本", "Latest Ver") }}</th>
                  <th>{{ t("更新时间", "Updated At") }}</th>
                  <th>{{ t("操作", "Actions") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pl in filteredPipelines" :key="pl.id">
                  <td>
                    <button class="text-button repo-link" @click="openPipelineDetail(pl)">
                      <Icon name="Workflow" :size="14" />
                      <b>{{ pl.name }}</b>
                    </button>
                  </td>
                  <td><code class="code-chip">{{ repoName(pl.repository_id) }}</code></td>
                  <td><Badge :text="pipelineSummaries[pl.id]?.langLabel || 'DAG v2'" tone="primary" /></td>
                  <td><code class="code-chip">v{{ pl.latest_version }}</code></td>
                  <td class="muted">{{ formatDate(pl.updated_at) }}</td>
                  <td>
                    <div class="row-actions">
                      <button class="text-button" @click="openPipelineDetail(pl)">
                        <Icon name="Settings" :size="13" />
                        {{ t("进入配置", "Configure") }}
                      </button>
                      <button v-if="canTrigger" class="text-button" @click="triggerRunForPipeline(pl)">
                        <Icon name="Play" :size="13" />
                        {{ t("运行", "Run") }}
                      </button>
                      <button v-if="canManage" class="text-button danger-text" @click="removePipeline(pl)">
                        <Icon name="Trash2" :size="13" />
                        {{ t("删除", "Delete") }}
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- TAB 1B: VISUAL PIPELINE DETAIL CONFIGURATOR -->
        <section v-else class="panel detail-body">
          <div class="crumb-bar mb">
            <button class="btn small" @click="inDetail = false">
              <Icon name="ArrowLeft" :size="13" />
              {{ t("返回流水线列表", "Back to Pipelines") }}
            </button>
            <div class="crumb-title">
              <h2>{{ selected.name }}</h2>
              <code class="code-chip">{{ repoName(selected.repository_id) }}</code>
              <Badge :text="`v${selected.latest_version}`" tone="primary" />
            </div>
            <div class="row-actions" style="margin-left:auto">
              <button v-if="canTrigger" class="btn primary small" :disabled="triggering" @click="triggerRunForPipeline(selected)">
                <Icon name="Play" :size="13" />
                {{ t("立即运行", "Run Now") }}
              </button>
            </div>
          </div>

          <div class="sub-tabs mb">
            <button :class="{ active: detailTab === 'config' }" @click="detailTab = 'config'">
              {{ t("可视化配置流水线", "Visual Configuration") }}
            </button>
            <button :class="{ active: detailTab === 'runs' }" @click="detailTab = 'runs'">
              {{ t("运行记录与日志", "Runs & Logs") }} ({{ selectedPipelineRuns.length }})
            </button>
            <button :class="{ active: detailTab === 'versions' }" @click="detailTab = 'versions'">
              {{ t("不可变版本历史", "Version History") }} ({{ versions.length }})
            </button>
          </div>

          <!-- DETAIL SUBTAB 1: CONFIGURATOR -->
          <template v-if="detailTab === 'config'">
            <!-- Step toggles & live DAG flow -->
            <div class="ui-subcard mb">
              <div class="ui-toolbar" style="margin-bottom:10px">
                <b>{{ t("1. 流程编排（安全扫描按需开启）", "1. Workflow Steps (Scan Optional)") }}</b>
                <div class="row-actions">
                  <label class="toggle-chip"><el-switch v-model="stepPushEnabled" size="small" /> {{ t("推送仓库", "Push") }}</label>
                  <label class="toggle-chip"><el-switch v-model="stepScanEnabled" size="small" /> {{ t("安全扫描 (可选)", "Scan (Optional)") }}</label>
                  <label class="toggle-chip"><el-switch v-model="stepDeployEnabled" size="small" /> {{ t("自动部署", "Deploy") }}</label>
                </div>
              </div>
              <div class="dag-strip">
                <div v-for="(st, idx) in visualStepsPreview" :key="st.id" class="dag-pill">
                  <span>{{ idx + 1 }}. {{ tStepType(st.type) }}</span>
                  <small v-if="st.badge" class="muted">{{ st.badge }}</small>
                </div>
              </div>
            </div>

            <!-- Build configuration: 3 modes -->
            <div class="ui-subcard mb">
              <div class="ui-toolbar" style="margin-bottom:12px">
                <b>{{ t("2. 开发语言打包与 Dockerfile 构建设置", "2. Language Packaging & Dockerfile Source") }}</b>
                <div class="mode-pills">
                  <button class="mode-pill" :class="{ active: buildMode === 'template' }" @click="buildMode = 'template'">
                    {{ t("多语言环境一键配置", "Language Stack Builder") }}
                  </button>
                  <button class="mode-pill" :class="{ active: buildMode === 'git' }" @click="buildMode = 'git'">
                    {{ t("从 Git 项目选择 Dockerfile", "Pick from Git Repo") }}
                  </button>
                  <button class="mode-pill" :class="{ active: buildMode === 'inline' }" @click="buildMode = 'inline'">
                    {{ t("平台直接编写 Dockerfile", "Online Dockerfile Editor") }}
                  </button>
                </div>
              </div>

              <!-- MODE 1: LANGUAGE STACK -->
              <template v-if="buildMode === 'template'">
                <div class="lang-grid mb">
                  <button
                    v-for="st in LANGUAGE_STACKS"
                    :key="st.id"
                    type="button"
                    class="lang-card"
                    :class="{ active: cfgTemplate === st.id }"
                    @click="selectLanguageStack(st.id)"
                  >
                    <b>{{ st.label }}</b>
                    <small>{{ st.tag }}</small>
                  </button>
                </div>

                <div class="form-grid">
                  <!-- Java Maven / Gradle / WAR -->
                  <template v-if="['java-jar', 'java-gradle', 'java-war'].includes(cfgTemplate)">
                    <div class="form-field">
                      <span>{{ t("JDK 运行环境版本", "JDK Version") }}</span>
                      <el-select v-model="cfgJDKVersion">
                        <el-option label="JDK 21 LTS (Temurin)" value="21" />
                        <el-option label="JDK 17 LTS" value="17" />
                        <el-option label="JDK 11 LTS" value="11" />
                        <el-option label="JDK 8 LTS" value="8" />
                      </el-select>
                    </div>
                    <div v-if="cfgTemplate !== 'java-gradle'" class="form-field">
                      <span>{{ t("Maven 镜像源配置", "Maven Mirror") }}</span>
                      <el-select v-model="cfgMavenMirror" allow-create filterable clearable>
                        <el-option :label="t('阿里云 Maven 镜像（国内加速推荐）', 'Aliyun Mirror (Recommended CN)')" value="aliyun" />
                        <el-option :label="t('华为云 Maven 镜像', 'Huawei Cloud Mirror')" value="huawei" />
                        <el-option :label="t('腾讯云 Maven 镜像', 'Tencent Cloud Mirror')" value="tencent" />
                        <el-option :label="t('Apache 官方中央仓库', 'Maven Central Official')" value="official" />
                      </el-select>
                    </div>
                    <div v-else class="form-field">
                      <span>{{ t("Gradle 打包任务", "Gradle Task") }}</span>
                      <el-input v-model="cfgGradleTask" placeholder="bootJar" />
                    </div>
                    <div class="form-field">
                      <span>{{ t("打包构建命令", "Build Command") }}</span>
                      <el-input v-model="cfgBuildCommand" placeholder="mvn -B -DskipTests package" />
                    </div>
                    <div class="form-field">
                      <span>{{ t("产物文件路径", "Artifact Path") }}</span>
                      <el-input v-model="cfgArtifactPath" />
                    </div>
                    <div class="form-field">
                      <span>{{ t("JVM 启动参数", "JVM Options") }}</span>
                      <el-input v-model="cfgJVMOptsText" placeholder="-Xms256m -Xmx512m" />
                    </div>
                  </template>

                  <!-- Go -->
                  <template v-else-if="cfgTemplate === 'go'">
                    <div class="form-field"><span>Main Package</span><el-input v-model="cfgMainPackage" placeholder="./cmd/server" /></div>
                    <div class="form-field"><span>{{ t("二进制输出名", "Binary Name") }}</span><el-input v-model="cfgBinaryName" placeholder="app" /></div>
                    <div class="form-field"><span>GOARCH</span><el-select v-model="cfgGoarch"><el-option label="amd64" value="amd64" /><el-option label="arm64" value="arm64" /></el-select></div>
                    <div class="form-field"><span>GOPROXY</span><el-input v-model="cfgGoProxy" /></div>
                  </template>

                  <!-- Node -->
                  <template v-else-if="cfgTemplate === 'node-static' || cfgTemplate === 'node-server'">
                    <div class="form-field">
                      <span>{{ t("包管理器", "Package Manager") }}</span>
                      <el-select v-model="cfgPackageManager"><el-option label="npm" value="npm" /><el-option label="pnpm" value="pnpm" /><el-option label="yarn" value="yarn" /></el-select>
                    </div>
                    <div class="form-field" v-if="cfgTemplate === 'node-static'"><span>{{ t("静态产物目录", "Dist Dir") }}</span><el-input v-model="cfgDistDir" placeholder="dist" /></div>
                    <div class="form-field" v-else><span>{{ t("启动命令", "Start Command") }}</span><el-input v-model="cfgStartCommand" placeholder="node server.js" /></div>
                    <div class="form-field"><span>{{ t("NPM 镜像源（可选）", "NPM Registry") }}</span><el-input v-model="cfgNpmRegistry" placeholder="https://registry.npmmirror.com" /></div>
                    <div class="form-field"><span>{{ t("构建命令（可选）", "Build Command") }}</span><el-input v-model="cfgBuildCommand" placeholder="npm run build" /></div>
                  </template>

                  <!-- Python -->
                  <template v-else-if="cfgTemplate === 'python'">
                    <div class="form-field"><span>{{ t("包管理器", "Package Manager") }}</span><el-select v-model="cfgPackageManager"><el-option label="pip" value="pip" /><el-option label="uv" value="uv" /></el-select></div>
                    <div class="form-field"><span>{{ t("ASGI/WSGI 服务器", "Server") }}</span><el-select v-model="cfgServerKind"><el-option label="uvicorn" value="uvicorn" /><el-option label="gunicorn" value="gunicorn" /></el-select></div>
                    <div class="form-field"><span>{{ t("入口模块", "Entrypoint Module") }}</span><el-input v-model="cfgEntrypointModule" placeholder="app.main:app" /></div>
                    <div class="form-field"><span>{{ t("PyPI 镜像源（可选）", "Pip Index URL") }}</span><el-input v-model="cfgPipIndexUrl" placeholder="https://pypi.tuna.tsinghua.edu.cn/simple" /></div>
                  </template>

                  <!-- .NET -->
                  <template v-else-if="cfgTemplate === 'dotnet'">
                    <div class="form-field"><span>{{ t(".csproj 路径", "Project File") }}</span><el-input v-model="cfgProjectFile" placeholder="." /></div>
                    <div class="form-field"><span>{{ t("程序集 DLL 名", "Assembly Name") }}</span><el-input v-model="cfgBinaryName" placeholder="App.dll" /></div>
                  </template>

                  <!-- Rust / C++ -->
                  <template v-else-if="cfgTemplate === 'rust' || cfgTemplate === 'cpp'">
                    <div class="form-field"><span>{{ t("编译产物名称", "Binary Name") }}</span><el-input v-model="cfgBinaryName" placeholder="app" /></div>
                    <div class="form-field"><span>{{ t("自定义编译命令（可选）", "Build Command") }}</span><el-input v-model="cfgBuildCommand" /></div>
                  </template>

                  <!-- PHP / Ruby -->
                  <template v-else-if="cfgTemplate === 'php'">
                    <div class="form-field"><span>Web Root</span><el-input v-model="cfgWebRoot" placeholder="public" /></div>
                    <div class="form-field"><span>{{ t("Composer 命令（可选）", "Build Command") }}</span><el-input v-model="cfgBuildCommand" /></div>
                  </template>
                  <template v-else>
                    <div class="form-field"><span>{{ t("启动命令", "Start Command") }}</span><el-input v-model="cfgStartCommand" placeholder="bundle exec rails server -b 0.0.0.0 -p 3000" /></div>
                    <div class="form-field"><span>{{ t("Bundle 命令（可选）", "Build Command") }}</span><el-input v-model="cfgBuildCommand" /></div>
                  </template>

                  <div class="form-field"><span>{{ t("代码上下文目录", "Context Dir") }}</span><el-input v-model="cfgContext" placeholder="." /></div>
                  <div class="form-field"><span>{{ t("服务端口", "Container Port") }}</span><el-input-number v-model="cfgPort" :min="1" :max="65535" /></div>
                </div>

                <div class="row-actions mt" style="margin-top:12px">
                  <button class="btn small" :disabled="renderingPreview" @click="generateDockerfilePreview(false)">
                    <Icon name="FileText" :size="13" />
                    {{ t("预览生成的 Dockerfile", "Preview Generated Dockerfile") }}
                  </button>
                  <button class="btn small" :disabled="renderingPreview" @click="generateDockerfilePreview(true)">
                    <Icon name="CodeXml" :size="13" />
                    {{ t("一键转入在线编辑并自由定制", "Customize in Online Dockerfile Editor") }}
                  </button>
                </div>
                <pre v-if="renderedPreview" class="code-preview-block mt" style="margin-top:10px">{{ renderedPreview }}</pre>
              </template>

              <!-- MODE 2: GIT REPO FILE TREE PICKER -->
              <template v-else-if="buildMode === 'git'">
                <div class="form-grid mb">
                  <div class="form-field">
                    <span>{{ t("构建上下文目录", "Context Directory") }}</span>
                    <el-input v-model="cfgContext" placeholder="." />
                  </div>
                  <div class="form-field">
                    <span>{{ t("已选 Dockerfile 路径", "Selected Dockerfile Path") }}</span>
                    <el-input v-model="cfgDockerfilePath" class="mono-input" placeholder="Dockerfile" />
                  </div>
                </div>
                <div class="git-picker-box">
                  <div class="ui-toolbar" style="margin-bottom:8px">
                    <div class="row-actions">
                      <b>{{ t("项目 Git 仓库文件树", "Repository Tree") }}: {{ gitBrowsePath || "/" }}</b>
                      <button v-if="gitBrowsePath" class="btn small" @click="loadGitBrowser(selected.repository_id, gitBrowsePath.split('/').slice(0, -1).join('/'))">
                        {{ t("返回上一级", "Up") }}
                      </button>
                    </div>
                    <div class="row-actions">
                      <el-select v-model="gitBranch" style="width:140px" @change="loadGitBrowser(selected.repository_id, '')">
                        <el-option v-for="rf in gitRefs" :key="rf.name" :label="rf.name" :value="rf.name" />
                      </el-select>
                      <button class="btn small" :disabled="gitLoading" @click="loadGitBrowser(selected.repository_id, gitBrowsePath)">
                        <Icon name="RefreshCw" :size="13" />
                      </button>
                    </div>
                  </div>
                  <div class="git-split">
                    <div class="git-tree-list">
                      <button
                        v-for="en in gitTreeEntries"
                        :key="en.path"
                        type="button"
                        class="git-entry-btn"
                        :class="{ selected: cfgDockerfilePath === en.path }"
                        @click="clickGitEntry(en)"
                      >
                        <Icon :name="en.type === 'tree' ? 'Folder' : 'FileCode2'" :size="14" />
                        <span>{{ en.name }}</span>
                        <Badge v-if="en.name.toLowerCase().includes('dockerfile')" text="Dockerfile" tone="success" />
                      </button>
                      <div v-if="!gitTreeEntries.length" class="muted" style="padding:10px">{{ t("目录为空或尚未推送代码", "Empty directory") }}</div>
                    </div>
                    <pre class="code-preview-block" style="margin:0; min-height:180px">{{ gitPreviewContent || t("点击左侧仓库文件即可预览并选中为构建 Dockerfile。", "Click any file on the left to preview & select as Dockerfile.") }}</pre>
                  </div>
                </div>
              </template>

              <!-- MODE 3: ONLINE INLINE DOCKERFILE EDITOR -->
              <template v-else>
                <div class="ui-toolbar" style="margin-bottom:8px">
                  <span class="form-hint">{{ t("直接在平台输入或粘贴完整 Dockerfile 内容，随流水线版本持久化保存：", "Write or paste Dockerfile contents directly in Saillet:") }}</span>
                  <button class="btn small" @click="generateDockerfilePreview(true)">
                    <Icon name="CodeXml" :size="13" />
                    {{ t(`填充 ${cfgTemplate} 默认模板`, `Fill ${cfgTemplate} Template`) }}
                  </button>
                </div>
                <el-input
                  v-model="cfgDockerfileContent"
                  type="textarea"
                  :rows="12"
                  class="mono-input"
                  placeholder="FROM eclipse-temurin:21-jre-alpine&#10;..."
                />
              </template>
            </div>

            <!-- Downstream targets config -->
            <div v-if="stepPushEnabled || stepDeployEnabled" class="ui-subcard mb">
              <b style="display:block; margin-bottom:10px">{{ t("3. 镜像推送与部署目标配置", "3. Push Registry & Deployment Target") }}</b>
              <div class="form-grid">
                <template v-if="stepPushEnabled">
                  <div class="form-field">
                    <span>{{ t("推送目标镜像仓库", "Target OCI Repository") }}</span>
                    <el-select v-model="pushRepoId" clearable :placeholder="t('选择项目镜像仓库', 'Select OCI repo')">
                      <el-option v-for="r in registryRepos" :key="r.id" :label="r.full_path || r.name" :value="r.id" />
                    </el-select>
                  </div>
                  <div class="form-field">
                    <span>{{ t("推送镜像标签 Tag", "Push Image Tag") }}</span>
                    <el-input v-model="pushTag" placeholder="v1.0.0" />
                  </div>
                </template>
                <div v-if="stepDeployEnabled" class="form-field">
                  <span>{{ t("目标发布环境", "Deploy Environment") }}</span>
                  <el-select v-model="deployEnvId" allow-create filterable>
                    <el-option v-for="ev in environments" :key="ev.id" :label="`${ev.name} (${ev.namespace || ev.target_kind})`" :value="ev.id" />
                    <el-option label="prod" value="prod" />
                  </el-select>
                </div>
              </div>
            </div>

            <div class="row-actions" style="justify-content:flex-end">
              <button v-if="canManage" class="btn" :disabled="saving" @click="savePipelineConfig(false)">
                {{ t(`保存并发布新版本 (v${(selected.latest_version || 1) + 1})`, `Save New Version (v${(selected.latest_version || 1) + 1})`) }}
              </button>
              <button v-if="canManage && canTrigger" class="btn primary" :disabled="saving || triggering" @click="savePipelineConfig(true)">
                <Icon name="Play" :size="13" />
                {{ t("保存新版本并立即运行", "Save & Run Now") }}
              </button>
            </div>
          </template>

          <!-- DETAIL SUBTAB 2: RUNS -->
          <template v-else-if="detailTab === 'runs'">
            <div class="table-wrap">
              <table>
                <thead>
                  <tr><th>ID</th><th>{{ t("版本 / 分支", "Ver / Ref") }}</th><th>{{ t("提交 SHA", "Commit") }}</th><th>{{ t("状态", "Status") }}</th><th>{{ t("创建时间", "Created") }}</th><th>{{ t("操作", "Actions") }}</th></tr>
                </thead>
                <tbody>
                  <tr v-for="r in selectedPipelineRuns" :key="r.id">
                    <td><code class="code-chip">{{ r.id.slice(0, 8) }}</code></td>
                    <td>v{{ r.version }} · {{ r.source_ref }}</td>
                    <td><code class="code-chip">{{ (r.commit_sha || "").slice(0, 10) }}</code></td>
                    <td><Badge :text="tStatus(r.status)" :tone="statusTone(r.status)" /></td>
                    <td class="muted">{{ formatDate(r.created_at) }}</td>
                    <td><button class="text-button" @click="openRunDrawer(r)">{{ t("查看步骤、日志与制品", "Inspect Run") }}</button></td>
                  </tr>
                  <tr v-if="!selectedPipelineRuns.length"><td colspan="6" class="muted" style="text-align:center; padding:20px">{{ t("暂无运行记录", "No runs yet") }}</td></tr>
                </tbody>
              </table>
            </div>
          </template>

          <!-- DETAIL SUBTAB 3: VERSIONS -->
          <template v-else>
            <div class="table-wrap">
              <table>
                <thead><tr><th>{{ t("版本", "Version") }}</th><th>Input Hash</th><th>{{ t("构建方式", "Build") }}</th><th>{{ t("创建时间", "Created") }}</th><th>{{ t("操作", "Actions") }}</th></tr></thead>
                <tbody>
                  <tr v-for="v in versions" :key="v.id">
                    <td><b>v{{ v.version }}</b></td>
                    <td><code class="code-chip">{{ (v.input_hash || "").slice(0, 16) }}</code></td>
                    <td>{{ v.definition?.steps?.find((s) => s.type === "build")?.template || t("自定义 Dockerfile", "Custom Dockerfile") }}</td>
                    <td class="muted">{{ formatDate(v.created_at) }}</td>
                    <td><button class="text-button" @click="() => { hydrateBuilderFromVersion(v); detailTab = 'config'; }">{{ t("加载到编辑器", "Load into Builder") }}</button></td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
        </section>
      </template>

      <!-- TAB 2: ALL RUNS -->
      <section v-else-if="topTab === 'runs'" class="panel detail-body">
        <div class="ui-toolbar"><h2>{{ t("项目全部运行记录", "All Project Runs") }}</h2></div>
        <div class="table-wrap" v-if="projectRuns.length">
          <table>
            <thead><tr><th>{{ t("流水线", "Pipeline") }}</th><th>{{ t("版本 / 分支", "Ver / Ref") }}</th><th>Commit</th><th>{{ t("状态", "Status") }}</th><th>{{ t("更新时间", "Updated") }}</th><th>{{ t("操作", "Actions") }}</th></tr></thead>
            <tbody>
              <tr v-for="r in projectRuns" :key="r.id">
                <td><b>{{ pipelineName(r.pipeline_id) }}</b></td>
                <td>v{{ r.version }} · {{ r.source_ref }}</td>
                <td><code class="code-chip">{{ (r.commit_sha || "").slice(0, 10) }}</code></td>
                <td><Badge :text="tStatus(r.status)" :tone="statusTone(r.status)" /></td>
                <td class="muted">{{ formatDate(r.updated_at) }}</td>
                <td><button class="text-button" @click="openRunDrawer(r)">{{ t("查看详情与日志", "Inspect") }}</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <Empty v-else :title="t('暂无运行记录', 'No Runs')" :description="t('从流水线列表中点击「运行」即可查看执行日志与制品。', 'Trigger any pipeline run to see execution logs and artifacts.')" icon="Activity" />
      </section>

      <!-- TAB 3: TEMPLATES & APPROVALS -->
      <PipelineV2Templates v-else />
    </template>

    <!-- CREATE PIPELINE DIALOG -->
    <el-dialog v-model="createOpen" :title="t('新建构建交付流水线', 'New Build & Delivery Pipeline')" width="600px" destroy-on-close>
      <div v-if="formError" class="notice danger mb">{{ formError }}</div>
      <div class="form-grid cols-1">
        <div class="form-field">
          <span>{{ t("流水线名称", "Pipeline Name") }}</span>
          <el-input v-model="createName" :placeholder="t('例如 java-order-ci', 'e.g. java-order-ci')" />
        </div>
        <div class="form-field">
          <span>{{ t("关联 Git 代码仓库", "Git Repository") }}</span>
          <el-select v-model="createRepoId" :placeholder="t('选择项目 Git 仓库', 'Select Git repository')">
            <el-option v-for="r in repositories" :key="r.id" :label="`${r.name} (${r.default_branch})`" :value="r.id" />
          </el-select>
        </div>
        <div class="form-field">
          <span>{{ t("语言与构建方式预设（创建后可在配置页继续深度编辑）", "Language / Build Preset (editable after creation)") }}</span>
          <el-select v-model="createPreset">
            <el-option v-for="st in LANGUAGE_STACKS" :key="st.id" :label="`${st.label} · ${st.tag}`" :value="st.id" />
            <el-option :label="t('使用 Git 仓库中的 Dockerfile', 'Use Dockerfile in Git Repo')" value="git" />
            <el-option :label="t('直接在平台在线编写 Dockerfile', 'Write Dockerfile Inline in Platform')" value="inline" />
          </el-select>
        </div>
        <div class="row-actions">
          <label class="toggle-chip"><el-switch v-model="createEnableScan" /> {{ t("包含镜像安全扫描步骤（可选）", "Include Security Scan Step (Optional)") }}</label>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button class="btn" @click="createOpen = false">{{ t("取消", "Cancel") }}</button>
        <button class="btn primary" :disabled="saving" @click="submitCreatePipeline">{{ t("创建并进入配置", "Create & Configure") }}</button>
      </div>
    </el-dialog>

    <!-- RUN DETAIL DRAWER -->
    <el-drawer v-model="runDrawerOpen" :title="t('流水线运行详情与实时日志', 'Pipeline Run & Execution Logs')" size="min(820px, 100vw)" destroy-on-close>
      <div v-if="runDetailBusy" class="muted">{{ t("加载运行详情…", "Loading run details…") }}</div>
      <template v-else-if="currentRun">
        <div class="ui-toolbar mb">
          <div>
            <Badge :text="tStatus(currentRun.run.status)" :tone="statusTone(currentRun.run.status)" />
            <code class="code-chip" style="margin-left:8px">{{ currentRun.run.source_ref }} @ {{ (currentRun.run.commit_sha || "").slice(0, 10) }}</code>
          </div>
          <div class="row-actions">
            <button v-if="['queued', 'running', 'waiting_approval'].includes(currentRun.run.status)" class="btn small" :disabled="actionBusy" @click="cancelOrRetryRun('cancel')">{{ t("取消运行", "Cancel") }}</button>
            <button v-if="['failed', 'canceled'].includes(currentRun.run.status)" class="btn small primary" :disabled="actionBusy" @click="cancelOrRetryRun('retry')">{{ t("重试", "Retry") }}</button>
          </div>
        </div>

        <h3 class="drawer-subhead">{{ t("步骤执行进度", "Step Execution") }}</h3>
        <div class="table-wrap mb">
          <table>
            <thead><tr><th>Step</th><th>{{ t("类型", "Type") }}</th><th>{{ t("状态", "Status") }}</th><th>Attempt</th></tr></thead>
            <tbody>
              <tr v-for="st in currentRun.steps" :key="st.id">
                <td><b>{{ st.step_id }}</b></td>
                <td>{{ tStepType(st.type) }}</td>
                <td><Badge :text="tStatus(st.status)" :tone="statusTone(st.status)" /></td>
                <td>#{{ st.attempt }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="ui-toolbar">
          <h3 class="drawer-subhead">{{ t("执行日志（已对凭证自动脱敏）", "Execution Logs (Secrets Redacted)") }}</h3>
          <div class="inline" style="gap: 10px; flex-wrap: wrap">
            <label class="inline" style="font-size: 12px; gap: 4px; cursor: pointer">
              <el-switch v-model="runLogAutoRefresh" size="small" />
              <span>{{ t("3秒自动刷新", "Auto 3s") }}</span>
            </label>
            <button
              type="button"
              class="btn small"
              @click="currentRun?.run?.id && fetchRunDetailAndLogs(currentRun.run.id)"
            >
              <Icon name="RefreshCw" :size="12" />
              {{ t("刷新", "Refresh") }}
            </button>
            <el-input v-model="logFilter" clearable :placeholder="t('过滤日志…', 'Filter logs…')" style="width:180px" />
          </div>
        </div>
        <pre class="code-preview-block">{{ filteredLogs.map((l) => l.content).join("") || t("暂无日志输出", "No logs recorded yet") }}</pre>

        <div v-if="runArtifacts.length" style="margin-top:14px">
          <h3 class="drawer-subhead">{{ t("构建制品", "Artifacts") }}</h3>
          <div v-for="art in runArtifacts" :key="art.id" class="ui-subcard" style="margin-bottom:8px">
            <code>{{ art.format }}</code> · <code class="code-chip">{{ art.sha256.slice(0, 16) }}</code> · {{ art.size_bytes }} B
          </div>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.workspace-tabs-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-bottom: 1px solid var(--line);
  padding-right: 4px;
}
.workspace-tabs-bar .tabs {
  border-bottom: 0;
  padding-left: 4px;
}
.crumb-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--line);
}
.crumb-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.crumb-title h2 {
  margin: 0;
  font-size: 16px;
}
.sub-tabs {
  display: flex;
  gap: 8px;
  border-bottom: 1px solid var(--line);
  padding-bottom: 8px;
}
.sub-tabs button {
  background: transparent;
  border: 0;
  padding: 6px 12px;
  border-radius: 6px;
  cursor: pointer;
  color: var(--muted);
  font-weight: 550;
}
.sub-tabs button.active {
  background: rgba(73, 79, 238, 0.1);
  color: var(--primary);
}
.repo-link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--primary);
}
.danger-text {
  color: #c84b4b;
}
.toggle-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  cursor: pointer;
}
.dag-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.dag-pill {
  padding: 6px 12px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--panel);
  display: flex;
  flex-direction: column;
  font-size: 12px;
}
.mode-pills {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 6px;
}
.mode-pill {
  padding: 5px 11px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--panel);
  font-size: 12px;
  cursor: pointer;
}
.mode-pill.active {
  border-color: var(--primary);
  background: var(--primary);
  color: #fff;
}
.lang-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
  gap: 8px;
}
.lang-card {
  text-align: left;
  padding: 9px 11px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--panel);
  cursor: pointer;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.lang-card.active {
  border-color: var(--primary);
  background: rgba(73, 79, 238, 0.08);
}
.lang-card small {
  font-size: 11px;
  color: var(--muted);
}
.git-picker-box {
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 10px;
}
.git-split {
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
  gap: 10px;
}
.git-tree-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 280px;
  overflow-y: auto;
}
.git-entry-btn {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid transparent;
  background: transparent;
  text-align: left;
  cursor: pointer;
  font-size: 12.5px;
}
.git-entry-btn:hover {
  background: rgba(73, 79, 238, 0.06);
}
.git-entry-btn.selected {
  border-color: var(--primary);
  background: rgba(73, 79, 238, 0.1);
}
.code-preview-block {
  background: #141824;
  color: #e6ebf5;
  padding: 12px;
  border-radius: 8px;
  font-size: 12px;
  overflow-x: auto;
  max-height: 300px;
}
.drawer-subhead {
  font-size: 13px;
  font-weight: 600;
  margin: 10px 0 8px;
}
</style>
