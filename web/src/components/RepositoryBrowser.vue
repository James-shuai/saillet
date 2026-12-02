<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import { ElMessage } from "element-plus";
import { request } from "../api/client";
import Icon from "./Icon.vue";
import Empty from "./Empty.vue";
import DiffViewer from "./DiffViewer.vue";
import MergeRequests from "./MergeRequests.vue";
import { tStatus } from "../utils/labels";
import { isZh, locale, t } from "../utils/i18n";

type Entry = {
  name: string;
  path: string;
  type: string;
  mode: string;
  object_id: string;
  size: number;
};
type Tree = {
  commit: string;
  ref: string;
  path: string;
  empty: boolean;
  entries: Entry[];
};
type Blob = {
  commit: string;
  path: string;
  object_id: string;
  size: number;
  binary: boolean;
  truncated: boolean;
  encoding: string;
  content?: string;
};
type Commit = {
  sha: string;
  parents: string[];
  author_name: string;
  author_email: string;
  committed_at: string;
  message: string;
};
type Transport = {
  clone_url: string;
  username: string;
  auth_method: string;
  max_push_bytes: number;
  protected_branch: string;
  push_allowed: boolean;
  protected_branch_push_allowed: boolean;
  protection_description: string;
};
const props = defineProps<{
  repository: {
    id: string;
    name: string;
    status: string;
    default_branch?: string;
  };
}>();
const emit = defineEmits<{ tokens: [] }>();
const refs = ref<{ name: string; commit: string }[]>([]),
  selectedRef = ref(props.repository.default_branch || "main"),
  section = ref("code"),
  path = ref(""),
  tree = ref<Tree | null>(null),
  blob = ref<Blob | null>(null),
  commits = ref<Commit[]>([]),
  cursor = ref(""),
  commitSnapshot = ref(""),
  transport = ref<Transport | null>(null),
  transportError = ref(""),
  refsError = ref(""),
  error = ref(""),
  busy = ref(false),
  diffBusy = ref(false),
  refsBusy = ref(false),
  base = ref(""),
  head = ref(""),
  patch = ref(""),
  compared = ref(false);
let generation = 0,
  transportGeneration = 0,
  refsGeneration = 0,
  diffCommitsGeneration = 0,
  live = true;
const prefix = computed(
  () => "/repositories/" + encodeURIComponent(props.repository.id),
);
const crumbs = computed(() => {
  const parts = path.value.split("/").filter(Boolean);
  return parts.map((name, index) => ({
    name,
    path: parts.slice(0, index + 1).join("/"),
  }));
});
const ready = computed(() => props.repository.status === "ready");
const referenceIsCommit = computed(
  () => !refs.value.some((r) => r.name === selectedRef.value),
);
const cloneCommand = computed(() =>
  transport.value ? "git clone " + transport.value.clone_url : "",
);
const rawDownloadUrl = computed(() => {
  if (!blob.value) return "";
  return (
    "/api/v1/repositories/" +
    encodeURIComponent(props.repository.id) +
    "/raw" +
    query({
      ref: blob.value.commit || selectedRef.value,
      path: blob.value.path,
    })
  );
});
const rawDownloadFilename = computed(() => {
  if (!blob.value?.path) return "download";
  const parts = blob.value.path.split("/");
  return parts[parts.length - 1] || "download";
});
const codeLines = computed(() => {
  const content = blob.value?.content;
  if (content === undefined) return [];
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  if (lines.length > 1 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
});
const browserTabs = computed(() => [
  ["code", t("代码", "Code")],
  ["commits", t("提交", "Commits")],
  ["diff", t("版本比较", "Compare")],
  ["mr", t("合并请求 / 规则", "Merge Requests / Rules")],
]);
const protectionText = computed(() => {
  const tr = transport.value;
  if (!tr) return "";
  const desc = tr.protection_description || "";
  const descHasZh = /[\u4e00-\u9fa5]/.test(desc);
  if (desc && ((isZh.value && descHasZh) || (!isZh.value && !descHasZh))) {
    return desc;
  }
  const branch = tr.protected_branch || props.repository.default_branch || "main";
  return tr.protected_branch_push_allowed
    ? t(
        `分支保护已启用（${branch}）：当前账号具备保护分支推送权限，仍禁止强制推送与删除。`,
        `Branch protection enabled (${branch}): you have push permission, while force-push and deletion remain blocked.`,
      )
    : t(
        `分支保护已启用（${branch}）：禁止向主分支强推、删除或未经评审直接推送，请通过合并请求合入代码。`,
        `Branch protection enabled (${branch}): direct push, deletion, and force-push are disabled; use merge requests.`,
      );
});
function query(values: Record<string, string>) {
  return "?" + new URLSearchParams(values).toString();
}
function short(sha: string) {
  return sha.slice(0, 10);
}
function date(value: string) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString(locale.value);
}
function size(value: number) {
  return value >= 1024 ? (value / 1024).toFixed(1) + " KiB" : value + " B";
}
async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    ElMessage.success(t("已复制", "Copied"));
  } catch {
    ElMessage.warning(
      t(
        "无法访问剪贴板，请选中文本手动复制。",
        "Clipboard unavailable; please select and copy manually.",
      ),
    );
  }
}
async function loadTransport() {
  const own = ++transportGeneration;
  transportError.value = "";
  try {
    const data = await request<Transport>(prefix.value + "/transport");
    if (live && own === transportGeneration) transport.value = data;
  } catch (e) {
    if (live && own === transportGeneration)
      transportError.value = (e as Error).message;
  }
}
async function loadRefs() {
  const own = ++refsGeneration;
  const referenceAtStart = selectedRef.value;
  refsBusy.value = true;
  refsError.value = "";
  try {
    const data = await request<{ items: { name: string; commit: string }[] }>(
      prefix.value + "/refs",
    );
    if (!live || own !== refsGeneration) return;
    refs.value = data.items;
    const defaultRef =
      "refs/heads/" + (props.repository.default_branch || "main");
    if (
      selectedRef.value === referenceAtStart &&
      !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(selectedRef.value) &&
      data.items.length &&
      !data.items.some((r) => r.name === selectedRef.value)
    )
      selectedRef.value =
        data.items.find((r) => r.name === defaultRef)?.name ||
        data.items[0].name;
  } catch (e) {
    if (live && own === refsGeneration) refsError.value = (e as Error).message;
  } finally {
    if (live && own === refsGeneration) refsBusy.value = false;
  }
}
async function loadTree(nextPath = "", reference = selectedRef.value) {
  const own = ++generation;
  busy.value = true;
  error.value = "";
  blob.value = null;
  try {
    const result = await request<Tree>(
      prefix.value + "/tree" + query({ ref: reference, path: nextPath }),
    );
    if (!live || own !== generation) return;
    tree.value = result;
    path.value = nextPath;
  } catch (e) {
    if (live && own === generation) error.value = (e as Error).message;
  } finally {
    if (live && own === generation) busy.value = false;
  }
}
async function openEntry(entry: Entry) {
  if (entry.type === "tree") {
    await loadTree(entry.path, tree.value?.commit || selectedRef.value);
    return;
  }
  if (entry.type !== "blob") {
    ElMessage.info(
      entry.type === "symlink"
        ? t(
            "符号链接不在浏览器中展开，避免读取仓库外内容。",
            "Symlinks are not expanded in browser to prevent reading outside the repository.",
          )
        : t("子模块请使用 Git 客户端访问。", "Please access submodules via a Git client."),
    );
    return;
  }
  const own = ++generation;
  busy.value = true;
  error.value = "";
  try {
    const data = await request<Blob>(
      prefix.value +
        "/blob" +
        query({
          ref: tree.value?.commit || selectedRef.value,
          path: entry.path,
          partial: "1",
        }),
    );
    if (live && own === generation) blob.value = data;
  } catch (e) {
    if (live && own === generation) error.value = (e as Error).message;
  } finally {
    if (live && own === generation) busy.value = false;
  }
}
async function loadCommits(more = false) {
  const own = ++generation;
  busy.value = true;
  error.value = "";
  try {
    const result = await request<{
      commit: string;
      items: Commit[];
      next_cursor: string;
    }>(
      prefix.value +
        "/commits" +
        query({
          ref: more ? commitSnapshot.value : selectedRef.value,
          cursor: more ? cursor.value : "",
          limit: "30",
        }),
    );
    if (!live || own !== generation) return;
    commits.value = more ? [...commits.value, ...result.items] : result.items;
    cursor.value = result.next_cursor;
    commitSnapshot.value = result.commit;
    if (!more && result.items.length) {
      head.value = result.items[0].sha;
      base.value = result.items[0].parents[0] || "";
    }
  } catch (e) {
    if (live && own === generation) error.value = (e as Error).message;
  } finally {
    if (live && own === generation) busy.value = false;
  }
}
function formatRefOption(r: { name: string; commit: string }) {
  const shortName = r.name
    .replace(/^refs\/heads\//, "")
    .replace(/^refs\/tags\//, t("标签: ", "Tag: "));
  return `${shortName} (${r.commit.slice(0, 7)})`;
}
function formatCommitOption(c: Commit) {
  const subject = c.message.split("\n")[0].trim();
  return `${c.sha.slice(0, 7)} · ${subject}`;
}
async function ensureCommitsLoaded() {
  if (commits.value.length > 0) return;
  const own = ++diffCommitsGeneration;
  try {
    const result = await request<{
      commit: string;
      items: Commit[];
      next_cursor: string;
    }>(
      prefix.value +
        "/commits" +
        query({
          ref: selectedRef.value,
          cursor: "",
          limit: "30",
        }),
    );
    if (!live || own !== diffCommitsGeneration) return;
    if (commits.value.length === 0) {
      commits.value = result.items;
      cursor.value = result.next_cursor;
      commitSnapshot.value = result.commit;
    }
    if (result.items.length) {
      if (!head.value) head.value = result.items[0].sha;
      if (!base.value) base.value = result.items[0].parents[0] || "";
    }
  } catch {
    // Non-fatal: manual input/refs still work in compare selectors
  }
}
function swapRevisions() {
  const wasCompared = compared.value;
  const prevBase = base.value;
  base.value = head.value;
  head.value = prevBase;
  clearComparison();
  if (wasCompared && base.value.trim() && head.value.trim()) {
    void compare();
  }
}
async function compare() {
  if (!base.value.trim() || !head.value.trim()) {
    error.value = t(
      "请填写基础版本和目标版本的完整 SHA 或分支 / Tag。",
      "Please enter full SHA or branch/tag for both base and head revisions.",
    );
    return;
  }
  const own = ++generation;
  busy.value = true;
  diffBusy.value = true;
  error.value = "";
  compared.value = false;
  patch.value = "";
  try {
    const data = await request<{ base: string; head: string; patch: string }>(
      prefix.value +
        "/diff" +
        query({ base: base.value.trim(), head: head.value.trim() }),
    );
    if (!live || own !== generation) return;
    patch.value = data.patch;
    compared.value = true;
  } catch (e) {
    if (live && own === generation) error.value = (e as Error).message;
  } finally {
    if (live && own === generation) {
      busy.value = false;
      diffBusy.value = false;
    }
  }
}
function changeSection(next: string) {
  section.value = next;
  error.value = "";
  generation++;
  busy.value = false;
  diffBusy.value = false;
  if (next === "code") loadTree(path.value);
  if (next === "commits") loadCommits();
  if (next === "diff") void ensureCommitsLoaded();
}
function changeRef() {
  path.value = "";
  tree.value = null;
  blob.value = null;
  commits.value = [];
  cursor.value = "";
  commitSnapshot.value = "";
  patch.value = "";
  compared.value = false;
  diffBusy.value = false;
  diffCommitsGeneration++;
  base.value = "";
  head.value = selectedRef.value;
  if (section.value === "code") loadTree();
  else if (section.value === "commits") loadCommits();
  else if (section.value === "diff") {
    generation++;
    busy.value = false;
    head.value = selectedRef.value;
    error.value = "";
    void ensureCommitsLoaded();
  } else {
    generation++;
    busy.value = false;
    head.value = selectedRef.value;
    error.value = "";
  }
}
async function refresh() {
  if (busy.value || refsBusy.value) return;
  await loadRefs();
  if (!live) return;
  await loadTransport();
  if (!live) return;
  if (section.value === "commits") await loadCommits();
  else if (section.value === "code") await loadTree(path.value);
  else if (section.value === "diff") {
    commits.value = [];
    await ensureCommitsLoaded();
  }
}
function inspectCommit(commit: Commit) {
  selectedRef.value = commit.sha;
  section.value = "code";
  changeRef();
}
function clearComparison() {
  generation++;
  busy.value = false;
  diffBusy.value = false;
  patch.value = "";
  compared.value = false;
  error.value = "";
}
function compareCommit(commit: Commit) {
  clearComparison();
  section.value = "diff";
  base.value = commit.parents[0] || "";
  head.value = commit.sha;
  void ensureCommitsLoaded();
  if (base.value) compare();
  else {
    error.value = t(
      "首次提交没有父版本，请选择其他基础版本进行比较。",
      "Initial commit has no parent; select another base revision to compare.",
    );
    patch.value = "";
    compared.value = false;
  }
}
onMounted(async () => {
  if (!ready.value) return;
  await loadRefs();
  if (live) {
    await Promise.all([
      section.value === "code"
        ? loadTree(path.value)
        : section.value === "commits"
          ? loadCommits()
          : section.value === "diff"
            ? ensureCommitsLoaded()
            : Promise.resolve(),
      loadTransport(),
    ]);
  }
});
onUnmounted(() => {
  live = false;
  generation++;
  diffCommitsGeneration++;
});
</script>
<template>
  <div class="repository-browser">
    <Empty
      v-if="!ready"
      :title="t('仓库尚未就绪', 'Repository Not Ready')"
      :description="
        t(
          `当前状态：${tStatus(repository.status)}。请等待仓库初始化完成后重新打开；若初始化失败，请检查操作记录。`,
          `Current status: ${tStatus(repository.status)}. Wait for initialization to complete or check operation logs if failed.`,
        )
      "
      icon="GitBranch"
    />
    <template v-else>
      <section class="clone-panel">
        <div class="clone-heading">
          <el-tooltip
            :content="
              t(
                'HTTPS/SSH 克隆地址说明：此处展示 Git HTTPS 克隆地址，认证密码请使用项目个人访问令牌（PAT）；如需免密克隆与推送，请在右侧管理面板配置 SSH 公钥后使用 Git SSH 地址',
                'HTTPS/SSH Clone Info: use a project Personal Access Token (PAT) for Git HTTPS, or configure an SSH key for passwordless Git SSH',
              )
            "
            placement="top"
          >
            <span class="inline"
              ><Icon name="LockKeyhole" :size="15" /><b
                >{{ t("私有仓库 · HTTPS / SSH 克隆地址", "Private Repository · HTTPS / SSH Clone URL") }}</b
              ></span
            >
          </el-tooltip>
          <el-tooltip
            :content="
              t(
                '签发个人访问令牌（用于 Git HTTPS 克隆/推送）或登记 SSH 公钥（用于 Git SSH 免密克隆/推送）',
                'Issue Personal Access Tokens (for Git HTTPS) or register SSH public keys (for passwordless Git SSH)',
              )
            "
            placement="top"
          >
            <button class="text-button" @click="emit('tokens')">
              {{ t("管理访问令牌与 SSH 公钥 →", "Manage Tokens & SSH Keys →") }}
            </button>
          </el-tooltip>
        </div>
        <div v-if="transport" class="clone-command">
          <code>{{ cloneCommand }}</code>
          <el-tooltip :content="t('复制 Git HTTPS 克隆命令', 'Copy Git HTTPS clone command')" placement="top">
            <button
              class="btn"
              :aria-label="t('复制克隆命令', 'Copy clone command')"
              @click="copy(cloneCommand)"
            >
              <Icon name="ClipboardCheck" :size="16" />{{ t("复制", "Copy") }}
            </button>
          </el-tooltip>
        </div>
        <p v-if="transport">
          {{ t("使用 Git HTTPS 认证时，用户名填写", "For Git HTTPS authentication, use username") }}
          <code>{{ transport.username }}</code
          >{{
            t(
              "，密码填写该项目的个人访问令牌（PAT）；请勿将令牌写入 URL。若偏好免密推送拉取，可在令牌面板添加 SSH 公钥。",
              " and your project PAT as the password; never embed tokens in the URL. Add an SSH key in the tokens panel for passwordless Git.",
            )
          }}
        </p>
        <p v-if="transportError" class="transport-error">
          {{ transportError }}
          <button class="text-button" @click="loadTransport">
            {{ t("重试连接信息", "Retry Transport") }}
          </button>
        </p>
        <el-tooltip
          v-if="transport"
          :content="
            t(
              '分支保护：禁止向主分支强推或未经评审直接推送，确保所有变更经过合并请求审批与检查门禁',
              'Branch protection blocks direct push and force-push to main so changes go through merge requests and check gates',
            )
          "
          placement="top"
        >
          <p class="protection-note">
            <Icon name="ShieldCheck" :size="14" />{{ protectionText
            }}<span v-if="!transport.push_allowed">{{ t("当前账号为只读权限。", "Read-only access for current user.") }}</span>
          </p>
        </el-tooltip>
      </section>
      <div class="browser-toolbar">
        <div class="tabs">
          <button
            v-for="item in browserTabs"
            :key="item[0]"
            :class="{ active: section === item[0] }"
            @click="changeSection(item[0])"
          >
            {{ item[1] }}
          </button>
        </div>
        <div class="ref-control">
          <Icon name="GitBranch" :size="16" /><select
            v-model="selectedRef"
            :aria-label="t('浏览分支或 Tag', 'Browse branch or tag')"
            :disabled="busy || refsBusy"
            @change="changeRef"
          >
            <option v-if="referenceIsCommit" :value="selectedRef">
              {{ selectedRef.length === 40 ? short(selectedRef) : selectedRef }}
            </option>
            <option v-for="r in refs" :key="r.name" :value="r.name">
              {{
                r.name.replace("refs/heads/", "").replace("refs/tags/", t("标签: ", "Tag: "))
              }}
            </option></select
          ><button
            class="icon-button"
            :aria-label="t('刷新仓库内容', 'Refresh repository content')"
            :disabled="busy || refsBusy"
            @click="refresh"
          >
            <Icon name="RefreshCw" :size="16" />
          </button>
        </div>
      </div>
      <div v-if="refsError" class="notice warning" role="alert">
        {{ t("分支列表读取失败：", "Failed to load refs: ") }}{{ refsError }}
        <button class="text-button" @click="loadRefs">{{ t("重试", "Retry") }}</button>
      </div>
      <div v-if="error" class="notice danger" role="alert">{{ error }}</div>
      <p v-if="busy || refsBusy" class="loading-line" role="status">
        {{ t("正在读取仓库…", "Loading repository…") }}
      </p>
      <template v-if="section === 'code'">
        <div class="path-bar">
          <button
            class="link"
            :disabled="busy"
            @click="loadTree('', tree?.commit || selectedRef)"
          >
            {{ repository.name }}</button
          ><template v-for="crumb in crumbs" :key="crumb.path"
            ><span>/</span
            ><button
              class="link"
              :disabled="busy"
              @click="loadTree(crumb.path, tree?.commit || selectedRef)"
            >
              {{ crumb.name }}
            </button></template
          ><code v-if="tree?.commit" class="snapshot">{{
            short(tree.commit)
          }}</code>
        </div>
        <div v-if="blob" class="blob-view">
          <header>
            <span class="inline"
              ><Icon name="FileCode2" :size="16" /><b>{{ blob.path }}</b
              ><small>{{ size(blob.size) }}</small></span
            >
            <div class="blob-actions">
              <button
                v-if="blob.content !== undefined"
                type="button"
                class="btn small"
                @click="copy(blob.content)"
              >
                <Icon name="ClipboardCheck" :size="14" />{{ t("复制内容", "Copy") }}
              </button>
              <a
                class="btn small"
                :href="rawDownloadUrl"
                :download="rawDownloadFilename"
              >
                <Icon name="Download" :size="14" />{{ t("下载原文件", "Download Raw") }}
              </a>
              <button type="button" class="text-button" @click="blob = null">
                {{ t("返回目录", "Back to Tree") }}
              </button>
            </div>
          </header>
          <div v-if="blob.binary" class="notice info blob-notice">
            <span>
              {{
                t(
                  "该文件为二进制文件（如编译产物或静态资源），无法作为文本展示，可点击「下载文件」获取。",
                  "This is a binary file (such as a compiled artifact or static asset) and cannot be displayed as text. Click Download File to retrieve it.",
                )
              }}
            </span>
            <a
              class="btn primary small"
              :href="rawDownloadUrl"
              :download="rawDownloadFilename"
            >
              <Icon name="Download" :size="14" />{{ t("下载文件", "Download File") }}
            </a>
          </div>
          <template v-else-if="blob.content !== undefined">
            <div v-if="blob.truncated" class="notice warning blob-truncated">
              <Icon name="TriangleAlert" :size="15" />
              <span>
                {{
                  t(
                    `文件较大（共 ${size(blob.size)}），当前已展示前 256 KiB 文本内容，点击右上角「下载原文件」可获取完整内容。`,
                    `File is large (${size(blob.size)} total). Showing the first 256 KiB of text; click Download Raw in the top right to download the full file.`,
                  )
                }}
              </span>
            </div>
            <div class="code-viewer">
              <table class="code-table">
                <tbody>
                  <tr v-for="(line, idx) in codeLines" :key="idx">
                    <td class="code-line-num">{{ idx + 1 }}</td>
                    <td class="code-line-text">{{ line }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </template>
          <div v-else class="notice info blob-notice">
            <span>
              {{
                t(
                  "文件超过文本预览范围，请点击下载原文件或使用 Git 客户端查看完整内容。",
                  "File exceeds text preview limit; download the raw file or use a Git client to view full contents.",
                )
              }}
            </span>
            <a
              class="btn primary small"
              :href="rawDownloadUrl"
              :download="rawDownloadFilename"
            >
              <Icon name="Download" :size="14" />{{ t("下载原文件", "Download Raw") }}
            </a>
          </div>
        </div>
        <template v-else-if="tree"
          ><Empty
            v-if="tree.empty"
            :title="t('等待第一份代码', 'Waiting for First Commit')"
            :description="
              t(
                '仓库已准备好。创建该项目的 Git 写入令牌后，即可使用 Git 客户端提交代码。',
                'Repository is ready. Create a Git write token for this project to push code using a Git client.',
              )
            "
            icon="GitBranch"
          />
          <div v-else class="tree-list">
            <button
              v-if="path"
              class="tree-row"
              :disabled="busy"
              @click="
                loadTree(path.split('/').slice(0, -1).join('/'), tree.commit)
              "
            >
              <Icon name="Folder" :size="17" /><span>..</span></button
            ><button
              v-for="entry in tree.entries"
              :key="entry.path"
              class="tree-row"
              :disabled="busy"
              @click="openEntry(entry)"
            >
              <Icon
                :name="
                  entry.type === 'tree'
                    ? 'Folder'
                    : entry.type === 'symlink'
                      ? 'Link'
                      : entry.type === 'submodule'
                        ? 'GitFork'
                        : 'FileCode2'
                "
                :size="17"
              /><span>{{ entry.name }}</span
              ><small>{{
                entry.type === "tree"
                  ? t("目录", "Directory")
                  : entry.type === "symlink"
                    ? t("符号链接", "Symlink")
                    : entry.type === "submodule"
                      ? t("子模块", "Submodule")
                      : size(entry.size)
              }}</small>
            </button>
            <p v-if="!tree.entries.length" class="muted">{{ t("此目录为空。", "This directory is empty.") }}</p>
          </div></template
        >
      </template>
      <template v-else-if="section === 'commits'"
        ><div v-if="commitSnapshot" class="history-snapshot">
          {{ t("历史快照", "Snapshot") }} <code>{{ short(commitSnapshot) }}</code> · {{ t("刷新后读取最新提交", "Refresh to fetch latest commits") }}
        </div>
        <Empty
          v-if="!busy && !commits.length"
          :title="t('暂无提交', 'No Commits Yet')"
          :description="t('推送第一份代码后，提交历史会显示在这里。', 'Commit history appears here after pushing your first commit.')"
          icon="GitBranch"
        />
        <article v-for="commit in commits" :key="commit.sha" class="commit-row">
          <div>
            <h4>{{ commit.message.split("\n")[0] }}</h4>
            <p>
              {{ commit.author_name }}
              <span>· {{ date(commit.committed_at) }}</span>
            </p>
            <details v-if="commit.message.includes('\n')">
              <summary>{{ t("完整提交说明", "Full Commit Message") }}</summary>
              <pre>{{ commit.message }}</pre>
            </details>
          </div>
          <div class="commit-actions">
            <el-tooltip :content="t('切换到该提交的代码快照浏览目录', 'Browse repository tree at this commit')" placement="top">
              <button class="code-chip" @click="inspectCommit(commit)">
                {{ short(commit.sha) }}
              </button>
            </el-tooltip>
            <el-tooltip :content="t('与父提交对比本次提交的代码改动差异', 'Compare diff against parent commit')" placement="top">
              <button class="text-button" @click="compareCommit(commit)">
                {{ t("查看差异", "View Diff") }}
              </button>
            </el-tooltip>
          </div>
        </article>
        <button
          v-if="cursor"
          class="btn history-more"
          :disabled="busy"
          @click="loadCommits(true)"
        >
          {{ t("加载更早提交", "Load Older Commits") }}
        </button></template
      >
      <template v-else-if="section === 'mr'">
        <MergeRequests
          :repository-id="repository.id"
          :default-branch="repository.default_branch"
        />
      </template>
      <template v-else
        ><form class="diff-form" @submit.prevent="compare">
          <label>
            {{ t("基础版本", "Base") }}
            <el-select
              v-model="base"
              filterable
              allow-create
              default-first-option
              clearable
              :placeholder="t('选择或输入分支、标签、提交 SHA', 'Select or enter branch, tag, or SHA')"
              @change="clearComparison"
            >
              <el-option-group
                v-if="refs.length"
                :label="t('分支 / 标签', 'Branches / Tags')"
              >
                <el-option
                  v-for="r in refs"
                  :key="'base-ref-' + r.name"
                  :label="formatRefOption(r)"
                  :value="r.name"
                />
              </el-option-group>
              <el-option-group
                v-if="commits.length"
                :label="t('最近提交', 'Recent Commits')"
              >
                <el-option
                  v-for="c in commits"
                  :key="'base-commit-' + c.sha"
                  :label="formatCommitOption(c)"
                  :value="c.sha"
                />
              </el-option-group>
            </el-select>
          </label>
          <el-tooltip
            :content="t('交换基础版本与目标版本', 'Swap base and head revisions')"
            placement="top"
          >
            <button
              type="button"
              class="btn swap-btn"
              :disabled="busy"
              :aria-label="t('交换版本', 'Swap revisions')"
              @click="swapRevisions"
            >
              ⇄
            </button>
          </el-tooltip>
          <label>
            {{ t("目标版本", "Head") }}
            <el-select
              v-model="head"
              filterable
              allow-create
              default-first-option
              clearable
              :placeholder="t('选择或输入分支、标签、提交 SHA', 'Select or enter branch, tag, or SHA')"
              @change="clearComparison"
            >
              <el-option-group
                v-if="refs.length"
                :label="t('分支 / 标签', 'Branches / Tags')"
              >
                <el-option
                  v-for="r in refs"
                  :key="'head-ref-' + r.name"
                  :label="formatRefOption(r)"
                  :value="r.name"
                />
              </el-option-group>
              <el-option-group
                v-if="commits.length"
                :label="t('最近提交', 'Recent Commits')"
              >
                <el-option
                  v-for="c in commits"
                  :key="'head-commit-' + c.sha"
                  :label="formatCommitOption(c)"
                  :value="c.sha"
                />
              </el-option-group>
            </el-select>
          </label>
          <el-tooltip
            :content="t('只读对比两个分支、标签或提交之间的文本差异，不会修改任何分支', 'Read-only comparison between two branches, tags, or commits')"
            placement="top"
          >
            <button class="btn primary compare-btn" :disabled="busy">
              {{ t("比较版本", "Compare") }}
            </button>
          </el-tooltip>
        </form>
        <DiffViewer
          v-if="compared || diffBusy"
          :patch="patch"
          :loading="diffBusy"
          :empty-text="t('两个版本内容相同', 'No Differences')"
        />
        <p v-else class="muted">
          {{
            t(
              "比较仅读取仓库，不修改任何分支。二进制差异和大文件请在 Git 客户端查看。",
              "Comparisons are read-only and never modify branches. Inspect binary diffs and large files in a Git client.",
            )
          }}
        </p></template
      >
    </template>
  </div>
</template>
<style scoped>
.repository-browser {
  color: inherit;
  min-width: 0;
}
.clone-panel {
  background: #f5f8fd;
  border: 1px solid #e5eaf3;
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 22px;
}
.clone-heading,
.clone-command,
.browser-toolbar,
.ref-control,
.path-bar,
.blob-view > header,
.commit-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.clone-heading {
  flex-wrap: wrap;
}
.clone-heading b {
  font-size: 12px;
}
.clone-command {
  margin: 13px 0 10px;
}
.clone-command > code {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-size: 12px;
  line-height: 1.8;
}
.clone-command > .btn {
  flex-shrink: 0;
}
.clone-panel p {
  font-size: 11px;
  line-height: 1.9;
  color: #7c89a2;
  margin: 8px 0 0;
}
.clone-panel .transport-error {
  color: #b74b54;
}
.protection-note {
  display: flex;
  align-items: flex-start;
  gap: 5px;
}
.protection-note > svg {
  flex-shrink: 0;
  margin-top: 3px;
}
.browser-toolbar {
  border-bottom: 1px solid var(--line);
  margin-bottom: 14px;
  flex-wrap: wrap;
}
.browser-toolbar .tabs {
  margin: 0;
}
.ref-control {
  gap: 6px;
}
.ref-control > select {
  max-width: 250px;
  min-width: 120px;
  font-size: 12px;
  padding: 7px 24px 7px 8px;
}
.path-bar {
  justify-content: flex-start;
  flex-wrap: wrap;
  padding: 12px 0;
  font-size: 12px;
}
.snapshot {
  margin-left: auto;
  color: #8b96ab;
}
.tree-list {
  border: 1px solid var(--line);
  border-radius: 6px;
  overflow: hidden;
}
.tree-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 12px 14px;
  background: #fff;
  text-align: left;
  border: 0;
  border-bottom: 1px solid var(--line);
  font: inherit;
  font-size: 12px;
  color: inherit;
}
.tree-row:last-child {
  border-bottom: 0;
}
.tree-row:hover {
  background: #f7f9fe;
}
.tree-row > svg {
  color: #7187b7;
  flex-shrink: 0;
}
.tree-row > span {
  overflow-wrap: anywhere;
}
.tree-row > small {
  margin-left: auto;
  color: #929db2;
  flex-shrink: 0;
}
.blob-view {
  border: 1px solid var(--line);
  border-radius: 6px;
  overflow: hidden;
  background: #fff;
}
.blob-view > header {
  padding: 10px 14px;
  background: #f7f9fd;
  border-bottom: 1px solid var(--line);
  font-size: 12px;
  flex-wrap: wrap;
}
.blob-view header b {
  overflow-wrap: anywhere;
}
.blob-view header small {
  color: #8b96ab;
  flex-shrink: 0;
}
.blob-view header > .inline {
  flex-wrap: wrap;
}
.blob-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.blob-notice {
  margin: 14px;
  justify-content: space-between;
  flex-wrap: wrap;
}
.blob-truncated {
  margin: 0;
  border: 0;
  border-bottom: 1px solid #ffe9b8;
  border-radius: 0;
}
.code-viewer {
  overflow: auto;
  max-height: 620px;
  background: #fcfdff;
}
.code-table {
  width: 100%;
  border-collapse: collapse;
  font:
    12px/1.65 ui-monospace,
    SFMono-Regular,
    Menlo,
    Monaco,
    Consolas,
    monospace;
  color: #1e293b;
  tab-size: 4;
}
.code-table tbody tr:hover {
  background: #f4f7fc;
}
.code-table td {
  border-bottom: 0;
  padding: 0 12px;
  line-height: 1.65;
  vertical-align: top;
}
.code-table td.code-line-num {
  width: 52px;
  min-width: 52px;
  padding: 0 12px 0 8px;
  text-align: right;
  color: #94a3b8;
  font-size: 11px;
  user-select: none;
  background: #f8fafc;
  border-right: 1px solid #e6ebf5;
}
.code-table td.code-line-text {
  white-space: pre;
  color: #1e293b;
}
.loading-line,
.history-snapshot {
  font-size: 11px;
  color: #8a96ad;
  padding: 8px 0;
}
.commit-row {
  padding: 17px 0;
  border-bottom: 1px solid var(--line);
  align-items: flex-start;
}
.commit-row > div:first-child {
  min-width: 0;
}
.commit-row h4 {
  font-size: 13px;
  margin: 0 0 7px;
  line-height: 1.6;
  overflow-wrap: anywhere;
}
.commit-row p {
  font-size: 11px;
  color: #73819d;
  margin: 0;
}
.commit-row p span {
  color: #9aa4b6;
}
.commit-row details {
  margin-top: 10px;
  font-size: 11px;
  color: #71809e;
}
.commit-row pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.commit-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}
.commit-actions > .code-chip {
  border: 0;
}
.history-more {
  margin: 16px 0;
}
.diff-form {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  margin: 20px 0;
}
.diff-form > label {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 12px;
  font-weight: 500;
  color: #464f66;
}
.diff-form > .swap-btn {
  min-height: 38px;
  padding: 0 12px;
  font-size: 15px;
  flex-shrink: 0;
}
.diff-form > .compare-btn {
  min-height: 38px;
  flex-shrink: 0;
}
.muted {
  font-size: 12px;
  line-height: 1.9;
}
@media (max-width: 760px) {
  .clone-panel {
    padding: 12px;
  }
  .browser-toolbar {
    align-items: stretch;
  }
  .ref-control {
    width: 100%;
    margin-bottom: 10px;
  }
  .ref-control > select {
    flex: 1;
    max-width: none;
  }
  .clone-command {
    align-items: flex-start;
  }
  .commit-row {
    flex-direction: column;
  }
  .commit-actions {
    align-self: flex-end;
  }
  .diff-form {
    flex-wrap: wrap;
  }
  .diff-form > label {
    flex-basis: 100%;
  }
  .diff-form > .swap-btn {
    align-self: center;
  }
  .diff-form > .compare-btn {
    flex: 1;
  }
  .blob-view > header {
    align-items: flex-start;
  }
  .code-table {
    font-size: 11px;
  }
  .code-table td.code-line-num {
    width: 40px;
    min-width: 40px;
    padding: 0 8px 0 6px;
  }
}
</style>
