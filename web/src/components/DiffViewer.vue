<script setup lang="ts">
import { computed, ref, watch } from "vue";
import Icon from "./Icon.vue";
import Empty from "./Empty.vue";
import { t } from "../utils/i18n";

const props = withDefaults(
  defineProps<{
    patch: string;
    loading?: boolean;
    emptyText?: string;
  }>(),
  {
    loading: false,
    emptyText: "",
  },
);

type DiffFileStatus = "added" | "deleted" | "modified" | "renamed" | "binary";

type SplitRow =
  | {
      kind: "hunk";
      header: string;
    }
  | {
      kind: "ctx";
      leftNum: number;
      leftText: string;
      rightNum: number;
      rightText: string;
    }
  | {
      kind: "change";
      leftNum: number | null;
      leftText: string;
      leftType: "del" | "empty";
      rightNum: number | null;
      rightText: string;
      rightType: "add" | "empty";
    };

type UnifiedRow =
  | {
      kind: "hunk";
      header: string;
    }
  | {
      kind: "line";
      oldNum: number | null;
      newNum: number | null;
      type: "ctx" | "del" | "add";
      text: string;
    };

type DiffHunk = {
  header: string;
  splitRows: SplitRow[];
  unifiedRows: UnifiedRow[];
};

type DiffFile = {
  key: string;
  oldPath: string;
  newPath: string;
  displayPath: string;
  status: DiffFileStatus;
  binary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
};

type BufferedLine = {
  num: number;
  text: string;
};

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/;

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\")
      .replace(/\\t/g, "\t");
  }
  return trimmed;
}

function stripDiffPrefix(raw: string): string {
  const clean = unquoteGitPath(raw);
  if (clean === "/dev/null") return "/dev/null";
  if (clean.startsWith("a/") || clean.startsWith("b/")) return clean.slice(2);
  return clean;
}

function parseDiffGitLine(line: string): { oldPath: string; newPath: string } {
  const rest = line.slice("diff --git ".length).trim();
  if (rest.startsWith('"')) {
    const firstEnd = rest.indexOf('" ', 1);
    if (firstEnd > 0) {
      return {
        oldPath: stripDiffPrefix(rest.slice(0, firstEnd + 1)),
        newPath: stripDiffPrefix(rest.slice(firstEnd + 2)),
      };
    }
  }
  const bMarker = rest.indexOf(" b/");
  if (bMarker > 0) {
    return {
      oldPath: stripDiffPrefix(rest.slice(0, bMarker)),
      newPath: stripDiffPrefix(rest.slice(bMarker + 1)),
    };
  }
  const parts = rest.split(/\s+/);
  return {
    oldPath: stripDiffPrefix(parts[0] || ""),
    newPath: stripDiffPrefix(parts[1] || parts[0] || ""),
  };
}

function parseBinaryLine(line: string): { oldPath: string; newPath: string } | null {
  if (!line.startsWith("Binary files ") || !line.endsWith(" differ")) {
    return null;
  }
  const inner = line.slice("Binary files ".length, -" differ".length);
  const sep = inner.indexOf(" and ");
  if (sep < 0) return null;
  return {
    oldPath: stripDiffPrefix(inner.slice(0, sep)),
    newPath: stripDiffPrefix(inner.slice(sep + 5)),
  };
}

function flushChangeBuffers(
  delBuf: BufferedLine[],
  addBuf: BufferedLine[],
  splitRows: SplitRow[],
) {
  if (!delBuf.length && !addBuf.length) return;
  const count = Math.max(delBuf.length, addBuf.length);
  for (let i = 0; i < count; i++) {
    const d = delBuf[i];
    const a = addBuf[i];
    splitRows.push({
      kind: "change",
      leftNum: d ? d.num : null,
      leftText: d ? d.text : "",
      leftType: d ? "del" : "empty",
      rightNum: a ? a.num : null,
      rightText: a ? a.text : "",
      rightType: a ? "add" : "empty",
    });
  }
  delBuf.length = 0;
  addBuf.length = 0;
}

function parseUnifiedDiff(patchText: string): DiffFile[] {
  if (!patchText || !patchText.trim()) return [];
  const rawLines = patchText.replace(/\r\n/g, "\n").split("\n");
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }

  const files: DiffFile[] = [];

  type WorkingFile = {
    oldPath: string;
    newPath: string;
    hasNewMode: boolean;
    hasDeletedMode: boolean;
    hasRename: boolean;
    binary: boolean;
    additions: number;
    deletions: number;
    hunks: DiffHunk[];
  };

  let currentFile: WorkingFile | null = null;
  let currentHunk: DiffHunk | null = null;
  let inHeader = true;
  let oldLine = 0;
  let newLine = 0;
  let remainingOld = 0;
  let remainingNew = 0;
  const delBuf: BufferedLine[] = [];
  const addBuf: BufferedLine[] = [];

  function finalizeHunk() {
    if (currentFile && currentHunk) {
      flushChangeBuffers(delBuf, addBuf, currentHunk.splitRows);
      currentFile.hunks.push(currentHunk);
      currentHunk = null;
    }
  }

  function finalizeFile(): null {
    finalizeHunk();
    if (!currentFile) return null;
    let status: DiffFileStatus = "modified";
    if (currentFile.binary) {
      status = "binary";
    } else if (currentFile.hasNewMode || currentFile.oldPath === "/dev/null") {
      status = "added";
    } else if (currentFile.hasDeletedMode || currentFile.newPath === "/dev/null") {
      status = "deleted";
    } else if (
      currentFile.hasRename ||
      (currentFile.oldPath &&
        currentFile.newPath &&
        currentFile.oldPath !== currentFile.newPath)
    ) {
      status = "renamed";
    }

    let displayPath = currentFile.newPath || currentFile.oldPath;
    if (status === "deleted" && currentFile.oldPath && currentFile.oldPath !== "/dev/null") {
      displayPath = currentFile.oldPath;
    } else if (
      status === "renamed" &&
      currentFile.oldPath &&
      currentFile.newPath &&
      currentFile.oldPath !== currentFile.newPath
    ) {
      displayPath = `${currentFile.oldPath} → ${currentFile.newPath}`;
    } else if (currentFile.newPath === "/dev/null" && currentFile.oldPath) {
      displayPath = currentFile.oldPath;
    }

    files.push({
      key: `${files.length}:${displayPath}`,
      oldPath: currentFile.oldPath,
      newPath: currentFile.newPath,
      displayPath,
      status,
      binary: currentFile.binary,
      additions: currentFile.additions,
      deletions: currentFile.deletions,
      hunks: currentFile.hunks,
    });
    return null;
  }

  function startNewFile(oldPath = "", newPath = ""): WorkingFile {
    currentFile = finalizeFile();
    inHeader = true;
    remainingOld = 0;
    remainingNew = 0;
    return {
      oldPath,
      newPath,
      hasNewMode: false,
      hasDeletedMode: false,
      hasRename: false,
      binary: false,
      additions: 0,
      deletions: 0,
      hunks: [],
    };
  }

  for (const line of rawLines) {
    if (line.startsWith("diff --git ")) {
      const parsed = parseDiffGitLine(line);
      currentFile = startNewFile(parsed.oldPath, parsed.newPath);
      continue;
    }

    if (!currentFile && line.startsWith("--- ")) {
      currentFile = startNewFile(stripDiffPrefix(line.slice(4)), "");
      continue;
    }

    if (!currentFile) continue;

    if (inHeader) {
      if (line.startsWith("new file mode ")) {
        currentFile.hasNewMode = true;
        continue;
      }
      if (line.startsWith("deleted file mode ")) {
        currentFile.hasDeletedMode = true;
        continue;
      }
      if (line.startsWith("rename from ")) {
        currentFile.hasRename = true;
        currentFile.oldPath = stripDiffPrefix(line.slice("rename from ".length));
        continue;
      }
      if (line.startsWith("rename to ")) {
        currentFile.hasRename = true;
        currentFile.newPath = stripDiffPrefix(line.slice("rename to ".length));
        continue;
      }
      if (line.startsWith("--- ")) {
        currentFile.oldPath = stripDiffPrefix(line.slice(4));
        continue;
      }
      if (line.startsWith("+++ ")) {
        currentFile.newPath = stripDiffPrefix(line.slice(4));
        continue;
      }
      if (line === "GIT binary patch") {
        currentFile.binary = true;
        continue;
      }
      const binPaths = parseBinaryLine(line);
      if (binPaths) {
        currentFile.binary = true;
        if (!currentFile.oldPath) currentFile.oldPath = binPaths.oldPath;
        if (!currentFile.newPath) currentFile.newPath = binPaths.newPath;
        continue;
      }
      if (!line.startsWith("@@ ")) {
        continue;
      }
    }

    if (line.startsWith("@@ ")) {
      const match = HUNK_RE.exec(line);
      if (match) {
        finalizeHunk();
        inHeader = false;
        oldLine = Number(match[1]);
        remainingOld = match[2] !== undefined ? Number(match[2]) : 1;
        newLine = Number(match[3]);
        remainingNew = match[4] !== undefined ? Number(match[4]) : 1;
        currentHunk = {
          header: line,
          splitRows: [{ kind: "hunk", header: line }],
          unifiedRows: [{ kind: "hunk", header: line }],
        };
        continue;
      }
    }

    if (!currentHunk) {
      const match = HUNK_RE.exec(line);
      if (match) {
        inHeader = false;
        oldLine = Number(match[1]);
        remainingOld = match[2] !== undefined ? Number(match[2]) : 1;
        newLine = Number(match[3]);
        remainingNew = match[4] !== undefined ? Number(match[4]) : 1;
        currentHunk = {
          header: line,
          splitRows: [{ kind: "hunk", header: line }],
          unifiedRows: [{ kind: "hunk", header: line }],
        };
      }
      continue;
    }

    if (line.startsWith("\\ ")) {
      continue;
    }

    if (line.startsWith("-")) {
      if (addBuf.length > 0) {
        flushChangeBuffers(delBuf, addBuf, currentHunk.splitRows);
      }
      const text = line.slice(1);
      const lineNo = oldLine++;
      if (remainingOld > 0) remainingOld--;
      delBuf.push({ num: lineNo, text });
      currentFile.deletions++;
      currentHunk.unifiedRows.push({
        kind: "line",
        oldNum: lineNo,
        newNum: null,
        type: "del",
        text,
      });
      continue;
    }

    if (line.startsWith("+")) {
      const text = line.slice(1);
      const lineNo = newLine++;
      if (remainingNew > 0) remainingNew--;
      addBuf.push({ num: lineNo, text });
      currentFile.additions++;
      currentHunk.unifiedRows.push({
        kind: "line",
        oldNum: null,
        newNum: lineNo,
        type: "add",
        text,
      });
      continue;
    }

    if (line.startsWith(" ") || line === "") {
      flushChangeBuffers(delBuf, addBuf, currentHunk.splitRows);
      const text = line.startsWith(" ") ? line.slice(1) : "";
      const leftNo = oldLine++;
      const rightNo = newLine++;
      if (remainingOld > 0) remainingOld--;
      if (remainingNew > 0) remainingNew--;
      currentHunk.splitRows.push({
        kind: "ctx",
        leftNum: leftNo,
        leftText: text,
        rightNum: rightNo,
        rightText: text,
      });
      currentHunk.unifiedRows.push({
        kind: "line",
        oldNum: leftNo,
        newNum: rightNo,
        type: "ctx",
        text,
      });
    }
  }

  currentFile = finalizeFile();
  return files;
}

const mode = ref<"split" | "unified">("split");
const collapsed = ref<Record<string, boolean>>({});

const files = computed(() => parseUnifiedDiff(props.patch));

const totalAdditions = computed(() =>
  files.value.reduce((sum, file) => sum + file.additions, 0),
);
const totalDeletions = computed(() =>
  files.value.reduce((sum, file) => sum + file.deletions, 0),
);
const allCollapsed = computed(
  () =>
    files.value.length > 0 &&
    files.value.every((file) => Boolean(collapsed.value[file.key])),
);

watch(
  () => props.patch,
  () => {
    collapsed.value = {};
  },
);

function toggleFile(key: string) {
  collapsed.value[key] = !collapsed.value[key];
}

function toggleAll() {
  const next = !allCollapsed.value;
  const updated: Record<string, boolean> = {};
  for (const file of files.value) {
    updated[file.key] = next;
  }
  collapsed.value = updated;
}

function statusLabel(status: DiffFileStatus): string {
  switch (status) {
    case "added":
      return t("新增", "Added");
    case "deleted":
      return t("删除", "Deleted");
    case "renamed":
      return t("重命名", "Renamed");
    case "binary":
      return t("二进制", "Binary");
    default:
      return t("修改", "Modified");
  }
}
</script>

<template>
  <div class="diff-viewer">
    <div v-if="loading" class="diff-loading" role="status">
      <Icon name="RefreshCw" :size="15" class="spin-icon" />
      <span>{{ t("正在加载代码差异…", "Loading code diff…") }}</span>
    </div>

    <Empty
      v-else-if="!files.length"
      :title="emptyText || t('暂无代码差异', 'No Differences')"
      :description="
        t(
          '当前对比版本之间没有可显示的文本代码变更。',
          'No text code changes to display between these revisions.',
        )
      "
      icon="GitCompareArrows"
    />

    <template v-else>
      <div class="diff-toolbar">
        <div class="diff-summary">
          <Icon name="GitCompareArrows" :size="15" />
          <span>
            {{
              t(
                `共 ${files.length} 个变更文件`,
                `${files.length} changed ${files.length === 1 ? "file" : "files"}`,
              )
            }}
          </span>
          <span class="diff-sep">·</span>
          <span class="stat-add">+{{ totalAdditions }}</span>
          <span class="diff-sep">/</span>
          <span class="stat-del">-{{ totalDeletions }}</span>
        </div>

        <div class="diff-toolbar-controls">
          <button
            v-if="files.length > 1"
            type="button"
            class="btn small"
            @click="toggleAll"
          >
            {{
              allCollapsed
                ? t("展开全部", "Expand All")
                : t("折叠全部", "Collapse All")
            }}
          </button>
          <div class="diff-mode-toggle" role="group" :aria-label="t('差异视图模式', 'Diff view mode')">
            <button
              type="button"
              :class="{ active: mode === 'split' }"
              @click="mode = 'split'"
            >
              {{ t("双栏对比", "Split") }}
            </button>
            <button
              type="button"
              :class="{ active: mode === 'unified' }"
              @click="mode = 'unified'"
            >
              {{ t("单栏合并", "Unified") }}
            </button>
          </div>
        </div>
      </div>

      <article v-for="file in files" :key="file.key" class="diff-file">
        <header
          class="diff-file-header"
          :class="{ collapsed: Boolean(collapsed[file.key]) }"
          @click="toggleFile(file.key)"
        >
          <div class="diff-file-meta">
            <button
              type="button"
              class="diff-collapse-btn"
              :aria-expanded="!collapsed[file.key]"
              :aria-label="
                collapsed[file.key]
                  ? t('展开文件差异', 'Expand file diff')
                  : t('折叠文件差异', 'Collapse file diff')
              "
              @click.stop="toggleFile(file.key)"
            >
              <Icon
                name="ChevronRight"
                :size="15"
                class="chevron"
                :class="{ open: !collapsed[file.key] }"
              />
            </button>
            <span class="diff-status-pill" :class="file.status">
              {{ statusLabel(file.status) }}
            </span>
            <code class="diff-file-path">{{ file.displayPath }}</code>
          </div>
          <div class="diff-file-stats">
            <span v-if="!file.binary" class="stat-add">+{{ file.additions }}</span>
            <span v-if="!file.binary" class="stat-del">-{{ file.deletions }}</span>
            <span v-else class="stat-binary">{{ t("二进制变更", "Binary") }}</span>
          </div>
        </header>

        <div v-if="!collapsed[file.key]" class="diff-file-body">
          <div v-if="file.binary && !file.hunks.length" class="diff-binary-note">
            <Icon name="Binary" :size="15" />
            <span>
              {{
                t(
                  "二进制文件变更，不支持行级文本对比。",
                  "Binary file changed; line-by-line text comparison is not available.",
                )
              }}
            </span>
          </div>

          <div v-else-if="!file.hunks.length" class="diff-binary-note">
            <Icon name="Info" :size="15" />
            <span>
              {{
                file.status === "renamed"
                  ? t("文件已重命名，文本内容未发生变更。", "File renamed with no content changes.")
                  : t("文件已变更，但没有可显示的文本行差异。", "File changed with no text hunks.")
              }}
            </span>
          </div>

          <div v-else class="diff-table-wrap">
            <table v-if="mode === 'split'" class="diff-table diff-table-split">
              <tbody>
                <template v-for="(hunk, hIdx) in file.hunks" :key="hIdx">
                  <template v-for="(row, rIdx) in hunk.splitRows" :key="rIdx">
                    <tr v-if="row.kind === 'hunk'" class="diff-hunk-row">
                      <td colspan="4" class="diff-hunk-cell">{{ row.header }}</td>
                    </tr>
                    <tr v-else-if="row.kind === 'ctx'" class="diff-row">
                      <td class="diff-num">{{ row.leftNum }}</td>
                      <td class="diff-code">
                        <span class="diff-sign">&nbsp;</span>{{ row.leftText }}
                      </td>
                      <td class="diff-num diff-side-divider">{{ row.rightNum }}</td>
                      <td class="diff-code">
                        <span class="diff-sign">&nbsp;</span>{{ row.rightText }}
                      </td>
                    </tr>
                    <tr v-else class="diff-row">
                      <td
                        class="diff-num"
                        :class="row.leftType === 'del' ? 'is-del' : 'is-empty'"
                      >
                        {{ row.leftNum ?? "" }}
                      </td>
                      <td
                        class="diff-code"
                        :class="row.leftType === 'del' ? 'is-del' : 'is-empty'"
                      >
                        <span v-if="row.leftType === 'del'" class="diff-sign">-</span>{{ row.leftText }}
                      </td>
                      <td
                        class="diff-num diff-side-divider"
                        :class="row.rightType === 'add' ? 'is-add' : 'is-empty'"
                      >
                        {{ row.rightNum ?? "" }}
                      </td>
                      <td
                        class="diff-code"
                        :class="row.rightType === 'add' ? 'is-add' : 'is-empty'"
                      >
                        <span v-if="row.rightType === 'add'" class="diff-sign">+</span>{{ row.rightText }}
                      </td>
                    </tr>
                  </template>
                </template>
              </tbody>
            </table>

            <table v-else class="diff-table diff-table-unified">
              <tbody>
                <template v-for="(hunk, hIdx) in file.hunks" :key="hIdx">
                  <template v-for="(row, rIdx) in hunk.unifiedRows" :key="rIdx">
                    <tr v-if="row.kind === 'hunk'" class="diff-hunk-row">
                      <td colspan="3" class="diff-hunk-cell">{{ row.header }}</td>
                    </tr>
                    <tr v-else class="diff-row">
                      <td
                        class="diff-num"
                        :class="{
                          'is-add': row.type === 'add',
                          'is-del': row.type === 'del',
                        }"
                      >
                        {{ row.oldNum ?? "" }}
                      </td>
                      <td
                        class="diff-num"
                        :class="{
                          'is-add': row.type === 'add',
                          'is-del': row.type === 'del',
                        }"
                      >
                        {{ row.newNum ?? "" }}
                      </td>
                      <td
                        class="diff-code"
                        :class="{
                          'is-add': row.type === 'add',
                          'is-del': row.type === 'del',
                        }"
                      >
                        <span class="diff-sign">{{
                          row.type === "add" ? "+" : row.type === "del" ? "-" : "\u00a0"
                        }}</span>{{ row.text }}
                      </td>
                    </tr>
                  </template>
                </template>
              </tbody>
            </table>
          </div>
        </div>
      </article>
    </template>
  </div>
</template>

<style scoped>
.diff-viewer {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  max-width: 100%;
}
.diff-loading {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 28px 16px;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  background: #f8fafc;
  color: #64748b;
  font-size: 12px;
}
.spin-icon {
  animation: diff-spin 1s linear infinite;
}
@keyframes diff-spin {
  to {
    transform: rotate(360deg);
  }
}
.diff-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
  padding: 9px 14px;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
}
.diff-summary {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 12px;
  font-weight: 500;
  color: #334155;
}
.diff-sep {
  color: #94a3b8;
}
.diff-toolbar-controls {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.diff-mode-toggle {
  display: inline-flex;
  padding: 2px;
  border-radius: 7px;
  background: #e2e8f0;
  gap: 2px;
}
.diff-mode-toggle > button {
  border: 0;
  background: transparent;
  color: #475569;
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 11px;
  border-radius: 5px;
  line-height: 1.4;
  transition:
    background-color 0.15s ease,
    color 0.15s ease,
    box-shadow 0.15s ease;
}
.diff-mode-toggle > button.active {
  background: #fff;
  color: #0f172a;
  font-weight: 600;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
}
.diff-file {
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  overflow: hidden;
  background: #fff;
  min-width: 0;
}
.diff-file-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 14px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
  cursor: pointer;
  user-select: none;
}
.diff-file-header.collapsed {
  border-bottom: 0;
}
.diff-file-header:hover {
  background: #f1f5f9;
}
.diff-file-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1;
}
.diff-collapse-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 0;
  background: transparent;
  padding: 2px;
  color: #64748b;
  flex-shrink: 0;
}
.chevron {
  transition: transform 0.16s ease;
}
.chevron.open {
  transform: rotate(90deg);
}
.diff-status-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 10.5px;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
}
.diff-status-pill.added {
  background: #dcfce7;
  color: #166534;
}
.diff-status-pill.deleted {
  background: #fee2e2;
  color: #991b1b;
}
.diff-status-pill.modified {
  background: #e0e7ff;
  color: #3730a3;
}
.diff-status-pill.renamed {
  background: #e0f2fe;
  color: #075985;
}
.diff-status-pill.binary {
  background: #fef3c7;
  color: #92400e;
}
.diff-file-path {
  font-size: 12px;
  font-weight: 600;
  color: #1e293b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.diff-file-stats {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11.5px;
  font-weight: 600;
  flex-shrink: 0;
}
.stat-add {
  color: #166534;
}
.stat-del {
  color: #991b1b;
}
.stat-binary {
  color: #92400e;
  font-weight: 500;
}
.diff-binary-note {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 16px 18px;
  font-size: 12px;
  color: #64748b;
  background: #fcfdff;
}
.diff-table-wrap {
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
}
.diff-table {
  width: 100%;
  border-collapse: collapse;
  font:
    12px/1.6 ui-monospace,
    SFMono-Regular,
    Menlo,
    Monaco,
    Consolas,
    monospace;
  color: #1e293b;
  tab-size: 4;
}
.diff-table td {
  border-bottom: 0;
  padding: 1px 12px;
  line-height: 1.6;
}
.diff-table tbody tr:hover {
  background: transparent;
}
.diff-table td.diff-hunk-cell {
  background: #eff6ff;
  color: #3b5998;
  padding: 5px 12px;
  font-size: 11px;
  border-top: 1px solid #e2e8f0;
  border-bottom: 1px solid #e2e8f0;
  white-space: pre;
}
.diff-table td.diff-num {
  width: 46px;
  min-width: 46px;
  padding: 1px 9px;
  text-align: right;
  color: #94a3b8;
  font-size: 11px;
  user-select: none;
  vertical-align: top;
  background: #fcfdff;
  border-right: 1px solid #eef2f6;
}
.diff-table td.diff-num.diff-side-divider {
  border-left: 1px solid #e2e8f0;
}
.diff-table td.diff-code {
  padding: 1px 12px;
  white-space: pre;
  vertical-align: top;
  background: #fff;
  color: #1e293b;
}
.diff-table-split td.diff-code {
  width: 50%;
  min-width: 220px;
}
.diff-table-unified td.diff-code {
  width: 100%;
}
.diff-sign {
  display: inline-block;
  width: 12px;
  user-select: none;
  opacity: 0.72;
}
.diff-table td.diff-num.is-add {
  background: #dcfce7;
  color: #166534;
}
.diff-table td.diff-code.is-add {
  background: #ecfdf3;
  color: #166534;
}
.diff-table td.diff-num.is-del {
  background: #fee2e2;
  color: #991b1b;
}
.diff-table td.diff-code.is-del {
  background: #fef2f2;
  color: #991b1b;
}
.diff-table td.diff-num.is-empty,
.diff-table td.diff-code.is-empty {
  background: #f8fafc;
}
@media (max-width: 760px) {
  .diff-file-header {
    padding: 8px 10px;
  }
  .diff-table {
    font-size: 11px;
  }
  .diff-table td.diff-num {
    width: 38px;
    min-width: 38px;
    padding: 1px 6px;
  }
}
</style>
