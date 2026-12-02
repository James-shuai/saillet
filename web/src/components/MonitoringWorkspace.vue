<script setup lang="ts">
import { ref, computed, onMounted, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { request, post, patch, del } from "../api/client";
import { useSession } from "../stores/session";
import { isZh, t } from "../utils/i18n";
import { tMetric, tSeverity, tStatus } from "../utils/labels";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";

const props = defineProps<{ search: string }>();

const s = useSession();
const snapshots = ref<any[]>([]);
const rules = ref<any[]>([]);
const events = ref<any[]>([]);
const loading = ref(false);
const evaluating = ref(false);
const submitting = ref(false);
const busyRuleId = ref("");
const error = ref("");

const ruleDialogOpen = ref(false);
const editingRuleId = ref<string | null>(null);
const ruleName = ref(t("CPU 高负载告警", "High CPU Usage Alert"));
const ruleMetric = ref("cpu_percent");
const ruleThreshold = ref(85);
const ruleDuration = ref(60);
const ruleSeverity = ref("warning");

const visibleSnapshots = computed(() =>
  snapshots.value.filter(
    (n) =>
      !props.search ||
      (n.node_name || "").toLowerCase().includes(props.search.toLowerCase()),
  ),
);

const okSnapshotCount = computed(
  () => snapshots.value.filter((n) => n.status === "ok").length,
);

const unknownSnapshotCount = computed(
  () => snapshots.value.filter((n) => n.status === "unknown").length,
);

const firingAlertCount = computed(
  () => events.value.filter((ev) => ev.status === "firing").length,
);

function hasMetricValue(
  snapshot: any,
  val: number | null | undefined,
): val is number {
  return (
    snapshot.status !== "unknown" && val != null && !Number.isNaN(Number(val))
  );
}

function clampPct(val: number) {
  const num = Number(val);
  if (Number.isNaN(num)) return 0;
  return Math.max(0, Math.min(100, num));
}

function meterTone(val: number) {
  const num = Number(val);
  if (num >= 85) return "danger";
  if (num >= 70) return "warn";
  return "";
}

function toneForNode(status: string) {
  if (status === "ok" || status === "online" || status === "healthy")
    return "success";
  if (status === "suspect" || status === "unknown") return "warning";
  if (status === "offline") return "danger";
  return "muted";
}

function metricLabel(metric: string) {
  if (metric === "release_failed") return t("发布失败", "Release Failed");
  if (metric === "scan_failed") return t("安全扫描失败", "Security Scan Failed");
  return tMetric(metric);
}

function formatRuleCondition(r: any) {
  const label = metricLabel(r.metric);
  if (r.metric === "node_offline") {
    return isZh.value
      ? `${label}（持续 ${r.duration_seconds} 秒）`
      : `${label} (for ${r.duration_seconds}s)`;
  }
  if (r.metric === "release_failed" || r.metric === "scan_failed") {
    return isZh.value
      ? `${label} ≥ ${r.threshold} 次（持续 ${r.duration_seconds} 秒）`
      : `${label} ≥ ${r.threshold} (for ${r.duration_seconds}s)`;
  }
  return isZh.value
    ? `${label} ≥ ${r.threshold}%（持续 ${r.duration_seconds} 秒）`
    : `${label} ≥ ${r.threshold}% (for ${r.duration_seconds}s)`;
}

async function loadAll() {
  loading.value = true;
  error.value = "";
  try {
    const pidQ = s.projectId
      ? `?project_id=${encodeURIComponent(s.projectId)}`
      : "";
    const [m, r, e] = await Promise.all([
      request<{ items: any[] }>("/metrics"),
      request<{ items: any[] }>(`/alerts/rules${pidQ}`),
      request<{ items: any[] }>(`/alerts/events${pidQ}`),
    ]);
    snapshots.value = m.items || [];
    rules.value = r.items || [];
    events.value = e.items || [];
  } catch (err: any) {
    error.value =
      err.message ||
      t("加载监控与告警数据失败", "Failed to load monitoring & alert data");
  } finally {
    loading.value = false;
  }
}

async function saveRule() {
  if (!s.projectId || !ruleName.value.trim()) {
    ElMessage.error(
      t("请先选择项目并填写规则名称", "Please select a project and enter a rule name"),
    );
    return;
  }
  submitting.value = true;
  try {
    const body = {
      name: ruleName.value.trim(),
      metric: ruleMetric.value,
      threshold: Number(ruleThreshold.value),
      duration_seconds: Number(ruleDuration.value),
      severity: ruleSeverity.value,
    };
    if (editingRuleId.value) {
      await patch(`/alerts/rules/${encodeURIComponent(editingRuleId.value)}`, body);
      ElMessage.success(t("告警规则已更新", "Alert rule updated"));
    } else {
      await post("/alerts/rules", {
        ...body,
        project_id: s.projectId,
        enabled: true,
      });
      ElMessage.success(t("告警规则已创建", "Alert rule created"));
    }
    ruleDialogOpen.value = false;
    editingRuleId.value = null;
    await loadAll();
  } catch (err: any) {
    ElMessage.error(err.message);
  } finally {
    submitting.value = false;
  }
}

function openNewRuleDialog() {
  editingRuleId.value = null;
  ruleName.value = t("CPU 高负载告警", "High CPU Usage Alert");
  ruleMetric.value = "cpu_percent";
  ruleThreshold.value = 85;
  ruleDuration.value = 60;
  ruleSeverity.value = "warning";
  ruleDialogOpen.value = true;
}

function openEditRuleDialog(rule: any) {
  editingRuleId.value = rule.id;
  ruleName.value = rule.name || "";
  ruleMetric.value = rule.metric || "cpu_percent";
  ruleThreshold.value = Number(rule.threshold ?? 85);
  ruleDuration.value = Number(rule.duration_seconds ?? 60);
  ruleSeverity.value = rule.severity || "warning";
  ruleDialogOpen.value = true;
}

async function toggleRuleEnabled(rule: any, enabled: boolean) {
  busyRuleId.value = rule.id;
  try {
    await patch(`/alerts/rules/${encodeURIComponent(rule.id)}`, { enabled });
    rule.enabled = enabled;
    ElMessage.success(enabled ? t("规则已启用", "Rule enabled") : t("规则已停用", "Rule disabled"));
  } catch (err: any) {
    ElMessage.error(err.message);
    await loadAll();
  } finally {
    busyRuleId.value = "";
  }
}

async function deleteRule(rule: any) {
  try {
    await ElMessageBox.confirm(
      t(`确认删除告警规则「${rule.name}」吗？`, `Delete alert rule "${rule.name}"?`),
      t("删除告警规则", "Delete Alert Rule"),
      { type: "warning", confirmButtonText: t("删除", "Delete"), cancelButtonText: t("取消", "Cancel") },
    );
  } catch {
    return;
  }
  busyRuleId.value = rule.id;
  try {
    await del(`/alerts/rules/${encodeURIComponent(rule.id)}`);
    ElMessage.success(t("告警规则已删除", "Alert rule deleted"));
    await loadAll();
  } catch (err: any) {
    ElMessage.error(err.message);
  } finally {
    busyRuleId.value = "";
  }
}

async function evaluateNow() {
  evaluating.value = true;
  try {
    const res = await post<any>("/alerts/evaluate", {});
    ElMessage.success(
      t(
        `评估完成: 触发 ${res.fired_alerts || 0}, 恢复 ${res.resolved_alerts || 0}`,
        `Evaluation complete: ${res.fired_alerts || 0} fired, ${res.resolved_alerts || 0} resolved`,
      ),
    );
    await loadAll();
  } catch (err: any) {
    ElMessage.error(err.message);
  } finally {
    evaluating.value = false;
  }
}

onMounted(loadAll);
watch(() => s.projectId, loadAll);
defineExpose({
  openCreateRule: openNewRuleDialog,
  evaluateNow,
});
</script>

<template>
  <div v-if="error" class="notice danger mb">
    <Icon name="TriangleAlert" :size="15" />
    <span>{{ error }}</span>
  </div>

  <div class="kpi-strip">
    <div class="kpi-card">
      <span>{{ t("监控节点数", "Monitored Nodes") }}</span>
      <strong>{{ snapshots.length }}</strong>
      <small>
        {{
          props.search
            ? t(
                `当前筛选匹配 ${visibleSnapshots.length} 个`,
                `${visibleSnapshots.length} matching`,
              )
            : t("已接入控制平面遥测", "Connected to telemetry")
        }}
      </small>
    </div>
    <div class="kpi-card">
      <span>{{ t("正常上报", "Reporting OK") }}</span>
      <strong>{{ okSnapshotCount }}</strong>
      <small>{{ t("遥测指标状态正常", "Telemetry status healthy") }}</small>
    </div>
    <div class="kpi-card">
      <span>{{ t("未知 / 离线", "Unknown / Offline") }}</span>
      <strong>{{ unknownSnapshotCount }}</strong>
      <small>{{
        t(
          "缺失样本显式标记为未知",
          "Missing samples explicitly marked unknown",
        )
      }}</small>
    </div>
    <div class="kpi-card">
      <span>{{ t("活跃告警", "Firing Alerts") }}</span>
      <strong>{{ firingAlertCount }}</strong>
      <small>{{
        t(
          `已配置 ${rules.length} 条阈值规则`,
          `${rules.length} rules configured`,
        )
      }}</small>
    </div>
  </div>

  <section class="panel detail-body mb">
    <div class="ui-toolbar">
      <div>
        <h2>{{ t("节点实时指标", "Node Telemetry") }}</h2>
        <p class="form-hint" style="margin: 4px 0 0">
          {{
            t(
              "缺失或离线样本显式标记为“未知”，避免以 0 或过期数值掩盖节点异常。点击“触发告警评估”将立即根据各节点最新采集的真实指标，按下方规则检查并生成/解除告警事件。",
              "Missing or offline samples are explicitly marked Unknown instead of 0 or stale values. Click Evaluate Alerts to check latest telemetry against active rules.",
            )
          }}
        </p>
      </div>
      <div class="actions">
        <el-tooltip
          :content="
            t(
              '重新拉取各节点最新遥测指标、告警规则与事件历史',
              'Reload node telemetry snapshots, alert rules, and event history',
            )
          "
          placement="top"
        >
          <button
            type="button"
            class="btn small"
            @click="loadAll"
            :disabled="loading"
          >
            <Icon name="RefreshCw" :size="13" />
            {{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
      </div>
    </div>

    <div v-if="visibleSnapshots.length" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{{ t("节点", "Node") }}</th>
            <th>{{ t("节点状态", "Node Status") }}</th>
            <th>{{ t("指标状态", "Metric Status") }}</th>
            <th>CPU</th>
            <th>{{ t("内存", "Memory") }}</th>
            <th>{{ t("磁盘", "Disk") }}</th>
            <th>{{ t("写保护", "Write Protect") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in visibleSnapshots" :key="n.node_id">
            <td>
              <b>{{ n.node_name }}</b>
              <small v-if="n.node_id" class="block muted">
                <code>{{ String(n.node_id).slice(0, 8) }}</code>
              </small>
            </td>
            <td>
              <Badge :text="n.node_status" :tone="toneForNode(n.node_status)" />
            </td>
            <td>
              <Badge :text="n.status" :tone="toneForNode(n.status)" />
            </td>
            <td>
              <div v-if="hasMetricValue(n, n.cpu_percent)" class="meter-row">
                <div class="meter">
                  <i
                    :class="meterTone(n.cpu_percent)"
                    :style="{ width: clampPct(n.cpu_percent) + '%' }"
                  />
                </div>
                <span>{{ Number(n.cpu_percent).toFixed(1) }}%</span>
              </div>
              <Badge v-else :text="t('未知', 'Unknown')" tone="muted" />
            </td>
            <td>
              <div v-if="hasMetricValue(n, n.memory_percent)" class="meter-row">
                <div class="meter">
                  <i
                    :class="meterTone(n.memory_percent)"
                    :style="{ width: clampPct(n.memory_percent) + '%' }"
                  />
                </div>
                <span>{{ Number(n.memory_percent).toFixed(1) }}%</span>
              </div>
              <Badge v-else :text="t('未知', 'Unknown')" tone="muted" />
            </td>
            <td>
              <div v-if="hasMetricValue(n, n.disk_percent)" class="meter-row">
                <div class="meter">
                  <i
                    :class="meterTone(n.disk_percent)"
                    :style="{ width: clampPct(n.disk_percent) + '%' }"
                  />
                </div>
                <span>{{ Number(n.disk_percent).toFixed(1) }}%</span>
              </div>
              <Badge v-else :text="t('未知', 'Unknown')" tone="muted" />
            </td>
            <td>
              <Badge
                :text="
                  n.write_protected ? t('已开启', 'Enabled') : t('否', 'No')
                "
                :tone="n.write_protected ? 'warning' : 'muted'"
              />
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <Empty
      v-else
      icon="Activity"
      :title="t('暂无接入的 Node Agent 指标', 'No Node Agent telemetry yet')"
      :description="
        t(
          '注册并启动 saillet-agent 后，将在此实时展示 CPU、内存与磁盘使用率。',
          'Enroll and start saillet-agent to view real-time CPU, memory, and disk usage here.',
        )
      "
    />
  </section>

  <div class="grid-two">
    <section class="panel detail-body">
      <div class="ui-toolbar">
        <div>
          <h3>
            {{ t("阈值告警规则", "Threshold Alert Rules") }}
            <small class="muted">({{ rules.length }})</small>
          </h3>
          <p class="form-hint" style="margin: 4px 0 0">
            {{
              t(
                "按节点指标阈值与持续时长自动监测资源过载或离线异常。",
                "Automatically monitor resource overload or offline nodes by threshold and duration.",
              )
            }}
          </p>
        </div>
        <el-tooltip
          :content="
            t(
              '为当前项目新增一条节点 CPU、内存、磁盘或离线告警规则',
              'Add a CPU, memory, disk, or node-offline alert rule for this project',
            )
          "
          placement="top"
        >
          <button
            type="button"
            class="btn primary small"
            @click="openNewRuleDialog"
          >
            <Icon name="Plus" :size="13" />
            {{ t("新建规则", "New Rule") }}
          </button>
        </el-tooltip>
      </div>

      <div v-if="rules.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t("名称", "Name") }}</th>
              <th>{{ t("触发条件", "Condition") }}</th>
              <th>{{ t("级别", "Severity") }}</th>
              <th>{{ t("启用", "Enabled") }}</th>
              <th>{{ t("操作", "Actions") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in rules" :key="r.id">
              <td>
                <b>{{ r.name }}</b>
              </td>
              <td>
                <span class="code-chip">
                  {{ formatRuleCondition(r) }}
                </span>
              </td>
              <td>
                <Badge
                  :text="tSeverity(r.severity)"
                  :tone="
                    r.severity === 'critical'
                      ? 'danger'
                      : r.severity === 'info'
                        ? 'primary'
                        : 'warning'
                  "
                />
              </td>
              <td>
                <el-switch
                  :model-value="Boolean(r.enabled)"
                  :disabled="busyRuleId === r.id"
                  size="small"
                  @change="(v: boolean) => toggleRuleEnabled(r, v)"
                />
              </td>
              <td>
                <div class="actions">
                  <button
                    type="button"
                    class="link"
                    @click="openEditRuleDialog(r)"
                  >
                    {{ t("编辑", "Edit") }}
                  </button>
                  <button
                    type="button"
                    class="link danger"
                    :disabled="busyRuleId === r.id"
                    @click="deleteRule(r)"
                  >
                    {{ t("删除", "Delete") }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty
        v-else
        icon="Bell"
        :title="t('暂无告警规则', 'No alert rules')"
        :description="
          t(
            '为当前项目配置 CPU、内存或磁盘阈值规则以自动识别节点过载。',
            'Configure CPU, memory, or disk threshold rules to detect node overload.',
          )
        "
      >
        <button
          type="button"
          class="btn primary small"
          @click="openNewRuleDialog"
        >
          <Icon name="Plus" :size="13" />
          {{ t("新建规则", "New Rule") }}
        </button>
      </Empty>
    </section>

    <section class="panel detail-body">
      <div class="ui-toolbar">
        <div>
          <h3>
            {{ t("告警事件历史", "Alert Event History") }}
            <small class="muted">({{ events.length }})</small>
          </h3>
          <p class="form-hint" style="margin: 4px 0 0">
            {{
              t(
                "记录告警触发与自动恢复轨迹；指标缺失或节点离线不会误判为恢复。",
                "Tracks alert firing and recovery; missing metrics or offline nodes never trigger false recovery.",
              )
            }}
          </p>
        </div>
        <Badge
          v-if="firingAlertCount > 0"
          :text="
            t(`${firingAlertCount} 条触发中`, `${firingAlertCount} Firing`)
          "
          tone="danger"
        />
        <Badge v-else :text="t('运行平稳', 'All Clear')" tone="success" />
      </div>

      <div v-if="events.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t("状态", "Status") }}</th>
              <th>{{ t("摘要", "Summary") }}</th>
              <th>{{ t("触发时间", "Started At") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ev in events" :key="ev.id">
              <td>
                <Badge
                  :text="tStatus(ev.status)"
                  :tone="
                    ev.status === 'firing'
                      ? 'danger'
                      : ev.status === 'resolved'
                        ? 'success'
                        : 'muted'
                  "
                />
              </td>
              <td>{{ ev.message }}</td>
              <td class="nowrap">{{ ev.started_at }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Empty
        v-else
        icon="ShieldCheck"
        :title="t('当前无告警事件', 'No alert events')"
        :description="
          t(
            '离线或指标未知的节点不会使用缺失值误触发假恢复。',
            'Offline or unknown-metric nodes never trigger false recovery from missing samples.',
          )
        "
      />
    </section>
  </div>

  <!-- Create / Edit Alert Rule Dialog -->
  <el-dialog
    v-model="ruleDialogOpen"
    :title="
      editingRuleId
        ? t('编辑阈值告警规则', 'Edit Alert Rule')
        : t('新建阈值告警规则', 'Create Alert Rule')
    "
    width="520px"
  >
    <form @submit.prevent="saveRule">
      <div class="form-grid">
        <div class="form-field span-2">
          <label>{{ t("规则名称", "Rule Name") }}</label>
          <el-input
            v-model="ruleName"
            :placeholder="t('例如 CPU 高负载告警', 'e.g. High CPU Usage Alert')"
          />
        </div>
        <div class="form-field">
          <label>{{ t("监控指标", "Metric") }}</label>
          <el-select v-model="ruleMetric">
            <el-option
              :label="tMetric('cpu_percent')"
              value="cpu_percent"
            />
            <el-option
              :label="tMetric('memory_percent')"
              value="memory_percent"
            />
            <el-option
              :label="tMetric('disk_percent')"
              value="disk_percent"
            />
            <el-option
              :label="tMetric('node_offline')"
              value="node_offline"
            />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{ t("告警级别", "Severity") }}</label>
          <el-select v-model="ruleSeverity">
            <el-option :label="tSeverity('warning')" value="warning" />
            <el-option :label="tSeverity('critical')" value="critical" />
          </el-select>
        </div>
        <div class="form-field">
          <label>{{
            ruleMetric === "node_offline"
              ? t("离线节点阈值", "Offline Node Threshold")
              : t("阈值 (%)", "Threshold (%)")
          }}</label>
          <el-input-number
            v-model="ruleThreshold"
            :min="1"
            :max="100"
            controls-position="right"
          />
        </div>
        <div class="form-field">
          <label>{{ t("持续秒数 (秒)", "Duration (seconds)") }}</label>
          <el-input-number
            v-model="ruleDuration"
            :min="0"
            :max="86400"
            :step="30"
            controls-position="right"
          />
        </div>
        <div class="form-field span-2">
          <span class="form-hint">
            {{
              ruleMetric === "node_offline"
                ? t(
                    "节点离线规则在节点心跳超时离线后触发，阈值建议填 1。",
                    "Node offline rules trigger after heartbeat timeout; recommended threshold is 1.",
                  )
                : t(
                    "指标持续超过阈值达到指定秒数后触发告警，填 0 表示单次超标即触发。",
                    "Fires after the metric exceeds the threshold for the specified seconds; 0 fires immediately.",
                  )
            }}
          </span>
        </div>
      </div>
      <div class="dialog-footer-bar">
        <button type="button" class="btn" @click="ruleDialogOpen = false">
          {{ t("取消", "Cancel") }}
        </button>
        <button type="submit" class="btn primary" :disabled="submitting">
          {{
            submitting
              ? t("保存中...", "Saving...")
              : editingRuleId
                ? t("保存修改", "Save Rule")
                : t("新建告警规则", "Create Rule")
          }}
        </button>
      </div>
    </form>
  </el-dialog>
</template>
