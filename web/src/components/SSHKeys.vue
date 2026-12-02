<script setup lang="ts">
import { onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { post, request } from "../api/client";
import Badge from "./Badge.vue";
import Empty from "./Empty.vue";
import Icon from "./Icon.vue";
import { tStatus } from "../utils/labels";
import { locale, t } from "../utils/i18n";

type SSHKeyItem = {
  id: string;
  title: string;
  key_type: string;
  fingerprint_sha256: string;
  created_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
};

const items = ref<SSHKeyItem[]>([]);
const title = ref("");
const publicKey = ref("");
const error = ref("");
const loading = ref(false);
const dialogOpen = ref(false);
const saving = ref(false);
const formError = ref("");
const revokingId = ref("");

function formatKeyType(kt?: string): string {
  if (!kt) return "—";
  const map: Record<string, string> = {
    "ssh-ed25519": "Ed25519",
    "ssh-rsa": "RSA",
    "ecdsa-sha2-nistp256": "ECDSA P-256",
    "ecdsa-sha2-nistp384": "ECDSA P-384",
    "ecdsa-sha2-nistp521": "ECDSA P-521",
  };
  return map[kt.toLowerCase()] || kt;
}

function formatTime(value: string | null): string {
  if (!value) return t("尚未使用", "Never used");
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(locale.value, {
    timeZone: "Asia/Shanghai",
    hour12: false,
  });
}

function openDialog() {
  formError.value = "";
  title.value = "";
  publicKey.value = "";
  dialogOpen.value = true;
}

async function copyFingerprint(fp: string) {
  try {
    await navigator.clipboard.writeText(fp);
    ElMessage.success(t("指纹已复制", "Fingerprint copied"));
  } catch {
    ElMessage.error(t("复制失败，请手动复制", "Copy failed; please copy manually"));
  }
}

async function load() {
  loading.value = true;
  error.value = "";
  try {
    const res = await request<{ items: SSHKeyItem[] }>("/auth/ssh-keys");
    items.value = res.items || [];
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    loading.value = false;
  }
}

async function addKey() {
  if (!title.value.trim() || !publicKey.value.trim()) {
    formError.value = t(
      "请填写密钥名称与 OpenSSH 公钥内容。",
      "Please enter both key title and OpenSSH public key.",
    );
    return;
  }
  saving.value = true;
  formError.value = "";
  error.value = "";
  try {
    await post("/auth/ssh-keys", {
      title: title.value,
      public_key: publicKey.value,
    });
    title.value = "";
    publicKey.value = "";
    dialogOpen.value = false;
    ElMessage.success(t("SSH 公钥已登记", "SSH key added"));
    await load();
  } catch (e) {
    formError.value = (e as Error).message;
  } finally {
    saving.value = false;
  }
}

async function revoke(id: string) {
  revokingId.value = id;
  error.value = "";
  try {
    await post(`/auth/ssh-keys/${encodeURIComponent(id)}/revoke`, {});
    ElMessage.success(t("SSH 公钥已吊销", "SSH key revoked"));
    await load();
  } catch (e) {
    error.value = (e as Error).message;
  } finally {
    revokingId.value = "";
  }
}

onMounted(load);
</script>

<template>
  <section class="ssh-keys">
    <div class="ui-toolbar">
      <div class="ssh-heading">
        <h3>
          <Icon name="KeyRound" :size="16" />
          {{ t("SSH 公钥（用于 Git SSH 免密推送与拉取）", "SSH Public Keys (Passwordless Git SSH)") }}
        </h3>
        <p class="form-hint">
          {{
            t(
              "登记本机 OpenSSH 公钥后，可通过 Git SSH 协议免密拉取和推送有权限的代码仓库（无需输入密码或令牌）。仅允许 Ed25519、ECDSA P-256/384/521 或 >=2048 位 RSA 公钥，且仅放行受控 Git 传输命令，不开放主机 Shell。",
              "Register an OpenSSH public key for passwordless Git SSH clone and push. Allows Ed25519, ECDSA P-256/384/521, or >=2048-bit RSA keys; restricted strictly to Git transport commands with no host shell.",
            )
          }}
        </p>
      </div>
      <div class="actions">
        <el-tooltip :content="t('重新拉取当前账号登记的 SSH 公钥列表', 'Reload SSH public keys')" placement="top">
          <button class="btn small" :disabled="loading" @click="load">
            <Icon name="RefreshCw" :size="14" />{{ t("刷新", "Refresh") }}
          </button>
        </el-tooltip>
        <el-tooltip
          :content="t('添加新的 OpenSSH 公钥，用于 Git SSH 免密拉取与推送代码', 'Add an OpenSSH public key for passwordless Git SSH')"
          placement="top"
        >
          <button class="btn primary small" @click="openDialog">
            <Icon name="Plus" :size="14" />{{ t("添加 SSH 公钥", "Add SSH Key") }}
          </button>
        </el-tooltip>
      </div>
    </div>

    <div v-if="error" class="notice danger mb">{{ error }}</div>

    <div v-if="items.length" class="table-wrap ssh-table-wrap">
      <table>
        <thead>
          <tr>
            <th>{{ t("名称与算法", "Title & Algorithm") }}</th>
            <th>{{ t("SHA256 指纹", "SHA256 Fingerprint") }}</th>
            <th>{{ t("最近使用", "Last Used") }}</th>
            <th>{{ t("状态", "Status") }}</th>
            <th>{{ t("操作", "Actions") }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="k in items" :key="k.id">
            <td>
              <div class="key-name-cell">
                <b>{{ k.title }}</b>
                <el-tooltip :content="t('原始算法标识: ', 'Key type: ') + k.key_type" placement="top">
                  <code class="code-chip">{{ formatKeyType(k.key_type) }}</code>
                </el-tooltip>
              </div>
            </td>
            <td>
              <div class="fp-cell">
                <code class="code-chip fp-chip">{{
                  k.fingerprint_sha256
                }}</code>
                <el-tooltip :content="t('复制指纹', 'Copy fingerprint')" placement="top">
                  <button
                    type="button"
                    class="icon-button"
                    :aria-label="t('复制指纹', 'Copy fingerprint')"
                    @click="copyFingerprint(k.fingerprint_sha256)"
                  >
                    <Icon name="ClipboardCheck" :size="14" />
                  </button>
                </el-tooltip>
              </div>
            </td>
            <td class="muted">{{ formatTime(k.last_used_at) }}</td>
            <td>
              <Badge
                :text="k.revoked_at ? tStatus('revoked') : t('生效中', 'Active')"
                :tone="k.revoked_at ? 'muted' : 'success'"
              />
            </td>
            <td>
              <el-tooltip
                v-if="!k.revoked_at"
                :content="t('立即吊销该 SSH 公钥，此后使用该密钥发起的 Git SSH 连接将被拒绝', 'Revoke immediately; Git SSH connections using this key will be rejected')"
                placement="top"
              >
                <button
                  class="link danger"
                  :disabled="revokingId === k.id"
                  @click="revoke(k.id)"
                >
                  {{ revokingId === k.id ? t("吊销中…", "Revoking…") : t("吊销", "Revoke") }}
                </button>
              </el-tooltip>
              <span v-else class="muted">—</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Empty
      v-else-if="!loading"
      :title="t('暂无 SSH 公钥', 'No SSH Keys')"
      :description="t('登记 OpenSSH 公钥后，可通过 Git SSH 协议免密拉取与推送受权仓库。', 'Register an OpenSSH public key for passwordless Git SSH access.')"
      icon="KeyRound"
    >
      <button class="btn primary small mt-cta" @click="openDialog">
        <Icon name="Plus" :size="14" />{{ t("添加 SSH 公钥", "Add SSH Key") }}
      </button>
    </Empty>

    <el-dialog
      v-model="dialogOpen"
      :title="t('添加 SSH 公钥', 'Add SSH Public Key')"
      width="560px"
      destroy-on-close
    >
      <div v-if="formError" class="notice danger mb">{{ formError }}</div>
      <form class="form-grid cols-1" @submit.prevent="addKey">
        <div class="form-field">
          <span>{{ t("密钥名称", "Key Title") }}</span>
          <el-input
            v-model="title"
            maxlength="100"
            show-word-limit
            :placeholder="t('例如 MacBook Pro 或 CI Runner', 'e.g. MacBook Pro or CI Runner')"
          />
        </div>
        <div class="form-field">
          <span>{{ t("OpenSSH 公钥", "OpenSSH Public Key") }}</span>
          <el-input
            v-model="publicKey"
            type="textarea"
            :rows="4"
            class="mono-input"
            placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... user@host"
          />
          <span class="form-hint">
            {{ t("请粘贴", "Paste a single-line public key such as") }}
            <code>~/.ssh/id_ed25519.pub</code>{{ t(" 等单行公钥内容，切勿粘贴私钥。", ". Never paste a private key.") }}
          </span>
        </div>
        <div class="dialog-footer-bar">
          <button
            type="button"
            class="btn"
            :disabled="saving"
            @click="dialogOpen = false"
          >
            {{ t("取消", "Cancel") }}
          </button>
          <button type="submit" class="btn primary" :disabled="saving">
            {{ saving ? t("登记中…", "Adding…") : t("确认添加", "Add Key") }}
          </button>
        </div>
      </form>
    </el-dialog>
  </section>
</template>

<style scoped>
.ssh-keys {
  margin-top: 24px;
  padding-top: 20px;
  border-top: 1px solid var(--line);
}
.ssh-heading {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.ssh-heading h3 {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin: 0;
  font-size: 14px;
  color: #202636;
}
.ssh-table-wrap {
  padding: 0;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fff;
}
.key-name-cell {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.fp-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
}
.fp-chip {
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
}
.muted {
  color: #8a91a1;
}
.mt-cta {
  margin-top: 12px;
}
</style>
