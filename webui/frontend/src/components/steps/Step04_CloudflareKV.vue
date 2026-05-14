<template>
  <section class="step-fade-in">
    <div class="term-divider" data-tail="──────────">步骤 04: OTP 接收</div>
    <h2 class="step-h">$&nbsp;邮箱验证码来源<span class="term-cursor"></span></h2>
    <p class="step-sub">
      这里只决定注册流程怎么拿邮箱验证码；纯协议注册 auth_flow 和浏览器 Camoufox
      注册分支仍在运行页选择。
    </p>

    <TermChoice v-model="form.otp_source" :options="sourceOptions" :cols="2" />

    <div class="form-stack">
      <template v-if="form.otp_source === 'cf_kv'">
        <TermField
          v-model="form.api_token"
          label="API Token · api_token"
          type="password"
          :placeholder="defaultTokenPlaceholder"
        />
        <TermField
          v-model="form.fallback_to"
          label="备份转发 · fallback_to (可选)"
          placeholder="抓到 OTP 后同时转发一份到这个邮箱（迁移期保险）"
        />
      </template>

      <template v-else-if="form.otp_source === 'outlook'">
        <label class="tf-multi outlook-pool">
          <span class="tf-tag">Outlook 账号池</span>
          <textarea
            v-model="form.outlook_accounts_text"
            class="tf-textarea-input"
            rows="8"
            placeholder="邮箱----密码----clientid----令牌&#10;person@outlook.com----password----client-id----refresh-token"
          ></textarea>
        </label>
        <div class="pool-status" :class="outlookStatusClass">
          {{ outlookStatusText }}
        </div>
      </template>

      <template v-else>
        <div class="pool-status pool-status--ok">
          iCloud 邮箱池将从 X7-iCloud 的 available 分身邮箱取号，验证码通过转发邮箱自动接收。
        </div>
      </template>
    </div>

    <div v-if="form.otp_source === 'cf_kv'" class="step-actions">
      <TermBtn :loading="deploying" @click="deploy">一键部署 + 测试</TermBtn>
    </div>

    <div v-if="form.otp_source === 'cf_kv' && deployResult" class="result-block result--ok" style="margin-top:14px">
      <div class="result-head"><span class="result-icon">✓</span> 部署成功</div>
      <ul class="result-list">
        <li class="row-ok"><span class="row-name">account</span><span class="row-msg">{{ deployResult.account_name }} ({{ deployResult.account_id }})</span></li>
        <li class="row-ok"><span class="row-name">kv_namespace_id</span><span class="row-msg">{{ deployResult.kv_namespace_id }}</span></li>
        <li class="row-ok"><span class="row-name">worker</span><span class="row-msg">{{ deployResult.worker_name }}</span></li>
        <li
          v-for="z in deployResult.zones_configured"
          :key="z.zone"
          :class="z.ok ? 'row-ok' : 'row-fail'"
        >
          <span class="row-name">zone:{{ z.zone }}</span>
          <span class="row-msg">
            {{ z.ok ? `before=[${z.before}] → worker` : `失败: ${z.error}` }}
          </span>
        </li>
        <li v-if="deployResult.secrets_path" class="row-ok">
          <span class="row-name">SQLite runtime_meta[secrets]</span>
          <span class="row-msg">已落 {{ deployResult.secrets_path }}</span>
        </li>
      </ul>
    </div>

    <div v-if="error" class="result-block result--fail" style="margin-top:14px">
      <div class="result-head"><span class="result-icon">✗</span> {{ error }}</div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { ref, computed, watch } from "vue";
import { useWizardStore } from "../../stores/wizard";
import type { PreflightResult } from "../../api/client";
import { api } from "../../api/client";
import TermField from "../term/TermField.vue";
import TermBtn from "../term/TermBtn.vue";
import TermChoice from "../term/TermChoice.vue";

const store = useWizardStore();
const cfAns = (store.answers.cloudflare ?? {}) as any;
const init = (store.answers.cloudflare_kv ?? {}) as any;

const form = ref({
  otp_source: init.otp_source ?? "cf_kv",
  api_token: init.api_token ?? "",
  fallback_to: init.fallback_to ?? "",
  outlook_accounts_text: init.outlook_accounts_text ?? "",
});

const sourceOptions = [
  {
    value: "cf_kv",
    label: "OTP 接收（CF Email Worker → KV）",
    desc: "使用 Step 03 的 catch-all 域名，Worker 收邮件后写入 KV。",
  },
  {
    value: "outlook",
    label: "Outlook 邮箱账号池",
    desc: "使用已有 Outlook/Hotmail 邮箱，通过 Microsoft Graph 自动收验证码。",
  },
  {
    value: "icloud",
    label: "iCloud 邮箱池",
    desc: "使用 X7-iCloud 分身邮箱，OpenAI 验证码从转发邮箱自动读取。",
  },
];

const defaultTokenPlaceholder = computed(() =>
  cfAns.cf_token ? "留空 = 用 Step 03 的 cf_token" : "粘贴 token"
);

const deploying = ref(false);
let saveTimer: number | undefined;
const deployResult = ref<any>(
  init.account_id
    ? {
        account_name: init.account_name ?? "",
        account_id: init.account_id,
        kv_namespace_id: init.kv_namespace_id,
        worker_name: init.worker_name ?? "otp-relay",
        zones_configured: init.zones_configured ?? [],
        secrets_path: init.secrets_path ?? "",
      }
    : null
);
const error = ref<string>("");

const outlookRows = computed(() => parseOutlookRows(form.value.outlook_accounts_text));
const outlookStatusClass = computed(() => outlookRows.value.valid ? "pool-status--ok" : "pool-status--warn");
const outlookStatusText = computed(() => {
  if (outlookRows.value.valid) return `已识别 ${outlookRows.value.count} 个可用 Outlook 账号`;
  return outlookRows.value.message;
});

function parseOutlookRows(text: string) {
  // Keep this local check lightweight; backend export performs the authoritative parse.
  const rows = (text || "").split("\n").map((line) => line.trim()).filter((line) => line && !line.startsWith("#"));
  if (!rows.length) return { valid: false, count: 0, message: "至少填 1 行：邮箱----密码----clientid----令牌" };
  const bad = rows.findIndex((line) => line.split("----").map((part) => part.trim()).length !== 4 || !line.includes("@"));
  if (bad >= 0) return { valid: false, count: rows.length, message: `第 ${bad + 1} 行格式不对` };
  return { valid: true, count: rows.length, message: "" };
}

function syncOtpSourcePreflight() {
  // 非 CF 模式不需要调用 CF 部署接口；本地格式/来源选择通过即可解锁下一步。
  if (form.value.otp_source === "icloud") {
    store.setPreflight("cloudflare_kv", { status: "ok", message: "iCloud 邮箱池已选择，验证码走转发邮箱", checks: [] });
    return;
  }
  if (form.value.otp_source !== "outlook") {
    const current = store.preflight.cloudflare_kv;
    if (current?.message?.includes("Outlook") || current?.message?.includes("iCloud")) {
      store.setPreflight("cloudflare_kv", { status: "fail", message: "CF KV 模式需要一键部署 + 测试", checks: [] });
    }
    return;
  }
  const rows = outlookRows.value;
  const result: PreflightResult = rows.valid
    ? { status: "ok", message: `Outlook 账号池已配置：${rows.count} 个账号`, checks: [] }
    : { status: "fail", message: rows.message, checks: [] };
  store.setPreflight("cloudflare_kv", result);
}

function queueSaveAnswers() {
  // Persist Step04 edits even if the user jumps straight to the Run page.
  if (saveTimer) window.clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => {
    store.saveToServer().catch(() => {});
  }, 250);
}

async function deploy() {
  error.value = "";
  deployResult.value = null;
  const token = (form.value.api_token || cfAns.cf_token || "").trim();
  if (!token) {
    error.value = "缺 API token（要么填这里，要么在 Step 03 填 cf_token）";
    return;
  }
  const zones: string[] = (cfAns.zone_names ?? []) as string[];
  if (!zones.length) {
    error.value = "Step 03 还没填 zone_names，先回 Step 03 配 zones";
    return;
  }

  deploying.value = true;
  try {
    const r = await api.post("/cloudflare_kv/auto-setup", {
      api_token: token,
      zones,
      worker_name: "otp-relay",
      kv_name: "OTP_KV",
      fallback_to: form.value.fallback_to,
    });
    const res = r.data;
    deployResult.value = res;
    // 答案里把回来的字段也存上，下次进 wizard 直接显示
    store.setAnswer("cloudflare_kv", {
      otp_source: "cf_kv",
      api_token: token,
      fallback_to: form.value.fallback_to,
      outlook_accounts_text: form.value.outlook_accounts_text,
      account_id: res.account_id,
      account_name: res.account_name,
      kv_namespace_id: res.kv_namespace_id,
      worker_name: res.worker_name,
      zones_configured: res.zones_configured,
      secrets_path: res.secrets_path,
    });
    await store.saveToServer();

    // 一键部署成功也给 preflight 写一个 ok，方便 step gate 解锁
    const allOk = (res.zones_configured ?? []).every((z: any) => z.ok);
    const result: PreflightResult = allOk
      ? { status: "ok", message: `部署完成，${res.zones_configured.length} 个 zone 已切到 worker`, checks: [] }
      : { status: "warn", message: "部署部分成功，看上面 zone 列表", checks: [] };
    store.setPreflight("cloudflare_kv", result);
  } catch (e: any) {
    error.value = e?.response?.data?.detail || String(e);
  } finally {
    deploying.value = false;
  }
}

watch(form, () => {
  // form 只在用户改 token / fallback 时同步，不覆盖 deploy 后的字段
  const cur = (store.answers.cloudflare_kv ?? {}) as any;
  store.setAnswer("cloudflare_kv", {
    ...cur,
    otp_source: form.value.otp_source,
    api_token: form.value.api_token,
    fallback_to: form.value.fallback_to,
    outlook_accounts_text: form.value.outlook_accounts_text,
  });
  syncOtpSourcePreflight();
  queueSaveAnswers();
}, { deep: true });

syncOtpSourcePreflight();
</script>

<style scoped>
.form-stack { margin-top: 16px; }
.outlook-pool { max-width: 900px; }
.pool-status {
  border-left: 3px solid var(--border-strong);
  color: var(--fg-secondary);
  font-size: 12px;
  padding: 7px 10px;
  background: var(--bg-panel);
}
.pool-status--ok { border-left-color: var(--ok); color: var(--ok); }
.pool-status--warn { border-left-color: var(--warn); color: var(--warn); }
</style>
