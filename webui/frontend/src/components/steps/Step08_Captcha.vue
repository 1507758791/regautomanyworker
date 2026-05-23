<template>
  <section class="step-fade-in">
    <div class="term-divider" data-tail="──────────">步骤 08: 打码</div>
    <h2 class="step-h">$&nbsp;打码平台 (可选)<span class="term-cursor"></span></h2>
    <p class="step-sub">不填就跳过，浏览器 passive captcha 兜底。</p>

    <TermToggle v-model="enabled">启用打码平台</TermToggle>

    <div v-if="enabled" class="form-stack" style="margin-top:16px">
      <TermField v-model="form.api_url" label="API base URL · api_url" placeholder="https://api.example.com" />
      <TermField v-model="form.client_key" label="Client Key · client_key" type="password" />

      <div class="term-divider" data-tail="──────────" style="margin-top:24px">DataDome (双备份 Firefox)</div>
      <p class="step-sub">
        勾选后，双备份 Firefox 打开 PayPal/Stripe 时遇到 DataDome 滑块会自动调
        <code>DatadomeSliderTask</code> 求解并写入 cookie。仅在 api_url 指向
        <code>capsolver.com</code> 时生效。
      </p>
      <TermToggle v-model="datadomeEnabled">启用 DataDome 自动求解</TermToggle>

      <div v-if="datadomeEnabled" class="form-stack" style="margin-top:12px">
        <TermField
          v-model="datadome.proxy"
          label="proxy (可选 · host:port:user:pass)"
          placeholder="留空则自动从 webshare 派生"
        />
        <TermSelect
          v-model="datadome.user_agent"
          label="userAgent (CapSolver 推荐 Chrome)"
          :options="uaOptions"
        />
        <TermField
          v-model.number="datadome.max_retries"
          label="max_retries (求解失败重试次数)"
          type="number"
        />
        <TermField
          v-model.number="datadome.poll_timeout_s"
          label="poll_timeout_s (单次任务最长等待秒)"
          type="number"
        />
      </div>

      <div class="step-actions">
        <TermBtn :loading="loading" @click="run">测试 createTask</TermBtn>
      </div>
    </div>

    <div v-if="result" class="result-block" :class="`result--${result.status}`">
      <div class="result-head">
        <span class="result-icon">{{ icon(result.status) }}</span>
        <span>{{ result.message }}</span>
      </div>
      <ul v-if="result.checks && result.checks.length" class="result-checks">
        <li v-for="c in result.checks" :key="c.name" :class="`result-check--${c.status}`">
          <span class="result-icon">{{ icon(c.status) }}</span>
          <strong>{{ c.name }}</strong>: {{ c.message }}
        </li>
      </ul>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useWizardStore } from "../../stores/wizard";
import type { PreflightResult } from "../../api/client";
import TermField from "../term/TermField.vue";
import TermBtn from "../term/TermBtn.vue";
import TermToggle from "../term/TermToggle.vue";
import TermSelect from "../term/TermSelect.vue";

const DEFAULT_DATADOME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";

// CapSolver 官方推荐:Chrome 137-146,默认 142。
const uaOptions = Array.from({ length: 10 }, (_, idx) => {
  const ver = 146 - idx;
  const ua = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver}.0.0.0 Safari/537.36`;
  return { value: ua, label: `Chrome ${ver}` + (ver === 142 ? " (推荐)" : "") };
});

const store = useWizardStore();
const init = store.answers.captcha ?? {};
const enabled = ref(!!init.api_url);
const form = ref({
  api_url: init.api_url ?? "",
  client_key: init.client_key ?? "",
});
const initDD = init.datadome ?? {};
const datadomeEnabled = ref(!!initDD.enabled);
const datadome = ref({
  proxy: initDD.proxy ?? "",
  user_agent: initDD.user_agent || DEFAULT_DATADOME_UA,
  max_retries: typeof initDD.max_retries === "number" ? initDD.max_retries : 3,
  poll_timeout_s: typeof initDD.poll_timeout_s === "number" ? initDD.poll_timeout_s : 120,
});
const loading = ref(false);
const result = ref<PreflightResult | null>(null);

const persistedAnswer = computed(() => {
  if (!enabled.value) return {};
  const payload: Record<string, unknown> = { ...form.value };
  if (datadomeEnabled.value) {
    payload.datadome = {
      enabled: true,
      proxy: datadome.value.proxy.trim(),
      user_agent: datadome.value.user_agent,
      max_retries: datadome.value.max_retries,
      poll_timeout_s: datadome.value.poll_timeout_s,
    };
  }
  return payload;
});

async function run() {
  store.setAnswer("captcha", persistedAnswer.value);
  await store.saveToServer();
  loading.value = true;
  try {
    result.value = await store.runPreflight("captcha", persistedAnswer.value);
  } finally { loading.value = false; }
}

watch([form, enabled, datadome, datadomeEnabled], () => store.setAnswer("captcha", persistedAnswer.value), { deep: true });

function icon(s: string) {
  return s === "ok" ? "✓" : s === "fail" ? "✗" : s === "warn" ? "▲" : "○";
}
</script>

<style scoped>
.result-checks {
  list-style: none;
  margin: 8px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 0.9em;
}
.result-checks li {
  display: flex;
  gap: 6px;
  align-items: baseline;
}
.result-check--fail { color: var(--err, #d33); }
.result-check--warn { color: var(--warn, #c80); }
.result-check--ok { color: var(--ok, #2a2); }
</style>
