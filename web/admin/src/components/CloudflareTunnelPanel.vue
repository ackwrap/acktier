<script setup>
import { computed, onMounted, reactive, ref, useId } from 'vue';
import CopyPill from './CopyPill.vue';
import { api, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const emit = defineEmits(['changed']);

const uid = useId();
const hostId = `${uid}-cf-host`;
const tokenId = `${uid}-cf-token`;
const clearTokenId = `${uid}-cf-clear`;
const autoDownloadId = `${uid}-cf-auto`;
const binaryId = `${uid}-cf-bin`;

const status = ref(null);
const loading = ref(true);
const saving = ref(false);
const loadErr = ref('');
let loadSeq = 0;

const form = reactive({
  mode: 'off',
  token: '',
  clearToken: false,
  publicHost: '',
  autoDownload: true,
  binary: '',
});

const cliControlled = computed(() => Boolean(status.value?.cliControlled));
const controlsDisabled = computed(() => loading.value || saving.value || cliControlled.value);

const statusPill = computed(() => {
  if (cliControlled.value) return { label: t('Managed by CLI'), tone: 'warn' };
  if (status.value?.running) return { label: t('Running'), tone: 'ok' };
  return { label: t('Disabled'), tone: 'off' };
});

const modeOptions = computed(() => [
  { value: 'off', label: t('Off') },
  { value: 'quick', label: t('Quick Tunnel (No domain)') },
  { value: 'named', label: t('Named Tunnel (Token)') },
]);

const tokenPlaceholder = computed(() => (
  status.value?.tokenConfigured && !form.clearToken
    ? t('Saved (leave blank to keep)')
    : t('Paste Cloudflare Tunnel token')
));

const hasUpdatedAt = computed(() => {
  const ts = String(status.value?.updatedAt || '').trim();
  return Boolean(ts && !ts.startsWith('0001-'));
});

function applyStatus(data, { syncForm = true } = {}) {
  status.value = data || null;
  if (!syncForm || !data) return;
  form.mode = data.mode || 'off';
  form.publicHost = data.publicHost || '';
  form.autoDownload = data.autoDownload ?? true;
  form.binary = data.binary || '';
  form.token = '';
  form.clearToken = false;
}

async function loadStatus({ syncForm = true } = {}) {
  const seq = ++loadSeq;
  loading.value = true;
  if (syncForm) loadErr.value = '';
  try {
    const data = await api('cftunnel');
    if (seq === loadSeq) {
      applyStatus(data, { syncForm });
      loadErr.value = '';
    }
  } catch (err) {
    if (seq === loadSeq) {
      loadErr.value = err.message;
    }
  } finally {
    if (seq === loadSeq) loading.value = false;
  }
}

function onTokenInput() {
  if (form.token && form.clearToken) {
    form.clearToken = false;
  }
}

function onClearTokenChange() {
  if (form.clearToken) {
    form.token = '';
  }
}

async function saveSettings() {
  if (controlsDisabled.value) return;
  saving.value = true;
  loadErr.value = '';
  try {
    const res = await api('cftunnel', {
      method: 'PUT',
      body: {
        mode: form.mode,
        token: form.token.trim(),
        clearToken: Boolean(form.clearToken),
        publicHost: form.publicHost.trim(),
        autoDownload: Boolean(form.autoDownload),
        binary: form.binary.trim(),
      },
    });
    applyStatus(res, { syncForm: true });
    toast(t('Cloudflare Tunnel settings applied'));
    emit('changed');
  } catch (err) {
    toast(err.message, true);
    await loadStatus({ syncForm: false });
  } finally {
    saving.value = false;
  }
}

onMounted(() => loadStatus());
</script>

<template>
  <section class="sheet pane-block cf-panel">
    <form class="cf-form" @submit.prevent="saveSettings">
      <div class="cf-head">
        <div class="cf-title-group">
          <h3 class="sec-heading">{{ t('Cloudflare Tunnel') }}</h3>
          <span v-if="status" class="state-pill" :class="statusPill.tone">
            {{ statusPill.label }}
          </span>
        </div>
        <div class="cf-actions">
          <button
            type="button"
            class="btn btn-sm"
            :disabled="loading || saving"
            @click="loadStatus()"
          >
            {{ t('Refresh') }}
          </button>
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            :disabled="controlsDisabled"
          >
            {{ saving ? t('Applying…') : t('Save & apply') }}
          </button>
        </div>
      </div>

      <p class="sec-desc cf-desc">
        {{ t('Expose the center control plane and WebSocket relay through Cloudflare without a public IP or VPS. Peers still establish direct P2P connections via public STUN.') }}
      </p>

      <div v-if="cliControlled" class="callout-banner info" role="status">
        {{ t('Tunnel settings are currently controlled by acktier-server startup flags and are read-only in the Web console.') }}
      </div>

      <div v-if="status?.running && status?.publicUrl" class="cf-entry-bar">
        <div class="cf-entry-label">
          <span class="dot ok" aria-hidden="true"></span>
          <span>{{ t('Public entry URL') }}</span>
        </div>
        <CopyPill :text="status.publicUrl" :label="t('Public entry URL')" />
      </div>

      <div v-if="saving" class="callout-banner info" role="status">
        {{ t('Applying settings… Quick Tunnel may take a few seconds to download cloudflared and obtain a public URL.') }}
      </div>

      <div v-if="status?.lastError" class="callout-banner err" role="alert">
        {{ status.lastError }}
      </div>

      <div v-if="loadErr" class="callout-banner err" role="alert">
        {{ loadErr }}
      </div>

      <p v-if="loading && !status" class="cf-loading">
        {{ t('Loading Cloudflare Tunnel status…') }}
      </p>

      <div v-else class="cf-body">
        <div class="cf-mode-block">
          <span class="field-label">{{ t('Tunnel mode') }}</span>
          <div class="seg-control cf-seg" role="group" :aria-label="t('Tunnel mode')">
            <button
              v-for="opt in modeOptions"
              :key="opt.value"
              type="button"
              class="seg-option"
              :class="{ active: form.mode === opt.value }"
              :aria-pressed="form.mode === opt.value"
              :disabled="controlsDisabled"
              @click="form.mode = opt.value"
            >
              {{ opt.label }}
            </button>
          </div>
        </div>

        <div v-if="form.mode === 'quick'" class="cf-note">
          {{ t('Cloudflare assigns a temporary https://*.trycloudflare.com URL that changes on restart. Ideal for quick testing or zero-domain setup.') }}
        </div>

        <div v-if="form.mode === 'named'" class="cf-named-grid">
          <div class="field-group">
            <label class="field-label" :for="hostId">{{ t('Public hostname') }}</label>
            <input
              :id="hostId"
              v-model="form.publicHost"
              type="text"
              class="field-input"
              placeholder="ack.example.com"
              :disabled="controlsDisabled"
            />
          </div>

          <div class="field-group">
            <div class="cf-label-row">
              <label class="field-label" :for="tokenId">{{ t('Tunnel token') }}</label>
              <label v-if="status?.tokenConfigured" class="cf-inline-check" :for="clearTokenId">
                <input
                  :id="clearTokenId"
                  v-model="form.clearToken"
                  type="checkbox"
                  :disabled="controlsDisabled"
                  @change="onClearTokenChange"
                />
                <span>{{ t('Clear saved token') }}</span>
              </label>
            </div>
            <input
              :id="tokenId"
              v-model="form.token"
              type="password"
              autocomplete="off"
              class="field-input"
              :placeholder="tokenPlaceholder"
              :disabled="controlsDisabled"
              @input="onTokenInput"
            />
          </div>
        </div>

        <div v-if="form.mode !== 'off'" class="cf-options">
          <label class="check-line cf-check-line" :for="autoDownloadId">
            <span>{{ t('Auto-download official cloudflared binary if missing') }}</span>
            <input
              :id="autoDownloadId"
              v-model="form.autoDownload"
              type="checkbox"
              class="toggle-switch"
              :disabled="controlsDisabled"
            />
          </label>

          <div class="field-group cf-binary-field">
            <label class="field-label" :for="binaryId">{{ t('Custom cloudflared path (optional)') }}</label>
            <input
              :id="binaryId"
              v-model="form.binary"
              type="text"
              class="field-input mono"
              placeholder="/usr/local/bin/cloudflared"
              :disabled="controlsDisabled"
            />
          </div>
        </div>

        <div v-if="hasUpdatedAt" class="cf-meta num">
          <span>{{ t('Updated') }}: {{ fmtTime(status.updatedAt) }}</span>
        </div>
      </div>
    </form>
  </section>
</template>

<style scoped>
.cf-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cf-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px 14px;
}

.cf-title-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cf-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cf-desc {
  margin: 0;
}

.cf-entry-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
  padding: 10px 14px;
  border-radius: 10px;
  background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--status-ok) 28%, var(--border-hairline));
}

.cf-entry-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-sm);
  font-weight: 600;
  color: var(--text-main);
}

.cf-loading {
  margin: 0;
  font-size: var(--text-sm);
  color: var(--text-muted);
}

.cf-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cf-mode-block {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.cf-seg {
  max-width: 100%;
}

.cf-seg .seg-option:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.cf-note {
  padding: 9px 12px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
  font-size: var(--text-sm);
  color: var(--text-muted);
  line-height: 1.5;
}

.cf-named-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
}

@container (min-width: 720px) {
  .cf-named-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.cf-label-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px 12px;
}

.cf-inline-check {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 0.76rem;
  color: var(--text-muted);
  cursor: pointer;
  user-select: none;
}

.cf-options {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 10px 14px 12px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
}

.cf-check-line {
  padding: 2px 0 10px;
  border-bottom: 1px solid var(--border-hairline);
}

.cf-binary-field {
  margin-bottom: 0;
}

.cf-panel :deep(.field-input:disabled) {
  opacity: 0.6;
  cursor: not-allowed;
  background: var(--bg-subtle);
}

.cf-panel :deep(.toggle-switch:disabled) {
  opacity: 0.55;
  cursor: not-allowed;
}

.cf-meta {
  font-size: 0.76rem;
  color: var(--text-dim);
  text-align: right;
}
</style>
