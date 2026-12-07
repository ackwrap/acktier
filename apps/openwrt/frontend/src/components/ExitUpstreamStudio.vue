<script setup>
import { computed, onMounted, reactive, ref, useId, watch } from 'vue';

const props = defineProps({
  bridge: { type: Object, required: true },
  status: { type: Object, default: null },
  daemonRunning: Boolean,
  t: { type: Object, required: true },
});

const emit = defineEmits(['notify', 'copy', 'refresh']);
const uid = useId();

const loading = ref(false);
const saving = ref(false);
const rotating = ref(false);
const dirty = ref(false);
const localState = ref(null);
let statusRevision = 0;

const form = reactive({
  sub2proxy: '',
  proxiesText: '',
  mode: 'random',
  dnsText: '',
});

const emptyState = {
  enabled: false,
  mode: 'random',
  sub2proxy: '',
  proxies: [],
  poolSize: 0,
  activeProxy: '',
  activeNodeName: '',
  activePool: '',
  activeGroup: '',
  activeExitIp: '',
  activeCountry: '',
  dnsServers: [],
  lastRefresh: '',
  lastError: '',
};

function normalizeState(raw) {
  if (!raw || typeof raw !== 'object') return { ...emptyState };
  return {
    enabled: Boolean(raw.enabled),
    mode: raw.mode === 'per-flow' ? 'per-flow' : 'random',
    sub2proxy: String(raw.sub2proxy || ''),
    proxies: Array.isArray(raw.proxies) ? raw.proxies.filter(Boolean) : [],
    poolSize: Number(raw.poolSize || 0),
    activeProxy: String(raw.activeProxy || ''),
    activeNodeName: String(raw.activeNodeName || ''),
    activePool: String(raw.activePool || ''),
    activeGroup: String(raw.activeGroup || ''),
    activeExitIp: String(raw.activeExitIp || ''),
    activeCountry: String(raw.activeCountry || ''),
    dnsServers: Array.isArray(raw.dnsServers) ? raw.dnsServers.filter(Boolean) : [],
    lastRefresh: String(raw.lastRefresh || ''),
    lastError: String(raw.lastError || ''),
  };
}

const effectiveState = computed(() => {
  if (localState.value) return localState.value;
  if (props.status?.exitUpstream && typeof props.status.exitUpstream === 'object') {
    return normalizeState(props.status.exitUpstream);
  }
  return { ...emptyState };
});

const busy = computed(() => saving.value || rotating.value);
const ready = computed(() => effectiveState.value.enabled && effectiveState.value.poolSize > 0);
const canRotate = computed(() =>
  typeof props.bridge.rotateExitUpstream === 'function' && effectiveState.value.enabled
    && effectiveState.value.mode === 'random' && effectiveState.value.poolSize > 1 && !busy.value,
);
const hasFormInput = computed(() =>
  Boolean(form.sub2proxy.trim() || form.proxiesText.trim() || form.dnsText.trim()),
);
const canClear = computed(() => (effectiveState.value.enabled || hasFormInput.value) && !busy.value);
const poolGroupText = computed(() => {
  const parts = [effectiveState.value.activePool, effectiveState.value.activeGroup].filter(Boolean);
  return parts.length ? parts.join(' / ') : '—';
});
const exitIpText = computed(() => {
  if (effectiveState.value.mode === 'per-flow') return props.t.exitUpstreamNoFixedIp;
  const ip = effectiveState.value.activeExitIp;
  const country = effectiveState.value.activeCountry;
  if (ip && country) return `${ip} (${country})`;
  return ip || country || '—';
});
const poolBadgeText = computed(() =>
  String(props.t.exitUpstreamPoolCount || '{0}').replace('{0}', String(effectiveState.value.poolSize)),
);

function syncFormFromState(state) {
  form.sub2proxy = state.sub2proxy;
  form.proxiesText = state.proxies.join('\n');
  form.mode = state.mode === 'per-flow' ? 'per-flow' : 'random';
  form.dnsText = state.dnsServers.join(', ');
  dirty.value = false;
}

function parseList(raw) {
  return String(raw || '')
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function hasError(res) {
  return !res || Boolean(res.error) || res.ok === false;
}

watch(() => props.status, (next) => {
  if (!next) return;
  statusRevision++;
  const normalized = normalizeState(next.exitUpstream);
  localState.value = normalized;
  if (!dirty.value) syncFormFromState(normalized);
}, { immediate: true });

async function fetchStatus(reportError = false, forceSync = false) {
  if (typeof props.bridge.exitUpstreamStatus !== 'function') return;
  const revision = statusRevision;
  loading.value = true;
  try {
    const res = await props.bridge.exitUpstreamStatus();
    if (revision !== statusRevision) return;
    if (hasError(res)) {
      if (reportError) emit('notify', { text: res?.error || props.t.exitUpstreamErrFailed, err: true });
      return;
    }
    if (typeof res.enabled !== 'boolean' && !res.activeProxy && !res.sub2proxy && !Array.isArray(res.proxies)) {
      return;
    }
    const normalized = normalizeState(res);
    localState.value = normalized;
    if (forceSync || !dirty.value) syncFormFromState(normalized);
  } catch (err) {
    if (reportError) emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    loading.value = false;
  }
}

async function handleSave() {
  if (busy.value || typeof props.bridge.setExitUpstream !== 'function') return;
  saving.value = true;
  try {
    const payload = {
      sub2proxy: form.sub2proxy.trim(),
      proxies: parseList(form.proxiesText),
      mode: form.mode === 'per-flow' ? 'per-flow' : 'random',
      dnsServers: parseList(form.dnsText),
    };
    const res = await props.bridge.setExitUpstream(payload);
    if (hasError(res)) {
      emit('notify', { text: res?.error || props.t.exitUpstreamErrFailed, err: true });
      return;
    }
    const normalized = normalizeState(res);
    localState.value = normalized;
    syncFormFromState(normalized);
    statusRevision++;
    emit('notify', {
      text: normalized.enabled ? props.t.exitUpstreamSavedToast : props.t.exitUpstreamClearedToast,
      err: false,
    });
    emit('refresh');
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    saving.value = false;
  }
}

async function handleRotate() {
  if (!canRotate.value) return;
  rotating.value = true;
  try {
    const res = await props.bridge.rotateExitUpstream();
    if (hasError(res)) {
      emit('notify', { text: res?.error || props.t.exitUpstreamErrFailed, err: true });
      return;
    }
    const normalized = normalizeState(res);
    localState.value = normalized;
    if (!dirty.value) syncFormFromState(normalized);
    statusRevision++;
    emit('notify', { text: props.t.exitUpstreamRotatedToast, err: false });
    emit('refresh');
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    rotating.value = false;
  }
}

async function handleClear() {
  if (!canClear.value || typeof props.bridge.setExitUpstream !== 'function') return;
  saving.value = true;
  try {
    const res = await props.bridge.setExitUpstream({
      proxies: [],
      sub2proxy: '',
      mode: 'random',
      dnsServers: [],
    });
    if (hasError(res)) {
      emit('notify', { text: res?.error || props.t.exitUpstreamErrFailed, err: true });
      return;
    }
    const normalized = normalizeState(res);
    localState.value = normalized;
    syncFormFromState(normalized);
    statusRevision++;
    emit('notify', { text: props.t.exitUpstreamClearedToast, err: false });
    emit('refresh');
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    saving.value = false;
  }
}

onMounted(() => {
  if (props.daemonRunning) fetchStatus(false, false);
});
</script>

<template>
  <section class="sheet pane-block eu-studio">
    <div class="eu-head">
      <div class="eu-title-block">
        <div class="eu-title-row">
          <h3 class="sec-heading">{{ t.exitUpstreamTitle }}</h3>
          <span class="eu-pill" :class="ready ? 'is-active' : 'is-off'">
            <span class="dot" :class="{ ok: ready }"></span>
            {{ !effectiveState.enabled ? t.exitUpstreamStateOff : effectiveState.poolSize ? t.exitUpstreamStateActive : t.exitUpstreamWaiting }}
          </span>
          <span v-if="effectiveState.poolSize > 0" class="eu-pill is-info num">
            {{ poolBadgeText }}
          </span>
        </div>
        <p class="sec-desc eu-subtitle">{{ t.exitUpstreamSubtitle }}</p>
      </div>
      <div class="eu-head-actions">
        <button
          v-if="typeof bridge.exitUpstreamStatus === 'function'"
          type="button"
          class="btn btn-sm"
          :disabled="loading || busy"
          @click="fetchStatus(true, true)"
        >
          {{ t.exitUpstreamRefresh }}
        </button>
      </div>
    </div>

    <div v-if="effectiveState.lastError" class="eu-error-banner" role="alert">
      <strong>{{ t.exitUpstreamErrorLabel }}:</strong>
      <span class="mono">{{ effectiveState.lastError }}</span>
    </div>

    <dl v-if="effectiveState.enabled || effectiveState.activeProxy" class="eu-meta-grid num">
      <div class="eu-meta-item eu-span-2">
        <dt>{{ t.exitUpstreamActiveProxy }}</dt>
        <dd>
          <button
            v-if="effectiveState.activeProxy"
            type="button"
            class="meta-copy mono"
            :title="effectiveState.activeProxy"
            @click="emit('copy', effectiveState.activeProxy)"
          >
            {{ effectiveState.activeProxy }}
          </button>
          <span v-else>—</span>
        </dd>
      </div>
      <div class="eu-meta-item">
        <dt>{{ t.exitUpstreamActiveNode }}</dt>
        <dd :title="effectiveState.activeNodeName">{{ effectiveState.activeNodeName || '—' }}</dd>
      </div>
      <div class="eu-meta-item">
        <dt>{{ t.exitUpstreamActivePool }}</dt>
        <dd :title="poolGroupText">{{ poolGroupText }}</dd>
      </div>
      <div class="eu-meta-item">
        <dt>{{ t.exitUpstreamActiveExitIp }}</dt>
        <dd class="mono" :title="exitIpText">{{ exitIpText }}</dd>
      </div>
      <div class="eu-meta-item">
        <dt>{{ t.exitUpstreamPoolSize }}</dt>
        <dd class="mono">{{ effectiveState.poolSize }}</dd>
      </div>
      <div class="eu-meta-item">
        <dt>{{ t.exitUpstreamLastRefresh }}</dt>
        <dd>{{ formatTime(effectiveState.lastRefresh) }}</dd>
      </div>
    </dl>

    <form class="eu-panel" @submit.prevent="handleSave">
      <div class="eu-form-grid">
        <div class="field-group">
          <label class="field-label" :for="`${uid}-sub2proxy`">{{ t.exitUpstreamSub2proxyLabel }}</label>
          <input
            :id="`${uid}-sub2proxy`"
            v-model="form.sub2proxy"
            type="url"
            class="field-input mono"
            placeholder="http://127.0.0.1:38470"
            :disabled="busy"
            @input="dirty = true"
          />
          <p class="sec-desc eu-hint">{{ t.exitUpstreamSub2proxyHint }}</p>
        </div>

        <div class="field-group">
          <label class="field-label" :for="`${uid}-mode`">{{ t.exitUpstreamModeLabel }}</label>
          <select
            :id="`${uid}-mode`"
            v-model="form.mode"
            class="field-select"
            :disabled="busy"
            @change="dirty = true"
          >
            <option value="random">{{ t.exitUpstreamModeRandom }}</option>
            <option value="per-flow">{{ t.exitUpstreamModePerFlow }}</option>
          </select>
        </div>

        <div class="field-group eu-span-2">
          <label class="field-label" :for="`${uid}-proxies`">{{ t.exitUpstreamProxiesLabel }}</label>
          <textarea
            :id="`${uid}-proxies`"
            v-model="form.proxiesText"
            rows="3"
            class="field-textarea mono"
            :placeholder="t.exitUpstreamProxiesPlaceholder"
            :disabled="busy"
            @input="dirty = true"
          ></textarea>
        </div>

        <div class="field-group eu-span-2">
          <label class="field-label" :for="`${uid}-dns`">{{ t.exitUpstreamDnsLabel }}</label>
          <input
            :id="`${uid}-dns`"
            v-model="form.dnsText"
            type="text"
            class="field-input mono"
            :placeholder="t.exitUpstreamDnsPlaceholder"
            :disabled="busy"
            @input="dirty = true"
          />
        </div>
      </div>

      <div class="eu-actions">
        <button type="submit" class="btn btn-primary btn-sm" :disabled="busy">
          {{ saving ? t.exitUpstreamSaving : t.exitUpstreamSaveBtn }}
        </button>
        <button
          v-if="typeof bridge.rotateExitUpstream === 'function'"
          type="button"
          class="btn btn-sm"
          :disabled="!canRotate"
          @click="handleRotate"
        >
          {{ rotating ? t.exitUpstreamRotating : t.exitUpstreamRotateBtn }}
        </button>
        <button
          type="button"
          class="btn btn-danger btn-sm eu-clear-btn"
          :disabled="!canClear"
          @click="handleClear"
        >
          {{ t.exitUpstreamClearBtn }}
        </button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.eu-studio {
  display: grid;
  gap: 12px;
  container-type: inline-size;
}
.eu-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px 16px;
}
.eu-title-block { display: grid; gap: 4px; min-width: 0; }
.eu-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.eu-subtitle { margin: 0; }
.eu-head-actions { display: flex; align-items: center; gap: 8px; }
.eu-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 700;
  white-space: nowrap;
}
.eu-pill.is-active { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.eu-pill.is-off { background: var(--bg-subtle); color: var(--text-muted); }
.eu-pill.is-info { background: color-mix(in srgb, var(--accent) 12%, transparent); color: var(--accent); }
.eu-error-banner {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 9px 12px;
  border-radius: 9px;
  background: color-mix(in srgb, var(--status-err, #e5484d) 12%, transparent);
  border: 1px solid color-mix(in srgb, var(--status-err, #e5484d) 35%, transparent);
  color: var(--status-err, #e5484d);
  font-size: var(--text-sm);
  word-break: break-word;
}
.eu-meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
  gap: 8px 12px;
  margin: 0;
  padding-top: 10px;
  border-top: 1px solid var(--border-faint);
}
.eu-meta-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  min-width: 0;
}
.eu-meta-item dt { margin: 0; font-size: var(--text-sm); color: var(--text-muted); white-space: nowrap; }
.eu-meta-item dd { margin: 0; font-size: var(--text-sm); font-weight: 700; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.eu-panel {
  display: grid;
  gap: 12px;
  padding: 14px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
}
.eu-form-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px 12px;
}
@container (min-width: 560px) {
  .eu-form-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .eu-span-2 { grid-column: 1 / -1; }
}
.eu-form-grid .field-group { margin: 0; }
.eu-hint { margin: 4px 0 0; font-size: 0.76rem; }
.eu-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.eu-clear-btn { margin-inline-start: auto; }
</style>
