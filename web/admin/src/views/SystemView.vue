<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import CloudflareTunnelPanel from '../components/CloudflareTunnelPanel.vue';
import CopyPill from '../components/CopyPill.vue';
import { api, fmtBytes } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  session: { type: Object, required: true },
  refreshGlobal: { type: Function, required: true },
});

const tenantsMeta = ref({
  tenants: props.session?.tenants || [],
  defaultTenantId: props.session?.defaultTenantId || 'default',
  storageDriver: props.session?.storageDriver || 'sqlite',
});
const overview = ref(null);
const loading = ref(true);
const loadErr = ref('');

let abortCtrl = null;

const storageDriver = computed(() => tenantsMeta.value.storageDriver || props.session?.storageDriver || 'sqlite');
const storageLabel = computed(() => {
  const raw = String(storageDriver.value).toLowerCase();
  if (raw.includes('postgres') || raw === 'pg') return t('PostgreSQL');
  if (raw === 'sqlite') return t('SQLite');
  return storageDriver.value || 'SQLite';
});

const tenantStats = computed(() => {
  const list = Array.isArray(tenantsMeta.value.tenants) ? tenantsMeta.value.tenants : [];
  let active = 0;
  let totalNodes = 0;
  let onlineNodes = 0;
  for (const item of list) {
    if (item.status !== 'suspended') active += 1;
    totalNodes += Number(item.nodeCount || 0);
    onlineNodes += Number(item.onlineCount || 0);
  }
  return { total: list.length, active, totalNodes, onlineNodes };
});

const center = computed(() => overview.value?.center || null);
const relay = computed(() => overview.value?.relay || null);

async function loadSystem() {
  abortCtrl?.abort();
  const ctrl = new AbortController();
  abortCtrl = ctrl;
  loading.value = true;
  loadErr.value = '';
  try {
    const tasks = [api('tenants', { signal: ctrl.signal })];
    if (!props.session?.setupPending) {
      tasks.push(api('overview', { signal: ctrl.signal }).catch(() => null));
    }
    const [tRes, ovRes] = await Promise.all(tasks);
    if (tRes) {
      tenantsMeta.value = {
        tenants: Array.isArray(tRes.tenants) ? tRes.tenants : [],
        defaultTenantId: tRes.defaultTenantId || props.session?.defaultTenantId || 'default',
        storageDriver: tRes.storageDriver || props.session?.storageDriver || 'sqlite',
      };
    }
    overview.value = ovRes || null;
  } catch (err) {
    if (!ctrl.signal.aborted) loadErr.value = err.message;
  } finally {
    if (abortCtrl === ctrl) loading.value = false;
  }
}

onMounted(loadSystem);
onBeforeUnmount(() => abortCtrl?.abort());
</script>

<template>
  <div class="admin-view system-view">
    <section class="sheet pane-block">
      <div class="toolbar-row between head-row">
        <div>
          <h2 class="sec-heading">{{ t('System & infrastructure') }}</h2>
          <p class="sec-desc">{{ t('Platform-wide storage engine, relay runtime, and Cloudflare Tunnel ingress settings (Super Admin only).') }}</p>
        </div>
        <button type="button" class="btn btn-sm" :disabled="loading" @click="loadSystem">{{ t('Refresh') }}</button>
      </div>

      <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>

      <div class="sys-grid num">
        <div class="sys-tile">
          <span class="sys-k">{{ t('Storage backend') }}</span>
          <strong class="sys-v">{{ storageLabel }}</strong>
          <span class="sys-sub mono">{{ storageDriver }}</span>
        </div>
        <div class="sys-tile">
          <span class="sys-k">{{ t('Deployment mode') }}</span>
          <strong class="sys-v">{{ session.multiTenant ? t('Multi-tenant') : t('Single-tenant') }}</strong>
          <span class="sys-sub">{{ t('Default tenant') }}: <code class="mono">{{ tenantsMeta.defaultTenantId }}</code></span>
        </div>
        <div class="sys-tile">
          <span class="sys-k">{{ t('Total tenants') }}</span>
          <strong class="sys-v">{{ tenantStats.total }}</strong>
          <span class="sys-sub">{{ t('{0} active', tenantStats.active) }} · {{ tenantStats.onlineNodes }} / {{ tenantStats.totalNodes }} {{ t('Nodes') }}</span>
        </div>
        <div class="sys-tile">
          <span class="sys-k">{{ t('Active relay sessions') }}</span>
          <strong class="sys-v">{{ relay ? relay.clients || 0 : '—' }}</strong>
          <span class="sys-sub">
            <template v-if="relay">{{ fmtBytes(relay.bytes) }} · {{ t('{0} frames', relay.frames || 0) }}</template>
            <template v-else>—</template>
          </span>
        </div>
      </div>
    </section>

    <section class="sheet pane-block">
      <h3 class="sub-heading">{{ t('Center listeners & relay') }}</h3>
      <div v-if="!center && session.setupPending" class="callout-banner info sys-note">
        {{ t('Current tenant is awaiting setup; listener details will appear after initialization or when switching to an active tenant.') }}
      </div>
      <dl class="kv-list num">
        <div v-if="session.nodeControlUrl" class="kv-row">
          <dt class="kv-key">{{ t('Node control URL') }}</dt>
          <dd class="kv-val"><CopyPill :text="session.nodeControlUrl" :label="t('Node control URL')" /></dd>
        </div>
        <div v-if="center?.relayAddr" class="kv-row">
          <dt class="kv-key">{{ t('Relay listener') }}</dt>
          <dd class="kv-val mono">{{ center.relayAddr }}</dd>
        </div>
        <div v-if="center" class="kv-row">
          <dt class="kv-key">{{ t('Primary STUN') }}</dt>
          <dd class="kv-val mono">{{ center.stunAddr || t('Disabled') }}</dd>
        </div>
        <div v-if="center" class="kv-row">
          <dt class="kv-key">{{ t('Secondary STUN') }}</dt>
          <dd class="kv-val mono">{{ center.stunAltAddr || t('Disabled') }}</dd>
        </div>
        <div v-if="center" class="kv-row">
          <dt class="kv-key">{{ t('TLS') }}</dt>
          <dd class="kv-val">
            <span class="state-pill" :class="center.useTLS ? 'ok' : 'off'">
              {{ center.useTLS ? t('Enabled') : t('Disabled') }}
            </span>
          </dd>
        </div>
        <div v-if="relay" class="kv-row">
          <dt class="kv-key">{{ t('Relay mode') }}</dt>
          <dd class="kv-val">
            <span class="state-pill" :class="relay.signalingOnly ? 'warn' : 'ok'">
              {{ relay.signalingOnly ? t('Signaling only') : t('Full relay') }}
            </span>
          </dd>
        </div>
        <div v-if="relay" class="kv-row">
          <dt class="kv-key">{{ t('Forwarded traffic') }}</dt>
          <dd class="kv-val mono">{{ fmtBytes(relay.bytes) }} ({{ t('{0} frames', relay.frames || 0) }})</dd>
        </div>
        <div v-if="center?.version" class="kv-row">
          <dt class="kv-key">{{ t('Center version') }}</dt>
          <dd class="kv-val mono">{{ center.version }}</dd>
        </div>
      </dl>
    </section>

    <CloudflareTunnelPanel @changed="refreshGlobal" />
  </div>
</template>

<style scoped>
.head-row { margin-bottom: 12px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.sys-note { margin-top: 10px; }
.sys-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@container (min-width: 820px) {
  .sys-grid { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
.sys-tile {
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.sys-k { font-size: 0.76rem; color: var(--text-muted); font-weight: 500; }
.sys-v { font-size: 1.2rem; font-weight: 800; color: var(--text-main); line-height: 1.2; }
.sys-sub { font-size: 0.74rem; color: var(--text-dim); }
</style>
