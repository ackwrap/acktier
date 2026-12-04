<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue';
import { api } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  published: { type: Object, default: null },
  policy: { type: Object, default: null },
});

const form = reactive({
  source: '',
  destination: '',
  protocol: 'tcp',
  port: 443,
});

const result = ref(null);
const loading = ref(false);
const errMsg = ref('');
let previewRequest = null;

const addresses = computed(() => {
  const map = new Map();
  const list = [...(props.policy?.members || []), ...(props.published?.members || [])];
  for (const m of list) {
    for (const ip of [m.ipv4, m.ipv6]) {
      if (ip && !map.has(ip)) map.set(ip, m.name);
    }
  }
  return [...map.entries()];
});

watch(addresses, (entries) => {
  if (!form.source && entries.length) form.source = entries[0][0];
}, { immediate: true });

const protocols = ['tcp', 'udp', 'icmp', 'gre'];
const portDisabled = computed(() => !['tcp', 'udp'].includes(form.protocol));

const quickPorts = [
  { label: 'SSH · 22', proto: 'tcp', port: 22 },
  { label: 'HTTP · 80', proto: 'tcp', port: 80 },
  { label: 'HTTPS · 443', proto: 'tcp', port: 443 },
  { label: 'DNS · 53', proto: 'udp', port: 53 },
  { label: 'RDP · 3389', proto: 'tcp', port: 3389 },
  { label: 'ICMP Ping', proto: 'icmp', port: 0 },
];

function applyQuickPort(qp) {
  form.protocol = qp.proto;
  if (qp.port) form.port = qp.port;
  void runPreview();
}

function onPickSourceMember(ev) {
  const val = ev.target.value;
  if (val) form.source = val;
  ev.target.value = '';
}

function onPickDstMember(ev) {
  const val = ev.target.value;
  form.destination = val === '__all__' ? '' : val;
  ev.target.value = '';
}

const quickPortsLabel = computed(() => {
  const raw = t('Quick ports');
  return /[:：]$/.test(raw) ? raw : `${raw}:`;
});

watch([form, () => props.policy, () => props.published], () => {
  previewRequest?.abort();
  previewRequest = null;
  result.value = null;
  loading.value = false;
  errMsg.value = '';
}, { flush: 'sync' });

onBeforeUnmount(() => previewRequest?.abort());

async function runPreview(page = 1) {
  const source = form.source.trim();
  const port = Number(form.port);
  if (!source || (!portDisabled.value && (!Number.isInteger(port) || port < 1 || port > 65535))) return;

  previewRequest?.abort();
  const request = new AbortController();
  previewRequest = request;
  loading.value = true;
  errMsg.value = '';
  try {
    const preview = await api('policy/preview-access', {
      method: 'POST',
      signal: request.signal,
      body: {
        source,
        destination: form.destination.trim(),
        protocol: form.protocol,
        port: portDisabled.value ? 0 : port,
        page,
        ...(props.policy ? { policy: props.policy } : {}),
      },
    });
    if (!request.signal.aborted) result.value = preview;
  } catch (err) {
    if (request.signal.aborted) return;
    errMsg.value = err.message;
    result.value = null;
  } finally {
    if (!request.signal.aborted) {
      previewRequest = null;
      loading.value = false;
    }
  }
}

function decisionMeta(dec) {
  if (!dec) return { label: '—', tone: 'off', note: '' };
  const allowed = dec.action === 'accept';
  const note = dec.rule
    ? t('Policy rule #{0}', dec.rule)
    : dec.compiled ? t('Compiled rule #{0}', dec.compiled) : t('Default deny');
  return { label: allowed ? t('Allow') : t('Deny'), tone: allowed ? 'ok' : 'err', note };
}
</script>

<template>
  <section class="sheet pane-block preview-card num">
    <div class="sec-head-row">
      <div>
        <h3 class="sub-heading">{{ t('Preview access') }}</h3>
        <p class="sec-desc">{{ t('Check the ACL for a new connection. No network traffic is sent. Pick or enter a source IP; leave destination blank to check all other members.') }}</p>
      </div>
      <button type="submit" form="ap-form" class="btn btn-primary btn-sm" :disabled="loading || !form.source.trim()">
        {{ loading ? t('Checking access…') : t('Run preview') }}
      </button>
    </div>

    <form id="ap-form" class="prev-box" @submit.prevent="runPreview(1)">
      <div class="prev-grid">
        <div class="field-group">
          <label class="field-label" for="ap-src">{{ t('Source address') }}</label>
          <div class="combo-box">
            <input id="ap-src" v-model="form.source" type="text" class="combo-input mono" required placeholder="10.77.77.10" />
            <select v-if="addresses.length" class="combo-pick" :value="''" :aria-label="t('Select nodes')" @change="onPickSourceMember">
              <option value="">{{ t('Nodes') }}</option>
              <option v-for="[ip, name] in addresses" :key="ip" :value="ip">{{ name }} ({{ ip }})</option>
            </select>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label" for="ap-dst">{{ t('Destination address') }}</label>
          <div class="combo-box">
            <input id="ap-dst" v-model="form.destination" type="text" class="combo-input mono" :placeholder="t('Leave blank to check other members')" />
            <select v-if="addresses.length" class="combo-pick" :value="''" :aria-label="t('Select nodes')" @change="onPickDstMember">
              <option value="">{{ t('Nodes') }}</option>
              <option value="__all__">{{ t('All members') }}</option>
              <option v-for="[ip, name] in addresses" :key="ip" :value="ip">{{ name }} ({{ ip }})</option>
            </select>
          </div>
        </div>

        <div class="field-group">
          <span class="field-label">{{ t('Protocol') }}</span>
          <div class="seg-control proto-seg" role="group" :aria-label="t('Protocol')">
            <button
              v-for="p in protocols"
              :key="p"
              type="button"
              class="seg-option"
              :class="{ active: form.protocol === p }"
              @click="form.protocol = p"
            >
              {{ p.toUpperCase() }}
            </button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label" for="ap-port">{{ t('Destination port') }}</label>
          <input id="ap-port" v-model.number="form.port" type="number" min="1" max="65535" class="field-input mono ctrl-34" :disabled="portDisabled" :required="!portDisabled" />
        </div>
      </div>

      <div class="qport-row">
        <span class="sec-desc">{{ quickPortsLabel }}</span>
        <button
          v-for="qp in quickPorts"
          :key="qp.label"
          type="button"
          class="qport-btn"
          :class="{ active: form.protocol === qp.proto && (portDisabled || Number(form.port) === qp.port) }"
          @click="applyQuickPort(qp)"
        >
          {{ qp.label }}
        </button>
      </div>
    </form>

    <div v-if="errMsg" class="callout-banner err" role="alert">{{ errMsg }}</div>

    <template v-if="result">
      <div v-if="result.publishedExpired" class="callout-banner warn">
        {{ t('Published authorization expired. The table shows its ACL rules.') }}
      </div>
      <div v-if="result.items?.length" class="table-wrapper prev-tbl" tabindex="0" role="region" :aria-label="t('Preview access')">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Destination') }}</th>
              <th v-if="result.hasPublished" scope="col">{{ t('Published policy') }}</th>
              <th v-if="policy" scope="col">{{ t('Local edits') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in result.items" :key="item.ip">
              <th scope="row">
                <div class="dst-node-row">
                  <strong v-if="item.name">{{ item.name }}</strong>
                  <code class="ip-badge">{{ item.ip }}</code>
                </div>
              </th>
              <td v-if="result.hasPublished">
                <div class="dec-cell">
                  <span class="state-pill" :class="decisionMeta(item.published).tone">{{ decisionMeta(item.published).label }}</span>
                  <span class="rule-note">{{ decisionMeta(item.published).note }}</span>
                </div>
              </td>
              <td v-if="policy">
                <div class="dec-cell">
                  <span class="state-pill" :class="decisionMeta(item.draft).tone">{{ decisionMeta(item.draft).label }}</span>
                  <span class="rule-note">{{ decisionMeta(item.draft).note }}</span>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc">{{ t('No other members use that address family. Enter a destination address to check it.') }}</p>

      <div v-if="result.pages > 1" class="pager-row">
        <span class="sec-desc">{{ t('{0} result(s) · Page {1} of {2}', result.total, result.page, result.pages) }}</span>
        <div class="qport-row">
          <button type="button" class="btn btn-sm" :disabled="loading || result.page <= 1" @click="runPreview(result.page - 1)">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="loading || result.page >= result.pages" @click="runPreview(result.page + 1)">{{ t('Next') }}</button>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.preview-card { display: flex; flex-direction: column; gap: 14px; }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.prev-box {
  display: flex; flex-direction: column; gap: 12px;
  padding: 14px 16px; border-radius: 12px;
  border: 1px solid var(--border-hairline); background: var(--bg-panel-alt);
}
.prev-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; align-items: start; }
@container (min-width: 780px) {
  .prev-grid { grid-template-columns: 1.25fr 1.25fr 1.1fr 0.7fr; }
}
.prev-grid .field-group { display: flex; flex-direction: column; gap: 6px; margin: 0; }
.prev-grid .field-label { display: block; height: 18px; line-height: 18px; margin: 0; white-space: nowrap; }
.combo-box {
  display: flex; align-items: stretch; height: 34px; box-sizing: border-box;
  border-radius: 8px; border: 1px solid var(--border-hairline); background: var(--bg-surface);
  overflow: hidden; transition: border-color 0.16s, box-shadow 0.16s;
}
.combo-box:focus-within {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-tint);
}
.combo-input {
  flex: 1 1 auto; min-width: 0; border: 0; outline: none; background: transparent;
  padding: 0 10px; font-size: var(--text-sm); color: var(--text-main);
}
.combo-pick {
  appearance: none;
  flex: 0 0 auto; width: 72px; border: 0; border-inline-start: 1px solid var(--border-hairline);
  background-color: var(--bg-panel-alt);
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%2364748b' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E");
  background-repeat: no-repeat; background-position: right 7px center; background-size: 12px 12px;
  color: var(--text-muted); font-size: 0.73rem; font-weight: 600;
  padding: 0 22px 0 9px; outline: none; cursor: pointer;
  display: inline-flex; align-items: center; justify-content: space-between; gap: 4px;
}
@supports (appearance: base-select) {
  .combo-pick {
    appearance: base-select;
    background-image: none;
    padding: 0 8px;
  }
}
.combo-pick:hover { color: var(--accent); }
.ctrl-34 { height: 34px; box-sizing: border-box; }
.proto-seg {
  display: flex; width: 100%; height: 34px; box-sizing: border-box;
  align-items: center; justify-content: space-between; padding: 3px; border-radius: 8px;
}
.proto-seg .seg-option {
  flex: 1; height: 26px; line-height: 26px; padding: 0 6px;
  border-radius: 6px; text-align: center; font-size: 0.74rem;
}
.qport-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.qport-btn {
  border: 1px solid var(--border-hairline); background: var(--bg-surface); color: var(--text-main);
  font-size: 0.72rem; font-weight: 600; padding: 3px 10px; border-radius: 999px; cursor: pointer;
}
.qport-btn:hover, .qport-btn.active {
  border-color: var(--accent); color: var(--accent);
  background: color-mix(in srgb, var(--accent) 10%, var(--bg-surface));
}
.prev-tbl tbody th { background: var(--bg-surface); }
.dst-node-row { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.ip-badge {
  padding: 1px 7px; border-radius: 5px; font-size: 0.73rem;
  background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); color: var(--text-muted);
}
.dec-cell { display: inline-flex; align-items: center; gap: 8px; }
.rule-note { font-size: 0.74rem; color: var(--text-muted); }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
</style>
