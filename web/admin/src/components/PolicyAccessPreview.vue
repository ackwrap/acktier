<script setup>
import { computed, reactive, ref, watch } from 'vue';
import { api, draftRevisionPath } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  published: { type: Object, default: null },
  draft: { type: Object, default: null },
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

const addresses = computed(() => {
  const map = new Map();
  const list = [...(props.draft?.policy?.members || []), ...(props.published?.members || [])];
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

const portDisabled = computed(() => !['tcp', 'udp'].includes(form.protocol));

const quickPorts = [
  { label: 'SSH · 22', proto: 'tcp', port: 22 },
  { label: 'HTTP · 80', proto: 'tcp', port: 80 },
  { label: 'HTTPS · 443', proto: 'tcp', port: 443 },
  { label: '8443', proto: 'tcp', port: 8443 },
  { label: 'ICMP', proto: 'icmp', port: 0 },
];

function applyQuickPort(qp) {
  form.protocol = qp.proto;
  if (qp.port) form.port = qp.port;
}

async function runPreview(page = 1) {
  if (!form.source.trim()) return;
  loading.value = true;
  errMsg.value = '';
  try {
    const endpoint = props.draft ? draftRevisionPath(props.draft, '/preview-access') : 'policy/preview-access';
    result.value = await api(endpoint, {
      method: 'POST',
      body: {
        source: form.source.trim(),
        destination: form.destination.trim(),
        protocol: form.protocol,
        port: portDisabled.value ? 0 : Number(form.port),
        page,
      },
    });
  } catch (err) {
    errMsg.value = err.message;
    result.value = null;
  } finally {
    loading.value = false;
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
    <h3 class="sub-heading">{{ t('Preview access') }}</h3>
    <p class="sec-desc">{{ t('Check the ACL for a new connection. No network traffic is sent. Pick or enter a source IP; leave destination blank to check all other members.') }}</p>

    <form class="prev-form" @submit.prevent="runPreview(1)">
      <div class="prev-grid">
        <div class="field-group">
          <label class="field-label" for="ap-src">{{ t('Source address') }}</label>
          <input id="ap-src" v-model="form.source" type="text" list="ap-addrs" class="field-input" required placeholder="10.77.77.10" />
        </div>
        <div class="field-group">
          <label class="field-label" for="ap-dst">{{ t('Destination address') }}</label>
          <input id="ap-dst" v-model="form.destination" type="text" list="ap-addrs" class="field-input" :placeholder="t('Leave blank to check other members')" />
        </div>
        <div class="field-group">
          <label class="field-label" for="ap-proto">{{ t('Protocol') }}</label>
          <select id="ap-proto" v-model="form.protocol" class="field-select">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
            <option value="gre">GRE</option>
          </select>
        </div>
        <div class="field-group">
          <label class="field-label" for="ap-port">{{ t('Destination port') }}</label>
          <input id="ap-port" v-model.number="form.port" type="number" min="1" max="65535" class="field-input" :disabled="portDisabled" :required="!portDisabled" />
        </div>
      </div>

      <datalist id="ap-addrs">
        <option v-for="[ip, name] in addresses" :key="ip" :value="ip" :label="name" />
      </datalist>

      <div class="prev-bar">
        <div class="qport-row">
          <span class="sec-desc">{{ t('Quick ports') }}:</span>
          <button v-for="qp in quickPorts" :key="qp.label" type="button" class="qport-btn" @click="applyQuickPort(qp)">{{ qp.label }}</button>
        </div>
        <button type="submit" class="btn btn-primary btn-sm" :disabled="loading">{{ loading ? t('Checking access…') : t('Run preview') }}</button>
      </div>
    </form>

    <div v-if="errMsg" class="callout-banner err" role="alert">{{ errMsg }}</div>

    <template v-if="result">
      <div v-if="result.publishedExpired" class="callout-banner warn">
        {{ t('Published authorization expired. The table shows its ACL rules.') }}
      </div>
      <div v-if="result.items?.length" class="table-wrapper prev-tbl" tabindex="0">
        <table class="mesh-table">
          <thead>
            <tr>
              <th scope="col">{{ t('Destination') }}</th>
              <th v-if="result.hasPublished" scope="col">{{ t('Published policy') }}</th>
              <th v-if="draft" scope="col">{{ t('Draft policy') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in result.items" :key="item.ip">
              <th scope="row">
                <div v-if="item.name">{{ item.name }}</div>
                <code class="mono sec-desc">{{ item.ip }}</code>
              </th>
              <td v-if="result.hasPublished">
                <span class="state-pill" :class="decisionMeta(item.published).tone">{{ decisionMeta(item.published).label }}</span>
                <div class="sec-desc">{{ decisionMeta(item.published).note }}</div>
              </td>
              <td v-if="draft">
                <span class="state-pill" :class="decisionMeta(item.draft).tone">{{ decisionMeta(item.draft).label }}</span>
                <div class="sec-desc">{{ decisionMeta(item.draft).note }}</div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc">{{ t('No other members use that address family. Enter a destination address to check it.') }}</p>

      <div v-if="result.pages > 1" class="pager-row">
        <span class="sec-desc">{{ t('{0} result(s) · Page {1} of {2}', result.total, result.page, result.pages) }}</span>
        <div class="qport-row">
          <button type="button" class="btn btn-sm" :disabled="result.page <= 1" @click="runPreview(result.page - 1)">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="result.page >= result.pages" @click="runPreview(result.page + 1)">{{ t('Next') }}</button>
        </div>
      </div>
    </template>
  </section>
</template>

<style scoped>
.preview-card { display: flex; flex-direction: column; gap: 12px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.prev-form { display: flex; flex-direction: column; gap: 10px; }
.prev-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }
.prev-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.qport-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.qport-btn {
  border: 1px solid var(--border-hairline); background: var(--bg-panel-alt); color: var(--text-main);
  font-size: 0.72rem; font-weight: 600; padding: 3px 9px; border-radius: 999px; cursor: pointer;
}
.qport-btn:hover { border-color: var(--accent); color: var(--accent); }
.prev-tbl { margin-top: 4px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
</style>
