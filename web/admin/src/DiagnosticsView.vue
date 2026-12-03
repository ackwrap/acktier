<script setup>
import { computed, ref } from 'vue';
import { fmtBytes, fmtTime } from './lib/api.js';
import { t } from './lib/i18n.js';
import CenterMetrics from './CenterMetrics.vue';
import { useCenterOverview } from './useCenterOverview.js';

const props = defineProps({ updateChrome: { type: Function, required: true } });
const { data, error } = useCenterOverview(props.updateChrome);

const pageSize = 25;
const page = ref(1);
const tableRegion = ref(null);

const links = computed(() => {
  const topology = data.value?.topology;
  const nodes = new Map((topology?.nodes || []).map((node) => [node.key, node.name]));
  return (topology?.links || [])
    .map((link) => ({ ...link, from: nodes.get(link.a), to: nodes.get(link.b) }))
    .sort((a, b) => a.costMs - b.costMs);
});

const pageCount = computed(() => Math.max(1, Math.ceil(links.value.length / pageSize)));
const visibleLinks = computed(() => links.value.slice((page.value - 1) * pageSize, page.value * pageSize));

function turnPage(delta) {
  page.value = Math.max(1, Math.min(pageCount.value, page.value + delta));
  tableRegion.value?.scrollTo({ top: 0 });
}

const metrics = computed(() => {
  const relay = data.value?.relay || {};
  const counts = data.value?.counts || {};
  return [
    { label: t('Control stream online'), value: `${counts.membersOnline || 0} / ${counts.members || 0}`, icon: 'online' },
    { label: t('Reported links'), value: links.value.length, icon: 'online', tone: '#3b82f6' },
    { label: t('Center relay'), value: t('{0} session(s)', relay.clients || 0), icon: 'relay', tone: 'var(--status-mesh)' },
    { label: t('Relayed traffic'), value: fmtBytes(relay.bytes || 0), detail: t('{0} forwarded frames', relay.frames || 0), icon: 'relay' },
  ];
});
</script>

<template>
  <div class="admin-view diagnostics-view">
    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <p v-else-if="!data" class="sheet pane-block sec-desc" role="status">{{ t('Loading diagnostics…') }}</p>
    <template v-else>
      <CenterMetrics :items="metrics" />

      <section class="sheet pane-block">
        <h2 class="sec-heading">{{ t('Control center') }}</h2>
        <dl class="kv-list num">
          <div class="kv-row"><dt class="kv-key">{{ t('Server time') }}</dt><dd class="kv-val">{{ fmtTime(data.serverTime) }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('NetMap revision') }}</dt><dd class="kv-val">#{{ data.revision }}</dd></div>
        </dl>
      </section>

      <section class="sheet pane-block">
        <header class="diag-head">
          <h2 class="sec-heading">{{ t('Reported links') }}</h2>
          <p class="sec-desc">{{ t('Links and measurements reported by devices to the center.') }}</p>
        </header>

        <div v-if="links.length" ref="tableRegion" class="table-wrapper diag-tbl" tabindex="0" role="region" :aria-label="t('Reported links')">
          <table class="mesh-table num">
            <thead>
              <tr>
                <th scope="col">{{ t('Source') }}</th>
                <th scope="col">{{ t('Destination') }}</th>
                <th scope="col">{{ t('Protocol') }}</th>
                <th scope="col">RTT</th>
                <th scope="col">{{ t('Packet loss') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="link in visibleLinks" :key="`${link.a}/${link.b}`">
                <th scope="row">{{ link.from || '—' }}</th>
                <td>{{ link.to || '—' }}</td>
                <td><code class="mini-chip">{{ link.proto?.toUpperCase() || '—' }}</code></td>
                <td>{{ link.rttMs > 0 ? `${link.rttMs.toFixed(1)} ms` : '—' }}</td>
                <td>{{ Number.isFinite(link.loss) ? `${(link.loss * 100).toFixed(1)}%` : '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="sec-desc">{{ t('No device links have been reported yet.') }}</p>

        <div v-if="pageCount > 1" class="pager-row">
          <span class="sec-desc" role="status">{{ t('Page {0} of {1}', page, pageCount) }}</span>
          <div class="pager-btns">
            <button type="button" class="btn btn-sm" :disabled="page === 1" @click="turnPage(-1)">{{ t('Previous') }}</button>
            <button type="button" class="btn btn-sm" :disabled="page === pageCount" @click="turnPage(1)">{{ t('Next') }}</button>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.diag-head { margin-bottom: 12px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.pager-btns { display: flex; gap: 8px; }
</style>
