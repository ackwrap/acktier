<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import CenterMetrics from '../CenterMetrics.vue';
import { api, downloadFile, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';
import { translateCenterMessage } from '../i18n/center_messages.js';

const size = 20;
const page = ref(1);
const searchInput = ref('');
const query = ref('');
const resultFilter = ref('');
const actionFilter = ref('');
const actorFilter = ref('');
const startDate = ref('');
const endDate = ref('');

const data = ref(null);
const loading = ref(true);
const errMsg = ref('');
let timer = null;
let controller = null;

watch(searchInput, (val) => {
  clearTimeout(timer);
  timer = setTimeout(() => {
    query.value = val.trim();
    page.value = 1;
  }, 180);
});
onBeforeUnmount(() => {
  clearTimeout(timer);
  controller?.abort();
});

function localDayBound(date, days = 0) {
  if (!date) return '';
  const [y, m, d] = date.split('-').map(Number);
  const dt = new Date(0);
  dt.setHours(0, 0, 0, 0);
  dt.setFullYear(y, m - 1, d + days);
  return dt.toISOString();
}

function buildParams() {
  return new URLSearchParams({
    q: query.value,
    result: resultFilter.value,
    action: actionFilter.value,
    actor: actorFilter.value,
    from: localDayBound(startDate.value),
    until: localDayBound(endDate.value, 1),
  });
}

async function loadAudit() {
  controller?.abort();
  controller = new AbortController();
  loading.value = true;
  errMsg.value = '';
  try {
    if (startDate.value && endDate.value && startDate.value > endDate.value) {
      throw new Error(t('Choose a valid audit date range.'));
    }
    const params = buildParams();
    params.set('page', String(page.value));
    params.set('size', String(size));
    data.value = await api(`audit?${params}`, { signal: controller.signal });
  } catch (err) {
    if (!controller.signal.aborted) {
      errMsg.value = err.message;
      data.value = null;
    }
  } finally {
    if (!controller.signal.aborted) loading.value = false;
  }
}

watch([query, resultFilter, actionFilter, actorFilter, startDate, endDate, page], loadAudit);
onMounted(loadAudit);

const items = computed(() => (data.value?.items || []).map((row) => {
  const subject = row.action === 'authorization.publish' && /^v\d+$/.test(row.target || '')
    ? t('Authorization snapshot')
    : row.target || '';
  const note = String(row.action || '').startsWith('draft.')
    ? String(row.detail || '').replace(/^base=v\d+(?: +|$)/, '')
    : String(row.detail || '');
  return { ...row, subject, note: note ? translateCenterMessage(note) : '' };
}));

const total = computed(() => data.value?.total || 0);
const lastPage = computed(() => Math.max(1, Math.ceil(total.value / size)));
const okCount = computed(() => items.value.filter((i) => i.result === 'success').length);
const errCount = computed(() => items.value.filter((i) => i.result !== 'success').length);

const metrics = computed(() => [
  { label: t('Audit logs'), value: total.value, icon: 'drafts', tone: 'var(--accent)' },
  { label: t('Success'), value: okCount.value, detail: t('Current page'), icon: 'shield', tone: 'var(--status-ok)' },
  { label: t('Failure'), value: errCount.value, detail: t('Current page'), icon: 'requests', tone: errCount.value ? 'var(--status-err)' : 'var(--text-muted)' },
  { label: t('Page'), value: `${page.value} / ${lastPage.value}`, icon: 'online', tone: '#3b82f6' },
]);

function clearFilters() {
  actionFilter.value = '';
  actorFilter.value = '';
  startDate.value = '';
  endDate.value = '';
  resultFilter.value = '';
  page.value = 1;
}

async function handleExport() {
  try {
    const params = buildParams();
    params.set('format', 'json');
    await downloadFile(`audit?${params}`, 'acktier-audit.json');
  } catch (err) {
    toast(err.message, true);
  }
}
</script>

<template>
  <div class="admin-view audit-view">
    <CenterMetrics :items="metrics" />

    <section class="sheet pane-block">
      <header class="sec-head-row">
        <div>
          <h2 class="sec-heading">{{ t('Audit logs') }}</h2>
          <p class="sec-desc">{{ t('See who changed the network, what they changed, and when.') }}</p>
        </div>
        <button type="button" class="btn btn-sm" :disabled="!total" @click="handleExport">{{ t('Export filtered JSON') }}</button>
      </header>

      <div class="audit-toolbar">
        <input
          v-model="searchInput"
          type="search"
          class="field-input audit-search"
          :placeholder="t('Filter by action, actor, or details…')"
          :aria-label="t('Filter audit events')"
        />
        <select v-model="resultFilter" class="field-select audit-sel" :aria-label="t('Filter audit results')" @change="page = 1">
          <option value="">{{ t('All results') }}</option>
          <option value="success">{{ t('Success') }}</option>
          <option value="failure">{{ t('Failure') }}</option>
        </select>
      </div>

      <details class="adv-box">
        <summary class="sub-heading">{{ t('Audit filters') }}</summary>
        <div class="adv-grid">
          <div class="field-group">
            <label class="field-label" for="af-act">{{ t('Action') }}</label>
            <select id="af-act" v-model="actionFilter" class="field-select" @change="page = 1">
              <option value="">{{ t('All actions') }}</option>
              <option v-for="a in data?.filters?.actions || []" :key="a" :value="a">{{ a }}</option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label" for="af-actor">{{ t('Actor') }}</label>
            <select id="af-actor" v-model="actorFilter" class="field-select" @change="page = 1">
              <option value="">{{ t('All actors') }}</option>
              <option v-for="a in data?.filters?.actors || []" :key="a" :value="a">{{ a }}</option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label" for="af-from">{{ t('From date') }}</label>
            <input id="af-from" v-model="startDate" type="date" max="9999-12-30" class="field-input" @change="page = 1" />
          </div>
          <div class="field-group">
            <label class="field-label" for="af-to">{{ t('Through date') }}</label>
            <input id="af-to" v-model="endDate" type="date" max="9999-12-30" class="field-input" @change="page = 1" />
          </div>
        </div>
        <div class="adv-foot">
          <span class="sec-desc">{{ t('Dates include the full day in your local time zone.') }}</span>
          <button type="button" class="btn-link danger" @click="clearFilters">{{ t('Clear advanced filters') }}</button>
        </div>
      </details>

      <div v-if="errMsg" class="callout-banner err" role="alert">{{ errMsg }}</div>
      <p v-else-if="loading && !data" class="sec-desc empty-note">{{ t('Loading audit events…') }}</p>
      <div
        v-else-if="items.length"
        class="table-wrapper audit-tbl"
        tabindex="0"
        role="region"
        :aria-label="t('Audit logs')"
      >
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Time') }}</th>
              <th scope="col">{{ t('Actor') }}</th>
              <th scope="col">{{ t('Action') }}</th>
              <th scope="col">{{ t('Target') }}</th>
              <th scope="col">{{ t('Result and details') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(row, idx) in items" :key="`${row.at}-${idx}`">
              <th scope="row" class="mono"><time :datetime="row.at">{{ fmtTime(row.at) }}</time></th>
              <td :data-label="t('Actor')">{{ row.actor || '—' }}</td>
              <td :data-label="t('Action')"><code class="mini-chip">{{ row.action }}</code></td>
              <td class="break-cell" :data-label="t('Target')"><code v-if="row.subject">{{ row.subject }}</code><span v-else>—</span></td>
              <td :data-label="t('Result and details')">
                <span class="state-pill" :class="row.result === 'success' ? 'ok' : 'err'">
                  {{ row.result === 'success' ? t('Success') : t('Failure') }}
                </span>
                <span v-if="row.note" class="audit-note"> {{ row.note }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc empty-note">{{ t('No matching audit events.') }}</p>

      <div v-if="total > 0" class="pager-row">
        <span class="sec-desc">{{ t('{0} total · Page {1} of {2}', total, page, lastPage) }}</span>
        <div v-if="lastPage > 1" class="pager-btns">
          <button type="button" class="btn btn-sm" :disabled="page <= 1" @click="page -= 1">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="page >= lastPage" @click="page += 1">{{ t('Next') }}</button>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; cursor: pointer; }
.audit-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
.audit-search { flex: 1 1 240px; max-width: 380px; height: 32px; font-size: 0.8rem; }
.audit-sel { width: auto; min-width: 140px; height: 32px; line-height: 30px; font-size: 0.8rem; }
.adv-box { margin-top: 10px; padding: 10px 12px; border-radius: 10px; background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); }
.adv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 10px; }
.adv-foot { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-top: 8px; }
.audit-tbl {
  margin-top: 12px;
  max-block-size: min(560px, 55dvh);
  overflow: auto;
  overscroll-behavior-y: contain;
  scrollbar-gutter: stable;
}
@container (width < 680px) {
  .audit-tbl .mesh-table td::before { content: attr(data-label); }
}
.break-cell { white-space: normal; word-break: break-all; overflow-wrap: anywhere; max-width: 240px; }
.audit-note { color: var(--text-muted); font-size: 0.78rem; }
.empty-note { margin-top: 12px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.pager-btns { display: flex; gap: 8px; }
</style>
