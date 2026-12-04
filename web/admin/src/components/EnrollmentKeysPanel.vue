<script setup>
import { computed, onMounted, reactive, ref } from 'vue';
import CopyPill from './CopyPill.vue';
import { api, confirmAction, downloadFile, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const emit = defineEmits(['changed']);

const keys = ref([]);
const loading = ref(true);
const loadErr = ref('');
const search = ref('');
const statusFilter = ref('');

const createDlg = ref(null);
const revealDlg = ref(null);
const createdSecret = ref('');

const form = reactive({
  label: '',
  ttlHours: 24,
  direct: false,
  reusable: false,
  busy: false,
  err: '',
});

const ttlPresets = computed(() => [
  { hours: 1, label: t('1 hour') },
  { hours: 24, label: t('24 hours') },
  { hours: 168, label: t('7 days') },
  { hours: 720, label: t('30 days') },
].filter(preset => !form.direct || preset.hours <= 24));

function changeKeyType() {
  if (form.direct) {
    form.reusable = false;
    form.ttlHours = Math.min(Number(form.ttlHours) || 1, 24);
  }
}

const stateMeta = computed(() => ({
  active: { label: t('Available'), tone: 'ok' },
  used: { label: t('Used'), tone: 'off' },
  expired: { label: t('Expired'), tone: 'warn' },
  revoked: { label: t('Revoked'), tone: 'err' },
}));

const filteredKeys = computed(() => {
  const q = search.value.trim().toLowerCase();
  return (keys.value || []).filter((k) => {
    if (statusFilter.value && k.state !== statusFilter.value) return false;
    if (q && !`${k.label || ''} ${k.id}`.toLowerCase().includes(q)) return false;
    return true;
  });
});

async function loadKeys() {
  loading.value = true;
  loadErr.value = '';
  try {
    keys.value = (await api('keys')) || [];
  } catch (err) {
    loadErr.value = err.message;
  } finally {
    loading.value = false;
  }
}

function openCreate() {
  form.label = '';
  form.ttlHours = 24;
  form.direct = false;
  form.reusable = false;
  form.err = '';
  createDlg.value?.showModal();
}

async function submitCreate() {
  if (form.busy) return;
  form.busy = true;
  form.err = '';
  try {
    const res = await api('keys', {
      method: 'POST',
      body: { label: form.label.trim(), ttlHours: Number(form.ttlHours), reusable: form.reusable, direct: form.direct },
    });
    createDlg.value?.close();
    createdSecret.value = res.key || '';
    revealDlg.value?.showModal();
    await loadKeys();
    emit('changed');
  } catch (err) {
    form.err = err.message;
  } finally {
    form.busy = false;
  }
}

async function handleRevoke(k) {
  const ok = await confirmAction({
    title: t('Revoke enrollment key'),
    message: t('Revoke enrollment key {0} now?', k.label || k.id),
    detail: t('This key can no longer submit requests. Signed memberships stay active.'),
    confirmText: t('Confirm revocation'),
  });
  if (!ok) return;
  try {
    await api(`keys/${encodeURIComponent(k.id)}/revoke`, { method: 'POST' });
    toast(t('Enrollment key revoked'));
    await loadKeys();
    emit('changed');
  } catch (err) {
    toast(err.message, true);
  }
}

async function handleDownloadTrust() {
  try {
    await downloadFile('trust', 'trust.json');
    toast(t('Downloaded trust.json for node provisioning'));
  } catch (err) {
    toast(err.message, true);
  }
}

onMounted(loadKeys);
</script>

<template>
  <section class="sheet pane-block keys-panel">
    <div class="sec-head-row">
      <div>
        <h3 class="sub-heading">{{ t('Enrollment keys') }}</h3>
        <p class="sec-desc">{{ t('An enrollment key permits a join request. A signed authorization grants access to the data plane.') }}</p>
      </div>
      <button type="button" class="btn btn-primary btn-sm" @click="openCreate">{{ t('Create enrollment key') }}</button>
    </div>

    <div class="keys-toolbar">
      <input
        v-model="search"
        type="search"
        class="field-input keys-search"
        :placeholder="t('Search enrollment keys…')"
        :aria-label="t('Search enrollment keys')"
      />
      <select v-model="statusFilter" class="field-select keys-sel" :aria-label="t('Filter key status')">
        <option value="">{{ t('All statuses') }}</option>
        <option v-for="(meta, st) in stateMeta" :key="st" :value="st">{{ meta.label }}</option>
      </select>
    </div>

    <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>
    <p v-else-if="loading && !keys.length" class="sec-desc">{{ t('Loading enrollment keys…') }}</p>
    <div v-else-if="filteredKeys.length" class="table-wrapper keys-tbl" tabindex="0">
      <table class="mesh-table num">
        <thead>
          <tr>
            <th scope="col">{{ t('Note and ID') }}</th>
            <th scope="col">{{ t('Status') }}</th>
            <th scope="col">{{ t('Type and uses') }}</th>
            <th scope="col">{{ t('Expires') }}</th>
            <th scope="col">{{ t('Actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="k in filteredKeys" :key="k.id">
            <th scope="row">
              <div>{{ k.label || t('Not provided') }}</div>
              <code class="mono sec-desc">{{ k.id }}</code>
            </th>
            <td>
              <span class="state-pill" :class="(stateMeta[k.state] || { tone: 'off' }).tone">
                {{ (stateMeta[k.state] || { label: k.state }).label }}
              </span>
            </td>
            <td>
              <span class="mini-chip">{{ k.direct ? t('One-time invitation (direct join)') : k.reusable ? t('Reusable') : t('Single use') }}</span>
              <span class="sec-desc">{{ t(' · {0} use(s)', k.usedCount || 0) }}</span>
            </td>
            <td>{{ fmtTime(k.expiresAt) }}</td>
            <td>
              <button v-if="k.state === 'active' || (k.direct && k.state === 'used')" type="button" class="btn-link danger" @click="handleRevoke(k)">
                {{ t('Revoke') }}
              </button>
              <span v-else class="sec-desc">—</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc">{{ keys.length ? t('No enrollment keys match the filters.') : t('No enrollment keys yet. Create a time-limited key to start.') }}</p>

    <!-- CREATE KEY DIALOG -->
    <dialog ref="createDlg" class="cockpit-dialog key-dlg" closedby="any" aria-labelledby="dlg-ck-title">
      <form class="dialog-inner num" @submit.prevent="submitCreate">
        <h1 id="dlg-ck-title" class="dialog-title">{{ t('Create enrollment key') }}</h1>
        <div v-if="form.err" class="callout-banner err" role="alert">{{ form.err }}</div>

        <div class="field-group">
          <label class="field-label" for="ck-lbl">{{ t('Note (required)') }}</label>
          <input id="ck-lbl" v-model="form.label" type="text" maxlength="64" class="field-input" required :placeholder="t('For example, office NAS enrollment')" />
        </div>

        <div class="field-group">
          <label class="field-label" for="ck-type">{{ t('Enrollment type') }}</label>
          <select id="ck-type" v-model="form.direct" class="field-select" @change="changeKeyType">
            <option :value="false">{{ t('Enrollment request code (approval required)') }}</option>
            <option :value="true">{{ t('One-time invitation (direct join)') }}</option>
          </select>
          <p v-if="form.direct" class="sec-desc">{{ t('The first device to use this invitation joins as a regular member under the current policy.') }}</p>
        </div>

        <div class="field-group">
          <label class="field-label" for="ck-ttl">{{ t(form.direct ? 'Validity in hours (1–24)' : 'Validity in hours (1–720)') }}</label>
          <input id="ck-ttl" v-model.number="form.ttlHours" type="number" min="1" :max="form.direct ? 24 : 720" class="field-input" required />
          <div class="preset-row">
            <button
              v-for="pr in ttlPresets"
              :key="pr.hours"
              type="button"
              class="btn-link"
              :class="{ accent: Number(form.ttlHours) === pr.hours }"
              @click="form.ttlHours = pr.hours"
            >
              {{ pr.label }}
            </button>
          </div>
        </div>

        <label v-if="!form.direct" class="check-line">
          <span>{{ t('Allow reuse until expiry. Leave unchecked for a single-use key.') }}</span>
          <input v-model="form.reusable" type="checkbox" class="toggle-switch" />
        </label>

        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="createDlg?.close()">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary" :disabled="form.busy">{{ t('Generate key') }}</button>
        </div>
      </form>
    </dialog>

    <!-- ONE-TIME REVEAL DIALOG -->
    <dialog ref="revealDlg" class="cockpit-dialog key-dlg" closedby="any" aria-labelledby="dlg-rv-title" @close="createdSecret = ''">
      <div class="dialog-inner num">
        <h1 id="dlg-rv-title" class="dialog-title">{{ t('Enrollment key created') }}</h1>
        <div class="callout-banner warn">{{ t('Copy the key now. You cannot view it again after closing this dialog.') }}</div>

        <div class="field-group">
          <span class="field-label">{{ t('Enrollment key') }}</span>
          <CopyPill v-if="createdSecret" :text="createdSecret" :label="t('Copy new enrollment key')" />
        </div>

        <div class="field-group">
          <span class="field-label">{{ t('Node join command. Replace <CENTER_NODE_URL> with the center\'s node listener URL.') }}</span>
          <CopyPill
            v-if="createdSecret"
            :text="`acktierd up --server &quot;<CENTER_NODE_URL>&quot; --auth-key &quot;${createdSecret}&quot;`"
            :label="t('Copy node join command')"
            terminal
          />
        </div>

        <div class="dialog-footer">
          <button type="button" class="btn btn-sm" @click="handleDownloadTrust">{{ t('Download trust.json') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="revealDlg?.close()">{{ t('Close') }}</button>
        </div>
      </div>
    </dialog>
  </section>
</template>

<style scoped>
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.keys-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
.keys-search { flex: 1 1 220px; max-width: 340px; height: 32px; font-size: 0.8rem; }
.keys-sel { width: auto; min-width: 140px; height: 32px; line-height: 30px; font-size: 0.8rem; }
.keys-tbl { margin-top: 8px; }
.key-dlg { width: min(560px, calc(100vw - 28px)); }
.preset-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
</style>
