<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { policyVersionText } from '../../../shared/policy_version.js';
import CopyPill from './CopyPill.vue';
import { api, downloadFile, fmtTime, toast } from '../lib/api.js';
import { readPublicArtifact } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

defineProps({
  isManaged: { type: Boolean, default: false },
});

const emit = defineEmits(['published', 'export-policy']);

const history = ref([]);
const loadingHist = ref(true);
const histErr = ref('');
const renewing = ref(false);

// Offline / manual upload state
const stagedEnv = ref(null);
const uploadPreview = ref(null);
const uploadErr = ref('');
const uploading = ref(false);
let uploadCheck = null;

// Snapshot detail modal
const snapDlg = ref(null);
const snapDetail = ref(null);

const activeEntry = computed(() => history.value.find((h) => h.active) || null);
const signedVersion = (entry) => policyVersionText(entry?.versionText ?? entry?.version);

async function loadHistory() {
  loadingHist.value = true;
  histErr.value = '';
  try {
    history.value = (await api('authorization/history')) || [];
  } catch (err) {
    histErr.value = err.message;
  } finally {
    loadingHist.value = false;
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

async function handleRenew() {
  renewing.value = true;
  try {
    await api('authorization/renew', { method: 'POST' });
    toast(t('Authorization renewed'));
    await loadHistory();
    emit('published');
  } catch (err) {
    toast(err.message, true);
  } finally {
    renewing.value = false;
  }
}

async function onAuthFile(ev) {
  const f = ev.target.files?.[0];
  ev.target.value = '';
  if (uploading.value) return;
  uploadCheck?.abort();
  uploadCheck = null;
  stagedEnv.value = null;
  uploadPreview.value = null;
  uploadErr.value = '';
  if (!f) return;
  const check = new AbortController();
  uploadCheck = check;
  try {
    const env = await readPublicArtifact(f, 'authorization');
    if (check.signal.aborted) return;
    const prev = await api('authorization/preview', { method: 'POST', body: env, signal: check.signal });
    if (check.signal.aborted) return;
    uploadPreview.value = prev;
    if (prev.valid) stagedEnv.value = env;
    else uploadErr.value = prev.reason || t('Unknown error');
  } catch (err) {
    if (!check.signal.aborted) uploadErr.value = err.message;
  } finally {
    if (uploadCheck === check) uploadCheck = null;
  }
}

async function submitManualAuth() {
  if (!stagedEnv.value || uploading.value) return;
  uploading.value = true;
  uploadErr.value = '';
  try {
    const res = await api('authorization', { method: 'POST', body: stagedEnv.value });
    stagedEnv.value = null;
    uploadPreview.value = null;
    toast(res.idempotent ? t('This authorization is already published.') : t('Saved the signed authorization. Online nodes will receive it.'));
    await loadHistory();
    emit('published');
  } catch (err) {
    uploadErr.value = err.message;
  } finally {
    uploading.value = false;
  }
}

async function inspectSnapshot(ver) {
  try {
    snapDetail.value = await api(`authorization/history/${ver}`);
    snapDlg.value?.showModal();
  } catch (err) {
    toast(err.message, true);
  }
}

onMounted(loadHistory);
onBeforeUnmount(() => uploadCheck?.abort());
</script>

<template>
  <div class="pub-section num">
    <!-- 1. Active Published Authorization -->
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <div class="title-row">
          <h3 class="sub-heading">{{ t('Published authorization') }}</h3>
          <span v-if="activeEntry" class="state-pill" :class="activeEntry.expired ? 'err' : 'ok'">
            {{ activeEntry.expired ? t('Expired') : t('Active') }}
          </span>
        </div>
        <div class="pub-head-acts">
          <button type="button" class="btn btn-sm" @click="emit('export-policy')">{{ t('Export policy.json') }}</button>
          <button type="button" class="btn btn-sm" @click="handleDownloadTrust">{{ t('Download trust.json') }}</button>
          <button v-if="isManaged && activeEntry" type="button" class="btn btn-primary btn-sm" :disabled="renewing" @click="handleRenew">
            {{ t('Renew now') }}
          </button>
        </div>
      </div>

      <div v-if="activeEntry" class="auth-stat-grid">
        <div class="stat-tile">
          <span class="stat-lbl">{{ t('Signed version') }}</span>
          <strong class="stat-val">v{{ signedVersion(activeEntry) }}</strong>
        </div>
        <div class="stat-tile">
          <span class="stat-lbl">{{ t('Published') }}</span>
          <strong class="stat-val">{{ fmtTime(activeEntry.publishedAt) }}</strong>
        </div>
        <div class="stat-tile">
          <span class="stat-lbl">{{ t('Expires') }}</span>
          <strong class="stat-val">{{ fmtTime(activeEntry.expiresAt) }}</strong>
        </div>
        <div class="stat-tile">
          <span class="stat-lbl">{{ t('Members / filter rules') }}</span>
          <strong class="stat-val">{{ t('{0} member(s) · {1} rule(s)', activeEntry.members, activeEntry.rules) }}</strong>
        </div>
      </div>
      <p v-else class="sec-desc empty-note">{{ t('No signed authorization published.') }}</p>

      <details v-if="isManaged" class="adv-upload">
        <summary class="adv-summary">{{ t('Advanced: manually upload a signed authorization.json') }}</summary>
        <div class="upload-body">
          <input type="file" accept=".json,application/json" class="field-input" :disabled="uploading" @change="onAuthFile" />
          <div v-if="uploadErr" class="callout-banner err" role="alert">{{ uploadErr }}</div>
          <div v-if="uploadPreview?.valid" class="callout-banner ok">
            {{ t('Ed25519 signature verified') }} · {{ t('{0} member(s) · {1} rule(s)', uploadPreview.authorization.members, uploadPreview.authorization.rules) }}
          </div>
          <div>
            <button type="button" class="btn btn-primary btn-sm" :disabled="!stagedEnv || uploading" @click="submitManualAuth">
              {{ uploading ? t('Publishing…') : t('Verify and publish') }}
            </button>
          </div>
        </div>
      </details>
    </section>

    <!-- Offline-only prominent upload card -->
    <section v-if="!isManaged" class="sheet pane-block">
      <h3 class="sub-heading">{{ t('Upload and verify authorization.json') }}</h3>
      <div class="upload-body">
        <input type="file" accept=".json,application/json" class="field-input" :disabled="uploading" @change="onAuthFile" />
        <div v-if="uploadErr" class="callout-banner err" role="alert">{{ uploadErr }}</div>
        <div v-if="uploadPreview?.valid" class="callout-banner ok">
          {{ t('Ed25519 signature verified') }} · {{ t('{0} member(s) · {1} rule(s)', uploadPreview.authorization.members, uploadPreview.authorization.rules) }}
        </div>
        <div>
          <button type="button" class="btn btn-primary btn-sm" :disabled="!stagedEnv || uploading" @click="submitManualAuth">
            {{ uploading ? t('Publishing…') : t('Verify and publish') }}
          </button>
        </div>
      </div>
    </section>

    <!-- Publication History -->
    <section class="sheet pane-block">
      <h3 class="sub-heading">{{ t('Publication history') }} ({{ history.length }})</h3>
      <div v-if="histErr" class="callout-banner err">{{ histErr }}</div>
      <div v-else-if="history.length" class="table-wrapper hist-tbl" tabindex="0" role="region" :aria-label="t('Publication history')">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Signed version') }}</th>
              <th scope="col">{{ t('Published') }}</th>
              <th scope="col">{{ t('Snapshot digest') }}</th>
              <th scope="col">{{ t('Members / rules') }}</th>
              <th scope="col">{{ t('Expiry and status') }}</th>
              <th scope="col" class="ta-r">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="h in history" :key="h.digest">
              <th scope="row">
                <code class="ver-badge">v{{ signedVersion(h) }}</code>
              </th>
              <td>{{ fmtTime(h.publishedAt) }}</td>
              <td><CopyPill :text="h.digest" :label="t('Copy digest')" truncate /></td>
              <td>{{ t('{0} member(s) / {1} rule(s)', h.members, h.rules) }}</td>
              <td>
                <span>{{ fmtTime(h.expiresAt) }}</span>
                <span class="state-pill hist-pill" :class="h.expired ? 'err' : h.active ? 'ok' : 'off'">
                  {{ h.expired ? t('Expired') : h.active ? t('Active') : t('History') }}
                </span>
              </td>
              <td class="ta-r">
                <button type="button" class="btn-link accent" :disabled="!signedVersion(h)" @click="inspectSnapshot(signedVersion(h))">
                  {{ t('View snapshot') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="!loadingHist" class="sec-desc empty-note">{{ t('No signed publication history yet.') }}</p>
    </section>

    <dialog ref="snapDlg" class="cockpit-dialog wide-dlg" closedby="any">
      <div v-if="snapDetail" class="dialog-inner num">
        <h1 class="dialog-title">{{ t('Signed authorization details') }}</h1>
        <dl class="kv-list">
          <div v-if="signedVersion(snapDetail)" class="kv-row"><dt class="kv-key">{{ t('Signed version') }}</dt><dd class="kv-val"><CopyPill :text="signedVersion(snapDetail)" /></dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Digest') }}</dt><dd class="kv-val"><CopyPill :text="snapDetail.digest" truncate /></dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Published') }}</dt><dd class="kv-val">{{ fmtTime(snapDetail.publishedAt) }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Expires') }}</dt><dd class="kv-val">{{ fmtTime(snapDetail.expiresAt) }}</dd></div>
        </dl>
        <div v-if="snapDetail.rules?.length" class="table-wrapper snap-tbl" tabindex="0">
          <table class="mesh-table">
            <thead>
              <tr>
                <th scope="col">{{ t('Action') }}</th>
                <th scope="col">{{ t('Protocol') }}</th>
                <th scope="col">{{ t('Source prefix') }}</th>
                <th scope="col">{{ t('Destination prefix') }}</th>
                <th scope="col">{{ t('Destination service port') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(r, i) in snapDetail.rules" :key="i">
                <th scope="row"><span class="state-pill" :class="r.action === 'accept' ? 'ok' : 'err'">{{ r.action === 'accept' ? t('Allow') : t('Deny') }}</span></th>
                <td><code class="mini-chip">{{ String(r.proto || '*').toUpperCase() }}</code></td>
                <td>{{ (r.src || []).slice(0, 4).join(', ') }}</td>
                <td>{{ (r.dst || []).slice(0, 4).join(', ') }}</td>
                <td><code class="mono">{{ r.ports || '*' }}</code></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn btn-primary btn-sm" @click="snapDlg?.close()">{{ t('Close') }}</button>
        </div>
      </div>
    </dialog>
  </div>
</template>

<style scoped>
.pub-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.title-row { display: flex; align-items: center; gap: 8px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.pub-head-acts { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; }
.pub-head-acts .btn { flex-shrink: 0; white-space: nowrap; }
.auth-stat-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px; margin-top: 14px;
}
.stat-tile {
  display: flex; flex-direction: column; gap: 4px; padding: 11px 14px;
  border-radius: 10px; border: 1px solid var(--border-hairline); background: var(--bg-panel-alt);
}
.stat-lbl { font-size: 0.72rem; color: var(--text-muted); font-weight: 600; }
.stat-val { font-size: 0.86rem; color: var(--text-main); }
.adv-upload { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border-hairline); }
.adv-summary { font-size: 0.82rem; font-weight: 600; color: var(--text-muted); }
.adv-summary:hover { color: var(--text-main); }
.empty-note { margin-top: 8px; }
.upload-body { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }
.hist-tbl { margin-top: 12px; }
.hist-tbl tbody th { background: var(--bg-surface); }
.ta-r { text-align: right; }
.ver-badge {
  display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 0.74rem; font-weight: 700;
  background: color-mix(in srgb, var(--accent) 10%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--accent) 26%, var(--border-hairline));
  color: var(--accent);
}
.hist-pill { margin-inline-start: 6px; }
.wide-dlg { width: min(720px, calc(100vw - 28px)); }
.snap-tbl { max-height: 280px; overflow: auto; }
</style>
