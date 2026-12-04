<script setup>
import { computed, onMounted, ref } from 'vue';
import { policyVersionText } from '../../../shared/policy_version.js';
import CopyPill from './CopyPill.vue';
import { api, downloadFile, draftRevisionPath, fmtTime, toast } from '../lib/api.js';
import { readPublicArtifact } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';
import { translateCenterMessage } from '../i18n/center_messages.js';

const props = defineProps({
  isManaged: { type: Boolean, default: false },
  draft: { type: Object, default: null },
  analysis: { type: Object, default: null },
});

const emit = defineEmits(['published']);

const history = ref([]);
const loadingHist = ref(true);
const histErr = ref('');
const renewing = ref(false);
const publishingDraft = ref(false);
const publishErr = ref('');

// Offline / manual upload state
const stagedEnv = ref(null);
const uploadPreview = ref(null);
const uploadErr = ref('');
const uploading = ref(false);

// Snapshot detail modal
const snapDlg = ref(null);
const snapDetail = ref(null);

const activeEntry = computed(() => history.value.find((h) => h.active) || null);
const diff = computed(() => props.analysis?.diff || null);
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

async function handleExportDraft() {
  if (!props.draft) return;
  try {
    await downloadFile(`drafts/${encodeURIComponent(props.draft.id)}/export`, `${props.draft.name || 'policy'}.json`);
    toast(t('Exported policy.json'));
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

async function handleManagedPublish() {
  if (!props.draft || publishingDraft.value) return;
  publishingDraft.value = true;
  publishErr.value = '';
  try {
    await api(draftRevisionPath(props.draft, '/publish'), { method: 'POST' });
    toast(t('Policy signed and published'));
    await loadHistory();
    emit('published');
  } catch (err) {
    publishErr.value = err.message;
  } finally {
    publishingDraft.value = false;
  }
}

async function onAuthFile(ev) {
  const f = ev.target.files?.[0];
  stagedEnv.value = null;
  uploadPreview.value = null;
  uploadErr.value = '';
  if (!f) return;
  try {
    const env = await readPublicArtifact(f, 'authorization');
    const prev = await api('authorization/preview', { method: 'POST', body: env });
    uploadPreview.value = prev;
    if (prev.valid) stagedEnv.value = env;
    else uploadErr.value = prev.reason || t('Unknown error');
  } catch (err) {
    uploadErr.value = err.message;
  } finally {
    ev.target.value = '';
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
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" @click="handleDownloadTrust">{{ t('Download trust.json') }}</button>
          <button v-if="isManaged && activeEntry" type="button" class="btn btn-primary btn-sm" :disabled="renewing" @click="handleRenew">
            {{ t('Renew now') }}
          </button>
        </div>
      </div>

      <dl v-if="activeEntry" class="kv-list">
        <div class="kv-row"><dt class="kv-key">{{ t('Published') }}</dt><dd class="kv-val">{{ fmtTime(activeEntry.publishedAt) }}</dd></div>
        <div class="kv-row"><dt class="kv-key">{{ t('Expires') }}</dt><dd class="kv-val">{{ fmtTime(activeEntry.expiresAt) }}</dd></div>
        <div class="kv-row"><dt class="kv-key">{{ t('Members / filter rules') }}</dt><dd class="kv-val">{{ t('{0} member(s) · {1} rule(s)', activeEntry.members, activeEntry.rules) }}</dd></div>
      </dl>
      <p v-else class="sec-desc empty-note">{{ t('No signed authorization published.') }}</p>
    </section>

    <!-- 2. Draft Diff & Managed Publish (or Offline Export) -->
    <section v-if="draft && analysis" class="sheet pane-block">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ t('Review before publishing') }} · {{ draft.name }}</h3>
          <p class="sec-desc">
            {{ isManaged
              ? t('This center runs in managed signing mode. Review the diff below and sign and publish directly.')
              : t('Review changes, export policy.json to sign on the owner computer, then upload authorization.json below.') }}
          </p>
        </div>
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" @click="handleExportDraft">{{ t('Export policy.json') }}</button>
          <button
            v-if="isManaged"
            type="button"
            class="btn btn-primary btn-sm"
            :disabled="publishingDraft || !analysis.valid"
            @click="handleManagedPublish"
          >
            {{ publishingDraft ? t('Publishing…') : t('Sign and publish draft') }}
          </button>
        </div>
      </div>

      <div v-if="publishErr" class="callout-banner err" role="alert">{{ publishErr }}</div>

      <dl v-if="diff" class="kv-list">
        <div class="kv-row">
          <dt class="kv-key">{{ t('＋ Added members') }}</dt>
          <dd class="kv-val">{{ diff.added?.length ? diff.added.map((m) => `${m.name} (${m.ipv4})`).join('、') : t('None') }}</dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('− Removed members') }}</dt>
          <dd class="kv-val">
            <span v-if="diff.removed?.length" class="state-pill err">{{ diff.removed.map((m) => m.name).join('、') }}</span>
            <span v-else>{{ t('None') }}</span>
          </dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('~ Changed members') }}</dt>
          <dd class="kv-val">
            {{ diff.changed?.length ? diff.changed.map((c) => `${c.member.name} [${c.fields.map(translateCenterMessage).join('/')}]`).join(', ') : t('None') }}
          </dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('Compiled filter rules') }}</dt>
          <dd class="kv-val">
            {{ diff.rulesSame ? t('Unchanged ({0} rule(s))', diff.rulesAfter) : t('{0} → {1} rule(s)', diff.rulesBefore, diff.rulesAfter) }}
          </dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('DNS / STUN changes') }}</dt>
          <dd class="kv-val">
            {{ diff.dnsChanged ? t('DNS changed') : t('DNS unchanged') }} · {{ diff.stunChanged ? t('STUN changed') : t('STUN unchanged') }}
          </dd>
        </div>
      </dl>
    </section>

    <!-- 3. Manual authorization.json Upload (Expanded in offline mode, collapsible in managed mode) -->
    <component :is="isManaged ? 'details' : 'section'" class="sheet pane-block">
      <summary v-if="isManaged" class="sub-heading">{{ t('Advanced: manually upload a signed authorization.json') }}</summary>
      <h3 v-else class="sub-heading">{{ t('Upload and verify authorization.json') }}</h3>
      <div class="upload-body">
        <input type="file" accept=".json,application/json" class="field-input" @change="onAuthFile" />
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
    </component>

    <!-- 4. Publication History -->
    <section class="sheet pane-block">
      <h3 class="sub-heading">{{ t('Publication history') }} ({{ history.length }})</h3>
      <div v-if="histErr" class="callout-banner err">{{ histErr }}</div>
      <div v-else-if="history.length" class="table-wrapper hist-tbl" tabindex="0">
        <table class="mesh-table">
          <thead>
            <tr>
              <th scope="col">{{ t('Published') }}</th>
              <th scope="col">{{ t('Snapshot digest') }}</th>
              <th scope="col">{{ t('Members / rules') }}</th>
              <th scope="col">{{ t('Expiry and status') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="h in history" :key="h.digest">
              <th scope="row">{{ fmtTime(h.publishedAt) }}</th>
              <td><CopyPill :text="h.digest" :label="t('Copy digest')" truncate /></td>
              <td>{{ t('{0} member(s) / {1} rule(s)', h.members, h.rules) }}</td>
              <td>
                <span>{{ fmtTime(h.expiresAt) }}</span>
                <span class="state-pill hist-pill" :class="h.expired ? 'err' : h.active ? 'ok' : 'off'">
                  {{ h.expired ? t('Expired') : h.active ? t('Active') : t('History') }}
                </span>
              </td>
              <td>
                <button type="button" class="btn-link accent" :disabled="!signedVersion(h)" @click="inspectSnapshot(signedVersion(h))">{{ t('View snapshot') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="!loadingHist" class="sec-desc empty-note">{{ t('No signed publication history yet.') }}</p>
    </section>

    <!-- SNAPSHOT DETAIL DIALOG -->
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
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; cursor: pointer; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.empty-note { margin-top: 8px; }
.upload-body { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }
.hist-tbl { margin-top: 12px; }
.hist-pill { margin-inline-start: 6px; }
.wide-dlg { width: min(720px, calc(100vw - 28px)); }
.snap-tbl { max-height: 280px; overflow: auto; }
</style>
