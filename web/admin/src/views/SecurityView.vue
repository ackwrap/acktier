<script setup>
import { computed, onMounted, reactive, ref } from 'vue';
import CopyPill from '../components/CopyPill.vue';
import EnrollmentKeysPanel from '../components/EnrollmentKeysPanel.vue';
import { api, confirmAction, downloadFile, fmtTime, setSessionCSRF, toast } from '../lib/api.js';
import { readPublicArtifact } from '../lib/artifacts.js';
import { languageRef, setLanguage, t } from '../lib/i18n.js';

const props = defineProps({
  session: { type: Object, required: true },
  activeTenant: { type: Object, default: null },
  refreshGlobal: { type: Function, required: true },
});

const emit = defineEmits(['logout']);

const tenantName = computed(() => {
  const item = props.activeTenant;
  if (!item) return '';
  return item.name && item.slug && item.name !== item.slug
    ? `${item.name} (${item.slug})`
    : (item.name || item.slug || item.id || '');
});

// Controller API delegation
const delegation = ref(null);
const delegBusy = ref(false);

async function loadDelegation() {
  try {
    delegation.value = await api('delegation');
  } catch (err) {
    toast(err.message, true);
  }
}

async function onDelegationFile(ev) {
  const f = ev.target.files?.[0];
  if (!f) return;
  delegBusy.value = true;
  try {
    const ct = await readPublicArtifact(f, 'controller');
    await api('delegation', { method: 'PUT', body: ct });
    toast(t('Controller API delegation enabled'));
    await loadDelegation();
  } catch (err) {
    toast(err.message, true);
  } finally {
    delegBusy.value = false;
    ev.target.value = '';
  }
}

async function handleRevokeDelegation() {
  const ok = await confirmAction({
    title: t('Revoke controller delegation'),
    message: t('Revoke controller API delegation now?'),
    detail: t('The current controller credential expires immediately. Published policies and node connections stay active.'),
    confirmText: t('Confirm delegation revocation'),
  });
  if (!ok) return;
  try {
    await api('delegation', { method: 'DELETE' });
    toast(t('Delegation revoked. The previous API credential is invalid.'));
    await loadDelegation();
  } catch (err) {
    toast(err.message, true);
  }
}

// Administrator Password Rotation
const pw = reactive({ current: '', next: '', busy: false, okMsg: '', errMsg: '' });

async function submitPassword() {
  if (pw.busy) return;
  pw.busy = true;
  pw.okMsg = '';
  pw.errMsg = '';
  try {
    const res = await api('password', { method: 'POST', body: { current: pw.current, next: pw.next } });
    if (res?.csrf) setSessionCSRF(res.csrf);
    pw.current = '';
    pw.next = '';
    pw.okMsg = t('Administrator password updated and stored as an Argon2id hash. Other sessions were revoked.');
  } catch (err) {
    pw.errMsg = err.message;
  } finally {
    pw.busy = false;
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

onMounted(loadDelegation);
</script>

<template>
  <div class="sec-studio">
    <!-- Top Unified Overview Card -->
    <section class="sheet pane-block sec-overview-card">
      <div class="ov-head">
        <div class="title-row">
          <h2 class="sec-heading">{{ session.multiTenant ? t('Tenant overview') : t('Center overview') }}</h2>
          <span v-if="tenantName && session.multiTenant" class="mini-chip">{{ tenantName }}</span>
        </div>
        <div class="ov-actions">
          <div class="seg-control lang-seg" role="group" :aria-label="t('Language')">
            <button type="button" class="seg-option" :class="{ active: languageRef === 'zh-CN' }" @click="setLanguage('zh-CN')">简体中文</button>
            <button type="button" class="seg-option" :class="{ active: languageRef === 'en' }" @click="setLanguage('en')">English</button>
          </div>
          <button type="button" class="btn btn-sm" @click="handleDownloadTrust">{{ t('Download trust.json') }}</button>
          <button type="button" class="btn btn-danger btn-sm" @click="emit('logout')">{{ t('Sign out') }}</button>
        </div>
      </div>

      <div class="ov-grid num">
        <div class="ov-tile">
          <span class="ov-k">{{ t('Signing mode') }}</span>
          <span class="state-pill ok">
            {{ session.ownerMode === 'managed' ? t('Managed signing') : t('Trusted node · Read-only') }}
          </span>
        </div>
        <div class="ov-tile">
          <span class="ov-k">{{ t('Controller API delegation') }}</span>
          <span class="state-pill" :class="delegation?.enabled ? 'ok' : 'off'">
            {{ delegation?.enabled ? t('Delegated') : t('Disabled') }}
          </span>
        </div>
        <div class="ov-tile">
          <span class="ov-k">{{ t('Account') }}</span>
          <span class="state-pill ok">
            {{ session.user?.username || 'admin' }} · Argon2id
          </span>
        </div>
      </div>
    </section>

    <EnrollmentKeysPanel :is-managed="session.ownerMode === 'managed'" @changed="refreshGlobal" />

    <!-- Bottom Equal-Height Split Row -->
    <div class="sec-bottom-grid">
      <!-- Controller API Delegation -->
      <section class="sheet pane-block sec-card">
        <div class="sec-head-row">
          <div class="title-row">
            <h3 class="sub-heading">{{ t('Controller API delegation') }}</h3>
            <span v-if="delegation" class="state-pill" :class="delegation.enabled ? 'ok' : 'off'">
              {{ delegation.enabled ? t('Delegated') : t('Disabled') }}
            </span>
          </div>
          <button v-if="delegation?.enabled" type="button" class="btn btn-danger btn-sm" @click="handleRevokeDelegation">
            {{ t('Revoke delegation') }}
          </button>
        </div>

        <p class="sec-desc">
          {{ t('The management listener requires an Ed25519 challenge signature for each request. Export controller-trust.json with acktierd owner controller-init.') }}
        </p>

        <dl v-if="delegation?.enabled" class="kv-list num">
          <div class="kv-row">
            <dt class="kv-key">{{ t('Pinned controller management public key') }}</dt>
            <dd class="kv-val"><CopyPill :text="delegation.publicKey" truncate /></dd>
          </div>
          <div class="kv-row"><dt class="kv-key">{{ t('Delegation note') }}</dt><dd class="kv-val">{{ delegation.label || '—' }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Updated') }}</dt><dd class="kv-val">{{ fmtTime(delegation.updatedAt) }}</dd></div>
        </dl>

        <div class="field-group deleg-upload">
          <label class="field-label" for="ctrl-trust-file">
            {{ delegation?.enabled ? t('Rotate the controller key with controller-trust.json') : t('Upload controller-trust.json to enable delegation') }}
          </label>
          <input id="ctrl-trust-file" type="file" accept=".json,application/json" class="field-input" :disabled="delegBusy" @change="onDelegationFile" />
        </div>
      </section>

      <!-- Administrator Password Rotation -->
      <section class="sheet pane-block sec-card">
        <h3 class="sub-heading">{{ t('Administrator password') }}</h3>
        <form class="pw-form" @submit.prevent="submitPassword">
          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="pw-cur">{{ t('Current password') }}</label>
              <input id="pw-cur" v-model="pw.current" type="password" autocomplete="current-password" class="field-input" required :placeholder="t('Enter current password')" />
            </div>
            <div class="field-group">
              <label class="field-label" for="pw-next">{{ t('New password') }}</label>
              <input id="pw-next" v-model="pw.next" type="password" autocomplete="new-password" minlength="12" maxlength="256" class="field-input" required :placeholder="t('At least 12 characters')" />
            </div>
          </div>

          <div v-if="pw.okMsg" class="callout-banner ok" role="status">{{ pw.okMsg }}</div>
          <div v-if="pw.errMsg" class="callout-banner err" role="alert">{{ pw.errMsg }}</div>

          <div class="form-foot">
            <button type="submit" class="btn btn-primary btn-sm" :disabled="pw.busy">
              {{ t('Update password and revoke other sessions') }}
            </button>
          </div>
        </form>
      </section>
    </div>
  </div>
</template>

<style scoped>
.sec-studio { display: flex; flex-direction: column; gap: var(--panel-gap); min-width: 0; }
.sec-overview-card { display: flex; flex-direction: column; gap: 12px; }
.ov-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px 14px; }
.sec-heading { margin: 0; font-size: var(--text-lead); font-weight: 700; }
.ov-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.ov-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
@container (min-width: 720px) {
  .ov-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
}
.ov-tile {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 12px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
  min-width: 0;
}
.ov-k { font-size: 0.78rem; color: var(--text-muted); white-space: nowrap; }
.sec-bottom-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-items: stretch;
}
@container (min-width: 980px) {
  .sec-bottom-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.sec-card { display: flex; flex-direction: column; gap: 12px; height: 100%; }
.deleg-upload { margin-top: auto; }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.title-row { display: flex; align-items: center; gap: 8px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.pw-form { flex: 1; display: flex; flex-direction: column; gap: 12px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.form-foot { margin-top: auto; display: flex; justify-content: flex-end; }
</style>
