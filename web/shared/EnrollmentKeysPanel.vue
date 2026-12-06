<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import CopyPill from './CopyPill.vue';
import { attachDialogLightDismiss, closeDialogSmooth } from './dialog.js';

const props = defineProps({
  keys: { type: Array, default: () => [] },
  loading: { type: Boolean, default: false },
  error: { type: String, default: '' },
  framed: { type: Boolean, default: true },
  allowDirectInvite: { type: Boolean, default: false },
  serverUrl: { type: String, default: '' },
  showTrustAction: { type: Boolean, default: false },
  createKey: { type: Function, required: true },
  revokeKey: { type: Function, required: true },
  formatExpires: {
    type: Function,
    default: (iso) => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '—'),
  },
  labels: { type: Object, required: true },
});

const emit = defineEmits(['created', 'copy', 'copy-error', 'trust-action']);

const uid = useId();
const createTitleId = `${uid}-ck-title`;
const revealTitleId = `${uid}-rv-title`;
const noteId = `${uid}-ck-lbl`;
const typeId = `${uid}-ck-type`;
const ttlId = `${uid}-ck-ttl`;

const search = ref('');
const statusFilter = ref('');
const createDlg = ref(null);
const revealDlg = ref(null);
const createdSecret = ref('');
const revealCopyFailed = ref(false);

const quickBusy = ref(false);

const form = reactive({
  label: '',
  ttlHours: 24,
  direct: false,
  reusable: false,
  busy: false,
  err: '',
});

const ttlPresets = computed(() => [
  { hours: 1, label: props.labels.preset1h },
  { hours: 24, label: props.labels.preset24h },
  { hours: 168, label: props.labels.preset7d },
  { hours: 720, label: props.labels.preset30d },
].filter((preset) => !form.direct || preset.hours <= 24));

function normalizedState(k) {
  if (k?.state) return k.state;
  if (k?.revoked) return 'revoked';
  if (k?.expiresAt && Date.parse(k.expiresAt) <= Date.now()) return 'expired';
  if (!k?.reusable && Number(k?.usedCount || 0) > 0) return 'used';
  return 'active';
}

const stateMeta = computed(() => ({
  active: { label: props.labels.stateActive, tone: 'ok' },
  used: { label: props.labels.stateUsed, tone: 'off' },
  expired: { label: props.labels.stateExpired, tone: 'warn' },
  revoked: { label: props.labels.stateRevoked, tone: 'err' },
}));

const normalizedKeys = computed(() => (props.keys || []).map((k) => ({
  ...k,
  _state: normalizedState(k),
})));

const filteredKeys = computed(() => {
  const q = search.value.trim().toLowerCase();
  return normalizedKeys.value.filter((k) => {
    if (statusFilter.value && k._state !== statusFilter.value) return false;
    if (q && !`${k.label || ''} ${k.id || ''}`.toLowerCase().includes(q)) return false;
    return true;
  });
});

function isNonLoopbackHttp(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    if (u.protocol !== 'http:') return false;
    const h = u.hostname.toLowerCase();
    return h !== 'localhost' && h !== '127.0.0.1' && h !== '[::1]' && h !== '::1';
  } catch {
    return false;
  }
}

const joinCommand = computed(() => {
  if (!createdSecret.value) return '';
  const srv = String(props.serverUrl || '').trim() || '<CENTER_NODE_URL>';
  const suffix = isNonLoopbackHttp(srv) ? ' --insecure-http' : '';
  return `acktierd up --server "${srv}" --auth-key "${createdSecret.value}"${suffix}`;
});

const tableLabels = computed(() => ({
  '--label-2': JSON.stringify(props.labels.colStatus),
  '--label-3': JSON.stringify(props.labels.colTypeUses),
  '--label-4': JSON.stringify(props.labels.colExpires),
  '--label-5': JSON.stringify(props.labels.colActions),
}));

function changeKeyType() {
  if (form.direct) {
    form.reusable = false;
    form.ttlHours = Math.min(Number(form.ttlHours) || 1, 24);
  }
}

function openCreate() {
  form.label = '';
  form.ttlHours = 24;
  form.direct = Boolean(props.allowDirectInvite);
  form.reusable = false;
  form.err = '';
  createDlg.value?.showModal();
}

async function quickCreate() {
  if (quickBusy.value || form.busy) return;
  quickBusy.value = true;
  try {
    const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
    const secret = await props.createKey({
      label: `${props.labels.quickNotePrefix || 'quick'} ${stamp}`,
      ttlHours: 24,
      reusable: false,
      direct: Boolean(props.allowDirectInvite),
    });
    if (!secret) return;
    createdSecret.value = String(secret);
    revealDlg.value?.showModal();
    emit('created');
  } catch (err) {
    emit('copy-error', err);
  } finally {
    quickBusy.value = false;
  }
}

async function closeCreate() {
  await closeDialogSmooth(createDlg.value);
}

async function closeReveal() {
  await closeDialogSmooth(revealDlg.value);
}

function clearReveal() {
  createdSecret.value = '';
  revealCopyFailed.value = false;
}

function onRevealCopied(value, label) {
  revealCopyFailed.value = false;
  emit('copy', value, label);
}

function onRevealCopyError(err) {
  revealCopyFailed.value = true;
  emit('copy-error', err);
}

async function submitCreate() {
  if (form.busy) return;
  form.busy = true;
  form.err = '';
  try {
    const secret = await props.createKey({
      label: form.label.trim(),
      ttlHours: Number(form.ttlHours),
      reusable: Boolean(form.reusable),
      direct: Boolean(props.allowDirectInvite && form.direct),
    });
    if (!secret) return;
    await closeCreate();
    createdSecret.value = String(secret);
    revealDlg.value?.showModal();
    emit('created');
  } catch (err) {
    form.err = err?.message || String(err);
  } finally {
    form.busy = false;
  }
}

function formatUses(usedCount) {
  const n = Number(usedCount || 0);
  if (typeof props.labels.formatUses === 'function') return props.labels.formatUses(n);
  return String(props.labels.usesTemplate || ' · {0}').replace('{0}', String(n));
}

function canRevoke(k) {
  return k._state === 'active' || (k.direct && k._state === 'used');
}

let detachCreate = null;
let detachReveal = null;
onMounted(() => {
  if (createDlg.value) detachCreate = attachDialogLightDismiss(createDlg.value);
  if (revealDlg.value) detachReveal = attachDialogLightDismiss(revealDlg.value);
});
onBeforeUnmount(() => {
  if (detachCreate) detachCreate();
  if (detachReveal) detachReveal();
});
</script>

<template>
  <section class="pane-block keys-panel" :class="{ sheet: framed }">
    <div class="sec-head-row">
      <div>
        <h3 class="sub-heading">
          {{ labels.title }}
          <span class="key-cnt num">{{ keys.length }}</span>
        </h3>
        <p v-if="labels.subtitle" class="sec-desc">{{ labels.subtitle }}</p>
      </div>
      <div class="head-btns">
        <button v-if="labels.quickBtn" type="button" class="btn btn-primary btn-sm" :disabled="quickBusy" @click="quickCreate">
          {{ labels.quickBtn }}
        </button>
        <button type="button" class="btn btn-sm" :class="{ 'btn-primary': !labels.quickBtn }" @click="openCreate">
          {{ labels.createBtn }}
        </button>
      </div>
    </div>

    <div v-if="keys.length" class="keys-toolbar">
      <input
        v-model="search"
        type="search"
        class="field-input keys-search"
        :placeholder="labels.searchPlaceholder"
        :aria-label="labels.searchAria"
      />
      <select v-model="statusFilter" class="field-select keys-sel" :aria-label="labels.filterAria">
        <option value="">{{ labels.allStatuses }}</option>
        <option v-for="(meta, st) in stateMeta" :key="st" :value="st">{{ meta.label }}</option>
      </select>
    </div>

    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <p v-else-if="loading && !keys.length" class="sec-desc">{{ labels.loading }}</p>
    <div v-else-if="filteredKeys.length" class="table-wrapper keys-tbl" tabindex="0">
      <table class="mesh-table num" :style="tableLabels">
        <thead>
          <tr>
            <th scope="col">{{ labels.colNoteId }}</th>
            <th scope="col">{{ labels.colStatus }}</th>
            <th scope="col">{{ labels.colTypeUses }}</th>
            <th scope="col">{{ labels.colExpires }}</th>
            <th scope="col" class="ta-r">{{ labels.colActions }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="k in filteredKeys" :key="k.id">
            <th scope="row">
              <div class="key-lbl">{{ k.label || labels.notProvided }}</div>
              <code class="mono key-id">{{ k.id }}</code>
            </th>
            <td>
              <span class="state-pill" :class="(stateMeta[k._state] || { tone: 'off' }).tone">
                {{ (stateMeta[k._state] || { label: k._state }).label }}
              </span>
            </td>
            <td>
              <div class="type-cell">
                <span class="type-pill" :class="k.direct ? 'is-direct' : k.reusable ? 'is-reuse' : ''">
                  {{ k.direct ? labels.typeDirect : k.reusable ? labels.typeReusable : labels.typeSingle }}
                </span>
                <span class="sec-desc">{{ formatUses(k.usedCount) }}</span>
              </div>
            </td>
            <td>{{ formatExpires(k.expiresAt) }}</td>
            <td class="ta-r">
              <button v-if="canRevoke(k)" type="button" class="btn-link danger" @click="revokeKey(k)">
                {{ labels.revoke }}
              </button>
              <span v-else class="sec-desc">—</span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc">{{ keys.length ? labels.emptyNoMatch : labels.emptyDefault }}</p>

    <!-- CREATE KEY DIALOG -->
    <dialog ref="createDlg" class="cockpit-dialog key-dlg" closedby="any" :aria-labelledby="createTitleId">
      <form class="dialog-inner num" @submit.prevent="submitCreate">
        <h1 :id="createTitleId" class="dialog-title">{{ labels.createTitle }}</h1>
        <div v-if="form.err" class="callout-banner err" role="alert">{{ form.err }}</div>

        <div class="field-group">
          <label class="field-label" :for="noteId">{{ labels.noteLabel }}</label>
          <input :id="noteId" v-model="form.label" type="text" maxlength="64" class="field-input" autofocus required :placeholder="labels.notePlaceholder" />
        </div>

        <div v-if="allowDirectInvite" class="field-group">
          <label class="field-label" :for="typeId">{{ labels.enrollTypeLabel }}</label>
          <select :id="typeId" v-model="form.direct" class="field-select" @change="changeKeyType">
            <option :value="true">{{ labels.enrollTypeDirect }}</option>
            <option :value="false">{{ labels.enrollTypeRequest }}</option>
          </select>
          <p v-if="form.direct" class="sec-desc">{{ labels.directHint }}</p>
        </div>

        <div class="field-group">
          <label class="field-label" :for="ttlId">{{ form.direct ? labels.ttlDirectLabel : labels.ttlNormalLabel }}</label>
          <input :id="ttlId" v-model.number="form.ttlHours" type="number" min="1" :max="form.direct ? 24 : 720" class="field-input" required />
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
          <span>{{ labels.reusableLabel }}</span>
          <input v-model="form.reusable" type="checkbox" class="toggle-switch" />
        </label>

        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeCreate">{{ labels.cancel }}</button>
          <button type="submit" class="btn btn-primary" :disabled="form.busy">{{ labels.generateBtn }}</button>
        </div>
      </form>
    </dialog>

    <!-- ONE-TIME REVEAL DIALOG -->
    <dialog ref="revealDlg" class="cockpit-dialog key-dlg" closedby="any" :aria-labelledby="revealTitleId" @close="clearReveal">
      <div class="dialog-inner num">
        <h1 :id="revealTitleId" class="dialog-title">{{ labels.revealTitle }}</h1>
        <div class="callout-banner warn">{{ labels.revealWarn }}</div>

        <div class="field-group">
          <span class="field-label">{{ labels.keyLabel }}</span>
          <CopyPill
            v-if="createdSecret"
            :text="createdSecret"
            :label="labels.copyKeyLabel"
            :copy-label="labels.copy"
            :copied-label="labels.copied"
            @copied="(value) => onRevealCopied(value, labels.copyKeyLabel)"
            @copy-error="onRevealCopyError"
          />
        </div>

        <div class="field-group">
          <span class="field-label">{{ serverUrl ? (labels.joinCmdReadyLabel || labels.joinCmdLabel) : labels.joinCmdLabel }}</span>
          <CopyPill
            v-if="createdSecret"
            :text="joinCommand"
            :label="labels.copyJoinCmdLabel"
            :copy-label="labels.copy"
            :copied-label="labels.copied"
            terminal
            @copied="(value) => onRevealCopied(value, labels.copyJoinCmdLabel)"
            @copy-error="onRevealCopyError"
          />
        </div>

        <div v-if="revealCopyFailed" class="callout-banner err" role="alert">{{ labels.copyFailed }}</div>

        <div class="dialog-footer">
          <button v-if="showTrustAction" type="button" class="btn btn-sm" @click="emit('trust-action')">{{ labels.trustActionLabel }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="closeReveal">{{ labels.close }}</button>
        </div>
      </div>
    </dialog>
  </section>
</template>

<style scoped>
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.head-btns { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; }
.head-btns .btn { flex-shrink: 0; white-space: nowrap; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; display: inline-flex; align-items: center; gap: 6px; }
.key-cnt {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 20px; height: 20px; padding: 0 6px; border-radius: 999px; font-size: 0.72rem; font-weight: 700;
  background: color-mix(in srgb, var(--text-main) 8%, transparent); color: var(--text-muted);
}
.keys-toolbar { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 8px; }
.keys-search { flex: 1 1 220px; max-width: 320px; height: 32px; font-size: 0.8rem; }
.keys-sel { width: auto; min-width: 140px; height: 32px; line-height: 30px; font-size: 0.8rem; }
.keys-tbl { margin-top: 10px; }
.keys-tbl tbody th { background: var(--bg-surface); }
.ta-r { text-align: right; }
.key-lbl { font-weight: 700; color: var(--text-main); }
.key-id { display: block; margin-top: 2px; font-size: 0.72rem; color: var(--text-muted); }
.type-cell { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.type-pill {
  display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; font-size: 0.72rem; font-weight: 600;
  background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); color: var(--text-main); white-space: nowrap;
}
.type-pill.is-direct {
  background: color-mix(in srgb, var(--accent) 10%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, var(--accent) 28%, var(--border-hairline));
  color: var(--accent);
}
.type-pill.is-reuse {
  background: color-mix(in srgb, var(--status-mesh, #0ea5e9) 10%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, var(--status-mesh, #0ea5e9) 28%, var(--border-hairline));
}
.key-dlg { width: min(560px, calc(100vw - 28px)); }
.preset-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
</style>
