<script setup>
import { computed, ref, useId, watch } from 'vue';
import { downloadText } from '../utils/download.js';
import { useDialogClose } from '../utils/useDialog.js';
import TransportListenersPanel from './TransportListenersPanel.vue';
import DecentralizedStudio from './DecentralizedStudio.vue';
import ExitUpstreamStudio from './ExitUpstreamStudio.vue';
import ExitPublication from './ExitPublication.vue';

const props = defineProps({
  bridge: { type: Object, default: null },
  schema: { type: Object, required: true },
  groups: { type: Array, required: true },
  config: { type: Object, default: null },
  status: { type: Object, default: null },
  transportListeners: { type: Object, default: null },
  t: { type: Object, required: true },
  locale: { type: String, required: true },
  daemonRunning: Boolean,
  saving: Boolean,
  canSave: Boolean,
  saveChanges: { type: Function, required: true },
  canRestart: Boolean,
  canImportTrust: Boolean,
  canPair: Boolean,
  deleteEnrollment: { type: Function, default: null },
});

const emit = defineEmits(['restart', 'notify', 'open-trust', 'open-pair', 'set-locale', 'copy', 'refresh']);
const uid = useId();
const form = ref({});
const uciFormRef = ref(null);
const importInput = ref(null);
const deleteDialog = ref(null);
const listenersRef = ref(null);
const closeDeleteDialog = useDialogClose(deleteDialog);
const fields = computed(() => props.groups.flatMap((group) => group.fields));
const summary = computed(() => fields.value.filter((field) => field.summary && field.type !== 'password'));
const allToggleFields = computed(() => fields.value.filter((field) => field.type === 'checkbox'));
const inputGroups = computed(() =>
  props.groups
    .map((group) => ({
      ...group,
      inputFields: (group.fields || []).filter((f) => f.type !== 'checkbox'),
    }))
    .filter((group) => group.inputFields.length > 0),
);
const topInputGroups = computed(() => inputGroups.value.slice(0, 2));
const bottomInputGroups = computed(() => inputGroups.value.slice(2));
const editable = computed(() => props.canSave && props.config !== null && !props.saving);
const configChanges = computed(() => {
  if (!props.canSave || props.config === null) return null;
  const saved = readFields(props.config);
  const changed = Object.entries(readFields(form.value)).filter(([key, value]) => value !== saved[key]);
  return changed.length ? Object.fromEntries(changed) : null;
});
const combineSave = computed(() => props.canSave && typeof props.schema.saveWithListeners === 'function');
const canSubmit = computed(() => !props.saving && (configChanges.value || (combineSave.value && listenersRef.value?.dirty)));
const canBackup = computed(() => props.schema.backup && props.config !== null);
const showP2P = computed(() => Boolean(props.bridge && typeof props.bridge.p2pStatus === 'function'));
const showExitUpstream = computed(() =>
  Boolean(props.bridge && props.bridge.capabilities?.exitUpstream !== false && typeof props.bridge.setExitUpstream === 'function'),
);
const hasOpsCard = computed(() =>
  Boolean(props.canImportTrust || props.canPair || canBackup.value || props.deleteEnrollment),
);

function label(item) {
  return item.label ?? props.t[item.labelKey] ?? item.key ?? '';
}

function fieldValue(field, value) {
  const defaultValue = field.default ?? (field.type === 'checkbox' ? false : '');
  if (field.type === 'checkbox') return typeof value === 'boolean' ? value : defaultValue;
  if (field.type === 'number' && (typeof value === 'number' || typeof value === 'string')) {
    if (typeof defaultValue === 'string') return String(value);
    const number = Number(value);
    return value !== '' && Number.isFinite(number) ? number : defaultValue;
  }
  return typeof value === 'string' ? value : defaultValue;
}

function readFields(values) {
  return Object.fromEntries(fields.value.map((field) => [
    field.key,
    fieldValue(field, values && Object.hasOwn(values, field.key) ? values[field.key] : undefined),
  ]));
}

watch([() => props.config, fields], ([config], [previous]) => {
  form.value = readFields(previous === config ? { ...config, ...form.value } : config);
}, { immediate: true });

async function save(values, listeners) {
  if (listeners === null) return;
  if (await props.saveChanges(values, listeners) && listeners) {
    listenersRef.value?.markSaved(listeners);
  }
}

function triggerSubmit() {
  if (uciFormRef.value?.requestSubmit) uciFormRef.value.requestSubmit();
  else submit();
}

function submit() {
  if (!canSubmit.value) return;
  if (combineSave.value) return save(configChanges.value, listenersRef.value?.readChanges());
  return save(readFields(form.value));
}

function submitListeners() {
  if (!props.saving) return save(null, listenersRef.value?.readChanges());
}

async function confirmDeleteEnrollment() {
  if (!props.saving && await props.deleteEnrollment()) await closeDeleteDialog();
}

async function exportConfig() {
  const date = new Date().toISOString().slice(0, 10);
  const name = props.schema.backupName || 'acktier';
  const backup = readFields(form.value);
  if (props.schema.backupExitProtection) {
    if (props.status) {
      backup.block_l2_outbound = props.status.blockL2Outbound === true;
      backup.block_direct_bypass = props.status.blockDirectBypass === true;
      backup.exit_no_fallback = props.status.exitNoFallback === true;
    } else {
      try {
        const saved = await props.schema.load();
        if (saved?.error) throw new Error(saved.error);
        if (typeof saved?.block_l2_outbound === 'boolean') backup.block_l2_outbound = saved.block_l2_outbound;
        if (typeof saved?.block_direct_bypass === 'boolean') backup.block_direct_bypass = saved.block_direct_bypass;
        if (typeof saved?.exit_no_fallback === 'boolean') backup.exit_no_fallback = saved.exit_no_fallback;
      } catch (err) {
        emit('notify', { text: String(err?.message || err), err: true });
        return;
      }
    }
  }
  downloadText(JSON.stringify(backup, null, 2), `${name}-${date}.json`, 'application/json');
}

async function importConfig(event) {
  const file = event.target.files?.[0];
  event.target.value = '';
  if (!file || !editable.value) return;
  try {
    const data = JSON.parse(await file.text());
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new TypeError('Expected a configuration object');
    if (!editable.value) return;
    form.value = readFields({ ...form.value, ...data });
    if (props.schema.backupExitProtection && ('exit_no_fallback' in data || 'block_direct_bypass' in data)) {
      emit('notify', { text: props.t.cfgRestoreWithoutExitProtection, err: false });
      return;
    }
    emit('notify', { text: props.schema.saveAndRestart ? props.t.cfgRestoreOk : props.t.configImported, err: false });
  } catch {
    emit('notify', { text: props.t.cfgRestoreErr, err: true });
  }
}
</script>

<template>
  <div class="cfg-studio">
    <section class="sheet pane-block">
      <div class="cfg-head">
        <div class="cfg-title-block">
          <div class="cfg-title-row">
            <h2 class="sec-heading">{{ schema.title ?? t[schema.titleKey] ?? t.navConfig }}</h2>
            <span class="run-pill" :class="{ off: !daemonRunning }">
              <span class="dot" :class="{ ok: daemonRunning }"></span>
              {{ daemonRunning ? t.cfgRunning : t.stateStopped }}
            </span>
          </div>
          <div class="cfg-status num">
            <span v-if="schema.source">{{ schema.source }}</span>
            <span v-if="status?.ipv4">{{ status.ipv4 }}</span>
            <span v-if="status?.revision != null">NetMap #{{ status.revision }}</span>
          </div>
        </div>
        <div class="cfg-actions">
          <div class="seg-control lang-seg" role="group" :aria-label="t.cfgLanguage">
            <button type="button" class="seg-option" :class="{ active: locale === 'zh' }" @click="emit('set-locale', 'zh')">简体中文</button>
            <button type="button" class="seg-option" :class="{ active: locale === 'en' }" @click="emit('set-locale', 'en')">English</button>
          </div>
          <button v-if="canRestart" type="button" class="btn btn-sm" :disabled="saving" @click="emit('restart')">{{ t.btnRestart }}</button>
          <button v-if="canSave" type="button" class="btn btn-primary btn-sm" :disabled="!canSubmit" @click="triggerSubmit">
            {{ saving ? t.configSaving : configChanges && schema.saveAndRestart ? t.configSaveApply : t.configSave }}
          </button>
        </div>
      </div>

      <dl v-if="summary.length" class="cfg-overview-grid num" :aria-label="t.cfgOverview">
        <div v-for="field in summary" :key="field.key" class="cfg-ov-item">
          <dt class="cfg-ov-key" :title="label(field)">{{ label(field) }}</dt>
          <dd
            class="cfg-ov-val"
            :class="{
              on: field.type === 'checkbox' && form[field.key],
              off: field.type === 'checkbox' && !form[field.key],
            }"
          >
            {{ field.type === 'checkbox' ? (form[field.key] ? t.cfgEnabledOn : t.cfgEnabledOff) : form[field.key] }}
          </dd>
        </div>
      </dl>
    </section>

    <DecentralizedStudio
      v-if="showP2P"
      :bridge="bridge"
      :status="status"
      :config="config"
      :daemon-running="daemonRunning"
      :t="t"
      @notify="emit('notify', $event)"
      @copy="emit('copy', $event)"
      @refresh="emit('refresh')"
    />

    <ExitPublication v-if="daemonRunning && bridge?.setExitPublication" :bridge="bridge" :t="t" />
    <ExitUpstreamStudio
      v-if="showExitUpstream"
      :bridge="bridge"
      :status="status"
      :daemon-running="daemonRunning"
      :t="t"
      @notify="emit('notify', $event)"
      @copy="emit('copy', $event)"
      @refresh="emit('refresh')"
    />

    <form ref="uciFormRef" class="cfg-studio" @submit.prevent="submit">

    <TransportListenersPanel
      v-if="transportListeners"
      ref="listenersRef"
      :configuration="transportListeners"
      :status="status"
      :t="t"
      :disabled="saving"
      :standalone="!combineSave"
      @save="submitListeners"
    />

    <div v-if="topInputGroups.length" class="cfg-groups">
      <section v-for="(group, index) in topInputGroups" :key="`top-${index}`" class="sheet pane-block cfg-card">
        <h3 v-if="label(group)" class="group-heading">{{ label(group) }}</h3>
        <div class="cfg-fields">
          <div v-for="field in group.inputFields" :key="field.key" class="field-group">
            <label class="field-label" :for="`${uid}-${field.key}`">{{ label(field) }}</label>
            <select
              v-if="field.type === 'select'"
              :id="`${uid}-${field.key}`"
              v-model="form[field.key]"
              class="field-select"
              :disabled="!editable"
            >
              <option v-for="option in field.options" :key="option.value ?? option" :value="option.value ?? option">
                {{ option.label ?? option.value ?? option }}
              </option>
            </select>
            <input
              v-else
              :id="`${uid}-${field.key}`"
              v-model="form[field.key]"
              :type="field.type || 'text'"
              class="field-input"
              :placeholder="field.placeholder"
              :min="field.min"
              :max="field.max"
              :required="field.required"
              :autocomplete="field.type === 'password' ? 'off' : undefined"
              :disabled="!editable"
            />
          </div>
        </div>
      </section>
    </div>

    <section v-if="allToggleFields.length" class="sheet pane-block">
      <h3 class="group-heading">{{ t.secToggles }}</h3>
      <div class="cfg-toggles-grid">
        <label
          v-for="field in allToggleFields"
          :key="field.key"
          class="check-line cfg-toggle-row"
        >
          <span class="cfg-toggle-title" :title="label(field)">{{ label(field) }}</span>
          <input
            v-model="form[field.key]"
            type="checkbox"
            class="toggle-switch"
            :disabled="!editable"
          />
        </label>
      </div>
    </section>

    <div
      v-if="bottomInputGroups.length || hasOpsCard"
      class="cfg-groups"
      :class="{ single: bottomInputGroups.length === 0 || !hasOpsCard }"
    >
      <section v-for="(group, index) in bottomInputGroups" :key="`bot-${index}`" class="sheet pane-block cfg-card">
        <h3 v-if="label(group)" class="group-heading">{{ label(group) }}</h3>
        <div class="cfg-fields" :class="{ 'compact-3': group.inputFields.length === 3 }">
          <div v-for="field in group.inputFields" :key="field.key" class="field-group">
            <label class="field-label" :for="`${uid}-${field.key}`">{{ label(field) }}</label>
            <select
              v-if="field.type === 'select'"
              :id="`${uid}-${field.key}`"
              v-model="form[field.key]"
              class="field-select"
              :disabled="!editable"
            >
              <option v-for="option in field.options" :key="option.value ?? option" :value="option.value ?? option">
                {{ option.label ?? option.value ?? option }}
              </option>
            </select>
            <input
              v-else
              :id="`${uid}-${field.key}`"
              v-model="form[field.key]"
              :type="field.type || 'text'"
              class="field-input"
              :placeholder="field.placeholder"
              :min="field.min"
              :max="field.max"
              :required="field.required"
              :autocomplete="field.type === 'password' ? 'off' : undefined"
              :disabled="!editable"
            />
          </div>
        </div>
      </section>

      <section v-if="hasOpsCard" class="sheet pane-block cfg-card">
        <h3 class="group-heading">{{ t.cfgOps }}</h3>
        <div class="cfg-ops-row">
          <button v-if="canImportTrust" type="button" class="btn btn-sm" :disabled="saving" @click="emit('open-trust')">{{ t.btnTrust }}</button>
          <button v-if="canPair" type="button" class="btn btn-sm" :disabled="saving" @click="emit('open-pair')">{{ t.tnPairOpen }}</button>
          <button v-if="canBackup" type="button" class="btn btn-sm" @click="exportConfig">{{ t.cfgBackup }}</button>
          <template v-if="canBackup && canSave">
            <button type="button" class="btn btn-sm" :disabled="!editable" @click="importInput?.click()">{{ t.cfgRestore }}</button>
            <input ref="importInput" type="file" accept="application/json,.json" hidden @change="importConfig" />
          </template>
          <button
            v-if="deleteEnrollment"
            type="button"
            class="btn btn-danger btn-sm cfg-danger-btn"
            :disabled="saving"
            @click="deleteDialog?.showModal()"
          >
            {{ t.deleteEnrollment }}
          </button>
        </div>
      </section>
    </div>
    </form>
  </div>
  <dialog v-if="deleteEnrollment" ref="deleteDialog" class="cockpit-dialog" :aria-labelledby="`${uid}-delete-enrollment`">
    <form class="dialog-inner" @submit.prevent="confirmDeleteEnrollment">
      <h2 :id="`${uid}-delete-enrollment`" class="dialog-title">{{ t.deleteEnrollment }}</h2>
      <p class="sec-desc">{{ t.deleteEnrollmentDescription }}</p>
      <div class="dialog-footer">
        <button type="button" class="btn-link" autofocus @click="closeDeleteDialog">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-danger" :disabled="saving">{{ t.deleteEnrollmentConfirm }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.cfg-studio, .cfg-groups {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-content: start;
}
@container (min-width: 900px) {
  .cfg-groups { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .cfg-groups.single { grid-template-columns: minmax(0, 1fr); }
}
.cfg-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px 16px; }
.cfg-title-block { display: grid; gap: 4px; min-width: 0; }
.cfg-title-row, .cfg-status, .cfg-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cfg-actions { margin-inline-start: auto; }
.cfg-status { color: var(--text-muted); font-size: var(--text-sm); }
.run-pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px;
  background: var(--accent-tint); color: var(--accent);
  font-size: var(--text-sm); font-weight: 700;
}
.run-pill.off { background: var(--bg-subtle); color: var(--text-muted); }
.cfg-card {
  container-type: inline-size;
  display: flex;
  flex-direction: column;
}
.cfg-fields { display: grid; gap: 10px 12px; }
@container (min-width: 420px) {
  .cfg-fields { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .cfg-fields > .field-group:last-child:nth-child(odd) { grid-column: 1 / -1; }
}
@container (min-width: 480px) {
  .cfg-fields.compact-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .cfg-fields.compact-3 > .field-group:last-child:nth-child(odd) { grid-column: auto; }
}
.cfg-fields .field-group { margin: 0; }
.cfg-toggles-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
  gap: 8px 12px;
}
.cfg-toggle-row {
  margin: 0;
  padding: 8px 12px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
}
.cfg-toggle-title {
  overflow: hidden;
  text-overflow: ellipsis;
}
.cfg-ops-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.cfg-danger-btn { margin-inline-start: auto; }
.group-heading { margin: 0 0 10px; font-size: var(--text-sm); font-weight: 700; }
.cfg-overview-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr));
  gap: 8px 12px;
  margin: 12px 0 0;
  padding-top: 12px;
  border-top: 1px solid var(--border-faint);
}
.cfg-ov-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 11px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  min-width: 0;
}
.cfg-ov-key {
  margin: 0;
  font-size: var(--text-sm);
  color: var(--text-muted);
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.cfg-ov-val {
  margin: 0;
  flex-shrink: 0;
  white-space: nowrap;
  font-size: var(--text-sm);
  font-weight: 700;
  color: var(--text-main);
}
.cfg-ov-val.on { color: var(--status-ok); }
.cfg-ov-val.off { color: var(--text-muted); font-weight: 500; }
</style>
