<script setup>
import { computed, ref, useId, watch } from 'vue';
import { downloadText } from '../utils/download.js';
import { useDialogClose } from '../utils/useDialog.js';
import TransportListenersPanel from './TransportListenersPanel.vue';

const props = defineProps({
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
  canRestart: Boolean,
  canImportTrust: Boolean,
  canPair: Boolean,
  deleteEnrollment: { type: Function, default: null },
});

const emit = defineEmits(['save', 'restart', 'notify', 'open-trust', 'open-pair', 'set-locale']);
const uid = useId();
const form = ref({});
const importInput = ref(null);
const deleteDialog = ref(null);
const closeDeleteDialog = useDialogClose(deleteDialog);
const fields = computed(() => props.groups.flatMap((group) => group.fields));
const summary = computed(() => fields.value.filter((field) => field.summary && field.type !== 'password'));
const editable = computed(() => props.canSave && props.config !== null && !props.saving);
const canBackup = computed(() => props.schema.backup && props.config !== null);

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

function submit() {
  if (editable.value) emit('save', readFields(form.value));
}

async function confirmDeleteEnrollment() {
  if (!props.saving && await props.deleteEnrollment()) await closeDeleteDialog();
}

function exportConfig() {
  const date = new Date().toISOString().slice(0, 10);
  const name = props.schema.backupName || 'acktier';
  downloadText(JSON.stringify(readFields(form.value), null, 2), `${name}-${date}.json`, 'application/json');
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
    emit('notify', { text: props.schema.saveAndRestart ? props.t.cfgRestoreOk : props.t.configImported, err: false });
  } catch {
    emit('notify', { text: props.t.cfgRestoreErr, err: true });
  }
}
</script>

<template>
  <form class="cfg-studio" @submit.prevent="submit">
    <div class="cfg-main">
      <section class="sheet pane-block">
        <div class="cfg-head">
          <h2 class="sec-heading">{{ schema.title ?? t[schema.titleKey] ?? t.navConfig }}</h2>
          <span class="run-pill" :class="{ off: !daemonRunning }">
            <span class="dot" :class="{ ok: daemonRunning }"></span>
            {{ daemonRunning ? t.cfgRunning : t.stateStopped }}
          </span>
          <div class="cfg-actions">
            <button v-if="canRestart" type="button" class="btn btn-sm" :disabled="saving" @click="emit('restart')">{{ t.btnRestart }}</button>
            <button v-if="canSave" type="submit" class="btn btn-primary btn-sm" :disabled="!editable">
              {{ saving ? t.configSaving : schema.saveAndRestart ? t.configSaveApply : t.configSave }}
            </button>
          </div>
        </div>
        <div class="cfg-status num">
          <span v-if="schema.source">{{ schema.source }}</span>
          <span v-if="status?.ipv4">{{ status.ipv4 }}</span>
          <span v-if="status?.revision != null">NetMap #{{ status.revision }}</span>
        </div>
      </section>

      <div class="cfg-groups">
        <TransportListenersPanel v-if="transportListeners" :configuration="transportListeners" :status="status" :t="t" />
        <section v-for="(group, index) in groups" :key="index" class="sheet pane-block">
          <h3 v-if="label(group)" class="group-heading">{{ label(group) }}</h3>
          <div class="cfg-fields">
            <template v-for="field in group.fields" :key="field.key">
              <label v-if="field.type === 'checkbox'" class="check-line cfg-check">
                <span>{{ label(field) }}</span>
                <input v-model="form[field.key]" type="checkbox" class="toggle-switch" :disabled="!editable" />
              </label>
              <div v-else class="field-group">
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
            </template>
          </div>
        </section>
      </div>
    </div>

    <aside class="cfg-rail">
      <section v-if="summary.length" class="sheet pane-block num">
        <h3 class="group-heading">{{ t.cfgOverview }}</h3>
        <dl class="kv-list">
          <div v-for="field in summary" :key="field.key" class="kv-row">
            <dt class="kv-key">{{ label(field) }}</dt>
            <dd class="kv-val">
              {{ field.type === 'checkbox' ? (form[field.key] ? t.cfgEnabledOn : t.cfgEnabledOff) : form[field.key] }}
            </dd>
          </div>
        </dl>
      </section>

      <section class="sheet pane-block">
        <h3 class="group-heading">{{ t.cfgLanguage }}</h3>
        <div class="seg-control lang-seg" role="group" :aria-label="t.cfgLanguage">
          <button type="button" class="seg-option" :class="{ active: locale === 'zh' }" @click="emit('set-locale', 'zh')">简体中文</button>
          <button type="button" class="seg-option" :class="{ active: locale === 'en' }" @click="emit('set-locale', 'en')">English</button>
        </div>
      </section>

      <section v-if="canImportTrust || canPair || canBackup || deleteEnrollment" class="sheet pane-block">
        <h3 class="group-heading">{{ t.cfgOps }}</h3>
        <div class="cfg-ops">
          <button v-if="canImportTrust" type="button" class="btn btn-sm" @click="emit('open-trust')">{{ t.btnTrust }}</button>
          <button v-if="canPair" type="button" class="btn btn-sm" @click="emit('open-pair')">{{ t.tnPairOpen }}</button>
          <button v-if="canBackup" type="button" class="btn btn-sm" @click="exportConfig">{{ t.cfgBackup }}</button>
          <template v-if="canBackup && canSave">
            <button type="button" class="btn btn-sm" :disabled="!editable" @click="importInput?.click()">{{ t.cfgRestore }}</button>
            <input ref="importInput" type="file" accept="application/json,.json" hidden @change="importConfig" />
          </template>
          <button v-if="deleteEnrollment" type="button" class="btn btn-danger btn-sm" :disabled="saving" @click="deleteDialog?.showModal()">
            {{ t.deleteEnrollment }}
          </button>
        </div>
      </section>
    </aside>
  </form>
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
.cfg-studio, .cfg-main, .cfg-groups, .cfg-rail {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-content: start;
}
@container (min-width: 1120px) {
  .cfg-studio { grid-template-columns: minmax(0, 1fr) var(--insights-width); }
}
@container (min-width: 800px) {
  .cfg-groups { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.cfg-head, .cfg-status, .cfg-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cfg-actions { margin-inline-start: auto; }
.cfg-status { margin-block-start: 6px; color: var(--text-muted); font-size: var(--text-sm); }
.run-pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px;
  background: var(--accent-tint); color: var(--accent);
  font-size: var(--text-sm); font-weight: 700;
}
.run-pill.off { background: var(--bg-subtle); color: var(--text-muted); }
.cfg-groups > .sheet { container-type: inline-size; }
.cfg-fields, .cfg-ops { display: grid; gap: 8px; }
@container (min-width: 340px) {
  .cfg-fields { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.cfg-fields .field-group { margin: 0; }
.cfg-check { align-self: end; }
.group-heading { margin: 0 0 10px; font-size: var(--text-sm); font-weight: 700; }
.lang-seg { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
.lang-seg .seg-option { justify-content: center; text-align: center; }
</style>
