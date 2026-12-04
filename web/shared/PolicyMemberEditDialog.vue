<script setup>
import { onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import CopyPill from './CopyPill.vue';
import { attachDialogLightDismiss, closeDialogSmooth } from './dialog.js';

const props = defineProps({
  labels: { type: Object, required: true },
  busy: { type: Boolean, default: false },
  autoClose: { type: Boolean, default: false },
});

const emit = defineEmits(['save', 'copy', 'copy-error']);

const uid = useId();
const titleId = `${uid}-mem-title`;
const nameId = `${uid}-mem-name`;
const v4Id = `${uid}-mem-v4`;
const v6Id = `${uid}-mem-v6`;
const tagsId = `${uid}-mem-tags`;
const routesId = `${uid}-mem-routes`;

const dialogRef = ref(null);
const form = reactive({
  idx: -1,
  id: 0,
  nodeKey: '',
  name: '',
  ipv4: '',
  ipv6: '',
  tags: '',
  routes: '',
  err: '',
});

function parseCsv(text) {
  return String(text || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function open(member, idx = -1) {
  form.idx = idx;
  form.id = member?.id || 0;
  form.nodeKey = member?.nodeKey || '';
  form.name = member?.name || '';
  form.ipv4 = member?.ipv4 || '';
  form.ipv6 = member?.ipv6 || '';
  form.tags = (member?.tags || []).join(', ');
  form.routes = (member?.routes || []).join(', ');
  form.err = '';
  dialogRef.value?.showModal();
}

async function close() {
  await closeDialogSmooth(dialogRef.value);
}

function setError(msg) {
  form.err = String(msg || '');
}

function addExitRoute() {
  const parts = parseCsv(form.routes);
  if (!parts.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    form.routes = parts.join(', ');
  }
}

async function submit() {
  if (props.busy) return;
  form.err = '';
  const name = form.name.trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(name)) {
    form.err = props.labels.errName;
    return;
  }
  const tags = parseCsv(form.tags);
  if (tags.some((tg) => !/^tag:[a-zA-Z0-9_-]+$/.test(tg))) {
    form.err = props.labels.errTag;
    return;
  }
  const routes = [...new Set(parseCsv(form.routes))];
  emit('save', {
    idx: form.idx,
    id: form.id,
    nodeKey: form.nodeKey,
    name,
    ipv4: form.ipv4.trim(),
    ipv6: form.ipv6.trim(),
    tags,
    routes,
  });
  if (props.autoClose) {
    await close();
  }
}

defineExpose({ open, close, setError });

let detach = null;
onMounted(() => {
  if (dialogRef.value) detach = attachDialogLightDismiss(dialogRef.value);
});
onBeforeUnmount(() => {
  if (detach) detach();
});
</script>

<template>
  <dialog ref="dialogRef" class="cockpit-dialog mod-dlg" closedby="any" :aria-labelledby="titleId">
    <form class="dialog-inner num" @submit.prevent="submit">
      <div class="mod-head">
        <h1 :id="titleId" class="dialog-title">{{ labels.titlePrefix }} · {{ form.name }} (#{{ form.id }})</h1>
      </div>

      <CopyPill
        v-if="form.nodeKey"
        :text="form.nodeKey"
        :label="labels.copyKeyLabel"
        :copy-label="labels.copy"
        :copied-label="labels.copied"
        @copied="emit('copy', form.nodeKey, labels.copyKeyLabel)"
        @copy-error="(e) => emit('copy-error', e)"
      />

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" :for="nameId">{{ labels.dnsName }}</label>
          <input :id="nameId" v-model="form.name" type="text" class="field-input" required />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" :for="v4Id">{{ labels.overlayV4 }}</label>
          <input :id="v4Id" v-model="form.ipv4" type="text" class="field-input" required />
        </div>
      </div>

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" :for="v6Id">{{ labels.overlayV6 }}</label>
          <input :id="v6Id" v-model="form.ipv6" type="text" class="field-input" placeholder="fd7a:115c:a1e0::1" />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" :for="tagsId">{{ labels.tags }}</label>
          <input :id="tagsId" v-model="form.tags" type="text" class="field-input" placeholder="tag:router, tag:exit" />
        </div>
      </div>

      <div class="field-group" style="margin: 0;">
        <div class="lbl-row">
          <label class="field-label" :for="routesId">{{ labels.routes }}</label>
          <button type="button" class="btn-link accent" @click="addExitRoute">{{ labels.addExitRoute }}</button>
        </div>
        <input :id="routesId" v-model="form.routes" type="text" class="field-input" placeholder="0.0.0.0/0, 192.168.1.0/24" />
      </div>

      <div v-if="form.err" class="callout-banner err" role="alert">{{ form.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="close">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy">{{ labels.save }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.mod-dlg { width: min(580px, calc(100vw - 28px)); }
.mod-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.lbl-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; }
</style>
