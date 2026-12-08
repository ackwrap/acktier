<script setup>
import { computed, ref, useId } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';
import { collectExitBypassItems } from '../utils/exitBypass.js';

const props = defineProps({
  t: { type: Object, required: true },
  exitNode: { type: String, default: '' },
  allowLan: { type: Boolean, default: true },
  exitBypass: { type: Array, default: () => [] },
  exitBypassDomains: { type: Array, default: () => [] },
  exitBypassCn: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
});

const bypassItems = computed(() => collectExitBypassItems({
  exitBypass: props.exitBypass,
  exitBypassDomains: props.exitBypassDomains,
  exitBypassCn: props.exitBypassCn,
}, props.t));

const emit = defineEmits(['confirm', 'cancel']);

const uid = useId();
const dialogRef = ref(null);
const closeDialog = useDialogClose(dialogRef);
let submitted = false;

function open() {
  submitted = false;
  dialogRef.value?.showModal();
}

async function close() {
  await closeDialog();
}

async function handleCancel() {
  submitted = false;
  await closeDialog();
}

function handleSubmit() {
  submitted = true;
  emit('confirm');
}

function handleNativeClose() {
  if (!submitted) emit('cancel');
  submitted = false;
}

defineExpose({ open, close });
</script>

<template>
  <dialog
    ref="dialogRef"
    class="cockpit-dialog"
    :aria-labelledby="`${uid}-exit-protection-title`"
    @close="handleNativeClose"
  >
    <form class="dialog-inner nf-dialog" @submit.prevent="handleSubmit">
      <h2 :id="`${uid}-exit-protection-title`" class="dialog-title">{{ t.exitProtectionDlgTitle }}</h2>
      <div v-if="exitNode" class="nf-exit-pill num">
        <span>{{ t.exitProtectionDlgExit }}:</span>
        <strong>{{ exitNode }}</strong>
      </div>
      <div class="nf-cards">
        <div class="nf-card warn">
          <strong>{{ t.exitProtectionDlgBlockTitle }}</strong>
          <p>{{ t.exitProtectionDlgBlockBody }}</p>
        </div>
        <div class="nf-card">
          <strong>{{ t.exitProtectionDlgAllowTitle }}</strong>
          <p>{{ t.exitProtectionDlgAllowBase }}</p>
          <ul class="nf-allow-list num">
            <li>
              <span class="nf-allow-key">{{ t.exitProtectionDlgLanLabel }}:</span>
              <strong>{{ allowLan ? t.exitProtectionDlgLanAllowed : t.exitProtectionDlgLanBlocked }}</strong>
            </li>
            <li>
              <span class="nf-allow-key">{{ t.exitProtectionDlgBypassLabel }}:</span>
              <strong>{{ bypassItems.length ? bypassItems.join(', ') : t.exitProtectionDlgBypassNone }}</strong>
            </li>
          </ul>
        </div>
        <div class="nf-card">
          <strong>{{ t.exitProtectionDlgRecoverTitle }}</strong>
          <p>{{ t.exitProtectionDlgRecoverBody }}</p>
        </div>
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn-link" autofocus @click="handleCancel">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy">{{ t.exitProtectionDlgConfirm }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.nf-dialog {
  max-width: 520px;
}
.nf-exit-pill {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 7px 10px;
  margin-bottom: 10px;
  border-radius: 8px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  font-size: var(--text-sm);
}
.nf-cards {
  display: grid;
  gap: 8px;
  margin-bottom: 14px;
}
.nf-card {
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  font-size: var(--text-sm);
}
.nf-card.warn {
  border-color: var(--status-warn, #d97706);
}
.nf-card strong {
  display: block;
  margin-bottom: 4px;
}
.nf-card p {
  margin: 0;
  color: var(--text-muted);
  line-height: 1.45;
}
.nf-allow-list {
  margin: 8px 0 0;
  padding-left: 16px;
  display: grid;
  gap: 4px;
  color: var(--text-muted);
  line-height: 1.4;
}
.nf-allow-list li strong {
  display: inline;
  margin: 0;
  color: var(--text-main);
  word-break: break-word;
}
.nf-allow-key {
  margin-right: 4px;
}
</style>
