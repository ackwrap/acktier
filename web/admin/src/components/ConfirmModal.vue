<script setup>
import { ref, watch } from 'vue';
import { confirmState, settleConfirm } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const dlgRef = ref(null);

watch(
  () => confirmState.open,
  (isOpen) => {
    const el = dlgRef.value;
    if (!el) return;
    if (isOpen && !el.open) el.showModal();
    else if (!isOpen && el.open) el.close();
  },
);

function onCancel(ev) {
  ev.preventDefault();
  settleConfirm(false);
}
</script>

<template>
  <dialog ref="dlgRef" class="cockpit-dialog confirm-dlg" aria-labelledby="confirm-dlg-title" @cancel="onCancel">
    <div class="dialog-inner">
      <h1 id="confirm-dlg-title" class="dialog-title">{{ confirmState.title }}</h1>
      <p class="confirm-msg">{{ confirmState.message }}</p>
      <p v-if="confirmState.detail" class="sec-desc">{{ confirmState.detail }}</p>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="settleConfirm(false)">{{ t('Cancel') }}</button>
        <button
          type="button"
          class="btn"
          :class="confirmState.danger ? 'btn-danger' : 'btn-primary'"
          @click="settleConfirm(true)"
        >
          {{ confirmState.confirmText }}
        </button>
      </div>
    </div>
  </dialog>
</template>

<style scoped>
.confirm-dlg { width: min(460px, calc(100vw - 28px)); }
.confirm-msg { margin: 0; font-size: 0.9rem; color: var(--text-main); line-height: 1.5; }
</style>
