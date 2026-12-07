<script setup>
import { ref, useId } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';

defineProps({
  t: { type: Object, required: true },
  clearedExitNode: { type: String, default: '' },
  attemptedExitNode: { type: String, default: '' },
});

const uid = useId();
const dialogRef = ref(null);
const closeDialog = useDialogClose(dialogRef);

function open() {
  if (!dialogRef.value?.open) dialogRef.value?.showModal();
}

async function close() {
  await closeDialog();
}

defineExpose({ open, close });
</script>

<template>
  <dialog
    ref="dialogRef"
    class="cockpit-dialog self-exit-conflict-dialog"
    :aria-labelledby="`${uid}-self-exit-title`"
  >
    <form class="dialog-inner nf-dialog" @submit.prevent="close">
      <h2 :id="`${uid}-self-exit-title`" class="dialog-title">
        {{ clearedExitNode ? t.selfExitConflictTitleCleared : t.selfExitConflictTitleBlocked }}
      </h2>
      <div v-if="clearedExitNode || attemptedExitNode" class="nf-exit-pill num">
        <span>{{ clearedExitNode ? t.selfExitConflictPrevExit : t.selfExitConflictAttemptedExit }}:</span>
        <strong>{{ clearedExitNode || attemptedExitNode }}</strong>
      </div>
      <div class="nf-cards">
        <div class="nf-card warn">
          <strong>{{ t.selfExitConflictWhyTitle }}</strong>
          <p>{{ clearedExitNode ? t.selfExitConflictClearedBody : t.selfExitConflictBlockedBody }}</p>
        </div>
        <div class="nf-card">
          <strong>{{ t.selfExitConflictRecoverTitle }}</strong>
          <p>{{ t.selfExitConflictRecoverBody }}</p>
        </div>
      </div>
      <div class="dialog-footer">
        <button type="submit" class="btn btn-primary" autofocus>{{ t.selfExitConflictGotIt }}</button>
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
</style>
