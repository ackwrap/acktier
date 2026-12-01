import { watch } from 'vue';
import { attachDialogLightDismiss, closeDialogSmooth } from './dialog.js';

export function useDialogClose(dialogRef) {
  watch(dialogRef, (dialog, _previous, onCleanup) => {
    if (dialog) onCleanup(attachDialogLightDismiss(dialog));
  }, { flush: 'post' });

  return () => closeDialogSmooth(dialogRef.value);
}
