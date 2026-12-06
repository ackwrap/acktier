<script setup>
import { ref, watch } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';

const props = defineProps({
  t: { type: Object, required: true },
  items: { type: Array, default: () => [] },
  busy: { type: Boolean, default: false },
});

const emit = defineEmits(['save']);

const dialogRef = ref(null);
const closeDialog = useDialogClose(dialogRef);
const draft = ref([]);
const input = ref('');
const error = ref('');

function open() {
  draft.value = [...(props.items || [])];
  input.value = '';
  error.value = '';
  dialogRef.value?.showModal();
}

function isValidEntry(raw) {
  const s = raw.trim();
  if (!s) return false;
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
  const isV6 = ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip);
  if (!isV4 && !isV6) return false;
  if (parts.length === 1) return true;
  if (!/^\d+$/.test(parts[1])) return false;
  const bits = Number(parts[1]);
  return bits > 0 && bits <= (isV6 ? 128 : 32);
}

function addItems() {
  const tokens = input.value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
  if (!tokens.length) return;
  const invalid = [];
  let added = 0;
  for (const tok of tokens) {
    if (!isValidEntry(tok)) {
      invalid.push(tok);
      continue;
    }
    if (draft.value.some((e) => e.toLowerCase() === tok.toLowerCase())) continue;
    draft.value.push(tok);
    added += 1;
  }
  if (invalid.length) {
    error.value = `${props.t.exitBypassInvalid}: ${invalid.join(', ')}`;
  } else if (added === 0) {
    error.value = props.t.exitBypassDuplicate;
  } else {
    error.value = '';
    input.value = '';
  }
}

function removeItem(item) {
  draft.value = draft.value.filter((x) => x !== item);
}

function clearAll() {
  draft.value = [];
  error.value = '';
}

async function submit() {
  if (input.value.trim()) {
    addItems();
    if (error.value) return;
  }
  const next = [...draft.value];
  await closeDialog();
  emit('save', next);
}

watch(() => props.items, (next) => {
  if (!dialogRef.value?.open) draft.value = [...(next || [])];
});

defineExpose({ open });
</script>

<template>
  <dialog ref="dialogRef" class="cockpit-dialog bypass-dialog">
    <form class="dialog-inner" @submit.prevent="submit">
      <h2 class="dialog-title">{{ t.exitBypass }}</h2>
      <p class="sec-desc">{{ t.exitBypassDialogHint }}</p>

      <div class="bypass-add-row">
        <input
          v-model="input"
          class="field-input num"
          :placeholder="t.exitBypassInputPlaceholder"
          :disabled="busy"
          @input="error = ''"
          @keydown.enter.prevent="addItems"
        />
        <button type="button" class="btn btn-sm" :disabled="busy" @click="addItems">
          + {{ t.exitBypassAdd }}
        </button>
      </div>
      <p v-if="error" class="bypass-err">{{ error }}</p>

      <div v-if="draft.length" class="bypass-chips num">
        <span v-for="item in draft" :key="item" class="bypass-chip">
          <code>{{ item }}</code>
          <button type="button" class="chip-del" :aria-label="`${t.exitBypassRemove} ${item}`" @click="removeItem(item)">×</button>
        </span>
      </div>
      <div v-else class="bypass-empty">{{ t.exitBypassEmpty }}</div>

      <div class="dialog-footer">
        <button v-if="draft.length" type="button" class="btn-link danger" :disabled="busy" @click="clearAll">
          {{ t.exitBypassClearAll }}
        </button>
        <button type="button" class="btn-link" @click="closeDialog">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy">{{ t.exitBypassSaveApply }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.bypass-dialog { width: min(500px, calc(100vw - 24px)); }
.bypass-add-row { display: flex; gap: 8px; align-items: center; margin-top: 10px; }
.bypass-add-row .field-input { flex: 1; }
.bypass-err { margin: 6px 0 0; font-size: 0.78rem; color: var(--status-err, #ef4444); }
.bypass-chips {
  display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px;
  max-height: 220px; overflow-y: auto; padding: 10px;
  border-radius: 10px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
}
.bypass-chip {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 4px 8px 4px 10px; border-radius: 999px;
  border: 1px solid var(--border-hairline); background: var(--bg-panel);
  font-size: 0.8rem;
}
.chip-del {
  border: 0; background: transparent; color: var(--text-muted);
  cursor: pointer; font-size: 0.95rem; line-height: 1; padding: 0 2px;
}
.chip-del:hover { color: var(--status-err, #ef4444); }
.bypass-empty {
  margin-top: 12px; padding: 18px 12px; text-align: center;
  border-radius: 10px; border: 1px dashed var(--border-hairline);
  color: var(--text-muted); font-size: 0.82rem;
}
</style>
