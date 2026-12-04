<script setup>
import { computed, ref } from 'vue';

const props = defineProps({
  text: { type: String, required: true },
  label: { type: String, default: '' },
  truncate: { type: Boolean, default: false },
  terminal: { type: Boolean, default: false },
  copyLabel: { type: String, default: 'Copy' },
  copiedLabel: { type: String, default: 'Copied' },
});

const emit = defineEmits(['copied', 'copy-error']);

const copied = ref(false);

const displayText = computed(() => {
  const s = String(props.text || '');
  if (!props.truncate || s.length <= 24) return s;
  return `${s.slice(0, 14)}…${s.slice(-8)}`;
});

async function writeClipboard(value, trigger) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const el = document.createElement('textarea');
  el.value = value;
  el.setAttribute('readonly', '');
  el.style.cssText = 'position:fixed;opacity:0;pointer-events:none;';
  const container = trigger.closest('dialog[open]') || trigger.parentElement || document.body;
  container.appendChild(el);
  try {
    el.focus({ preventScroll: true });
    el.select();
    if (!document.execCommand('copy')) throw new Error('Copy failed');
  } finally {
    el.remove();
    trigger.focus({ preventScroll: true });
  }
}

async function handleCopy(event) {
  if (!props.text) return;
  try {
    await writeClipboard(String(props.text), event.currentTarget);
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1400);
    emit('copied', String(props.text));
  } catch (err) {
    emit('copy-error', err);
  }
}
</script>

<template>
  <div v-if="terminal" class="term-box">
    <code class="mono term-code">{{ text }}</code>
    <button type="button" class="btn-link accent copy-act" :aria-label="label || copyLabel" @click="handleCopy">
      {{ copied ? copiedLabel : copyLabel }}
    </button>
  </div>
  <span v-else class="copy-pill">
    <code class="mono copy-code" :title="truncate ? text : undefined">{{ displayText }}</code>
    <button type="button" class="copy-btn" :aria-label="label || copyLabel" @click="handleCopy">
      {{ copied ? '✓' : copyLabel }}
    </button>
  </span>
</template>

<style scoped>
.copy-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  padding: 2px 8px;
  border-radius: 7px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
  font-size: 0.78rem;
}
.copy-code { word-break: break-all; color: var(--text-main); }
.copy-btn {
  border: none; background: transparent; color: var(--accent);
  font-size: 0.72rem; font-weight: 600; padding: 0 2px; cursor: pointer; flex-shrink: 0;
}
.copy-btn:hover { text-decoration: underline; }

.term-box {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 9px 12px; border-radius: 10px;
  background: var(--bg-subtle); border: 1px solid var(--border-hairline);
}
.term-code { font-size: 0.78rem; word-break: break-all; color: var(--text-main); }
.copy-act { flex-shrink: 0; padding: 2px 6px; }
</style>
