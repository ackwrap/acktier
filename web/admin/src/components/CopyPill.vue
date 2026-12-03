<script setup>
import { computed, ref } from 'vue';
import { copyText } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  text: { type: String, required: true },
  label: { type: String, default: '' },
  truncate: { type: Boolean, default: false },
  terminal: { type: Boolean, default: false },
});

const copied = ref(false);

const displayText = computed(() => {
  const s = String(props.text || '');
  if (!props.truncate || s.length <= 24) return s;
  return `${s.slice(0, 14)}…${s.slice(-8)}`;
});

async function handleCopy() {
  const ok = await copyText(props.text, props.label);
  if (ok) {
    copied.value = true;
    setTimeout(() => { copied.value = false; }, 1400);
  }
}
</script>

<template>
  <div v-if="terminal" class="term-box">
    <code class="mono term-code">{{ text }}</code>
    <button type="button" class="btn-link accent copy-act" :aria-label="label || t('Copy')" @click="handleCopy">
      {{ copied ? t('Copied') : t('Copy') }}
    </button>
  </div>
  <span v-else class="copy-pill">
    <code class="mono copy-code" :title="truncate ? text : undefined">{{ displayText }}</code>
    <button type="button" class="copy-btn" :aria-label="label || t('Copy')" @click="handleCopy">
      {{ copied ? '✓' : t('Copy') }}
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
