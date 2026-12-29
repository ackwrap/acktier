<script setup>
import { computed, ref, watch } from 'vue';

const props = defineProps({
  t: { type: Object, required: true },
  settings: { type: Object, required: true },
  busy: Boolean,
});
const emit = defineEmits(['apply']);
const draft = ref({ ...props.settings });
watch(() => [props.settings.enabled, props.settings.minMs, props.settings.maxMs].join('/'), () => {
  draft.value = { ...props.settings };
});
const valid = computed(() => {
  const { minMs, maxMs } = draft.value;
  return Number.isInteger(minMs) && Number.isInteger(maxMs) && minMs >= 1 && maxMs <= 60000 && minMs <= maxMs;
});
function apply() {
  if (props.busy || (draft.value.enabled && !valid.value)) return;
  const { minMs, maxMs } = valid.value ? draft.value : props.settings;
  emit('apply', { enabled: draft.value.enabled, minMs, maxMs });
}
</script>

<template>
  <details class="icmp-settings">
    <summary>
      {{ t.icmpTitle }}
      <span v-if="settings.enabled" class="num"> · {{ settings.minMs }}–{{ settings.maxMs }} ms</span>
    </summary>
    <p>{{ t.icmpHint }}</p>
    <form @submit.prevent="apply">
      <label><input v-model="draft.enabled" type="checkbox" :disabled="busy" /> {{ t.icmpEnable }}</label>
      <label v-for="field in ['minMs', 'maxMs']" :key="field">
        {{ field === 'minMs' ? t.icmpMin : t.icmpMax }}
        <input v-model.number="draft[field]" class="field-input" type="number" step="1" min="1" max="60000" required :disabled="busy || !draft.enabled" />
      </label>
      <button class="btn btn-sm" type="submit" :disabled="busy || (draft.enabled && !valid)">{{ t.icmpApply }}</button>
    </form>
    <p v-if="draft.enabled && !valid" role="alert">{{ t.icmpInvalid }}</p>
  </details>
</template>

<style scoped>
.icmp-settings { margin-top: 12px; font-size: 13px; }
summary { cursor: pointer; font-weight: 600; }
p { margin: 10px 0; line-height: 1.6; }
form, label { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
form { gap: 14px; }
input[type=number] { width: 96px; }
</style>
