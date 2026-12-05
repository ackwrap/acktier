<script setup>
import { computed, onMounted, ref, useId } from 'vue';
import { automaticListenAddress, transportListenerFields, transportListenerValues, validListenAddress } from '../transport_listeners.js';

const props = defineProps({
  configuration: { type: Object, required: true },
  status: { type: Object, default: null },
  t: { type: Object, required: true },
  disabled: Boolean,
  standalone: Boolean,
});
const emit = defineEmits(['save']);
const uid = useId();
const fields = ref(null);
const savedValues = ref(null);
const error = ref('');
const values = computed(() => fields.value && Object.fromEntries(transportListenerFields.map(({ protocol }) => {
  const field = fields.value[protocol];
  return [protocol, field.enabled ? field.address.trim() || automaticListenAddress : ''];
})));
const dirty = computed(() => props.configuration.save && values.value && transportListenerFields.some(
  ({ protocol }) => values.value[protocol] !== savedValues.value[protocol],
));

function markSaved(values) {
  savedValues.value = values;
}

async function load() {
  try {
    const addresses = transportListenerValues(await props.configuration.load(), props.configuration.defaults);
    markSaved(addresses);
    fields.value = Object.fromEntries(transportListenerFields.map(({ protocol }) => [
      protocol, { enabled: Boolean(addresses[protocol]), address: addresses[protocol] },
    ]));
  } catch (err) {
    error.value = String(err?.message || err);
  }
}

function readChanges() {
  if (!dirty.value) return undefined;
  error.value = '';
  for (const { protocol, label } of transportListenerFields) {
    const address = values.value[protocol];
    if (address && !validListenAddress(address)) {
      error.value = `${label}: ${props.t.transportListenerInvalid}`;
      return null;
    }
  }
  return values.value;
}

defineExpose({ readChanges, markSaved, dirty });

onMounted(load);
</script>

<template>
  <section class="sheet pane-block transport-panel" :aria-label="t.transportListenerTitle">
    <div class="tl-head">
      <div>
        <h3 class="group-heading">{{ t.transportListenerTitle }}</h3>
        <p class="sec-desc">{{ t.transportListenerHint }}</p>
      </div>
      <button v-if="standalone && configuration.save && fields" type="button" class="btn btn-primary btn-sm" :disabled="disabled || !dirty" @click="emit('save')">
        {{ t.transportListenerSave }}
      </button>
    </div>

    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <div v-if="fields" class="listener-settings">
      <div v-for="{ protocol, label } in transportListenerFields" :key="protocol" class="tl-tile">
        <label class="check-line tl-switch">
          <span class="tl-name">{{ label }}</span>
          <input
            v-model="fields[protocol].enabled"
            type="checkbox"
            class="toggle-switch"
            :disabled="disabled || !configuration.save"
          />
        </label>
        <input
          v-if="fields[protocol].enabled"
          :id="`${uid}-${protocol}`"
          v-model="fields[protocol].address"
          class="field-input num tl-addr"
          :aria-label="`${label} · ${t.transportListenerAddress}`"
          :placeholder="automaticListenAddress"
          :disabled="disabled || !configuration.save"
        />
        <span v-if="status?.transportListenErrors?.[protocol]" class="callout-banner err">
          {{ label }} · {{ t.transportListenerFailed }}: {{ status.transportListenErrors[protocol] }}
        </span>
      </div>
    </div>
    <button v-else-if="error" type="button" class="btn btn-sm" @click="error = ''; load()">{{ t.transportListenerRetry }}</button>
  </section>
</template>

<style scoped>
.transport-panel { container-type: inline-size; }
.tl-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  margin-bottom: 12px;
}
.group-heading { margin: 0 0 2px; font-size: var(--text-sm); font-weight: 700; }
.listener-settings {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
}
@container (min-width: 426px) {
  .listener-settings { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@container (min-width: 862px) {
  .listener-settings { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
.tl-tile {
  display: flex;
  flex-direction: column;
  min-width: 0;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
}
.tl-switch { margin: 0; justify-content: space-between; }
.tl-name { font-weight: 700; font-size: var(--text-sm); color: var(--text-main); }
.tl-addr { height: 34px; font-size: 0.82rem; }
.tl-tile .callout-banner { overflow-wrap: anywhere; }
</style>
