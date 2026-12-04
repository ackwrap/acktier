<script setup>
import { onMounted, ref, useId } from 'vue';
import { automaticListenAddress, transportListenerFields, transportListenerValues, validListenAddress } from '../transport_listeners.js';

const props = defineProps({
  configuration: { type: Object, required: true },
  status: { type: Object, default: null },
  t: { type: Object, required: true },
});
const uid = useId();
const fields = ref(null);
const busy = ref(false);
const error = ref('');
const saved = ref(false);

async function load() {
  try {
    const values = transportListenerValues(await props.configuration.load(), props.configuration.defaults);
    fields.value = Object.fromEntries(transportListenerFields.map(({ protocol }) => [
      protocol, { enabled: Boolean(values[protocol]), address: values[protocol] },
    ]));
  } catch (err) {
    error.value = String(err?.message || err);
  }
}

async function save() {
  if (!fields.value || busy.value || !props.configuration.save) return;
  error.value = '';
  saved.value = false;
  const values = {};
  for (const { protocol, label } of transportListenerFields) {
    const field = fields.value[protocol];
    const address = field.enabled ? field.address.trim() || automaticListenAddress : '';
    if (address && !validListenAddress(address)) {
      error.value = `${label}: ${props.t.transportListenerInvalid}`;
      return;
    }
    values[protocol] = address;
  }
  busy.value = true;
  try {
    const result = await props.configuration.save(values);
    if (result?.error || result?.ok === false) throw new Error(result?.error || props.t.transportListenerSaveFailed);
    saved.value = true;
  } catch (err) {
    error.value = String(err?.message || err);
  } finally {
    busy.value = false;
  }
}

onMounted(load);
</script>

<template>
  <section class="sheet pane-block" :aria-label="t.transportListenerTitle">
    <h3 class="group-heading">{{ t.transportListenerTitle }}</h3>
    <p class="sec-desc">{{ t.transportListenerHint }}</p>
    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <div v-if="fields" class="listener-settings">
      <div v-for="{ protocol, label } in transportListenerFields" :key="protocol" class="field-group">
        <label class="check-line">
          <span>{{ label }}</span>
          <input v-model="fields[protocol].enabled" type="checkbox" class="toggle-switch"
            :disabled="busy || !configuration.save" @change="saved = false" />
        </label>
        <template v-if="fields[protocol].enabled">
          <label :for="`${uid}-${protocol}`" class="field-label">{{ label }} · {{ t.transportListenerAddress }}</label>
          <input :id="`${uid}-${protocol}`" v-model="fields[protocol].address" class="field-input"
            :placeholder="automaticListenAddress" :disabled="busy || !configuration.save"
            @input="saved = false" />
        </template>
        <span v-if="status?.transportListenErrors?.[protocol]" class="callout-banner err">
          {{ label }} · {{ t.transportListenerFailed }}: {{ status.transportListenErrors[protocol] }}
        </span>
      </div>
      <div>
        <button v-if="configuration.save" type="button" class="btn btn-primary btn-sm" :disabled="busy" @click="save">
          {{ busy ? t.configSaving : t.transportListenerSave }}
        </button>
        <span v-if="saved" class="sec-desc" role="status">{{ t.transportListenerSaved }}</span>
      </div>
    </div>
    <button v-else-if="error" type="button" class="btn btn-sm" @click="error = ''; load()">{{ t.transportListenerRetry }}</button>
  </section>
</template>

<style scoped>
.listener-settings { display: grid; gap: 12px; }
</style>
