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
    <div class="tl-head">
      <div>
        <h3 class="group-heading">{{ t.transportListenerTitle }}</h3>
        <p class="sec-desc">{{ t.transportListenerHint }}</p>
      </div>
      <div class="tl-acts">
        <span v-if="saved" class="tl-saved" role="status">{{ t.transportListenerSaved }}</span>
        <button v-if="configuration.save && fields" type="button" class="btn btn-primary btn-sm" :disabled="busy" @click="save">
          {{ busy ? t.configSaving : t.transportListenerSave }}
        </button>
      </div>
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
            :disabled="busy || !configuration.save"
            @change="saved = false"
          />
        </label>
        <input
          v-if="fields[protocol].enabled"
          :id="`${uid}-${protocol}`"
          v-model="fields[protocol].address"
          class="field-input num tl-addr"
          :aria-label="`${label} · ${t.transportListenerAddress}`"
          :placeholder="automaticListenAddress"
          :disabled="busy || !configuration.save"
          @input="saved = false"
        />
        <span v-else class="tl-off">{{ t.cfgEnabledOff }}</span>
        <span v-if="status?.transportListenErrors?.[protocol]" class="callout-banner err">
          {{ label }} · {{ t.transportListenerFailed }}: {{ status.transportListenErrors[protocol] }}
        </span>
      </div>
    </div>
    <button v-else-if="error" type="button" class="btn btn-sm" @click="error = ''; load()">{{ t.transportListenerRetry }}</button>
  </section>
</template>

<style scoped>
.tl-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  margin-bottom: 12px;
}
.group-heading { margin: 0 0 2px; font-size: var(--text-sm); font-weight: 700; }
.tl-acts { display: inline-flex; align-items: center; gap: 10px; }
.tl-saved { font-size: var(--text-sm); color: var(--status-ok); font-weight: 600; }
.listener-settings {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px;
}
.tl-tile {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
}
.tl-switch { margin: 0; }
.tl-name { font-weight: 700; font-size: var(--text-sm); color: var(--text-main); }
.tl-addr { height: 34px; font-size: 0.82rem; }
.tl-off { font-size: var(--text-sm); color: var(--text-muted); line-height: 34px; }
</style>
