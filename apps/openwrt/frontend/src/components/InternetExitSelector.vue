<script setup>
import { ref, onMounted, onBeforeUnmount, computed } from 'vue';

const props = defineProps({ target: String, bridge: Object, t: Object, busy: Boolean });
const catalogue = ref(null);
const saved = ref('');
const draft = ref('');
const saving = ref(false);
const error = ref('');
const choices = computed(() => catalogue.value?.choices || []);
let revision = 0;
let timer;

async function load() {
  const seq = ++revision;
  try {
    const data = await props.bridge.exitChoices(props.target);
    if (seq !== revision) return;
    if (!data || data.error || typeof data.enabled !== 'boolean') throw new Error();
    const value = data.selected || '';
    if (draft.value === saved.value || value !== saved.value) draft.value = value;
    saved.value = value;
    catalogue.value = data;
    if(error.value===props.t.choiceUnavailable) error.value='';
  } catch {
    if (seq === revision && catalogue.value) error.value = props.t.choiceUnavailable;
  }
}
async function apply() {
  saving.value = true;
  ++revision;
  error.value = '';
  try {
    const result = await props.bridge.setExitChoice(props.target, saved.value, draft.value);
    if (result?.selected !== draft.value) throw new Error();
    saved.value = draft.value;
  } catch {
    error.value = props.t.choiceNotConfirmed;
    await load();
  } finally { saving.value = false; }
}
onMounted(() => {
  load();
  timer = setInterval(() => { if (!saving.value) load(); }, 60000);
});
onBeforeUnmount(() => { ++revision; clearInterval(timer); });
</script>

<template>
  <label v-if="catalogue?.enabled || saved" class="cmd-internet-exit">
    <span class="cmd-label">{{ t.internetExit }}</span>
    <select v-model="draft" class="field-select cmd-select" :disabled="busy || saving">
      <option value="">{{ t.choiceDefault }}</option>
      <option v-if="saved && !choices.some(c => c.id === saved)" :value="saved" disabled>{{ t.choiceUnavailable }}</option>
      <option v-if="choices.some(c => c.kind === 'direct')" value="direct">{{ t.choiceDirect }}</option>
      <optgroup v-for="kind in ['feed','custom']" :key="kind" :label="kind === 'feed' ? 'sub2proxy' : t.choiceCustom">
        <option v-for="c in choices.filter(c => kind === 'feed' ? ['node','group'].includes(c.kind) : c.kind === 'custom')"
          :key="c.id" :value="c.id" :disabled="c.status === 'unavailable'">
          {{ c.name }}{{ c.kind === 'group' ? ` (${t.choiceGroup})` : '' }}{{ c.port ? ` · ${c.port}` : '' }}
          {{ c.status === 'unavailable' ? ` (${t.choiceUnavailable})` : '' }}
          {{ c.tcpVerified ? ' · TCP ✓' : '' }}{{ c.udpVerified ? ' · UDP ✓' : '' }}
        </option>
      </optgroup>
    </select>
  </label>
  <button v-if="draft !== saved" type="button" class="btn btn-sm apply-internet-exit" :disabled="busy || saving" @click="apply">{{ t.choiceApply }}</button>
  <span v-if="error" role="alert">{{ error }}</span>
</template>
