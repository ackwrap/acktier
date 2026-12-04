<script setup>
import { ref } from 'vue';

defineProps({ labels: { type: Object, required: true } });

const dialog = ref(null);
const gateway = ref(null);
const devices = ref([]);
const selected = ref([]);
const saving = ref(false);
const error = ref('');
let saveSelection;

function open(member, members, save) {
  gateway.value = member;
  devices.value = members.filter((device) => device.nodeKey && device.nodeKey !== member.nodeKey);
  selected.value = [];
  error.value = '';
  saveSelection = save;
  dialog.value?.showModal();
}

async function submit() {
  if (!selected.value.length || saving.value) return;
  saving.value = true;
  error.value = '';
  try {
    await saveSelection(selected.value);
    dialog.value?.close();
  } catch (err) {
    error.value = err.message;
  } finally {
    saving.value = false;
  }
}

function cancel(event) {
  if (saving.value) event.preventDefault();
}

defineExpose({ open });
</script>

<template>
  <dialog ref="dialog" class="cockpit-dialog" :aria-label="labels.title" :closedby="saving ? 'none' : 'any'" @cancel="cancel">
    <form class="dialog-inner" @submit.prevent="submit">
      <h2 class="dialog-title">{{ labels.title }}</h2>
      <div>
        <strong class="device-name">{{ gateway?.name }}</strong>
        <span class="device-address">{{ gateway?.ipv4 }}</span>
      </div>
      <p class="exit-hint">{{ labels.hint }}</p>
      <fieldset class="exit-devices" :disabled="saving">
        <legend>{{ labels.sources }}</legend>
        <div class="device-list">
          <label v-for="device in devices" :key="device.nodeKey" class="check-line">
            <span class="device-name">
              {{ device.name }}
              <span class="device-address">{{ device.ipv4 }}</span>
            </span>
            <input v-model="selected" type="checkbox" :value="device.nodeKey" />
          </label>
        </div>
      </fieldset>
      <p v-if="error" role="alert" class="callout-banner err">{{ error }}</p>
      <div class="dialog-footer">
        <button type="button" class="btn-link" :disabled="saving" @click="dialog?.close()">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="saving || !selected.length">{{ labels.add }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.exit-hint { margin: 0; color: var(--text-muted); }
.exit-devices { min-inline-size: 0; border: 0; padding: 0; margin: 0; }
.exit-devices legend { padding: 0; font-weight: 600; }
.device-list { max-block-size: min(16rem, 34vh); overflow-y: auto; }
.device-list label { min-block-size: 44px; }
.device-name { overflow-wrap: anywhere; }
.device-address { display: block; color: var(--text-muted); font-size: var(--text-sm); }
</style>
