<script setup>
import { onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import { memberSelector, mergeGroupMembers, splitGroupMembers } from './acl_policy.js';
import { attachDialogLightDismiss, closeDialogSmooth } from './dialog.js';

const props = defineProps({
  members: { type: Array, default: () => [] },
  groups: { type: Object, default: () => ({}) },
  hosts: { type: Object, default: () => ({}) },
  labels: { type: Object, required: true },
});

const emit = defineEmits(['save-group', 'save-host']);

const uid = useId();
const groupTitleId = `${uid}-grp-title`;
const groupNameId = `${uid}-grp-name`;
const groupExtraId = `${uid}-grp-extra`;
const hostTitleId = `${uid}-host-title`;
const hostNameId = `${uid}-host-name`;
const hostCidrId = `${uid}-host-cidr`;

const groupDialogRef = ref(null);
const hostDialogRef = ref(null);

const groupForm = reactive({
  name: '',
  selectedNodes: [],
  extraSelectors: '',
  originalByCanonical: {},
});

const hostForm = reactive({
  name: '',
  cidr: '',
});

function parseCsv(text) {
  return String(text || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function openGroup(existingName = '') {
  const items = existingName ? props.groups?.[existingName] || [] : [];
  const { selectedNodes, extra, originalByCanonical } = splitGroupMembers(items, props.members || []);
  groupForm.name = existingName || '';
  groupForm.selectedNodes = selectedNodes;
  groupForm.extraSelectors = extra.join(', ');
  groupForm.originalByCanonical = originalByCanonical;
  groupDialogRef.value?.showModal();
}

async function closeGroup() {
  await closeDialogSmooth(groupDialogRef.value);
}

async function submitGroup() {
  const raw = groupForm.name.trim();
  if (!raw) return;
  const key = raw.startsWith('group:') ? raw : `group:${raw}`;
  const values = mergeGroupMembers(
    groupForm.selectedNodes,
    parseCsv(groupForm.extraSelectors),
    groupForm.originalByCanonical,
  );
  emit('save-group', key, values);
  await closeGroup();
}

function openHost(existingName = '') {
  hostForm.name = existingName || '';
  hostForm.cidr = existingName ? props.hosts?.[existingName] || '' : '';
  hostDialogRef.value?.showModal();
}

async function closeHost() {
  await closeDialogSmooth(hostDialogRef.value);
}

async function submitHost() {
  const name = hostForm.name.trim();
  const cidr = hostForm.cidr.trim();
  if (!name || !cidr) return;
  emit('save-host', name, cidr);
  await closeHost();
}

defineExpose({ openGroup, openHost });

let detachGroup = null;
let detachHost = null;
onMounted(() => {
  if (groupDialogRef.value) detachGroup = attachDialogLightDismiss(groupDialogRef.value);
  if (hostDialogRef.value) detachHost = attachDialogLightDismiss(hostDialogRef.value);
});
onBeforeUnmount(() => {
  if (detachGroup) detachGroup();
  if (detachHost) detachHost();
});
</script>

<template>
  <dialog ref="groupDialogRef" class="cockpit-dialog gh-dlg" closedby="any" :aria-labelledby="groupTitleId">
    <form class="dialog-inner num" @submit.prevent="submitGroup">
      <h1 :id="groupTitleId" class="dialog-title">{{ labels.groupTitle }}</h1>
      <div class="field-group" style="margin: 0;">
        <label class="field-label" :for="groupNameId">{{ labels.groupName }}</label>
        <input :id="groupNameId" v-model="groupForm.name" type="text" class="field-input" autofocus required placeholder="group:ops" />
      </div>
      <div class="field-group" style="margin: 0;">
        <span class="field-label">{{ labels.nodes }}</span>
        <div class="node-checks num">
          <template v-for="m in members" :key="memberSelector(m) || m.name">
            <label v-if="memberSelector(m)" class="check-line">
              <span>{{ m.name }} ({{ memberSelector(m) }}{{ m.ipv4 ? ` · ${m.ipv4}` : '' }})</span>
              <input v-model="groupForm.selectedNodes" type="checkbox" :value="memberSelector(m)" />
            </label>
          </template>
        </div>
      </div>
      <div class="field-group" style="margin: 0;">
        <label class="field-label" :for="groupExtraId">{{ labels.extraSelectors }}</label>
        <input :id="groupExtraId" v-model="groupForm.extraSelectors" type="text" class="field-input" placeholder="tag:admin, 10.77.0.0/24" />
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeGroup">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary">{{ labels.save }}</button>
      </div>
    </form>
  </dialog>

  <dialog ref="hostDialogRef" class="cockpit-dialog gh-dlg" closedby="any" :aria-labelledby="hostTitleId">
    <form class="dialog-inner num" @submit.prevent="submitHost">
      <h1 :id="hostTitleId" class="dialog-title">{{ labels.hostTitle }}</h1>
      <div class="field-group" style="margin: 0;">
        <label class="field-label" :for="hostNameId">{{ labels.hostName }}</label>
        <input :id="hostNameId" v-model="hostForm.name" type="text" class="field-input" autofocus required placeholder="home-lan" />
      </div>
      <div class="field-group" style="margin: 0;">
        <label class="field-label" :for="hostCidrId">{{ labels.cidr }}</label>
        <input :id="hostCidrId" v-model="hostForm.cidr" type="text" class="field-input num" required placeholder="192.168.10.0/24" />
      </div>
      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeHost">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary">{{ labels.save }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.gh-dlg { width: min(560px, calc(100vw - 28px)); }
.node-checks {
  max-height: 200px;
  overflow: auto;
  border: 1px solid var(--border-hairline);
  border-radius: 8px;
  padding: 2px 10px;
}
</style>
