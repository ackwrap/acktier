<script setup>
import { computed, reactive, ref, watch } from 'vue';
import AclGroupHostDialogs from '../../../shared/AclGroupHostDialogs.vue';
import AclQuickWizardDialog from '../../../shared/AclQuickWizardDialog.vue';
import AclRuleDialog from '../../../shared/AclRuleDialog.vue';
import AclRuleTable from '../../../shared/AclRuleTable.vue';
import { api, draftRevisionPath, toast } from '../lib/api.js';
import { formatAclToken } from '../lib/aclPolicy.js';
import { parseACLSource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  draft: { type: Object, required: true },
  analysis: { type: Object, default: null },
});

const emit = defineEmits(['saved', 'dirty-change']);

const working = reactive({
  groups: {},
  hosts: {},
  acls: [],
});

const savedSnapshot = ref('');
const rawAclJson = ref('');
const saving = ref(false);
const saveErr = ref('');

function hydrateFromDraft() {
  const acl = props.draft?.policy?.acl || {};
  working.groups = acl.groups ? JSON.parse(JSON.stringify(acl.groups)) : {};
  working.hosts = acl.hosts ? { ...acl.hosts } : {};
  working.acls = (acl.acls || []).map((r) => ({
    action: r.action || 'accept',
    proto: r.proto || '*',
    src: Array.isArray(r.src) ? [...r.src] : [],
    dst: Array.isArray(r.dst) ? [...r.dst] : [],
  }));
  const clean = buildCleanAcl();
  savedSnapshot.value = JSON.stringify(clean, null, 2);
  rawAclJson.value = savedSnapshot.value;
  saveErr.value = '';
}

function buildCleanAcl() {
  return {
    ...(Object.keys(working.groups).length ? { groups: working.groups } : {}),
    ...(Object.keys(working.hosts).length ? { hosts: working.hosts } : {}),
    acls: working.acls.map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: [...(r.src || [])],
      dst: [...(r.dst || [])],
    })),
  };
}

watch(() => props.draft?.updatedAt, hydrateFromDraft, { immediate: true });
watch(() => props.draft?.id, hydrateFromDraft);

const currentText = computed(() => JSON.stringify(buildCleanAcl(), null, 2));
const dirty = computed(() => currentText.value !== savedSnapshot.value);
watch(dirty, (v) => emit('dirty-change', v), { immediate: true });

const members = computed(() => props.draft?.policy?.members || []);
const groupEntries = computed(() => Object.entries(working.groups));
const hostEntries = computed(() => Object.entries(working.hosts));

function formatToken(token) {
  return formatAclToken(token, {
    members: members.value,
    groups: working.groups,
    internetLabel: t('Internet'),
  });
}

const ruleTableLabels = computed(() => ({
  searchPlaceholder: t('Search by source, destination, port, or protocol…'),
  searchAria: t('Search access rules'),
  orderHint: t('Clear the search to change rule order.'),
  tableAria: t('Access rules'),
  colRule: t('Rule'),
  colProto: t('Protocol'),
  colSrc: t('Source'),
  colDst: t('Destination / port'),
  colScope: t('Scope'),
  colActions: t('Actions'),
  allow: t('Allow'),
  deny: t('Deny'),
  edit: t('Edit'),
  remove: t('Delete'),
  emptyNoMatch: t('No matching rules'),
  emptyDefault: t('An empty ACL denies traffic between members by default. Select Add rule to begin.'),
  internetShort: t('Internet'),
}));

function moveRule(idx, delta) {
  const next = idx + delta;
  if (next < 0 || next >= working.acls.length) return;
  const [item] = working.acls.splice(idx, 1);
  working.acls.splice(next, 0, item);
  rawAclJson.value = currentText.value;
}

function removeRule(idx) {
  working.acls.splice(idx, 1);
  rawAclJson.value = currentText.value;
}

// --- Rule Add/Edit Dialog ---
const ruleDlg = ref(null);
const ruleDialogLabels = computed(() => ({
  addRule: t('Add rule'),
  editRule: t('Edit rule'),
  presetExit: t('Allow exit internet'),
  presetOps: t('Ops SSH/HTTPS'),
  presetBlock: t('Block SMB/RDP'),
  presetMesh: t('Allow full mesh'),
  action: t('Action'),
  allow: t('Allow'),
  deny: t('Deny'),
  protocol: t('Protocol'),
  source: t('Source'),
  destination: t('Destination / port'),
  ports: t('Destination ports'),
  portDisabledHint: t('ICMP rules always match wildcard port (*).'),
  scope: t('Scope'),
  noneSelected: t('None selected'),
  quickPick: t('Quick select'),
  any: t('Any'),
  internetShort: t('Internet'),
  internetExit: t('Internet via exit'),
  members: t('Members'),
  groups: t('Groups'),
  tags: t('Tags'),
  hosts: t('Host aliases'),
  filterPlaceholder: t('Filter options…'),
  customCidr: 'IP / CIDR',
  customSrcHint: t('Custom IP / CIDR / selector'),
  customDstHint: t('Custom IP, CIDR, or IP:port'),
  clickToEditPort: t('Click a destination chip to edit its port'),
  editingPortFor: t('Editing port for'),
  done: t('Done'),
  add: t('Add'),
  remove: t('Remove'),
  cancel: t('Cancel'),
  save: t('Save'),
}));

function openRuleModal(idx = -1) {
  const existing = idx >= 0 ? working.acls[idx] : null;
  ruleDlg.value?.open(idx, existing);
}

function onSaveRule(entry, idx) {
  if (idx >= 0) working.acls.splice(idx, 1, entry);
  else working.acls.push(entry);
  rawAclJson.value = currentText.value;
}

// --- Quick Rule Scenario Wizard ---
const quickDlg = ref(null);
const quickLabels = computed(() => ({
  title: t('Quick ACL rule'),
  scenario: t('Select scenario'),
  onewayTitle: t('One-way isolate node / exit'),
  onewayDesc: t('Others can access it (and use it as an exit); it cannot initiate connections to other nodes.'),
  exitTitle: t('Allow internet via exit'),
  exitDesc: t('Allow selected members to reach the internet through an approved exit node.'),
  meshTitle: t('Allow full mesh'),
  meshDesc: t('Allow all members to reach all members on all ports.'),
  target: t('Isolated node / exit'),
  nodes: t('Select nodes'),
  tags: t('Tags'),
  groups: t('Groups'),
  callers: t('Allowed callers'),
  any: t('Any'),
  forward: '',
  allowNode: t('Allow callers to access this node'),
  allowExit: t('Allow callers to reach the internet via exit'),
  preview: t('Rules to be added'),
  top: t('Top'),
  deny: t('Deny'),
  allow: t('Allow'),
  internetShort: t('Internet'),
  cancel: t('Cancel'),
  submit: t('Add to rule table'),
}));

function openQuickModal() {
  quickDlg.value?.open();
}

function applyQuickPlan(plan) {
  if (plan.prepend?.length) working.acls.unshift(...plan.prepend);
  if (plan.append?.length) working.acls.push(...plan.append);
  rawAclJson.value = currentText.value;
}

// --- Groups & Hosts Modals ---
const aliasDlg = ref(null);
const aliasLabels = computed(() => ({
  groupTitle: t('Groups'),
  groupName: 'Group',
  nodes: t('Select nodes'),
  extraSelectors: 'Tags / CIDR',
  hostTitle: t('Host aliases'),
  hostName: t('Name'),
  cidr: 'IP / CIDR',
  cancel: t('Cancel'),
  save: t('Save'),
}));

function openGroupModal(existing = '') {
  aliasDlg.value?.openGroup(existing);
}

function saveGroup(key, values) {
  working.groups[key] = values;
  rawAclJson.value = currentText.value;
}

function deleteGroup(name) {
  delete working.groups[name];
  rawAclJson.value = currentText.value;
}

function openHostModal(existing = '') {
  aliasDlg.value?.openHost(existing);
}

function saveHost(name, cidr) {
  working.hosts[name] = cidr;
  rawAclJson.value = currentText.value;
}

function deleteHost(name) {
  delete working.hosts[name];
  rawAclJson.value = currentText.value;
}

// --- Advanced JSON Load & Save Draft ---
function loadJsonIntoTable() {
  saveErr.value = '';
  try {
    const parsed = parseACLSource(rawAclJson.value);
    working.groups = parsed.groups ? JSON.parse(JSON.stringify(parsed.groups)) : {};
    working.hosts = parsed.hosts ? { ...parsed.hosts } : {};
    working.acls = (parsed.acls || []).map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: [...(r.src || [])],
      dst: [...(r.dst || [])],
    }));
    toast(t('JSON loaded into the rule table'));
  } catch (err) {
    saveErr.value = err.message;
  }
}

async function saveAclDraft() {
  if (saving.value) return;
  saving.value = true;
  saveErr.value = '';
  try {
    const nextPolicy = { ...props.draft.policy, acl: buildCleanAcl() };
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { note: props.draft.note || '', policy: nextPolicy, requireValid: true },
    });
    toast(t('Draft ACL validated and saved'));
    emit('saved', saved);
  } catch (err) {
    saveErr.value = err.message;
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div class="acl-section">
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ t('Access rules') }} ({{ working.acls.length }})</h3>
          <p class="sec-desc">{{ t('Rules match from top to bottom. The first match applies. Unmatched traffic is denied.') }}</p>
        </div>
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" @click="openQuickModal">{{ t('Quick rule') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="openRuleModal(-1)">{{ t('Add rule') }}</button>
        </div>
      </div>

      <AclRuleTable
        :rules="working.acls"
        :members="members"
        :groups="working.groups"
        :hosts="working.hosts"
        :labels="ruleTableLabels"
        @edit="openRuleModal"
        @move="moveRule"
        @remove="removeRule"
      />

      <div class="save-bar">
        <span class="sec-desc" role="status">
          {{ saving ? t('Validating and saving…') : dirty ? t('Unsaved changes') : t('No changes to save') }}
        </span>
        <div class="bar-acts">
          <button v-if="dirty" type="button" class="btn-link danger" :disabled="saving" @click="hydrateFromDraft">{{ t('Discard changes') }}</button>
          <button type="button" class="btn btn-primary btn-sm" :disabled="saving || !dirty" @click="saveAclDraft">{{ t('Validate and save draft') }}</button>
        </div>
      </div>

      <div v-if="saveErr" class="callout-banner err" role="alert">{{ saveErr }}</div>

      <details class="adv-json">
        <summary class="sub-heading">{{ t('Advanced ACL JSON') }}</summary>
        <div class="adv-body">
          <textarea v-model="rawAclJson" rows="10" class="field-textarea mono"></textarea>
          <div class="bar-acts">
            <button type="button" class="btn btn-sm" @click="loadJsonIntoTable">{{ t('Load rule table') }}</button>
            <button type="button" class="btn-link" @click="rawAclJson = currentText">{{ t('Restore from rule table') }}</button>
          </div>
        </div>
      </details>
    </section>

    <!-- FLOATING 2-COLUMN GROUPS & HOSTS CARD -->
    <div class="sheet alias-split">
      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Groups') }} ({{ groupEntries.length }})</h3>
          <button type="button" class="btn btn-sm" @click="openGroupModal('')">{{ t('Add group') }}</button>
        </div>
        <dl v-if="groupEntries.length" class="kv-list">
          <div v-for="[gname, gvals] in groupEntries" :key="gname" class="kv-row">
            <dt class="kv-key"><strong>{{ gname }}</strong></dt>
            <dd class="kv-val alias-val">
              <span class="sec-desc">{{ (gvals || []).map(formatToken).join(', ') }}</span>
              <button type="button" class="btn-link accent" @click="openGroupModal(gname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" @click="deleteGroup(gname)">{{ t('Delete') }}</button>
            </dd>
          </div>
        </dl>
        <p v-else class="sec-desc empty-note">—</p>
      </section>

      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Host aliases') }} ({{ hostEntries.length }})</h3>
          <button type="button" class="btn btn-sm" @click="openHostModal('')">{{ t('Add host') }}</button>
        </div>
        <dl v-if="hostEntries.length" class="kv-list num">
          <div v-for="[hname, hcidr] in hostEntries" :key="hname" class="kv-row">
            <dt class="kv-key"><strong>{{ hname }}</strong></dt>
            <dd class="kv-val alias-val">
              <code class="mono">{{ hcidr }}</code>
              <button type="button" class="btn-link accent" @click="openHostModal(hname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" @click="deleteHost(hname)">{{ t('Delete') }}</button>
            </dd>
          </div>
        </dl>
        <p v-else class="sec-desc empty-note">—</p>
      </section>
    </div>

    <!-- MODAL: ADD / EDIT RULE -->
    <AclRuleDialog
      ref="ruleDlg"
      :members="members"
      :groups="working.groups"
      :hosts="working.hosts"
      :labels="ruleDialogLabels"
      @save="onSaveRule"
    />

    <!-- MODAL: QUICK RULE WIZARD -->
    <AclQuickWizardDialog
      ref="quickDlg"
      :members="members"
      :groups="working.groups"
      :labels="quickLabels"
      @apply="applyQuickPlan"
    />

    <!-- MODAL: GROUP & HOST -->
    <AclGroupHostDialogs
      ref="aliasDlg"
      :members="members"
      :groups="working.groups"
      :hosts="working.hosts"
      :labels="aliasLabels"
      @save-group="saveGroup"
      @save-host="saveHost"
    />
  </div>
</template>

<style scoped>
.acl-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.empty-note { margin-top: 10px; }
.save-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border-hairline); }
.adv-json { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border-hairline); }
.adv-json summary { cursor: pointer; }
.adv-body { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
.alias-split { display: grid; grid-template-columns: minmax(0, 1fr); }
.alias-col { border-block-end: 0; }
.alias-col + .alias-col { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 780px) {
  .alias-split { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .alias-col + .alias-col { border-block-start: 0; border-inline-start: 1px solid var(--border-hairline); }
}
.alias-val { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
</style>
