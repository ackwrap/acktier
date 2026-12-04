<script setup>
import { computed, reactive, ref, watch } from 'vue';
import AclGroupHostDialogs from '../../../shared/AclGroupHostDialogs.vue';
import AclQuickWizardDialog from '../../../shared/AclQuickWizardDialog.vue';
import AclRuleDialog from '../../../shared/AclRuleDialog.vue';
import AclRuleTable from '../../../shared/AclRuleTable.vue';
import { buildFullMeshRule, describeAclPrincipal } from '../../../shared/acl_policy.js';
import { parseACLSource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  policy: { type: Object, required: true },
  applying: { type: Boolean, default: false },
  isManaged: { type: Boolean, default: true },
  applyPolicy: { type: Function, required: true },
});

const working = reactive({
  groups: {},
  hosts: {},
  acls: [],
});

const rawAclJson = ref('');
const jsonErr = ref('');
const ruleSearch = ref('');

function buildCleanAcl() {
  return {
    ...(Object.keys(working.groups).length ? { groups: JSON.parse(JSON.stringify(working.groups)) } : {}),
    ...(Object.keys(working.hosts).length ? { hosts: { ...working.hosts } } : {}),
    acls: working.acls.map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: [...(r.src || [])],
      dst: [...(r.dst || [])],
    })),
  };
}

function hydrateFromPolicy() {
  const acl = props.policy?.acl || {};
  working.groups = acl.groups ? JSON.parse(JSON.stringify(acl.groups)) : {};
  working.hosts = acl.hosts ? { ...acl.hosts } : {};
  working.acls = (acl.acls || []).map((r) => ({
    action: r.action || 'accept',
    proto: r.proto || '*',
    src: Array.isArray(r.src) ? [...r.src] : [],
    dst: Array.isArray(r.dst) ? [...r.dst] : [],
  }));
  rawAclJson.value = JSON.stringify(buildCleanAcl(), null, 2);
  jsonErr.value = '';
}

watch(() => props.policy, hydrateFromPolicy, { immediate: true, deep: true });

const currentText = computed(() => JSON.stringify(buildCleanAcl(), null, 2));
const members = computed(() => props.policy?.members || []);
const groupEntries = computed(() => Object.entries(working.groups));
const hostEntries = computed(() => Object.entries(working.hosts));

async function commitAcl(action = 'acl.update', msg = '') {
  rawAclJson.value = currentText.value;
  const nextPolicy = {
    ...JSON.parse(JSON.stringify(props.policy)),
    acl: buildCleanAcl(),
  };
  const ok = await props.applyPolicy(nextPolicy, action, { successMsg: msg });
  if (!ok) {
    hydrateFromPolicy();
  }
}

function describeGroupItem(token) {
  return describeAclPrincipal(token, {
    members: members.value,
    groups: working.groups,
    hosts: working.hosts,
    anyLabel: t('All members'),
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
  anyProto: 'ALL',
  anySrc: t('All members'),
  anyDst: t('All targets'),
  allPorts: t('All ports'),
  edit: t('Edit'),
  duplicate: t('Clone'),
  remove: t('Delete'),
  emptyNoMatch: t('No matching rules'),
  emptyDefault: t('An empty ACL denies traffic between members by default. Select Add rule to begin.'),
  allowMeshBtn: t('Allow full mesh now'),
  internetShort: t('Internet'),
}));

function duplicateRule(idx) {
  const existing = working.acls[idx];
  if (existing) ruleDlg.value?.open(-1, existing);
}

async function allowFullMeshNow() {
  if (props.applying) return;
  working.acls.push(buildFullMeshRule());
  await commitAcl('acl.allow_mesh', t('Full mesh access enabled'));
}

async function moveRule(idx, delta) {
  if (props.applying) return;
  const next = idx + delta;
  if (next < 0 || next >= working.acls.length) return;
  const [item] = working.acls.splice(idx, 1);
  working.acls.splice(next, 0, item);
  await commitAcl('acl.reorder', t('ACL rule order updated'));
}

async function removeRule(idx) {
  if (props.applying) return;
  working.acls.splice(idx, 1);
  await commitAcl('acl.delete_rule', t('ACL rule deleted'));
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

async function onSaveRule(entry, idx) {
  if (idx >= 0) working.acls.splice(idx, 1, entry);
  else working.acls.push(entry);
  await commitAcl(idx >= 0 ? 'acl.edit_rule' : 'acl.add_rule', t('ACL rule applied'));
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
  meshDesc: t('Allow all ports between overlay addresses. Subnet and exit routes need separate rules.'),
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
  submit: t('Add & apply'),
}));

function openQuickModal() {
  quickDlg.value?.open();
}

async function applyQuickPlan(plan) {
  if (plan.prepend?.length) working.acls.unshift(...plan.prepend);
  if (plan.append?.length) working.acls.push(...plan.append);
  await commitAcl('acl.quick_rule', t('Quick ACL rules applied'));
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

async function saveGroup(key, values) {
  working.groups[key] = values;
  await commitAcl('acl.save_group', t('Group saved'));
}

async function deleteGroup(name) {
  if (props.applying) return;
  delete working.groups[name];
  await commitAcl('acl.delete_group', t('Group deleted'));
}

function openHostModal(existing = '') {
  aliasDlg.value?.openHost(existing);
}

async function saveHost(name, cidr) {
  working.hosts[name] = cidr;
  await commitAcl('acl.save_host', t('Host alias saved'));
}

async function deleteHost(name) {
  if (props.applying) return;
  delete working.hosts[name];
  await commitAcl('acl.delete_host', t('Host alias deleted'));
}

async function applyRawJson() {
  if (props.applying) return;
  jsonErr.value = '';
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
    await commitAcl('acl.json', t('ACL JSON applied'));
  } catch (err) {
    jsonErr.value = err.message;
  }
}
</script>

<template>
  <div class="acl-section">
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ t('Access rules') }} ({{ working.acls.length }})</h3>
          <p class="sec-desc">{{ t('Rules match from top to bottom. Changes take effect immediately across online nodes.') }}</p>
        </div>
        <div class="acl-head-acts">
          <input
            v-if="working.acls.length"
            v-model="ruleSearch"
            type="search"
            class="field-input head-search"
            :placeholder="ruleTableLabels.searchPlaceholder"
            :aria-label="ruleTableLabels.searchAria"
          />
          <button type="button" class="btn btn-sm" :disabled="applying" @click="openQuickModal">{{ t('Quick rule') }}</button>
          <button type="button" class="btn btn-primary btn-sm" :disabled="applying" @click="openRuleModal(-1)">{{ t('Add rule') }}</button>
        </div>
      </div>

      <AclRuleTable
        v-model:search="ruleSearch"
        :hide-search="true"
        :rules="working.acls"
        :members="members"
        :groups="working.groups"
        :hosts="working.hosts"
        :overlay="policy.overlay"
        :labels="ruleTableLabels"
        @edit="openRuleModal"
        @duplicate="duplicateRule"
        @move="moveRule"
        @remove="removeRule"
        @allow-mesh="allowFullMeshNow"
      />

      <details class="adv-json">
        <summary class="adv-summary">{{ t('Advanced ACL JSON') }}</summary>
        <div class="adv-body">
          <textarea v-model="rawAclJson" rows="10" class="field-textarea mono"></textarea>
          <div v-if="jsonErr" class="callout-banner err" role="alert">{{ jsonErr }}</div>
          <div class="bar-acts">
            <button type="button" class="btn btn-primary btn-sm" :disabled="applying" @click="applyRawJson">
              {{ isManaged ? t('Apply & broadcast JSON') : t('Apply JSON') }}
            </button>
            <button type="button" class="btn-link" @click="rawAclJson = currentText; jsonErr = ''">{{ t('Restore from rule table') }}</button>
          </div>
        </div>
      </details>
    </section>

    <!-- 2-COLUMN GROUPS & HOSTS CARD -->
    <div class="sheet alias-split">
      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Groups') }} ({{ groupEntries.length }})</h3>
          <button type="button" class="btn btn-sm" :disabled="applying" @click="openGroupModal('')">{{ t('Add group') }}</button>
        </div>
        <div v-if="groupEntries.length" class="alias-list">
          <div v-for="[gname, gvals] in groupEntries" :key="gname" class="alias-item">
            <div class="alias-main">
              <div class="alias-title-row">
                <code class="alias-key">{{ gname }}</code>
                <span class="alias-cnt num">{{ (gvals || []).length }}</span>
              </div>
              <div v-if="gvals?.length" class="alias-chips">
                <span v-for="(rawItem, gi) in gvals" :key="gi" class="alias-chip">
                  <span class="alias-chip-lbl">{{ describeGroupItem(rawItem).label }}</span>
                  <span v-if="describeGroupItem(rawItem).meta" class="alias-chip-meta">{{ describeGroupItem(rawItem).meta }}</span>
                </span>
              </div>
              <span v-else class="sec-desc">—</span>
            </div>
            <div class="alias-ops">
              <button type="button" class="btn-link accent" :disabled="applying" @click="openGroupModal(gname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" :disabled="applying" @click="deleteGroup(gname)">{{ t('Delete') }}</button>
            </div>
          </div>
        </div>
        <p v-else class="sec-desc empty-note">{{ t('Group reusable sets of members or tags for cleaner ACL rules.') }}</p>
      </section>

      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Host aliases') }} ({{ hostEntries.length }})</h3>
          <button type="button" class="btn btn-sm" :disabled="applying" @click="openHostModal('')">{{ t('Add host') }}</button>
        </div>
        <div v-if="hostEntries.length" class="alias-list num">
          <div v-for="[hname, hcidr] in hostEntries" :key="hname" class="alias-item is-host">
            <div class="alias-main is-inline">
              <code class="alias-key is-host">{{ hname }}</code>
              <code class="cidr-chip">{{ hcidr }}</code>
            </div>
            <div class="alias-ops">
              <button type="button" class="btn-link accent" :disabled="applying" @click="openHostModal(hname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" :disabled="applying" @click="deleteHost(hname)">{{ t('Delete') }}</button>
            </div>
          </div>
        </div>
        <p v-else class="sec-desc empty-note">{{ t('Name LAN subnets or fixed IPs so rules stay readable.') }}</p>
      </section>
    </div>

    <AclRuleDialog
      ref="ruleDlg"
      :members="members"
      :groups="working.groups"
      :hosts="working.hosts"
      :overlay="policy.overlay"
      :labels="ruleDialogLabels"
      @save="onSaveRule"
    />

    <AclQuickWizardDialog
      ref="quickDlg"
      :members="members"
      :groups="working.groups"
      :labels="quickLabels"
      @apply="applyQuickPlan"
    />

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
.acl-head-acts { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; max-width: 100%; }
.acl-head-acts .btn { flex-shrink: 0; white-space: nowrap; }
.head-search { width: 230px; flex: 0 1 230px; min-width: 130px; height: 32px; font-size: 0.8rem; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.empty-note { margin-top: 10px; }
.adv-json { margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border-hairline); }
.adv-summary { font-size: 0.82rem; font-weight: 600; color: var(--text-muted); user-select: none; }
.adv-summary:hover { color: var(--text-main); }
.adv-body { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
.alias-split { display: grid; grid-template-columns: minmax(0, 1fr); }
.alias-col { border-block-end: 0; }
.alias-col + .alias-col { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 780px) {
  .alias-split { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .alias-col + .alias-col { border-block-start: 0; border-inline-start: 1px solid var(--border-hairline); }
}
.alias-list { display: flex; flex-direction: column; margin-top: 10px; }
.alias-item {
  display: flex; align-items: flex-start; justify-content: space-between; gap: 12px;
  padding: 10px 0; border-bottom: 1px solid var(--border-hairline);
}
.alias-item.is-host { align-items: center; }
.alias-item:last-child { border-bottom: none; padding-bottom: 0; }
.alias-main { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 6px; }
.alias-main.is-inline { flex-direction: row; flex-wrap: wrap; align-items: center; gap: 8px; }
.alias-title-row { display: flex; align-items: center; gap: 6px; }
.alias-key {
  display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.76rem; font-weight: 700;
  background: color-mix(in srgb, var(--accent) 10%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--accent) 26%, var(--border-hairline));
  color: var(--text-main);
}
.alias-key.is-host {
  background: var(--bg-panel-alt);
  border-color: var(--border-hairline);
}
.alias-cnt {
  font-size: 0.68rem; font-weight: 700; color: var(--text-muted);
  padding: 1px 6px; border-radius: 999px; background: color-mix(in srgb, var(--text-main) 6%, transparent);
}
.alias-chips { display: flex; flex-wrap: wrap; gap: 5px; }
.alias-chip, .cidr-chip {
  display: inline-flex; align-items: center; gap: 4px; white-space: nowrap;
  padding: 2px 7px; border-radius: 6px; font-size: 0.74rem;
  background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); color: var(--text-main);
}
.alias-chip-lbl { font-weight: 500; }
.alias-chip-meta { font-size: 0.68rem; color: var(--text-muted); }
.cidr-chip { font-family: var(--font-mono, ui-monospace, monospace); color: var(--text-muted); }
.alias-ops { flex-shrink: 0; display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; padding-top: 2px; }
.alias-item.is-host .alias-ops { padding-top: 0; }
</style>
