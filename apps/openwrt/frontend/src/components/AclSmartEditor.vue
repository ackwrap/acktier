<script setup>
import { computed, ref } from 'vue';
import AclRuleDialog from '../../../../../web/shared/AclRuleDialog.vue';
import AclRuleTable from '../../../../../web/shared/AclRuleTable.vue';
import { buildFullMeshRule } from '../../../../../web/shared/acl_policy.js';
import AclWizardModals from './AclWizardModals.vue';

const props = defineProps({
  policy: { type: Object, required: true },
  basePolicy: { type: Object, default: null },
  dirty: { type: Boolean, default: false },
  disabled: Boolean,
  simulateHits: Boolean,
  t: { type: Object, required: true },
  totalHits: { type: Number, default: 0 },
  dropHits: { type: Number, default: 0 },
});

const emit = defineEmits(['dirty', 'notify']);

const ruleDlgRef = ref(null);
const wizardRef = ref(null);
const ruleSearch = ref('');

const ruleTableLabels = computed(() => ({
  searchPlaceholder: props.t.aclSearchPlaceholder,
  searchAria: props.t.aclSearchPlaceholder,
  orderHint: props.t.aclSearchOrderHint,
  tableAria: props.t.tnSubAcl,
  colRule: props.t.tnColAction,
  colProto: props.t.tnColProto,
  colSrc: props.t.tnColSrc,
  colDst: props.t.tnColDst,
  colScope: props.t.tnColScope,
  colHits: props.t.polColHits,
  colState: props.t.polColState,
  colActions: props.t.colActions,
  allow: props.t.tnActAccept,
  deny: props.t.tnActDrop,
  anyProto: 'ALL',
  anySrc: props.t.aclAnySrc || props.t.filterAll,
  anyDst: props.t.aclAnyDst || props.t.filterAll,
  allPorts: props.t.aclAllPorts || '*',
  statusEnabled: props.t.polStatusEnabled,
  edit: props.t.tnEdit,
  duplicate: props.t.aclCloneBtn || 'Copy',
  remove: props.t.tnRevoke,
  emptyNoMatch: props.t.aclNoSearchMatch,
  emptyDefault: props.t.tnAclEmpty,
  allowMeshBtn: props.t.aclAllowMeshNow || props.t.aclPresetMesh,
  internetShort: props.t.aclInternetShort || 'Internet',
}));

const ruleDialogLabels = computed(() => ({
  addRule: props.t.tnAclNew,
  editRule: props.t.tnEditRule,
  presetExit: props.t.tnPresetExit,
  presetOps: props.t.tnPresetOps,
  presetBlock: props.t.tnPresetBlock,
  presetMesh: props.t.aclPresetMesh,
  action: props.t.tnColAction,
  allow: props.t.tnActAccept,
  deny: props.t.tnActDrop,
  protocol: props.t.tnColProto,
  source: props.t.tnColSrc,
  destination: props.t.tnColDst,
  ports: props.t.tnPickDstPort,
  portDisabledHint: props.t.aclPortDisabledHint,
  scope: props.t.tnColScope,
  noneSelected: props.t.tnNoneSelected,
  quickPick: props.t.tnPickQuick,
  any: props.t.filterAll,
  internetShort: props.t.aclInternetShort,
  internetExit: props.t.tnInternetExit,
  members: props.t.aclMembersLabel,
  groups: props.t.tnGroupsTitle,
  tags: props.t.tnTags,
  hosts: props.t.tnHostsTitle,
  filterPlaceholder: props.t.aclFilterPlaceholder,
  customCidr: 'IP / CIDR',
  customSrcHint: props.t.aclCustomSrcHint,
  customDstHint: props.t.aclCustomDstHint,
  clickToEditPort: props.t.aclClickToEditPort,
  editingPortFor: props.t.aclEditingPortFor,
  done: props.t.aclDone,
  add: props.t.tnAddItem,
  remove: props.t.tnRevoke,
  cancel: props.t.dlgCancel,
  save: props.t.tnSaveRule,
}));

const ruleHitsMap = computed(() => {
  if (!props.simulateHits) return [];
  const rules = props.policy.acl?.acls || [];
  const allowIdx = [];
  const dropIdx = [];
  rules.forEach((r, idx) => {
    if (r.action === 'drop') dropIdx.push(idx);
    else allowIdx.push(idx);
  });
  const out = new Array(rules.length).fill(0);
  const distribute = (indices, total) => {
    if (!indices.length || total <= 0) return;
    const weights = indices.map((_, rank) => 1 / (rank + 1.15));
    const wSum = weights.reduce((a, b) => a + b, 0);
    let assigned = 0;
    indices.forEach((ruleIdx, pos) => {
      if (pos === indices.length - 1) {
        out[ruleIdx] = Math.max(0, total - assigned);
      } else {
        const val = Math.round((total * weights[pos]) / wSum);
        out[ruleIdx] = val;
        assigned += val;
      }
    });
  };
  const allowTotal = Math.max(0, props.totalHits - props.dropHits);
  distribute(allowIdx, allowTotal);
  distribute(dropIdx, Math.max(0, props.dropHits));
  return out;
});

// Modal controls
function openCreateRule() {
  if (props.disabled) return;
  ruleDlgRef.value?.open(-1, null);
}

function openEditRule(idx) {
  if (props.disabled) return;
  ruleDlgRef.value?.open(idx, props.policy.acl.acls[idx]);
}

function duplicateRule(idx) {
  if (props.disabled) return;
  const existing = props.policy.acl.acls[idx];
  if (existing) ruleDlgRef.value?.open(-1, existing);
}

function allowFullMeshNow() {
  if (props.disabled) return;
  props.policy.acl.acls.push(buildFullMeshRule());
  emit('dirty');
}

function onSaveRule(entry, idx) {
  if (props.disabled) return;
  if (idx >= 0) {
    props.policy.acl.acls.splice(idx, 1, entry);
  } else {
    props.policy.acl.acls.push(entry);
  }
  emit('dirty');
}

function applyPresetPlan(plan) {
  if (props.disabled) return;
  if (plan.prepend?.length) props.policy.acl.acls.unshift(...plan.prepend);
  if (plan.append?.length) props.policy.acl.acls.push(...plan.append);
  emit('dirty');
  emit('notify', { text: props.t.aclQuickAdded });
}

function openQuickWizard() {
  if (props.disabled) return;
  wizardRef.value?.openQuickWizard();
}

function openSimDialog() {
  wizardRef.value?.openAccessPreview();
}

function removeRule(idx) {
  if (props.disabled) return;
  props.policy.acl.acls.splice(idx, 1);
  emit('dirty');
}

function moveRule(idx, delta) {
  if (props.disabled) return;
  const next = idx + delta;
  if (next < 0 || next >= props.policy.acl.acls.length) return;
  const [item] = props.policy.acl.acls.splice(idx, 1);
  props.policy.acl.acls.splice(next, 0, item);
  emit('dirty');
}

defineExpose({ openCreateRule, openQuickWizard, openSimDialog });
</script>

<template>
  <section class="pane-block">
    <div class="bar-head">
      <div>
        <h3 class="sub-heading">{{ t.tnSubAcl }} ({{ policy.acl.acls.length }})</h3>
        <p class="sec-desc">{{ t.tnAclCleanHint }}</p>
      </div>
      <div class="bar-actions">
        <input
          v-if="policy.acl?.acls?.length"
          v-model="ruleSearch"
          type="search"
          class="field-input"
          style="width: 210px; max-width: 100%; height: 32px; font-size: 0.8rem;"
          :placeholder="ruleTableLabels.searchPlaceholder"
          :aria-label="ruleTableLabels.searchAria"
        />
        <button type="button" class="btn-link" @click="openSimDialog">{{ t.tnSimBtn }}</button>
        <button type="button" class="btn btn-sm" @click="openQuickWizard">{{ t.aclQuickRuleBtn }}</button>
        <button type="button" class="btn btn-primary btn-sm" @click="openCreateRule">{{ t.tnAclNew }}</button>
      </div>
    </div>

    <!-- Shared ACL rule table -->
    <AclRuleTable
      v-model:search="ruleSearch"
      :hide-search="true"
      :rules="policy.acl?.acls || []"
      :members="policy.members || []"
      :groups="policy.acl?.groups || {}"
      :hosts="policy.acl?.hosts || {}"
      :overlay="policy.overlay"
      :labels="ruleTableLabels"
      :show-hits="true"
      :rule-hits="ruleHitsMap"
      @edit="openEditRule"
      @duplicate="duplicateRule"
      @move="moveRule"
      @remove="removeRule"
      @allow-mesh="allowFullMeshNow"
    />

    <!-- MODAL 1: SHARED SMART ACL RULE BUILDER -->
    <AclRuleDialog
      ref="ruleDlgRef"
      :members="policy.members || []"
      :groups="policy.acl?.groups || {}"
      :hosts="policy.acl?.hosts || {}"
      :overlay="policy.overlay"
      :labels="ruleDialogLabels"
      @save="onSaveRule"
    />

    <!-- MODALS 2 & 3: SCENARIO QUICK RULE WIZARD + FULL-MESH ACCESS MATRIX -->
    <AclWizardModals
      ref="wizardRef"
      :policy="policy"
      :base-policy="basePolicy"
      :dirty="dirty"
      :t="t"
      @apply-preset="applyPresetPlan"
    />
  </section>
</template>

<style scoped>
.bar-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
.bar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.btn-sm { padding: 5px 11px; font-size: 0.76rem; }
.sub-heading {
  margin: 0;
  font-size: var(--text-body);
  font-weight: 700;
}
</style>
