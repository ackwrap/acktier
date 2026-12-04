<script setup>
import { computed, ref } from 'vue';
import AclRuleDialog from '../../../../../web/shared/AclRuleDialog.vue';
import AclRuleTable from '../../../../../web/shared/AclRuleTable.vue';
import AclWizardModals from './AclWizardModals.vue';

const props = defineProps({
  policy: { type: Object, required: true },
  basePolicy: { type: Object, default: null },
  dirty: { type: Boolean, default: false },
  t: { type: Object, required: true },
  totalHits: { type: Number, default: 0 },
  dropHits: { type: Number, default: 0 },
});

const emit = defineEmits(['dirty', 'notify']);

const ruleDlgRef = ref(null);
const wizardRef = ref(null);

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
  statusEnabled: props.t.polStatusEnabled,
  edit: props.t.tnEdit,
  remove: props.t.tnRevoke,
  emptyNoMatch: props.t.aclNoSearchMatch,
  emptyDefault: props.t.tnAclEmpty,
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
  ruleDlgRef.value?.open(-1, null);
}

function openEditRule(idx) {
  ruleDlgRef.value?.open(idx, props.policy.acl.acls[idx]);
}

function onSaveRule(entry, idx) {
  if (idx >= 0) {
    props.policy.acl.acls.splice(idx, 1, entry);
  } else {
    props.policy.acl.acls.push(entry);
  }
  emit('dirty');
}

function applyPresetPlan(plan) {
  if (plan.prepend?.length) props.policy.acl.acls.unshift(...plan.prepend);
  if (plan.append?.length) props.policy.acl.acls.push(...plan.append);
  emit('dirty');
  emit('notify', { text: props.t.aclQuickAdded });
}

function openQuickWizard() {
  wizardRef.value?.openQuickWizard();
}

function openSimDialog() {
  wizardRef.value?.openAccessPreview();
}

function removeRule(idx) {
  props.policy.acl.acls.splice(idx, 1);
  emit('dirty');
}

function moveRule(idx, delta) {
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
        <button type="button" class="btn-link" @click="openSimDialog">{{ t.tnSimBtn }}</button>
        <button type="button" class="btn btn-sm" @click="openQuickWizard">{{ t.aclQuickRuleBtn }}</button>
        <button type="button" class="btn btn-primary btn-sm" @click="openCreateRule">{{ t.tnAclNew }}</button>
      </div>
    </div>

    <!-- Shared ACL rule table -->
    <AclRuleTable
      :rules="policy.acl?.acls || []"
      :members="policy.members || []"
      :groups="policy.acl?.groups || {}"
      :hosts="policy.acl?.hosts || {}"
      :labels="ruleTableLabels"
      :show-hits="true"
      :rule-hits="ruleHitsMap"
      @edit="openEditRule"
      @move="moveRule"
      @remove="removeRule"
    />

    <!-- MODAL 1: SHARED SMART ACL RULE BUILDER -->
    <AclRuleDialog
      ref="ruleDlgRef"
      :members="policy.members || []"
      :groups="policy.acl?.groups || {}"
      :hosts="policy.acl?.hosts || {}"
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
