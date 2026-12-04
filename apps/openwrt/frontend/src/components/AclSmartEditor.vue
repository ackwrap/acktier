<script setup>
import { computed, ref } from 'vue';
import AclRuleDialog from '../../../../../web/shared/AclRuleDialog.vue';
import {
  computeRuleReach,
  formatAclToken,
  validateAclRule,
} from '../utils/aclPolicy.js';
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
const searchQuery = ref('');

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

function formatToken(token) {
  return formatAclToken(token, {
    members: props.policy.members || [],
    groups: props.policy.acl?.groups || {},
    internetLabel: props.t.aclInternetShort || 'Internet',
  });
}

function ruleWarnings(rule) {
  return validateAclRule(rule, {
    hosts: props.policy.acl?.hosts || {},
    groups: props.policy.acl?.groups || {},
  });
}

function ruleReach(rule) {
  return computeRuleReach(rule, props.policy);
}

const isSearching = computed(() => searchQuery.value.trim().length > 0);

const visibleRules = computed(() => {
  const rules = props.policy.acl?.acls || [];
  const terms = searchQuery.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return rules
    .map((rule, idx) => ({ rule, idx }))
    .filter(({ rule, idx }) => {
      if (!terms.length) return true;
      const hay = [
        `#${idx + 1}`,
        rule.action || 'accept',
        rule.proto || '*',
        ...(rule.src || []),
        ...(rule.src || []).map(formatToken),
        ...(rule.dst || []),
        ...(rule.dst || []).map(formatToken),
      ].join(' ').toLowerCase();
      return terms.every((term) => hay.includes(term));
    });
});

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

    <div v-if="policy.acl.acls.length" class="acl-search-row">
      <input
        v-model="searchQuery"
        type="search"
        class="field-input acl-search-input"
        :placeholder="t.aclSearchPlaceholder"
        :aria-label="t.aclSearchPlaceholder"
      />
      <span v-if="isSearching" class="search-hint">{{ t.aclSearchOrderHint }}</span>
    </div>

    <!-- Clean, strictly-aligned display table (zero inline form clutter) -->
    <div v-if="visibleRules.length" tabindex="0" role="region" :aria-label="t.tnSubAcl" class="table-wrapper" style="margin-top: 10px;">
      <table
        class="mesh-table acl-tbl num"
        :style="{
          '--label-2': JSON.stringify(t.tnColProto),
          '--label-3': JSON.stringify(t.tnColSrc),
          '--label-4': JSON.stringify(t.tnColDst),
          '--label-5': JSON.stringify(t.tnColScope),
          '--label-6': JSON.stringify(t.polColHits),
          '--label-7': JSON.stringify(t.polColState),
          '--label-8': JSON.stringify(t.colActions),
        }"
      >
        <thead>
          <tr>
            <th scope="col">{{ t.tnColAction }}</th>
            <th scope="col">{{ t.tnColProto }}</th>
            <th scope="col">{{ t.tnColSrc }}</th>
            <th scope="col">{{ t.tnColDst }}</th>
            <th scope="col">{{ t.tnColScope }}</th>
            <th scope="col">{{ t.polColHits }}</th>
            <th scope="col">{{ t.polColState }}</th>
            <th scope="col">{{ t.colActions }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="{ rule, idx } in visibleRules" :key="idx">
            <th scope="row">
              <span class="act-cell">
                <span class="rule-idx">#{{ idx + 1 }}</span>
                <span class="dot" :class="rule.action === 'drop' ? 'err' : 'ok'"></span>
                <span :class="rule.action === 'drop' ? 'act-drop' : 'act-ok'">{{ rule.action === 'drop' ? t.tnActDrop : t.tnActAccept }}</span>
              </span>
            </th>
            <td>{{ (rule.proto || '*').toUpperCase() }}</td>
            <td class="wrap-cell">
              {{ (rule.src || []).map(formatToken).join(', ') }}
              <div v-if="ruleWarnings(rule).length" class="row-err">{{ ruleWarnings(rule)[0] }}</div>
            </td>
            <td class="wrap-cell">{{ (rule.dst || []).map(formatToken).join(', ') }}</td>
            <td class="muted-cell">{{ ruleReach(rule) }}</td>
            <td class="hits-cell">{{ (ruleHitsMap[idx] || 0).toLocaleString() }}</td>
            <td><span class="state-pill">{{ t.polStatusEnabled }}</span></td>
            <td>
              <div class="row-ops">
                <button type="button" class="btn-link accent" @click="openEditRule(idx)">{{ t.tnEdit }}</button>
                <button type="button" class="btn-link" :disabled="isSearching || idx === 0" @click="moveRule(idx, -1)">↑</button>
                <button type="button" class="btn-link" :disabled="isSearching || idx === policy.acl.acls.length - 1" @click="moveRule(idx, 1)">↓</button>
                <button type="button" class="btn-link danger" @click="removeRule(idx)">{{ t.tnRevoke }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc" style="margin-top: 12px;">{{ isSearching ? t.aclNoSearchMatch : t.tnAclEmpty }}</p>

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
.acl-search-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-top: 10px;
}
.acl-search-input {
  max-width: 340px;
  height: 32px !important;
  font-size: 0.78rem;
}
.search-hint {
  font-size: 0.72rem;
  color: var(--status-warn);
  font-weight: 500;
}
.sub-heading {
  margin: 0;
  font-size: var(--text-body);
  font-weight: 700;
}
.act-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}
.act-ok { color: var(--status-ok); font-weight: 700; }
.act-drop { color: var(--status-err); font-weight: 700; }
.rule-idx {
  color: var(--text-dim);
  min-width: 20px;
}
.acl-tbl th, .acl-tbl td {
  padding: 9px 10px;
  font-size: 0.78rem;
}
.wrap-cell {
  white-space: normal;
  min-width: 110px;
  word-break: break-word;
}
.hits-cell {
  font-weight: 700;
  color: var(--text-main);
  white-space: nowrap;
}
.state-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.7rem;
  font-weight: 700;
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--status-ok);
  white-space: nowrap;
}
.muted-cell {
  color: var(--text-muted);
  font-size: var(--text-sm);
  white-space: nowrap;
}
.row-ops {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  white-space: nowrap;
}
.row-err {
  color: var(--status-err);
  font-size: var(--text-sm);
  margin-top: 3px;
}
.wide-dlg {
  width: min(680px, calc(100vw - 28px));
}
.dlg-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: baseline;
  gap: 8px;
}
.preset-links {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.dlg-row-two {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 14px;
}
.dlg-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--border-faint);
}
.selected-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  min-height: 28px;
  align-items: center;
}
.sel-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 6px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
  font-size: var(--text-sm);
}
.chip-x {
  border: none;
  background: transparent;
  padding: 0;
  cursor: pointer;
  color: var(--text-muted);
}
.chip-x:hover { color: var(--status-err); }
.add-row {
  display: grid;
  grid-template-columns: 1.4fr 1fr auto;
  gap: 8px;
}
.add-row.dst-row {
  grid-template-columns: 1.3fr 0.7fr 0.9fr auto;
}
.port-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.sim-outcome {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 12px 14px;
  border-radius: 8px;
  background: var(--bg-subtle);
  font-size: var(--text-sm);
}
.sim-outcome.ok strong { color: var(--status-ok); }
.sim-outcome.err strong { color: var(--status-err); }
</style>
