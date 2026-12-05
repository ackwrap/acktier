<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import AclQuickWizardDialog from '../../../../../web/shared/AclQuickWizardDialog.vue';
import { attachDialogLightDismiss, closeDialogSmooth } from '../utils/dialog';
import { evaluateAccessMatrix, memberSelector, usesBusinessPorts } from '../utils/aclPolicy';

const props = defineProps({
  policy: { type: Object, required: true },
  basePolicy: { type: Object, default: null },
  dirty: { type: Boolean, default: false },
  t: { type: Object, required: true },
});

const emit = defineEmits(['apply-preset']);

const quickDlgRef = ref(null);
const previewDialogRef = ref(null);

const quickLabels = computed(() => ({
  title: props.t.aclQuickTitle,
  scenario: props.t.aclQuickScenario,
  onewayTitle: props.t.aclPresetOneway,
  onewayDesc: props.t.aclPresetOnewayDesc,
  exitTitle: props.t.aclPresetExit,
  exitDesc: props.t.aclPresetExitDesc,
  meshTitle: props.t.aclPresetMesh,
  meshDesc: props.t.aclPresetMeshDesc,
  target: props.t.aclQuickTarget,
  nodes: props.t.tnPickNodes,
  tags: props.t.tnTags,
  groups: props.t.tnGroupsTitle,
  callers: props.t.aclQuickCallers,
  any: props.t.filterAll,
  forward: props.t.aclQuickForward,
  allowNode: props.t.aclQuickAllowNode,
  allowExit: props.t.aclQuickAllowExit,
  preview: props.t.aclQuickPreview,
  top: props.t.aclQuickTop,
  deny: props.t.tnActDrop,
  allow: props.t.tnActAccept,
  internetShort: props.t.aclInternetShort || 'Internet',
  cancel: props.t.dlgCancel,
  submit: props.t.aclQuickAddTable,
}));

// Full-mesh access preview state
const sim = reactive({
  srcNodeId: '',
  dstTarget: '',
  proto: 'tcp',
  port: '443',
});

const allHosts = computed(() => Object.entries(props.policy.acl?.hosts || {}));

watch(
  () => props.policy.members,
  (list) => {
    if (!sim.srcNodeId && list?.length) sim.srcNodeId = memberSelector(list[0]);
  },
  { immediate: true, deep: true },
);

const simPortDisabled = computed(() => !usesBusinessPorts(sim.proto));
const comparePublished = computed(() => Boolean(props.basePolicy && props.dirty));

const previewRows = computed(() =>
  evaluateAccessMatrix(props.policy, comparePublished.value ? props.basePolicy : null, {
    srcNodeId: sim.srcNodeId || props.policy.members?.[0]?.id || 0,
    dstTarget: sim.dstTarget,
    proto: sim.proto,
    port: simPortDisabled.value ? 0 : sim.port,
  }),
);

const quickPorts = [
  { label: 'SSH · 22', proto: 'tcp', port: '22' },
  { label: 'HTTP · 80', proto: 'tcp', port: '80' },
  { label: 'HTTPS · 443', proto: 'tcp', port: '443' },
  { label: '8443', proto: 'tcp', port: '8443' },
  { label: 'ICMP', proto: 'icmp', port: '' },
];

function applyQuickPort(p) {
  sim.proto = p.proto;
  if (p.port) sim.port = p.port;
}

function openQuickWizard() {
  quickDlgRef.value?.open();
}

function openAccessPreview() {
  if (!sim.srcNodeId && props.policy.members?.length) {
    sim.srcNodeId = memberSelector(props.policy.members[0]);
  }
  previewDialogRef.value?.showModal();
}

async function closeAccessPreview() {
  await closeDialogSmooth(previewDialogRef.value);
}

defineExpose({ openQuickWizard, openAccessPreview });

let detachPreview = null;

onMounted(() => {
  if (previewDialogRef.value) {
    detachPreview = attachDialogLightDismiss(previewDialogRef.value);
    previewDialogRef.value.addEventListener('close', (event) => { event.currentTarget.returnValue = ''; });
  }
});

onBeforeUnmount(() => {
  if (detachPreview) detachPreview();
});
</script>

<template>
  <AclQuickWizardDialog
    ref="quickDlgRef"
    :members="policy.members || []"
    :groups="policy.acl?.groups || {}"
    :labels="quickLabels"
    @apply="(plan) => emit('apply-preset', plan)"
  />

  <!-- MODAL 2: FULL-MESH ACCESS PREVIEW (PUBLISHED vs DRAFT MATRIX) -->
  <dialog ref="previewDialogRef" class="cockpit-dialog matrix-dlg" closedby="any" aria-labelledby="dlg-sim-title">
    <div class="dialog-inner num">
      <h1 id="dlg-sim-title" class="dialog-title">{{ t.tnSimTitle }}</h1>

      <div class="sim-grid">
        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnColSrc }}</label>
          <select v-model="sim.srcNodeId" class="field-select">
            <option v-for="m in policy.members" :key="memberSelector(m)" :value="memberSelector(m)">
              {{ m.name }} ({{ memberSelector(m) }} · {{ m.ipv4 }})
            </option>
          </select>
        </div>

        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnPickDstTarget }}</label>
          <select v-model="sim.dstTarget" class="field-select">
            <option value="">{{ t.simAllTargets }}</option>
            <option value="autogroup:internet">autogroup:internet ({{ t.tnInternetExit }})</option>
            <option v-for="m in policy.members" :key="'d-' + memberSelector(m)" :value="memberSelector(m)">
              {{ m.name }} ({{ memberSelector(m) }} · {{ m.ipv4 }})
            </option>
            <option v-for="[hn, hc] in allHosts" :key="'h-' + hn" :value="`host:${hn}`">
              {{ hn }} ({{ hc }})
            </option>
          </select>
        </div>

        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnColProto }}</label>
          <select v-model="sim.proto" class="field-select">
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
          </select>
        </div>

        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnPickDstPort }}</label>
          <input v-model="sim.port" type="text" class="field-input" :disabled="simPortDisabled" :placeholder="simPortDisabled ? '*' : '443'" />
        </div>
      </div>

      <div class="qport-row">
        <span class="qport-lbl">{{ t.simQuickPorts }}:</span>
        <button v-for="qp in quickPorts" :key="qp.label" type="button" class="qport-btn" @click="applyQuickPort(qp)">
          {{ qp.label }}
        </button>
      </div>

      <div class="matrix-wrap">
        <table class="mesh-table matrix-tbl">
          <thead>
            <tr>
              <th scope="col">{{ t.simColTarget }}</th>
              <th v-if="comparePublished" scope="col">{{ t.simColPublished }}</th>
              <th scope="col">{{ comparePublished ? t.simColDraft : t.tnColAction }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in previewRows" :key="row.key" :class="{ 'row-changed': row.changed }">
              <th scope="row">
                <div class="m-name">{{ row.name }} <span v-if="row.changed" class="pill warn">{{ t.simChangedBadge }}</span></div>
                <div class="m-sub">{{ row.ip }}</div>
              </th>
              <td v-if="comparePublished">
                <template v-if="row.published">
                  <span class="pill" :class="row.published.allowed ? 'ok' : 'err'">
                    {{ row.published.allowed ? t.tnSimAllow : t.tnSimDeny }}
                  </span>
                   <div class="m-sub">{{ row.published.ruleIndex ? `#${row.published.ruleIndex}` : (row.published.allowed ? t.tnSimDefaultICMP : t.tnSimDefaultDeny) }}</div>
                </template>
                <span v-else class="m-sub">—</span>
              </td>
              <td>
                <template v-if="row.draft">
                  <span class="pill" :class="row.draft.allowed ? 'ok' : 'err'">
                    {{ row.draft.allowed ? t.tnSimAllow : t.tnSimDeny }}
                  </span>
                   <div class="m-sub">{{ row.draft.ruleIndex ? `${t.tnSimMatched} #${row.draft.ruleIndex}` : (row.draft.allowed ? t.tnSimDefaultICMP : t.tnSimDefaultDeny) }}</div>
                </template>
                <span v-else class="m-sub">—</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn btn-primary" @click="closeAccessPreview">{{ t.dlgCancel }}</button>
      </div>
    </div>
  </dialog>
</template>

<style scoped>
.matrix-dlg { width: min(740px, calc(100vw - 28px)); }

.sim-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
.qport-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.qport-lbl { font-size: 0.74rem; color: var(--text-muted); }
.qport-btn {
  border: 1px solid var(--border-hairline); background: var(--bg-panel-alt); color: var(--text-main);
  font-size: 0.72rem; font-weight: 600; padding: 3px 9px; border-radius: 999px; cursor: pointer;
}
.qport-btn:hover { border-color: var(--accent); color: var(--accent); }

.matrix-wrap { max-height: 310px; overflow: auto; border: 1px solid var(--border-hairline); border-radius: 10px; }
.matrix-tbl th, .matrix-tbl td { padding: 8px 12px; font-size: 0.78rem; }
.row-changed { background: color-mix(in srgb, var(--status-warn) 10%, transparent); }
.m-name { font-weight: 700; display: flex; align-items: center; gap: 6px; }
.m-sub { font-size: 0.7rem; color: var(--text-muted); margin-top: 2px; }

.pill {
  display: inline-flex; align-items: center; padding: 1px 7px; border-radius: 6px;
  font-size: 0.69rem; font-weight: 700; white-space: nowrap;
}
.pill.ok { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.pill.err { background: color-mix(in srgb, var(--status-err) 15%, transparent); color: var(--status-err); }
.pill.warn { background: color-mix(in srgb, var(--status-warn) 18%, transparent); color: var(--status-warn); }
</style>
