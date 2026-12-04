<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { attachDialogLightDismiss, closeDialogSmooth } from '../utils/dialog';
import { buildPresetRules, evaluateAccessMatrix, formatAclToken, memberSelector, usesBusinessPorts } from '../utils/aclPolicy';

const props = defineProps({
  policy: { type: Object, required: true },
  basePolicy: { type: Object, default: null },
  dirty: { type: Boolean, default: false },
  t: { type: Object, required: true },
});

const emit = defineEmits(['apply-preset']);

const quickDialogRef = ref(null);
const previewDialogRef = ref(null);

// Quick rule wizard state
const quick = reactive({
  kind: 'oneway',
  target: '',
  source: '*',
  allowAccess: true,
  allowInternet: true,
});

// Full-mesh access preview state
const sim = reactive({
  srcNodeId: '',
  dstTarget: '',
  proto: 'tcp',
  port: '443',
});

const allTags = computed(() => {
  const set = new Set();
  for (const m of props.policy.members || []) {
    for (const tag of m.tags || []) {
      if (tag) set.add(tag.startsWith('tag:') ? tag : `tag:${tag}`);
    }
  }
  return [...set].sort();
});

const allGroups = computed(() => Object.keys(props.policy.acl?.groups || {}).sort());
const allHosts = computed(() => Object.entries(props.policy.acl?.hosts || {}));

watch(
  () => props.policy.members,
  (list) => {
    if (!sim.srcNodeId && list?.length) sim.srcNodeId = memberSelector(list[0]);
    if (!quick.target && list?.length) {
      const exitLike = list.find((m) => (m.routes || []).some((r) => r.endsWith('/0')));
      quick.target = memberSelector(exitLike || list[0]);
    }
  },
  { immediate: true, deep: true },
);

function selectorName(sel) {
  return formatAclToken(sel, {
    members: props.policy.members || [],
    groups: props.policy.acl?.groups || {},
    internetLabel: props.t.aclInternetShort || 'Internet',
  });
}

const quickPlan = computed(() =>
  buildPresetRules(quick.kind, {
    target: quick.target,
    source: quick.source,
    allowAccess: quick.allowAccess,
    allowInternet: quick.allowInternet,
  }),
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
  if (!quick.target && props.policy.members?.length) {
    const exitLike = props.policy.members.find((m) => (m.routes || []).some((r) => r.endsWith('/0')));
    quick.target = memberSelector(exitLike || props.policy.members[0]);
  }
  quickDialogRef.value?.showModal();
}

async function closeQuickWizard() {
  await closeDialogSmooth(quickDialogRef.value);
}

async function submitQuickWizard() {
  const plan = quickPlan.value;
  if (!plan.prepend.length && !plan.append.length) return;
  emit('apply-preset', plan);
  await closeQuickWizard();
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

let detachQuick = null;
let detachPreview = null;

onMounted(() => {
  if (quickDialogRef.value) {
    detachQuick = attachDialogLightDismiss(quickDialogRef.value, closeQuickWizard);
    quickDialogRef.value.addEventListener('close', () => { quickDialogRef.value.returnValue = ''; });
  }
  if (previewDialogRef.value) {
    detachPreview = attachDialogLightDismiss(previewDialogRef.value, closeAccessPreview);
    previewDialogRef.value.addEventListener('close', () => { previewDialogRef.value.returnValue = ''; });
  }
});

onBeforeUnmount(() => {
  if (detachQuick) detachQuick();
  if (detachPreview) detachPreview();
});
</script>

<template>
  <!-- MODAL 1: SCENARIO-DRIVEN QUICK ACL RULE WIZARD -->
  <dialog ref="quickDialogRef" class="cockpit-dialog wiz-dlg" closedby="any" aria-labelledby="dlg-quick-acl">
    <form class="dialog-inner" @submit.prevent="submitQuickWizard">
      <h1 id="dlg-quick-acl" class="dialog-title">{{ t.aclQuickTitle }}</h1>

      <div class="field-group" style="margin: 0;">
        <span class="field-label">{{ t.aclQuickScenario }}</span>
        <div class="scenario-list">
          <label
            v-for="sc in [
              { id: 'oneway', title: t.aclPresetOneway, desc: t.aclPresetOnewayDesc },
              { id: 'exit', title: t.aclPresetExit, desc: t.aclPresetExitDesc },
              { id: 'mesh', title: t.aclPresetMesh, desc: t.aclPresetMeshDesc },
            ]"
            :key="sc.id"
            class="scenario-card"
            :class="{ active: quick.kind === sc.id }"
          >
            <input v-model="quick.kind" type="radio" name="acl-preset" :value="sc.id" />
            <span class="scenario-copy">
              <strong>{{ sc.title }}</strong>
              <span>{{ sc.desc }}</span>
            </span>
          </label>
        </div>
      </div>

      <div v-if="quick.kind === 'oneway'" class="field-group" style="margin: 0;">
        <label class="field-label" for="wiz-target">{{ t.aclQuickTarget }}</label>
        <select id="wiz-target" v-model="quick.target" class="field-select" required>
          <optgroup v-if="policy.members.length" :label="t.tnPickNodes">
            <option v-for="m in policy.members" :key="memberSelector(m)" :value="memberSelector(m)">{{ m.name }} ({{ memberSelector(m) }} · {{ m.ipv4 }})</option>
          </optgroup>
          <optgroup v-if="allTags.length" :label="t.tnTags">
            <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
          </optgroup>
          <optgroup v-if="allGroups.length" :label="t.tnGroupsTitle">
            <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
          </optgroup>
        </select>
      </div>

      <div v-if="quick.kind === 'oneway' || quick.kind === 'exit'" class="field-group" style="margin: 0;">
        <label class="field-label" for="wiz-source">{{ t.aclQuickCallers }}</label>
        <select id="wiz-source" v-model="quick.source" class="field-select">
          <option value="*">* ({{ t.filterAll }})</option>
          <optgroup v-if="allGroups.length" :label="t.tnGroupsTitle">
            <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
          </optgroup>
          <optgroup v-if="allTags.length" :label="t.tnTags">
            <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
          </optgroup>
          <optgroup v-if="policy.members.length" :label="t.tnPickNodes">
            <option v-for="m in policy.members" :key="memberSelector(m)" :value="memberSelector(m)">{{ m.name }} ({{ memberSelector(m) }})</option>
          </optgroup>
        </select>
      </div>

      <div v-if="quick.kind === 'oneway'" class="forward-box">
        <span class="field-label">{{ t.aclQuickForward }}</span>
        <label class="check-line">
          <span>{{ t.aclQuickAllowNode }}</span>
          <input v-model="quick.allowAccess" type="checkbox" />
        </label>
        <label class="check-line">
          <span>{{ t.aclQuickAllowExit }}</span>
          <input v-model="quick.allowInternet" type="checkbox" />
        </label>
      </div>

      <div class="preview-box num">
        <span class="field-label">{{ t.aclQuickPreview }}</span>
        <ul class="preview-list">
          <li v-for="(r, i) in quickPlan.prepend" :key="`p-${i}`" class="prev-item">
            <span class="pill err">{{ t.aclQuickTop }}</span>
            <span class="pill err">{{ t.tnActDrop }}</span>
            <span>{{ selectorName(r.src[0]) }} → *:*</span>
          </li>
          <li v-for="(r, i) in quickPlan.append" :key="`a-${i}`" class="prev-item">
            <span class="pill ok">{{ t.tnActAccept }}</span>
            <span>{{ selectorName(r.src[0]) }} → {{ r.dst.map((d) => selectorName(d.replace(/:\*$/, ''))).join(', ') }} (*)</span>
          </li>
        </ul>
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeQuickWizard">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="!quickPlan.prepend.length && !quickPlan.append.length">
          {{ t.aclQuickAddTable }}
        </button>
      </div>
    </form>
  </dialog>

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
                  <div class="m-sub">{{ row.published.ruleIndex ? `#${row.published.ruleIndex}` : t.tnSimDefaultDeny }}</div>
                </template>
                <span v-else class="m-sub">—</span>
              </td>
              <td>
                <template v-if="row.draft">
                  <span class="pill" :class="row.draft.allowed ? 'ok' : 'err'">
                    {{ row.draft.allowed ? t.tnSimAllow : t.tnSimDeny }}
                  </span>
                  <div class="m-sub">{{ row.draft.ruleIndex ? `${t.tnSimMatched} #${row.draft.ruleIndex}` : t.tnSimDefaultDeny }}</div>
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
.wiz-dlg { width: min(620px, calc(100vw - 28px)); }
.matrix-dlg { width: min(740px, calc(100vw - 28px)); }
.scenario-list { display: flex; flex-direction: column; gap: 7px; }
.scenario-card {
  display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px;
  border-radius: 10px; border: 1px solid var(--border-hairline); background: var(--bg-panel-alt);
  cursor: pointer; transition: border-color 0.14s, background 0.14s;
}
.scenario-card.active {
  border-color: var(--status-ok);
  background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-surface));
}
.scenario-card input { margin-top: 3px; accent-color: var(--status-ok); }
.scenario-copy { display: flex; flex-direction: column; gap: 2px; font-size: 0.8rem; }
.scenario-copy span { font-size: 0.74rem; color: var(--text-muted); }

.forward-box {
  padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt); display: flex; flex-direction: column; gap: 4px;
}
.preview-box {
  padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border-hairline);
  background: var(--bg-subtle); display: flex; flex-direction: column; gap: 6px;
}
.preview-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; font-size: 0.78rem; }
.prev-item { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }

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
