<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { attachDialogLightDismiss, closeDialogSmooth } from '../utils/dialog';

const props = defineProps({
  policy: { type: Object, required: true },
  t: { type: Object, required: true },
  totalHits: { type: Number, default: 0 },
  dropHits: { type: Number, default: 0 },
});

const emit = defineEmits(['dirty']);

const ruleDialogRef = ref(null);
const simDialogRef = ref(null);
const editIdx = ref(-1); // -1 = create new, >=0 = edit existing

const draft = reactive({
  action: 'accept',
  proto: 'tcp',
  src: [],
  dst: [],
});

const srcSelect = ref('*');
const customSrc = ref('');
const dstSelect = ref('*');
const dstPorts = ref('*');
const customDst = ref('');

// Connectivity simulator state (inside its own modal)
const sim = reactive({
  srcNodeId: '',
  dstTarget: 'autogroup:internet',
  proto: 'tcp',
  port: '443',
});

const portPresets = [
  { label: '* (All)', val: '*' },
  { label: 'HTTPS 443', val: '443' },
  { label: 'HTTP/S 80,443', val: '80,443' },
  { label: 'SSH 22', val: '22' },
  { label: 'SSH+HTTPS 22,443', val: '22,443' },
  { label: 'DNS 53', val: '53' },
  { label: 'SMB/RDP 445,3389', val: '445,3389' },
];

watch(
  () => props.policy.members,
  (list) => {
    if (!sim.srcNodeId && list?.length) sim.srcNodeId = String(list[0].id);
  },
  { immediate: true, deep: true },
);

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

const memberById = computed(() => {
  const map = new Map();
  for (const m of props.policy.members || []) map.set(Number(m.id), m);
  return map;
});

function formatToken(token) {
  const clean = String(token || '').trim();
  if (clean === '*') return '*';
  if (clean === '*:*') return '*:*';
  if (clean.startsWith('autogroup:internet')) {
    const port = clean.split(':')[2] || '*';
    return `Internet:${port}`;
  }
  const mNode = clean.match(/^node:(\d+)(?::(.+))?$/i);
  if (mNode) {
    const mem = memberById.value.get(Number(mNode[1]));
    const name = mem ? `${mem.name} (node:${mNode[1]})` : `node:${mNode[1]}`;
    return mNode[2] ? `${name}:${mNode[2]}` : name;
  }
  if (clean.startsWith('group:')) {
    const cnt = (props.policy.acl?.groups?.[clean] || []).length;
    return `${clean} (${cnt})`;
  }
  return clean;
}

function isIpOrCidr(str) {
  const s = String(str || '').trim();
  return /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(s) || (/^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(s) && s.includes(':'));
}

function validatePrincipal(sel, isSrc) {
  const s = String(sel || '').trim();
  if (!s) return 'Empty selector';
  if (s === '*') return '';
  if (s.toLowerCase() === 'autogroup:internet') return isSrc ? 'autogroup:internet cannot be used as Src' : '';
  if (props.policy.acl?.hosts && Object.prototype.hasOwnProperty.call(props.policy.acl.hosts, s)) return '';
  if (s.startsWith('group:')) {
    return props.policy.acl?.groups && Object.prototype.hasOwnProperty.call(props.policy.acl.groups, s)
      ? ''
      : `Undefined group "${s}"`;
  }
  if (s.startsWith('tag:')) return s.length > 4 ? '' : 'Empty tag';
  if (/^(node|id):[1-9]\d*$/i.test(s)) return '';
  if (s.startsWith('nodekey:') && s.length > 16) return '';
  if (isIpOrCidr(s)) return '';
  return `Invalid selector "${s}" (use node:<id>, tag:, group:, host, or CIDR)`;
}

function splitDst(token) {
  const s = String(token || '').trim();
  const idx = s.lastIndexOf(':');
  if (idx <= 0) return { target: s, port: '', err: `Missing :port in "${s}"` };
  const target = s.slice(0, idx);
  const port = s.slice(idx + 1);
  if (port !== '*' && !/^\d+(-\d+)?(,\d+(-\d+)?)*$/.test(port)) {
    return { target, port, err: `Invalid port "${port}"` };
  }
  return { target, port, err: '' };
}

function ruleWarnings(rule) {
  const errs = [];
  if (!rule.src?.length) errs.push('Src required');
  if (!rule.dst?.length) errs.push('Dst required');
  for (const s of rule.src || []) {
    const e = validatePrincipal(s, true);
    if (e) errs.push(e);
  }
  for (const d of rule.dst || []) {
    const { target, err } = splitDst(d);
    if (err) errs.push(err);
    else {
      const e = validatePrincipal(target, false);
      if (e) errs.push(e);
    }
  }
  return errs;
}

const draftWarnings = computed(() => ruleWarnings(draft));

function resolveSelectorMembers(sel) {
  const s = String(sel || '').trim();
  const members = props.policy.members || [];
  if (s === '*') return members;
  if (s.startsWith('group:')) {
    const seen = new Map();
    for (const item of props.policy.acl?.groups?.[s] || []) {
      for (const m of resolveSelectorMembers(item)) seen.set(m.id, m);
    }
    return [...seen.values()];
  }
  if (s.startsWith('tag:')) return members.filter((m) => (m.tags || []).includes(s));
  const nm = s.match(/^(?:node|id):(\d+)$/i);
  if (nm) {
    const found = memberById.value.get(Number(nm[1]));
    return found ? [found] : [];
  }
  return [];
}

function ruleReach(rule) {
  const srcSet = new Set();
  for (const s of rule.src || []) {
    for (const m of resolveSelectorMembers(s)) srcSet.add(m.id);
  }
  let hasInternet = false;
  let hasHost = false;
  const dstSet = new Set();
  for (const d of rule.dst || []) {
    const { target } = splitDst(d);
    if (target.toLowerCase() === 'autogroup:internet') hasInternet = true;
    else if (props.policy.acl?.hosts?.[target]) hasHost = true;
    else {
      for (const m of resolveSelectorMembers(target)) dstSet.add(m.id);
    }
  }
  const parts = [];
  if (dstSet.size) parts.push(`${dstSet.size}`);
  if (hasHost) parts.push('LAN');
  if (hasInternet) parts.push('Internet');
  return `${srcSet.size} → ${parts.join(' + ') || '0'}`;
}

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

defineExpose({ openCreateRule });

// Modal controls
function openCreateRule() {
  editIdx.value = -1;
  draft.action = 'accept';
  draft.proto = 'tcp';
  draft.src = [];
  draft.dst = [];
  srcSelect.value = '*';
  customSrc.value = '';
  dstSelect.value = '*';
  dstPorts.value = '*';
  customDst.value = '';
  ruleDialogRef.value?.showModal();
}

function openEditRule(idx) {
  const r = props.policy.acl.acls[idx];
  editIdx.value = idx;
  draft.action = r.action || 'accept';
  draft.proto = r.proto || '*';
  draft.src = [...(r.src || [])];
  draft.dst = [...(r.dst || [])];
  srcSelect.value = '*';
  customSrc.value = '';
  dstSelect.value = '*';
  dstPorts.value = '*';
  customDst.value = '';
  ruleDialogRef.value?.showModal();
}

async function closeRuleDialog() {
  await closeDialogSmooth(ruleDialogRef.value);
}

function fillPreset(kind) {
  if (kind === 'exit-internet') {
    draft.action = 'accept';
    draft.proto = '*';
    draft.src = ['*'];
    draft.dst = ['autogroup:internet:*'];
  } else if (kind === 'ops-ssh') {
    draft.action = 'accept';
    draft.proto = 'tcp';
    draft.src = [allGroups.value[0] || allTags.value[0] || '*'];
    draft.dst = [`${allTags.value.includes('tag:gateway') ? 'tag:gateway' : '*'}:22,443`];
  } else if (kind === 'block-risky') {
    draft.action = 'drop';
    draft.proto = 'tcp';
    draft.src = ['*'];
    draft.dst = ['*:445,3389'];
  } else if (kind === 'mesh-all') {
    draft.action = 'accept';
    draft.proto = '*';
    draft.src = ['*'];
    draft.dst = ['*:*'];
  }
}

function addDraftSrc() {
  const val = (customSrc.value.trim() || srcSelect.value || '').trim();
  if (!val) return;
  if (!draft.src.includes(val)) draft.src.push(val);
  customSrc.value = '';
}

function addDraftDst() {
  const target = (customDst.value.trim() || dstSelect.value || '*').trim();
  const port = (dstPorts.value || '*').trim();
  const val = `${target}:${port}`;
  if (!draft.dst.includes(val)) draft.dst.push(val);
  customDst.value = '';
}

async function saveRuleDialog() {
  if (draftWarnings.value.length > 0) return;
  const entry = {
    action: draft.action,
    proto: draft.proto,
    src: [...draft.src],
    dst: [...draft.dst],
  };
  if (editIdx.value >= 0) {
    props.policy.acl.acls.splice(editIdx.value, 1, entry);
  } else {
    props.policy.acl.acls.push(entry);
  }
  emit('dirty');
  await closeRuleDialog();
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

function openSimDialog() {
  simDialogRef.value?.showModal();
}

async function closeSimDialog() {
  await closeDialogSmooth(simDialogRef.value);
}

function portMatches(spec, portNum) {
  if (spec === '*') return true;
  const p = Number(portNum);
  if (!p) return false;
  for (const part of String(spec).split(',')) {
    const trimmed = part.trim();
    if (trimmed.includes('-')) {
      const [lo, hi] = trimmed.split('-').map(Number);
      if (p >= lo && p <= hi) return true;
    } else if (Number(trimmed) === p) {
      return true;
    }
  }
  return false;
}

const simResult = computed(() => {
  const srcId = Number(sim.srcNodeId || props.policy.members?.[0]?.id || 0);
  if (!memberById.value.get(srcId)) return null;
  const rules = props.policy.acl?.acls || [];
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    const protoOk = !r.proto || r.proto === '*' || r.proto.toLowerCase() === sim.proto.toLowerCase();
    if (!protoOk) continue;
    const srcMatch = (r.src || []).some((s) => resolveSelectorMembers(s).some((m) => Number(m.id) === srcId));
    if (!srcMatch) continue;
    const dstMatch = (r.dst || []).some((d) => {
      const { target, port } = splitDst(d);
      if (!portMatches(port, sim.port)) return false;
      if (sim.dstTarget === 'autogroup:internet') return target.toLowerCase() === 'autogroup:internet' || target === '*';
      if (sim.dstTarget.startsWith('host:')) return target === sim.dstTarget.slice(5) || target === '*';
      const targetId = Number(sim.dstTarget.replace(/^node:/, ''));
      return resolveSelectorMembers(target).some((m) => Number(m.id) === targetId);
    });
    if (!dstMatch) continue;
    return { allowed: (r.action || 'accept') === 'accept', ruleIndex: i + 1 };
  }
  return { allowed: false, ruleIndex: 0 };
});

let detachRule = null;
let detachSim = null;

onMounted(() => {
  if (ruleDialogRef.value) {
    detachRule = attachDialogLightDismiss(ruleDialogRef.value, closeRuleDialog);
    ruleDialogRef.value.addEventListener('close', () => { ruleDialogRef.value.returnValue = ''; });
  }
  if (simDialogRef.value) {
    detachSim = attachDialogLightDismiss(simDialogRef.value, closeSimDialog);
    simDialogRef.value.addEventListener('close', () => { simDialogRef.value.returnValue = ''; });
  }
});

onBeforeUnmount(() => {
  if (detachRule) detachRule();
  if (detachSim) detachSim();
});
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
        <button type="button" class="btn btn-primary" @click="openCreateRule">{{ t.tnAclNew }}</button>
      </div>
    </div>

    <!-- Clean, strictly-aligned display table (zero inline form clutter) -->
    <div v-if="policy.acl.acls.length" tabindex="0" role="region" :aria-label="t.tnSubAcl" class="table-wrapper" style="margin-top: 12px;">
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
          <tr v-for="(rule, idx) in policy.acl.acls" :key="idx">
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
                <button type="button" class="btn-link" :disabled="idx === 0" @click="moveRule(idx, -1)">↑</button>
                <button type="button" class="btn-link" :disabled="idx === policy.acl.acls.length - 1" @click="moveRule(idx, 1)">↓</button>
                <button type="button" class="btn-link danger" @click="removeRule(idx)">{{ t.tnRevoke }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc" style="margin-top: 12px;">{{ t.tnAclEmpty }}</p>

    <!-- MODAL 1: SMART ACL RULE BUILDER -->
    <dialog ref="ruleDialogRef" class="cockpit-dialog wide-dlg" closedby="any" aria-labelledby="dlg-acl-title">
      <form class="dialog-inner" @submit.prevent="saveRuleDialog">
        <div class="dlg-head">
          <h1 id="dlg-acl-title" class="dialog-title">
            {{ editIdx >= 0 ? `${t.tnEditRule} #${editIdx + 1}` : t.tnAclNew }}
          </h1>
          <div class="preset-links">
            <button type="button" class="btn-link accent" @click="fillPreset('exit-internet')">{{ t.tnPresetExit }}</button>
            <button type="button" class="btn-link accent" @click="fillPreset('ops-ssh')">{{ t.tnPresetOps }}</button>
            <button type="button" class="btn-link accent" @click="fillPreset('block-risky')">{{ t.tnPresetBlock }}</button>
          </div>
        </div>

        <!-- Action & Protocol segmented choices -->
        <div class="dlg-row-two">
          <div class="field-group" style="margin: 0;">
            <span class="field-label">{{ t.tnColAction }}</span>
            <div class="seg-control">
              <button type="button" class="seg-option" :class="{ active: draft.action === 'accept' }" @click="draft.action = 'accept'">
                {{ t.tnActAccept }} (accept)
              </button>
              <button type="button" class="seg-option" :class="{ active: draft.action === 'drop' }" @click="draft.action = 'drop'">
                {{ t.tnActDrop }} (drop)
              </button>
            </div>
          </div>

          <div class="field-group" style="margin: 0;">
            <span class="field-label">{{ t.tnColProto }}</span>
            <div class="seg-control">
              <button v-for="pr in ['*', 'tcp', 'udp', 'icmp']" :key="pr" type="button" class="seg-option" :class="{ active: draft.proto === pr }" @click="draft.proto = pr">
                {{ pr === '*' ? 'ANY' : pr.toUpperCase() }}
              </button>
            </div>
          </div>
        </div>

        <!-- Src Picker -->
        <div class="dlg-section">
          <span class="field-label">{{ t.tnColSrc }}</span>
          <div class="selected-list">
            <span v-for="(s, i) in draft.src" :key="s + i" class="sel-chip">
              {{ formatToken(s) }}
              <button type="button" class="chip-x" @click="draft.src.splice(i, 1)">×</button>
            </span>
            <span v-if="!draft.src.length" class="muted-cell">{{ t.tnNoneSelected }}</span>
          </div>
          <div class="add-row">
            <select v-model="srcSelect" class="field-select">
              <option value="*">* ({{ t.filterAll }})</option>
              <optgroup v-if="allGroups.length" :label="t.tnGroupsTitle">
                <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
              </optgroup>
              <optgroup v-if="allTags.length" :label="t.tnTags">
                <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
              </optgroup>
              <optgroup v-if="policy.members.length" :label="t.tnPickNodes">
                <option v-for="m in policy.members" :key="m.id" :value="`node:${m.id}`">{{ m.name }} (node:{{ m.id }} · {{ m.ipv4 }})</option>
              </optgroup>
              <optgroup v-if="allHosts.length" :label="t.tnHostsTitle">
                <option v-for="[hn, hc] in allHosts" :key="hn" :value="hn">{{ hn }} ({{ hc }})</option>
              </optgroup>
            </select>
            <input v-model="customSrc" type="text" class="field-input num" :placeholder="t.tnCustomCidr" @keydown.enter.prevent="addDraftSrc" />
            <button type="button" class="btn" @click="addDraftSrc">{{ t.tnAddItem }}</button>
          </div>
        </div>

        <!-- Dst + Port Picker -->
        <div class="dlg-section">
          <span class="field-label">{{ t.tnColDst }}</span>
          <div class="selected-list">
            <span v-for="(d, i) in draft.dst" :key="d + i" class="sel-chip">
              {{ formatToken(d) }}
              <button type="button" class="chip-x" @click="draft.dst.splice(i, 1)">×</button>
            </span>
            <span v-if="!draft.dst.length" class="muted-cell">{{ t.tnNoneSelected }}</span>
          </div>
          <div class="add-row dst-row">
            <select v-model="dstSelect" class="field-select">
              <option value="*">* ({{ t.filterAll }})</option>
              <option value="autogroup:internet">autogroup:internet ({{ t.tnInternetExit }})</option>
              <optgroup v-if="allGroups.length" :label="t.tnGroupsTitle">
                <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
              </optgroup>
              <optgroup v-if="allTags.length" :label="t.tnTags">
                <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
              </optgroup>
              <optgroup v-if="allHosts.length" :label="t.tnHostsTitle">
                <option v-for="[hn, hc] in allHosts" :key="hn" :value="hn">{{ hn }} ({{ hc }})</option>
              </optgroup>
              <optgroup v-if="policy.members.length" :label="t.tnPickNodes">
                <option v-for="m in policy.members" :key="m.id" :value="`node:${m.id}`">{{ m.name }} (node:{{ m.id }} · {{ m.ipv4 }})</option>
              </optgroup>
            </select>
            <input v-model="dstPorts" type="text" class="field-input num" placeholder="*, 443, 80,443" @keydown.enter.prevent="addDraftDst" />
            <input v-model="customDst" type="text" class="field-input num" :placeholder="t.tnCustomCidr" @keydown.enter.prevent="addDraftDst" />
            <button type="button" class="btn" @click="addDraftDst">{{ t.tnAddItem }}</button>
          </div>
          <div class="port-bar">
            <button
              v-for="pp in portPresets"
              :key="pp.val"
              type="button"
              class="btn-link"
              :class="{ accent: dstPorts === pp.val }"
              style="padding: 2px 6px;"
              @click="dstPorts = pp.val"
            >
              {{ pp.label }}
            </button>
          </div>
        </div>

        <p v-if="draftWarnings.length" class="row-err" style="margin: 0;">
          {{ draftWarnings.join(' · ') }}
        </p>

        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeRuleDialog">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary" :disabled="draftWarnings.length > 0">{{ t.tnSaveRule }}</button>
        </div>
      </form>
    </dialog>

    <!-- MODAL 2: POLICY CONNECTIVITY SIMULATOR -->
    <dialog ref="simDialogRef" class="cockpit-dialog" closedby="any" aria-labelledby="dlg-sim-title">
      <div class="dialog-inner num">
        <h1 id="dlg-sim-title" class="dialog-title">{{ t.tnSimTitle }}</h1>
        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnColSrc }}</label>
          <select v-model="sim.srcNodeId" class="field-select">
            <option v-for="m in policy.members" :key="m.id" :value="String(m.id)">
              {{ m.name }} (node:{{ m.id }} · {{ m.ipv4 }})
            </option>
          </select>
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label">{{ t.tnPickDstTarget }}</label>
          <select v-model="sim.dstTarget" class="field-select">
            <option value="autogroup:internet">autogroup:internet ({{ t.tnInternetExit }})</option>
            <option v-for="m in policy.members" :key="'d-' + m.id" :value="`node:${m.id}`">
              {{ m.name }} (node:{{ m.id }} · {{ m.ipv4 }})
            </option>
            <option v-for="[hn, hc] in allHosts" :key="'h-' + hn" :value="`host:${hn}`">
              {{ hn }} ({{ hc }})
            </option>
          </select>
        </div>
        <div class="dlg-row-two">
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
            <input v-model="sim.port" type="text" class="field-input" placeholder="443" />
          </div>
        </div>

        <div v-if="simResult" class="sim-outcome" :class="simResult.allowed ? 'ok' : 'err'">
          <span class="dot" :class="simResult.allowed ? 'ok' : 'err'"></span>
          <strong>{{ simResult.allowed ? t.tnSimAllow : t.tnSimDeny }}</strong>
          <span class="muted-cell">
            {{ simResult.ruleIndex ? `${t.tnSimMatched} #${simResult.ruleIndex}` : t.tnSimDefaultDeny }}
          </span>
        </div>

        <div class="dialog-footer">
          <button type="button" class="btn btn-primary" @click="closeSimDialog">{{ t.dlgCancel }}</button>
        </div>
      </div>
    </dialog>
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
  align-items: center;
  gap: 10px;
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
