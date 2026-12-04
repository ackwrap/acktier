<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import {
  ACL_PORT_PRESETS,
  buildFullMeshRule,
  computeRuleReach,
  formatACLTarget,
  formatAclToken,
  memberMatchesSelector,
  memberSelector,
  parseCustomDstInput,
  splitACLTarget,
  usesBusinessPorts,
  validateAclRule,
  validBusinessPorts,
} from './acl_policy.js';

const props = defineProps({
  members: { type: Array, default: () => [] },
  groups: { type: Object, default: () => ({}) },
  hosts: { type: Object, default: () => ({}) },
  overlay: { type: Object, default: null },
  labels: { type: Object, required: true },
});

const emit = defineEmits(['save']);

const uid = useId();
const titleId = `${uid}-title`;
const portInputId = `${uid}-ports`;
const srcSearchId = `${uid}-src-q`;
const dstSearchId = `${uid}-dst-q`;
const customSrcId = `${uid}-custom-src`;
const customDstId = `${uid}-custom-dst`;
const errId = `${uid}-err`;

const dialogRef = ref(null);
const errRef = ref(null);
const editIdx = ref(-1);
const showValidation = ref(false);
const editingDstIdx = ref(-1);
const editingDstTarget = ref('');
const portInputError = ref('');
const initialProto = ref('');
const initialDst = ref([]);

const draft = reactive({
  action: 'accept',
  proto: 'tcp',
  src: [],
  dst: [],
});

const srcQuery = ref('');
const dstQuery = ref('');
const customSrc = ref('');
const dstPorts = ref('*');
const customDst = ref('');

const portDisabled = computed(() => !usesBusinessPorts(draft.proto));

const allTags = computed(() => {
  const set = new Set();
  for (const m of props.members || []) {
    for (const tg of m.tags || []) {
      if (tg) set.add(tg.startsWith('tag:') ? tg : `tag:${tg}`);
    }
  }
  return [...set].sort();
});

const allGroups = computed(() => Object.keys(props.groups || {}).sort());
const allHosts = computed(() => Object.entries(props.hosts || {}));

const memberCandidates = computed(() =>
  (props.members || [])
    .map((m) => ({ member: m, selector: memberSelector(m) }))
    .filter((item) => item.selector),
);

const totalCandidateCount = computed(
  () => memberCandidates.value.length + allGroups.value.length + allTags.value.length + allHosts.value.length,
);

function matchesQuery(q, ...parts) {
  const clean = q.trim().toLowerCase();
  if (!clean) return true;
  return parts.join(' ').toLowerCase().includes(clean);
}

const filteredSrcMembers = computed(() =>
  memberCandidates.value.filter(({ member, selector }) =>
    matchesQuery(srcQuery.value, member.name, member.ipv4, selector),
  ),
);
const filteredSrcGroups = computed(() =>
  allGroups.value.filter((g) => matchesQuery(srcQuery.value, g)),
);
const filteredSrcTags = computed(() =>
  allTags.value.filter((tg) => matchesQuery(srcQuery.value, tg)),
);
const filteredSrcHosts = computed(() =>
  allHosts.value.filter(([hn, hc]) => matchesQuery(srcQuery.value, hn, hc)),
);

const filteredDstMembers = computed(() =>
  memberCandidates.value.filter(({ member, selector }) =>
    matchesQuery(dstQuery.value, member.name, member.ipv4, selector),
  ),
);
const filteredDstGroups = computed(() =>
  allGroups.value.filter((g) => matchesQuery(dstQuery.value, g)),
);
const filteredDstTags = computed(() =>
  allTags.value.filter((tg) => matchesQuery(dstQuery.value, tg)),
);
const filteredDstHosts = computed(() =>
  allHosts.value.filter(([hn, hc]) => matchesQuery(dstQuery.value, hn, hc)),
);

function formatToken(token) {
  return formatAclToken(token, {
    members: props.members,
    groups: props.groups,
    internetLabel: props.labels.internetShort || 'Internet',
  });
}

const effectiveDstList = computed(() => {
  if (!portDisabled.value) return draft.dst;
  const keepOriginal = initialProto.value !== '' && draft.proto === initialProto.value;
  return draft.dst.map((d) => {
    if (keepOriginal && initialDst.value.includes(d)) return d;
    const { target, err } = splitACLTarget(d);
    return formatACLTarget(err && !target ? d : target, '*');
  });
});

const ruleReach = computed(() =>
  computeRuleReach(
    { ...draft, dst: effectiveDstList.value },
    { overlay: props.overlay, members: props.members, acl: { groups: props.groups, hosts: props.hosts } },
  ),
);

const ruleErrors = computed(() => {
  const errs = validateAclRule(
    { ...draft, dst: effectiveDstList.value },
    { hosts: props.hosts, groups: props.groups },
  );
  if (!portDisabled.value && editingDstIdx.value >= 0 && portInputError.value && !errs.includes(portInputError.value)) {
    errs.push(portInputError.value);
  }
  return errs;
});

function isKnownProto(proto) {
  return ['*', 'tcp', 'udp', 'icmp'].includes(String(proto || '*').toLowerCase());
}

function clearPortEdit() {
  editingDstIdx.value = -1;
  editingDstTarget.value = '';
  portInputError.value = '';
}

function setProto(proto) {
  draft.proto = proto;
  if (!usesBusinessPorts(proto)) {
    clearPortEdit();
  }
}

function isSrcActive(sel) {
  return draft.src.includes(sel);
}

function isMemberSrcActive(member) {
  return draft.src.some((s) => memberMatchesSelector(member, s));
}

function toggleSrc(sel) {
  const idx = draft.src.indexOf(sel);
  if (idx >= 0) draft.src.splice(idx, 1);
  else draft.src.push(sel);
}

function toggleMemberSrc(member, sel) {
  if (isMemberSrcActive(member)) {
    draft.src = draft.src.filter((s) => !memberMatchesSelector(member, s));
  } else {
    draft.src.push(sel);
  }
}

function addCustomSrc() {
  const raw = customSrc.value.trim();
  if (!raw) return;
  for (const part of raw.split(/[,;\n]+/).map((s) => s.trim()).filter(Boolean)) {
    if (!draft.src.includes(part)) draft.src.push(part);
  }
  customSrc.value = '';
}

function effectivePort() {
  return portDisabled.value ? '*' : (dstPorts.value.trim() || '*');
}

function isDstTargetActive(sel) {
  const tok = formatACLTarget(sel, effectivePort());
  return draft.dst.includes(tok);
}

function isMemberDstActive(member) {
  const port = effectivePort();
  return draft.dst.some((d) => {
    const { target, port: dp } = splitACLTarget(d);
    return memberMatchesSelector(member, target) && (dp || '*') === port;
  });
}

function toggleDst(sel) {
  clearPortEdit();
  const tok = formatACLTarget(sel, effectivePort());
  const idx = draft.dst.indexOf(tok);
  if (idx >= 0) draft.dst.splice(idx, 1);
  else draft.dst.push(tok);
}

function toggleMemberDst(member, sel) {
  clearPortEdit();
  const port = effectivePort();
  if (isMemberDstActive(member)) {
    draft.dst = draft.dst.filter((d) => {
      const { target, port: dp } = splitACLTarget(d);
      return !(memberMatchesSelector(member, target) && (dp || '*') === port);
    });
  } else {
    draft.dst.push(formatACLTarget(sel, port));
  }
}

function selectDstForPortEdit(idx) {
  if (portDisabled.value) return;
  if (editingDstIdx.value === idx) {
    clearPortEdit();
    return;
  }
  const parsed = splitACLTarget(draft.dst[idx]);
  editingDstIdx.value = idx;
  editingDstTarget.value = parsed.target;
  dstPorts.value = parsed.port || '*';
  portInputError.value = '';
}

function removeDst(idx) {
  draft.dst.splice(idx, 1);
  if (editingDstIdx.value === idx) clearPortEdit();
  else if (editingDstIdx.value > idx) editingDstIdx.value -= 1;
}

function applyPortValue(nextPort) {
  dstPorts.value = nextPort;
  const trimmed = String(nextPort || '').trim();
  const valid = trimmed === '' || validBusinessPorts(trimmed);
  portInputError.value = valid ? '' : `Invalid port "${trimmed}"`;
  if (
    editingDstIdx.value >= 0
    && editingDstIdx.value < draft.dst.length
    && editingDstTarget.value
    && !portDisabled.value
    && valid
  ) {
    draft.dst[editingDstIdx.value] = formatACLTarget(editingDstTarget.value, trimmed || '*');
  }
}

function addCustomDst() {
  const raw = customDst.value.trim();
  if (!raw) return;
  const tok = parseCustomDstInput(raw, effectivePort(), portDisabled.value);
  if (tok && !draft.dst.includes(tok)) draft.dst.push(tok);
  customDst.value = '';
  clearPortEdit();
}

function fillPreset(kind) {
  clearPortEdit();
  initialProto.value = '';
  initialDst.value = [];
  if (kind === 'exit-internet') {
    draft.action = 'accept';
    draft.proto = '*';
    draft.src = ['*'];
    draft.dst = ['autogroup:internet:*'];
    dstPorts.value = '*';
  } else if (kind === 'ops-ssh') {
    draft.action = 'accept';
    draft.proto = 'tcp';
    draft.src = [allGroups.value[0] || allTags.value[0] || '*'];
    draft.dst = [`${allTags.value.includes('tag:gateway') ? 'tag:gateway' : '*'}:22,443`];
    dstPorts.value = '22,443';
  } else if (kind === 'block-risky') {
    draft.action = 'drop';
    draft.proto = 'tcp';
    draft.src = ['*'];
    draft.dst = ['*:445,3389'];
    dstPorts.value = '445,3389';
  } else if (kind === 'mesh-all') {
    Object.assign(draft, buildFullMeshRule());
    dstPorts.value = '*';
  }
}

function open(idx = -1, existing = null) {
  editIdx.value = idx;
  const rawAction = String(existing?.action || 'accept').trim().toLowerCase();
  draft.action = rawAction === 'deny' || rawAction === 'drop' ? 'drop' : 'accept';
  const rawProto = existing ? String(existing.proto || '*').trim().toLowerCase() : 'tcp';
  draft.proto = rawProto === 'any' || rawProto === '' ? '*' : rawProto;
  draft.src = [...(existing?.src || [])];
  draft.dst = [...(existing?.dst || [])];
  initialProto.value = existing ? draft.proto : '';
  initialDst.value = existing ? [...draft.dst] : [];
  srcQuery.value = '';
  dstQuery.value = '';
  customSrc.value = '';
  customDst.value = '';
  dstPorts.value = '*';
  clearPortEdit();
  showValidation.value = existing ? validateAclRule(draft, { hosts: props.hosts, groups: props.groups }).length > 0 : false;
  dialogRef.value?.showModal();
}

function close() {
  dialogRef.value?.close();
}

async function handleSubmit() {
  if (ruleErrors.value.length > 0) {
    showValidation.value = true;
    await nextTick();
    errRef.value?.focus();
    return;
  }
  emit('save', {
    action: draft.action,
    proto: draft.proto,
    src: [...draft.src],
    dst: [...effectiveDstList.value],
  }, editIdx.value);
  close();
}

function onEnterSrc(ev) {
  if (ev.isComposing) return;
  addCustomSrc();
}

function onEnterDst(ev) {
  if (ev.isComposing) return;
  addCustomDst();
}

let cleanupLightDismiss = () => {};
onMounted(() => {
  const dlg = dialogRef.value;
  if (!dlg) return;
  const onClose = () => { dlg.returnValue = ''; };
  dlg.addEventListener('close', onClose);
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (ev) => {
      const r = dlg.getBoundingClientRect();
      return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom;
    };
    let downOut = false;
    const onDown = (ev) => { downOut = outside(ev); };
    const onUp = (ev) => { if (downOut && outside(ev)) close(); downOut = false; };
    dlg.addEventListener('pointerdown', onDown);
    dlg.addEventListener('pointerup', onUp);
    cleanupLightDismiss = () => {
      dlg.removeEventListener('close', onClose);
      dlg.removeEventListener('pointerdown', onDown);
      dlg.removeEventListener('pointerup', onUp);
    };
  } else {
    cleanupLightDismiss = () => dlg.removeEventListener('close', onClose);
  }
});

onBeforeUnmount(() => cleanupLightDismiss());

defineExpose({ open, close });
</script>

<template>
  <dialog ref="dialogRef" class="cockpit-dialog wide-dlg acl-rule-dlg" closedby="any" :aria-labelledby="titleId">
    <form class="dialog-inner num" novalidate @submit.prevent="handleSubmit">
      <div class="dlg-head">
        <h1 :id="titleId" class="dialog-title">
          {{ editIdx >= 0 ? `${labels.editRule} #${editIdx + 1}` : labels.addRule }}
        </h1>
        <div class="preset-links">
          <button type="button" class="preset-pill" @click="fillPreset('exit-internet')">{{ labels.presetExit }}</button>
          <button type="button" class="preset-pill" @click="fillPreset('ops-ssh')">{{ labels.presetOps }}</button>
          <button type="button" class="preset-pill" @click="fillPreset('block-risky')">{{ labels.presetBlock }}</button>
          <button type="button" class="preset-pill" @click="fillPreset('mesh-all')">{{ labels.presetMesh }}</button>
        </div>
      </div>

      <!-- Live rule semantic preview -->
      <div class="rule-preview" :class="draft.action === 'drop' ? 'is-drop' : 'is-accept'">
        <span class="state-pill" :class="draft.action === 'drop' ? 'err' : 'ok'">
          {{ draft.action === 'drop' ? labels.deny : labels.allow }}
        </span>
        <code class="mini-chip">{{ draft.proto === '*' ? 'ANY' : draft.proto.toUpperCase() }}</code>
        <span class="prev-flow">
          <strong>{{ draft.src.length ? draft.src.map(formatToken).join(', ') : labels.noneSelected }}</strong>
          <span class="prev-arrow" aria-hidden="true">→</span>
          <strong>{{ effectiveDstList.length ? effectiveDstList.map(formatToken).join(', ') : labels.noneSelected }}</strong>
        </span>
        <span class="scope-badge">{{ labels.scope }}: {{ ruleReach }}</span>
      </div>

      <!-- Action & Protocol -->
      <div class="two-col">
        <fieldset class="fld-set">
          <legend class="field-label">{{ labels.action }}</legend>
          <div class="seg-control">
            <button type="button" class="seg-option" :class="{ active: draft.action === 'accept' }" @click="draft.action = 'accept'">
              {{ labels.allow }} (accept)
            </button>
            <button type="button" class="seg-option" :class="{ active: draft.action === 'drop' }" @click="draft.action = 'drop'">
              {{ labels.deny }} (drop)
            </button>
          </div>
        </fieldset>

        <fieldset class="fld-set">
          <legend class="field-label">{{ labels.protocol }}</legend>
          <div class="seg-control">
            <button
              v-for="pr in ['*', 'tcp', 'udp', 'icmp']"
              :key="pr"
              type="button"
              class="seg-option"
              :class="{ active: draft.proto === pr }"
              @click="setProto(pr)"
            >
              {{ pr === '*' ? 'ANY' : pr.toUpperCase() }}
            </button>
            <span v-if="!isKnownProto(draft.proto)" class="mini-chip">#{{ draft.proto }}</span>
          </div>
        </fieldset>
      </div>

      <!-- Source Picker -->
      <section class="dlg-sec">
        <div class="sec-bar">
          <span class="field-label">{{ labels.source }}</span>
          <input
            v-if="totalCandidateCount > 6"
            :id="srcSearchId"
            v-model="srcQuery"
            type="search"
            class="field-input mini-search"
            :aria-label="labels.filterPlaceholder"
            :placeholder="labels.filterPlaceholder"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
          />
        </div>

        <div class="chip-wrap">
          <span v-for="(s, i) in draft.src" :key="`src-${s}-${i}`" class="sel-chip">
            <span>{{ formatToken(s) }}</span>
            <button type="button" class="chip-x" :aria-label="`${labels.remove} ${formatToken(s)}`" @click="draft.src.splice(i, 1)">×</button>
          </span>
          <span v-if="!draft.src.length" class="muted-hint">{{ labels.noneSelected }}</span>
        </div>

        <div class="picker-groups">
          <div class="pick-row">
            <span class="pick-cat">{{ labels.quickPick }}</span>
            <div class="pick-pills">
              <button type="button" class="pick-pill" :class="{ active: isSrcActive('*') }" @click="toggleSrc('*')">
                * ({{ labels.any }})
              </button>
            </div>
          </div>

          <div v-if="filteredSrcMembers.length" class="pick-row">
            <span class="pick-cat">{{ labels.members }}</span>
            <div class="pick-pills">
              <button
                v-for="{ member, selector } in filteredSrcMembers"
                :key="selector"
                type="button"
                class="pick-pill"
                :class="{ active: isMemberSrcActive(member) }"
                @click="toggleMemberSrc(member, selector)"
              >
                <span>{{ member.name || selector }}</span>
                <span v-if="member.ipv4" class="pill-sub">{{ member.ipv4 }}</span>
              </button>
            </div>
          </div>

          <div v-if="filteredSrcGroups.length" class="pick-row">
            <span class="pick-cat">{{ labels.groups }}</span>
            <div class="pick-pills">
              <button
                v-for="g in filteredSrcGroups"
                :key="g"
                type="button"
                class="pick-pill"
                :class="{ active: isSrcActive(g) }"
                @click="toggleSrc(g)"
              >
                {{ g }}
              </button>
            </div>
          </div>

          <div v-if="filteredSrcTags.length" class="pick-row">
            <span class="pick-cat">{{ labels.tags }}</span>
            <div class="pick-pills">
              <button
                v-for="tg in filteredSrcTags"
                :key="tg"
                type="button"
                class="pick-pill"
                :class="{ active: isSrcActive(tg) }"
                @click="toggleSrc(tg)"
              >
                {{ tg }}
              </button>
            </div>
          </div>

          <div v-if="filteredSrcHosts.length" class="pick-row">
            <span class="pick-cat">{{ labels.hosts }}</span>
            <div class="pick-pills">
              <button
                v-for="[hn, hc] in filteredSrcHosts"
                :key="hn"
                type="button"
                class="pick-pill"
                :class="{ active: isSrcActive(hn) }"
                @click="toggleSrc(hn)"
              >
                <span>{{ hn }}</span>
                <span class="pill-sub">{{ hc }}</span>
              </button>
            </div>
          </div>
        </div>

        <div class="custom-row">
          <label class="visually-hidden" :for="customSrcId">{{ labels.customCidr }}</label>
          <input
            :id="customSrcId"
            v-model="customSrc"
            type="text"
            class="field-input"
            :placeholder="labels.customSrcHint"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
            @keydown.enter.prevent="onEnterSrc"
          />
          <button type="button" class="btn btn-sm" @click="addCustomSrc">{{ labels.add }}</button>
        </div>
      </section>

      <!-- Destination & Ports Picker -->
      <section class="dlg-sec">
        <div class="sec-bar">
          <span class="field-label">{{ labels.destination }}</span>
          <input
            v-if="totalCandidateCount > 6"
            :id="dstSearchId"
            v-model="dstQuery"
            type="search"
            class="field-input mini-search"
            :aria-label="labels.filterPlaceholder"
            :placeholder="labels.filterPlaceholder"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
          />
        </div>

        <div class="chip-wrap">
          <span
            v-for="(d, i) in effectiveDstList"
            :key="`dst-${d}-${i}`"
            class="sel-chip interactive"
            :class="{ editing: editingDstIdx === i }"
          >
            <button type="button" class="chip-edit-btn" :title="labels.clickToEditPort" @click="selectDstForPortEdit(i)">
              {{ formatToken(d) }}
            </button>
            <button type="button" class="chip-x" :aria-label="`${labels.remove} ${formatToken(d)}`" @click="removeDst(i)">×</button>
          </span>
          <span v-if="!effectiveDstList.length" class="muted-hint">{{ labels.noneSelected }}</span>
          <span v-if="editingDstIdx >= 0 && effectiveDstList[editingDstIdx]" class="edit-port-hint">
            {{ labels.editingPortFor }}: <strong>{{ formatToken(effectiveDstList[editingDstIdx]) }}</strong>
            <button type="button" class="btn-link" @click="clearPortEdit">{{ labels.done }}</button>
          </span>
        </div>

        <div class="port-panel">
          <div class="port-input-row">
            <label class="field-label inline-lbl" :for="portInputId">{{ labels.ports }}</label>
            <input
              :id="portInputId"
              :value="dstPorts"
              type="text"
              class="field-input port-input"
              :disabled="portDisabled"
              :aria-invalid="!portDisabled && Boolean(portInputError)"
              :placeholder="portDisabled ? '*' : '*, 443, 80,443, 8000-8999'"
              autocorrect="off"
              autocapitalize="none"
              spellcheck="false"
              @input="applyPortValue($event.target.value)"
            />
          </div>
          <p v-if="!portDisabled && portInputError" class="port-err" role="status">{{ portInputError }}</p>
          <p v-if="portDisabled" class="muted-hint">{{ labels.portDisabledHint }}</p>
          <div v-else class="port-bar">
            <button
              v-for="pp in ACL_PORT_PRESETS"
              :key="pp.val"
              type="button"
              class="port-chip"
              :class="{ active: dstPorts.trim() === pp.val }"
              @click="applyPortValue(pp.val)"
            >
              {{ pp.label }}
            </button>
          </div>
        </div>

        <div class="picker-groups">
          <div class="pick-row">
            <span class="pick-cat">{{ labels.quickPick }}</span>
            <div class="pick-pills">
              <button type="button" class="pick-pill" :class="{ active: isDstTargetActive('*') }" @click="toggleDst('*')">
                * ({{ labels.any }})
              </button>
              <button
                type="button"
                class="pick-pill"
                :class="{ active: isDstTargetActive('autogroup:internet') }"
                @click="toggleDst('autogroup:internet')"
              >
                <span>{{ labels.internetExit }}</span>
                <span class="pill-sub">autogroup:internet</span>
              </button>
            </div>
          </div>

          <div v-if="filteredDstMembers.length" class="pick-row">
            <span class="pick-cat">{{ labels.members }}</span>
            <div class="pick-pills">
              <button
                v-for="{ member, selector } in filteredDstMembers"
                :key="selector"
                type="button"
                class="pick-pill"
                :class="{ active: isMemberDstActive(member) }"
                @click="toggleMemberDst(member, selector)"
              >
                <span>{{ member.name || selector }}</span>
                <span v-if="member.ipv4" class="pill-sub">{{ member.ipv4 }}</span>
              </button>
            </div>
          </div>

          <div v-if="filteredDstGroups.length" class="pick-row">
            <span class="pick-cat">{{ labels.groups }}</span>
            <div class="pick-pills">
              <button
                v-for="g in filteredDstGroups"
                :key="g"
                type="button"
                class="pick-pill"
                :class="{ active: isDstTargetActive(g) }"
                @click="toggleDst(g)"
              >
                {{ g }}
              </button>
            </div>
          </div>

          <div v-if="filteredDstTags.length" class="pick-row">
            <span class="pick-cat">{{ labels.tags }}</span>
            <div class="pick-pills">
              <button
                v-for="tg in filteredDstTags"
                :key="tg"
                type="button"
                class="pick-pill"
                :class="{ active: isDstTargetActive(tg) }"
                @click="toggleDst(tg)"
              >
                {{ tg }}
              </button>
            </div>
          </div>

          <div v-if="filteredDstHosts.length" class="pick-row">
            <span class="pick-cat">{{ labels.hosts }}</span>
            <div class="pick-pills">
              <button
                v-for="[hn, hc] in filteredDstHosts"
                :key="hn"
                type="button"
                class="pick-pill"
                :class="{ active: isDstTargetActive(hn) }"
                @click="toggleDst(hn)"
              >
                <span>{{ hn }}</span>
                <span class="pill-sub">{{ hc }}</span>
              </button>
            </div>
          </div>
        </div>

        <div class="custom-row">
          <label class="visually-hidden" :for="customDstId">{{ labels.customCidr }}</label>
          <input
            :id="customDstId"
            v-model="customDst"
            type="text"
            class="field-input"
            :placeholder="labels.customDstHint"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
            @keydown.enter.prevent="onEnterDst"
          />
          <button type="button" class="btn btn-sm" @click="addCustomDst">{{ labels.add }}</button>
        </div>
      </section>

      <div
        v-if="showValidation && ruleErrors.length"
        :id="errId"
        ref="errRef"
        role="alert"
        tabindex="-1"
        class="callout-banner err"
      >
        {{ ruleErrors.join(' · ') }}
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="close">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary">{{ labels.save }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
dialog.wide-dlg:modal { overscroll-behavior: contain; }
dialog.wide-dlg::backdrop { overflow: hidden; overscroll-behavior: contain; }
.wide-dlg { width: min(740px, calc(100vw - 24px)); }
.dlg-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
.preset-links { display: flex; flex-wrap: wrap; gap: 6px; }
.preset-pill {
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  color: var(--accent);
  font-size: 0.74rem;
  font-weight: 600;
  padding: 4px 10px;
  border-radius: 999px;
  cursor: pointer;
}
.preset-pill:hover { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 8%, transparent); }

.rule-preview {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 9px 12px;
  border-radius: 10px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-subtle);
  font-size: 0.8rem;
}
.rule-preview.is-accept { border-inline-start: 3px solid var(--status-ok); }
.rule-preview.is-drop { border-inline-start: 3px solid var(--status-err); }
.prev-flow { flex: 1; min-width: 180px; word-break: break-word; }
.prev-arrow { margin-inline: 6px; color: var(--text-muted); }
.scope-badge { font-size: 0.72rem; color: var(--text-muted); white-space: nowrap; }

.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.fld-set { border: 0; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 6px; min-inline-size: 0; }
.dlg-sec { display: flex; flex-direction: column; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border-faint); }
.sec-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
.mini-search { max-width: 220px; height: 30px; font-size: 0.76rem; }

.chip-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-height: 28px; }
.sel-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 7px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-hairline);
  font-size: 0.78rem;
}
.sel-chip.editing { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, transparent); }
.chip-edit-btn { border: 0; background: transparent; padding: 0; cursor: pointer; font: inherit; color: inherit; text-align: start; }
.chip-x { border: 0; background: transparent; padding: 0 2px; cursor: pointer; color: var(--text-muted); font-size: 0.9rem; line-height: 1; }
.chip-x:hover { color: var(--status-err); }
.edit-port-hint { font-size: 0.74rem; color: var(--accent); display: inline-flex; align-items: center; gap: 6px; }

.picker-groups { display: flex; flex-direction: column; gap: 7px; }
.pick-row { display: flex; flex-direction: column; gap: 4px; }
.pick-cat { font-size: 0.7rem; color: var(--text-muted); font-weight: 600; }
.pick-pills { display: flex; flex-wrap: wrap; gap: 5px; }
.pick-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  min-height: 30px;
  border-radius: 8px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  color: var(--text-main);
  font-size: 0.76rem;
  cursor: pointer;
}
.pick-pill:hover { border-color: var(--accent); }
.pick-pill.active {
  border-color: var(--status-ok);
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--text-main);
  font-weight: 600;
}
.pill-sub { font-size: 0.69rem; color: var(--text-muted); }

.port-panel { display: flex; flex-direction: column; gap: 6px; padding: 8px 10px; border-radius: 9px; background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); }
.port-input-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.inline-lbl { margin: 0; white-space: nowrap; }
.port-input { flex: 1; min-width: 180px; height: 32px; font-size: 0.8rem; }
.port-bar { display: flex; flex-wrap: wrap; gap: 5px; }
.port-chip {
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  color: var(--text-main);
  font-size: 0.72rem;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 999px;
  cursor: pointer;
}
.port-chip.active { border-color: var(--accent); color: var(--accent); background: color-mix(in srgb, var(--accent) 10%, transparent); }

.custom-row { display: grid; grid-template-columns: 1fr auto; gap: 8px; }
.muted-hint { margin: 0; font-size: 0.74rem; color: var(--text-muted); }
.port-err { margin: 0; font-size: 0.74rem; color: var(--status-err); }
.visually-hidden { position: absolute; clip-path: inset(50%); overflow: hidden; width: 1px; height: 1px; margin: -1px; padding: 0; border: 0; white-space: nowrap; }
.state-pill { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 700; white-space: nowrap; }
.state-pill.ok { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.state-pill.err { background: color-mix(in srgb, var(--status-err) 14%, transparent); color: var(--status-err); }
</style>
