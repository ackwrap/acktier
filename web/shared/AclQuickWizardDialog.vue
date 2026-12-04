<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import { buildPresetRules, formatAclToken, memberSelector } from './acl_policy.js';
import { attachDialogLightDismiss, closeDialogSmooth } from './dialog.js';

const props = defineProps({
  members: { type: Array, default: () => [] },
  groups: { type: Object, default: () => ({}) },
  labels: { type: Object, required: true },
});

const emit = defineEmits(['apply']);

const uid = useId();
const titleId = `${uid}-quick-title`;
const targetId = `${uid}-quick-target`;
const sourceId = `${uid}-quick-source`;
const radioName = `${uid}-preset`;

const dialogRef = ref(null);
const quick = reactive({
  kind: 'oneway',
  target: '',
  source: '*',
  allowAccess: true,
  allowInternet: true,
});

const allTags = computed(() => {
  const set = new Set();
  for (const m of props.members || []) {
    for (const tag of m.tags || []) {
      if (tag) set.add(tag.startsWith('tag:') ? tag : `tag:${tag}`);
    }
  }
  return [...set].sort();
});

const allGroups = computed(() => Object.keys(props.groups || {}).sort());

const quickPlan = computed(() => buildPresetRules(quick.kind, {
  target: quick.target,
  source: quick.source,
  allowAccess: quick.allowAccess,
  allowInternet: quick.allowInternet,
}));

function selectorName(sel) {
  return formatAclToken(sel, {
    members: props.members || [],
    groups: props.groups || {},
    internetLabel: props.labels.internetShort || 'Internet',
  });
}

function defaultTarget() {
  const list = props.members || [];
  if (!list.length) return '';
  const exitLike = list.find((m) => (m.routes || []).some((r) => r.endsWith('/0')));
  return memberSelector(exitLike || list[0]);
}

function open() {
  if (!quick.target && props.members?.length) {
    quick.target = defaultTarget();
  }
  dialogRef.value?.showModal();
}

async function close() {
  await closeDialogSmooth(dialogRef.value);
}

async function submit() {
  const plan = quickPlan.value;
  if (!plan.prepend.length && !plan.append.length) return;
  emit('apply', plan);
  await close();
}

defineExpose({ open });

let detach = null;
onMounted(() => {
  if (dialogRef.value) {
    detach = attachDialogLightDismiss(dialogRef.value);
  }
});
onBeforeUnmount(() => {
  if (detach) detach();
});
</script>

<template>
  <dialog ref="dialogRef" class="cockpit-dialog wiz-dlg" closedby="any" :aria-labelledby="titleId">
    <form class="dialog-inner num" @submit.prevent="submit">
      <h1 :id="titleId" class="dialog-title">{{ labels.title }}</h1>

      <div class="field-group" style="margin: 0;">
        <span class="field-label">{{ labels.scenario }}</span>
        <div class="scenario-list">
          <label
            v-for="sc in [
              { id: 'oneway', title: labels.onewayTitle, desc: labels.onewayDesc },
              { id: 'exit', title: labels.exitTitle, desc: labels.exitDesc },
              { id: 'mesh', title: labels.meshTitle, desc: labels.meshDesc },
            ]"
            :key="sc.id"
            class="scenario-card"
            :class="{ active: quick.kind === sc.id }"
          >
            <input v-model="quick.kind" type="radio" :name="radioName" :value="sc.id" />
            <span class="scenario-copy">
              <strong>{{ sc.title }}</strong>
              <span>{{ sc.desc }}</span>
            </span>
          </label>
        </div>
      </div>

      <div v-if="quick.kind === 'oneway'" class="field-group" style="margin: 0;">
        <label class="field-label" :for="targetId">{{ labels.target }}</label>
        <select :id="targetId" v-model="quick.target" class="field-select" required>
          <optgroup v-if="members.length" :label="labels.nodes">
            <option v-for="m in members" :key="memberSelector(m)" :value="memberSelector(m)">
              {{ m.name }} ({{ memberSelector(m) }}{{ m.ipv4 ? ` · ${m.ipv4}` : '' }})
            </option>
          </optgroup>
          <optgroup v-if="allTags.length" :label="labels.tags">
            <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
          </optgroup>
          <optgroup v-if="allGroups.length" :label="labels.groups">
            <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
          </optgroup>
        </select>
      </div>

      <div v-if="quick.kind === 'oneway' || quick.kind === 'exit'" class="field-group" style="margin: 0;">
        <label class="field-label" :for="sourceId">{{ labels.callers }}</label>
        <select :id="sourceId" v-model="quick.source" class="field-select">
          <option value="*">* ({{ labels.any }})</option>
          <optgroup v-if="allGroups.length" :label="labels.groups">
            <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
          </optgroup>
          <optgroup v-if="allTags.length" :label="labels.tags">
            <option v-for="tag in allTags" :key="tag" :value="tag">{{ tag }}</option>
          </optgroup>
          <optgroup v-if="members.length" :label="labels.nodes">
            <option v-for="m in members" :key="memberSelector(m)" :value="memberSelector(m)">
              {{ m.name }} ({{ memberSelector(m) }})
            </option>
          </optgroup>
        </select>
      </div>

      <div v-if="quick.kind === 'oneway'" class="forward-box">
        <span v-if="labels.forward" class="field-label">{{ labels.forward }}</span>
        <label class="check-line">
          <span>{{ labels.allowNode }}</span>
          <input v-model="quick.allowAccess" type="checkbox" />
        </label>
        <label class="check-line">
          <span>{{ labels.allowExit }}</span>
          <input v-model="quick.allowInternet" type="checkbox" />
        </label>
      </div>

      <div class="preview-box num">
        <span class="field-label">{{ labels.preview }}</span>
        <ul class="preview-list">
          <li v-for="(r, i) in quickPlan.prepend" :key="`p-${i}`" class="prev-item">
            <span class="wiz-pill err">{{ labels.top }}</span>
            <span class="wiz-pill err">{{ labels.deny }}</span>
            <span>{{ selectorName(r.src[0]) }} → *:*</span>
          </li>
          <li v-for="(r, i) in quickPlan.append" :key="`a-${i}`" class="prev-item">
            <span class="wiz-pill ok">{{ labels.allow }}</span>
            <span>{{ selectorName(r.src[0]) }} → {{ r.dst.map((d) => selectorName(d.replace(/:\*$/, ''))).join(', ') }} (*)</span>
          </li>
        </ul>
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="close">{{ labels.cancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="!quickPlan.prepend.length && !quickPlan.append.length">
          {{ labels.submit }}
        </button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.wiz-dlg { width: min(620px, calc(100vw - 28px)); }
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
.wiz-pill {
  display: inline-flex; align-items: center; padding: 1px 7px; border-radius: 6px;
  font-size: 0.69rem; font-weight: 700; white-space: nowrap;
}
.wiz-pill.ok { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.wiz-pill.err { background: color-mix(in srgb, var(--status-err) 15%, transparent); color: var(--status-err); }
</style>
