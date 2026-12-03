<script setup>
import { reactive, ref } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';

const props = defineProps({
  t: { type: Object, required: true },
  publishing: { type: Boolean, default: false },
});

const emit = defineEmits(['approve', 'save-member', 'confirm-publish', 'copy']);

const approveDialogRef = ref(null);
const editDialogRef = ref(null);
const diffDialogRef = ref(null);

const closeApprove = useDialogClose(approveDialogRef);
const closeEdit = useDialogClose(editDialogRef);
const closeDiff = useDialogClose(diffDialogRef);

function parseCsv(text) {
  return String(text || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function validateMemberInput(name, tagsText) {
  const cleanName = String(name || '').trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(cleanName)) {
    return { err: props.t.memErrName };
  }
  const tags = parseCsv(tagsText);
  if (tags.some((tg) => !/^tag:[a-zA-Z0-9_-]+$/.test(tg))) {
    return { err: props.t.memErrTag };
  }
  return { cleanName, tags, err: '' };
}

// 1. Enrollment Approval Modal
const appForm = reactive({
  req: null,
  verified: false,
  name: '',
  ipv4: '',
  ipv6: '',
  tags: '',
  advertised: [],
  checkedRoutes: [],
  extraRoutes: '',
  err: '',
});

function openApprove(req, nextIpv4) {
  appForm.req = req;
  appForm.verified = false;
  appForm.name = String(req.hostname || 'node').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'node';
  appForm.ipv4 = nextIpv4 || '';
  appForm.ipv6 = '';
  appForm.tags = '';
  appForm.advertised = [...new Set(req.advertisedRoutes || [])];
  appForm.checkedRoutes = [...appForm.advertised];
  appForm.extraRoutes = '';
  appForm.err = '';
  approveDialogRef.value?.showModal();
}

function addExitToApprove() {
  const parts = parseCsv(appForm.extraRoutes);
  if (!parts.includes('0.0.0.0/0') && !appForm.checkedRoutes.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    appForm.extraRoutes = parts.join(', ');
  }
}

async function submitApprove() {
  if (!appForm.verified || !appForm.req) return;
  const check = validateMemberInput(appForm.name, appForm.tags);
  if (check.err) {
    appForm.err = check.err;
    return;
  }
  const routes = [...new Set([...appForm.checkedRoutes, ...parseCsv(appForm.extraRoutes)])];
  emit('approve', {
    req: appForm.req,
    name: check.cleanName,
    ipv4: appForm.ipv4.trim(),
    ipv6: appForm.ipv6.trim(),
    tags: check.tags,
    routes,
  });
  await closeApprove();
}

// 2. Edit Authorized Member Modal
const memForm = reactive({
  idx: -1,
  id: 0,
  nodeKey: '',
  name: '',
  ipv4: '',
  ipv6: '',
  tags: '',
  routes: '',
  err: '',
});

function openEditMember(member, idx) {
  memForm.idx = idx;
  memForm.id = member.id;
  memForm.nodeKey = member.nodeKey || '';
  memForm.name = member.name || '';
  memForm.ipv4 = member.ipv4 || '';
  memForm.ipv6 = member.ipv6 || '';
  memForm.tags = (member.tags || []).join(', ');
  memForm.routes = (member.routes || []).join(', ');
  memForm.err = '';
  editDialogRef.value?.showModal();
}

function addExitToMember() {
  const parts = parseCsv(memForm.routes);
  if (!parts.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    memForm.routes = parts.join(', ');
  }
}

async function submitEditMember() {
  const check = validateMemberInput(memForm.name, memForm.tags);
  if (check.err) {
    memForm.err = check.err;
    return;
  }
  emit('save-member', {
    idx: memForm.idx,
    name: check.cleanName,
    ipv4: memForm.ipv4.trim(),
    ipv6: memForm.ipv6.trim(),
    tags: check.tags,
    routes: [...new Set(parseCsv(memForm.routes))],
  });
  await closeEdit();
}

// 3. Publish Diff Confirmation Modal
const diffState = reactive({
  diff: null,
  version: 0,
  validFor: '168h',
});

function openPublishDiff(diff, version, validFor) {
  diffState.diff = diff;
  diffState.version = version;
  diffState.validFor = validFor;
  diffDialogRef.value?.showModal();
}

async function submitConfirmPublish() {
  await closeDiff();
  emit('confirm-publish');
}

defineExpose({ openApprove, openEditMember, openPublishDiff });
</script>

<template>
  <!-- MODAL 1: ENROLLMENT REVIEW & APPROVAL -->
  <dialog ref="approveDialogRef" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-app-title">
    <form class="dialog-inner num" @submit.prevent="submitApprove">
      <div class="mod-head">
        <h1 id="dlg-app-title" class="dialog-title">{{ t.memApproveTitle }}</h1>
        <span v-if="appForm.req" class="badge-chip warn">{{ appForm.req.hostname || appForm.req.id }} · {{ appForm.req.os || 'linux' }}</span>
      </div>

      <p class="mod-hint">{{ t.memVerifyHint }}</p>
      <div v-if="appForm.req" class="key-box">
        <code class="mono">{{ appForm.req.nodeKey }}</code>
        <button type="button" class="btn-link accent" @click="emit('copy', appForm.req.nodeKey)">{{ t.logsCopy }}</button>
      </div>

      <label class="verify-row">
        <input v-model="appForm.verified" type="checkbox" required />
        <span>{{ t.memVerifyCheck }}</span>
      </label>

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="app-name">{{ t.memDnsName }}</label>
          <input id="app-name" v-model="appForm.name" type="text" class="field-input" required />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="app-v4">{{ t.memOverlayV4 }}</label>
          <input id="app-v4" v-model="appForm.ipv4" type="text" class="field-input" required />
        </div>
      </div>

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="app-v6">{{ t.memOverlayV6 }}</label>
          <input id="app-v6" v-model="appForm.ipv6" type="text" class="field-input" placeholder="fd7a:115c:a1e0::25" />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="app-tags">{{ t.tnTags }}</label>
          <input id="app-tags" v-model="appForm.tags" type="text" class="field-input" placeholder="tag:router, tag:server" />
        </div>
      </div>

      <div v-if="appForm.advertised.length" class="route-box">
        <span class="field-label">{{ t.memAdvertisedRoutes }}</span>
        <label v-for="rt in appForm.advertised" :key="rt" class="check-line">
          <code class="mono">{{ rt }}</code>
          <input v-model="appForm.checkedRoutes" type="checkbox" :value="rt" />
        </label>
      </div>

      <div class="field-group" style="margin: 0;">
        <div class="lbl-row">
          <label class="field-label" for="app-routes">{{ t.memExtraRoutes }}</label>
          <button type="button" class="btn-link accent" @click="addExitToApprove">{{ t.memAddExitRoute }}</button>
        </div>
        <input id="app-routes" v-model="appForm.extraRoutes" type="text" class="field-input" placeholder="192.168.50.0/24" />
      </div>

      <p v-if="appForm.err" class="err-msg">{{ appForm.err }}</p>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeApprove">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="!appForm.verified">{{ t.tnApproveMember }}</button>
      </div>
    </form>
  </dialog>

  <!-- MODAL 2: EDIT AUTHORIZED MEMBER -->
  <dialog ref="editDialogRef" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-mem-title">
    <form class="dialog-inner num" @submit.prevent="submitEditMember">
      <div class="mod-head">
        <h1 id="dlg-mem-title" class="dialog-title">{{ t.memEditTitle }} #{{ memForm.id }}</h1>
      </div>

      <div class="key-box">
        <code class="mono">{{ memForm.nodeKey }}</code>
        <button type="button" class="btn-link accent" @click="emit('copy', memForm.nodeKey)">{{ t.logsCopy }}</button>
      </div>

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="mem-name">{{ t.memDnsName }}</label>
          <input id="mem-name" v-model="memForm.name" type="text" class="field-input" required />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="mem-v4">{{ t.memOverlayV4 }}</label>
          <input id="mem-v4" v-model="memForm.ipv4" type="text" class="field-input" required />
        </div>
      </div>

      <div class="two-col">
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="mem-v6">{{ t.memOverlayV6 }}</label>
          <input id="mem-v6" v-model="memForm.ipv6" type="text" class="field-input" placeholder="fd7a:115c:a1e0::1" />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="mem-tags">{{ t.tnTags }}</label>
          <input id="mem-tags" v-model="memForm.tags" type="text" class="field-input" placeholder="tag:router, tag:exit" />
        </div>
      </div>

      <div class="field-group" style="margin: 0;">
        <div class="lbl-row">
          <label class="field-label" for="mem-routes">{{ t.memExtraRoutes }}</label>
          <button type="button" class="btn-link accent" @click="addExitToMember">{{ t.memAddExitRoute }}</button>
        </div>
        <input id="mem-routes" v-model="memForm.routes" type="text" class="field-input" placeholder="0.0.0.0/0, 192.168.1.0/24" />
      </div>

      <p v-if="memForm.err" class="err-msg">{{ memForm.err }}</p>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeEdit">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary">{{ t.memSaveBtn }}</button>
      </div>
    </form>
  </dialog>

  <!-- MODAL 3: PRE-PUBLISH DIFF CONFIRMATION -->
  <dialog ref="diffDialogRef" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-diff-title">
    <div v-if="diffState.diff" class="dialog-inner num">
      <div class="mod-head">
        <h1 id="dlg-diff-title" class="dialog-title">{{ t.diffTitle }}</h1>
        <span class="badge-chip ok">v{{ diffState.version }} → v{{ diffState.version + 1 }} · {{ diffState.validFor }}</span>
      </div>
      <p class="mod-hint">{{ t.diffSubtitle }}</p>

      <div v-if="diffState.diff.removed.length" class="warn-callout err">{{ t.diffWarnRemove }}</div>
      <div v-if="diffState.diff.rulesAfter === 0" class="warn-callout warn">{{ t.diffWarnEmptyAcl }}</div>

      <dl class="diff-list">
        <div class="diff-row">
          <dt>{{ t.diffAdded }}</dt>
          <dd>
            <span v-if="diffState.diff.added.length" class="badge-chip ok">
              {{ diffState.diff.added.map((m) => `${m.name} (${m.ipv4})`).join('、') }}
            </span>
            <span v-else class="dim">{{ t.diffNone }}</span>
          </dd>
        </div>

        <div class="diff-row">
          <dt>{{ t.diffRemoved }}</dt>
          <dd>
            <span v-if="diffState.diff.removed.length" class="badge-chip err">
              {{ diffState.diff.removed.map((m) => m.name).join('、') }}
            </span>
            <span v-else class="dim">{{ t.diffNone }}</span>
          </dd>
        </div>

        <div class="diff-row">
          <dt>{{ t.diffChanged }}</dt>
          <dd>
            <span v-if="diffState.diff.changed.length">
              {{ diffState.diff.changed.map((c) => `${c.member.name} [${c.fields.join('/')}]`).join(', ') }}
            </span>
            <span v-else class="dim">{{ t.diffNone }}</span>
          </dd>
        </div>

        <div class="diff-row">
          <dt>{{ t.diffRules }}</dt>
          <dd>
            <span :class="diffState.diff.rulesChanged ? 'badge-chip warn' : 'dim'">
              {{ diffState.diff.rulesBefore }} → {{ diffState.diff.rulesAfter }}
              ({{ diffState.diff.rulesChanged ? t.diffChangedTag : t.diffUnchangedTag }})
            </span>
          </dd>
        </div>

        <div class="diff-row">
          <dt>{{ t.diffGroupsHosts }}</dt>
          <dd :class="(diffState.diff.groupsChanged || diffState.diff.hostsChanged) ? '' : 'dim'">
            {{ (diffState.diff.groupsChanged || diffState.diff.hostsChanged) ? t.diffChangedTag : t.diffUnchangedTag }}
          </dd>
        </div>

        <div class="diff-row">
          <dt>{{ t.diffDnsStun }}</dt>
          <dd :class="(diffState.diff.dnsChanged || diffState.diff.stunChanged) ? '' : 'dim'">
            DNS: {{ diffState.diff.dnsChanged ? t.diffChangedTag : t.diffUnchangedTag }} ·
            STUN: {{ diffState.diff.stunChanged ? t.diffChangedTag : t.diffUnchangedTag }}
          </dd>
        </div>
      </dl>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="closeDiff">{{ t.dlgCancel }}</button>
        <button type="button" class="btn btn-primary" :disabled="publishing" @click="submitConfirmPublish">
          {{ publishing ? t.tnPublishing : t.diffConfirmPublish }}
        </button>
      </div>
    </div>
  </dialog>
</template>

<style scoped>
.mod-dlg { width: min(600px, calc(100vw - 28px)); }
.mod-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
.mod-hint { margin: 0; font-size: 0.78rem; color: var(--text-muted); line-height: 1.5; }
.key-box {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 8px 11px; border-radius: 9px; background: var(--bg-subtle); border: 1px solid var(--border-hairline);
  font-size: 0.75rem; word-break: break-all;
}
.verify-row {
  display: flex; align-items: center; gap: 9px; padding: 9px 11px; border-radius: 9px;
  background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--status-ok) 28%, transparent);
  font-size: 0.8rem; font-weight: 600; cursor: pointer;
}
.verify-row input { accent-color: var(--status-ok); }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.route-box {
  padding: 9px 12px; border-radius: 9px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt); display: flex; flex-direction: column; gap: 4px;
}
.lbl-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.err-msg { margin: 0; color: var(--status-err); font-size: 0.78rem; font-weight: 600; }

.warn-callout {
  padding: 9px 12px; border-radius: 9px; font-size: 0.78rem; font-weight: 600; line-height: 1.45;
}
.warn-callout.err { background: color-mix(in srgb, var(--status-err) 12%, transparent); color: var(--status-err); }
.warn-callout.warn { background: color-mix(in srgb, var(--status-warn) 14%, transparent); color: var(--status-warn); }

.diff-list { margin: 0; display: flex; flex-direction: column; border: 1px solid var(--border-hairline); border-radius: 10px; overflow: hidden; }
.diff-row {
  display: flex; justify-content: space-between; align-items: center; gap: 12px;
  padding: 9px 13px; border-bottom: 1px solid var(--border-hairline); font-size: 0.8rem;
}
.diff-row:last-child { border-bottom: none; }
.diff-row dt { color: var(--text-muted); font-weight: 600; flex-shrink: 0; }
.diff-row dd { margin: 0; text-align: right; }
.dim { color: var(--text-dim); }

.badge-chip {
  display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px;
  font-size: 0.72rem; font-weight: 700;
}
.badge-chip.ok { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.badge-chip.err { background: color-mix(in srgb, var(--status-err) 15%, transparent); color: var(--status-err); }
.badge-chip.warn { background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn); }
</style>
