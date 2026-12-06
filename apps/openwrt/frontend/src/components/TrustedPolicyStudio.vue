<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import AclGroupHostDialogs from '../../../../../web/shared/AclGroupHostDialogs.vue';
import EnrollmentKeysPanel from '../../../../../web/shared/EnrollmentKeysPanel.vue';
import PolicyDnsForm from '../../../../../web/shared/PolicyDnsForm.vue';
import PolicyExitDialog from '../../../../../web/shared/PolicyExitDialog.vue';
import PolicyMembersTable from '../../../../../web/shared/PolicyMembersTable.vue';
import { policyWithIPv4Exit } from '../../../../../web/shared/exit_policy.js';
import { policyVersionText } from '../../../../../web/shared/policy_version.js';
import AclSmartEditor from './AclSmartEditor.vue';
import PolicyMemberModals from './PolicyMemberModals.vue';
import PolicyTopKpis from './PolicyTopKpis.vue';
import { downloadText } from '../utils/download.js';

const props = defineProps({
  bridge: { type: Object, required: true },
  t: { type: Object, required: true },
  status: { type: Object, default: null },
  serverUrl: { type: String, default: '' },
});

const emit = defineEmits(['notify', 'copy', 'published']);

const loading = ref(false);
const paired = ref(false);
const version = ref('');
const expiresAt = ref('');
const hasSignedVersion = computed(() => version.value !== '' && version.value !== '0');
const expired = computed(() => Boolean(expiresAt.value) && Date.parse(expiresAt.value) <= Date.now());
const trustObj = ref(null);
const subTab = ref('acl');
const dirty = ref(false);
const publishing = ref(false);
const renewing = ref(false);
const policyBusy = computed(() => publishing.value || renewing.value);
const validFor = ref('168h');

const pairCode = ref('');
const pairServer = ref('');
const pairing = ref(false);

const policy = reactive({
  overlay: { ipv4Pool: '10.77.77.0/24', ipv6Pool: '', ipv4LastSubnet: '10.77.253.0' },
  members: [],
  acl: { groups: {}, hosts: {}, acls: [] },
  dns: { enableMagicDNS: true, magicDNSSuffix: 'ack.internal', nameservers: [] },
  autoIPv6: false,
  stunAddr: '',
  stunAltAddr: '',
});

const rawJsonText = ref('');
const jsonError = ref('');
const publishedBaseline = ref(null);
const immediateDisabled = computed(() => policyBusy.value || !hasSignedVersion.value || !publishedBaseline.value || dirty.value);
const preparingApproval = ref(false);
const rejectingKey = ref('');
const memberModalsRef = ref(null);
const exitDialogRef = ref(null);

const importFileRef = ref(null);
const aliasDialogRef = ref(null);

const aliasLabels = computed(() => ({
  groupTitle: props.t.tnAddGroup,
  groupName: props.t.tnGroupsTitle,
  nodes: props.t.tnPickNodes,
  extraSelectors: `${props.t.tnTags} / CIDR`,
  hostTitle: props.t.tnAddHost,
  hostName: props.t.tnHostsTitle,
  cidr: 'IP / CIDR',
  cancel: props.t.dlgCancel,
  save: props.t.tnSaveRule,
}));

const memberTableLabels = computed(() => ({
  title: props.t.tnApprovedMembers,
  searchPlaceholder: props.t.memSearchPlaceholder,
  colNode: props.t.colNode,
  colOverlay: props.t.colOverlay,
  colTags: props.t.tnTags,
  colRoutes: props.t.tnRoutes,
  colActions: props.t.colActions,
  setupExit: props.t.exitSetup.title,
  exitShort: props.t.memExitShort || props.t.exitSetup.title,
  edit: props.t.tnEdit,
  remove: props.t.tnRevoke,
  empty: props.t.memEmptyList,
  emptyNoMatch: props.t.memEmptyNoMatch,
}));

const dnsLabels = computed(() => ({
  enableMagicDNS: props.t.tnDnsEnable,
  magicDNSSuffix: props.t.tnDnsSuffix,
  upstreamDns: props.t.tnDnsServers,
  primaryStun: props.t.tnStunPrimary,
  secondaryStun: props.t.tnStunAlt,
}));

const onlineByKey = computed(() => {
  const peers = props.status?.peers;
  if (!Array.isArray(peers) || !peers.length) return null;
  const map = {};
  for (const p of peers) {
    const key = p.nodePublicKey || p.nodeKey;
    if (key) map[key] = Boolean(p.online);
  }
  return map;
});

const keysLabels = computed(() => ({
  title: props.t.tnKeyCreateTitle,
  subtitle: props.t.keySubtitle,
  quickBtn: props.t.keyQuickBtn,
  quickNotePrefix: 'quick-join',
  createBtn: props.t.keyCustomBtn || props.t.tnKeyIssue,
  searchPlaceholder: props.t.keySearchPlaceholder,
  searchAria: props.t.keySearchPlaceholder,
  filterAria: props.t.keyFilterAria,
  allStatuses: props.t.keyAllStatuses,
  stateActive: props.t.keyStateActive,
  stateUsed: props.t.keyStateUsed,
  stateExpired: props.t.keyStateExpired,
  stateRevoked: props.t.keyStateRevoked,
  loading: '...',
  colNoteId: props.t.keyColNoteId,
  colStatus: props.t.keyColStatus,
  colTypeUses: props.t.keyColTypeUses,
  colExpires: props.t.keyColExpires,
  colActions: props.t.colActions,
  notProvided: props.t.diffNone,
  typeDirect: props.t.keyTypeSingle,
  typeReusable: props.t.keyTypeReusable,
  typeSingle: props.t.keyTypeSingle,
  usesTemplate: props.t.keyUsesTpl,
  revoke: props.t.tnKeyRevoke,
  emptyNoMatch: props.t.keyEmptyNoMatch,
  emptyDefault: props.t.keyEmptyDefault,
  createTitle: props.t.tnKeyCreateTitle,
  noteLabel: props.t.tnKeyLabel,
  notePlaceholder: props.t.keyNotePlaceholder,
  ttlDirectLabel: props.t.keyTtlDirectLabel,
  ttlNormalLabel: props.t.tnKeyTtl,
  preset1h: props.t.keyPreset1h,
  preset24h: props.t.keyPreset24h,
  preset7d: props.t.keyPreset7d,
  preset30d: props.t.keyPreset30d,
  reusableLabel: props.t.tnKeyReusable,
  cancel: props.t.dlgCancel,
  generateBtn: props.t.tnKeyIssue,
  revealTitle: props.t.tnKeyCreateTitle,
  revealWarn: props.t.keyRevealWarn,
  keyLabel: props.t.keyLabelText,
  copyKeyLabel: props.t.keyLabelText,
  joinCmdLabel: props.t.keyJoinCmdLabel,
  copyJoinCmdLabel: props.t.keyJoinCmdCopy,
  trustActionLabel: props.t.tnExportTrust,
  close: props.t.keyCloseBtn,
  copy: props.t.keyCopyText,
  copied: props.t.keyCopiedText,
  copyFailed: props.t.keyCopyFailed,
}));

const requests = ref([]);
const keys = ref([]);
const loadingReq = ref(false);
let keyListRequest = 0;

const groupEntries = computed(() => Object.entries(policy.acl.groups || {}));
const hostEntries = computed(() => Object.entries(policy.acl.hosts || {}));
const allowCount = computed(() => (policy.acl.acls || []).filter((r) => (r.action || 'accept') === 'accept').length);
const dropCount = computed(() => (policy.acl.acls || []).filter((r) => r.action === 'drop').length);
const totalPolicyHits = computed(() => props.status?.gatewayProxiedPkts ?? null);
const dropPolicyHits = computed(() => {
  const { aclDroppedIn: inbound, aclDroppedOut: outbound } = props.status || {};
  return Number.isFinite(inbound) && Number.isFinite(outbound) ? inbound + outbound : null;
});

const nameserversText = computed({
  get: () => (policy.dns.nameservers || []).join('\n'),
  set: (v) => {
    policy.dns.nameservers = String(v || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    dirty.value = true;
  },
});

function parseCsv(text) {
  return String(text || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildCleanPolicy() {
  const out = {
    overlay: policy.overlay,
    members: policy.members.map((m) => {
      const item = {
        id: Number(m.id),
        name: String(m.name || '').trim(),
        nodeKey: String(m.nodeKey || '').trim(),
        ipv4: String(m.ipv4 || '').trim(),
      };
      if (m.ipv6) item.ipv6 = String(m.ipv6).trim();
      if (m.tags?.length) item.tags = m.tags;
      if (m.routes?.length) item.routes = m.routes;
      return item;
    }),
    acl: {
      ...(Object.keys(policy.acl.groups || {}).length ? { groups: policy.acl.groups } : {}),
      ...(Object.keys(policy.acl.hosts || {}).length ? { hosts: policy.acl.hosts } : {}),
      acls: (policy.acl.acls || []).map((r) => ({
        action: r.action || 'accept',
        proto: r.proto || '*',
        src: Array.isArray(r.src) ? r.src : parseCsv(r.src),
        dst: Array.isArray(r.dst) ? r.dst : parseCsv(r.dst),
      })),
    },
    dns: {
      enableMagicDNS: Boolean(policy.dns.enableMagicDNS),
      magicDNSSuffix: policy.dns.magicDNSSuffix || 'ack.internal',
      ...(policy.dns.nameservers?.length ? { nameservers: policy.dns.nameservers } : {}),
    },
  };
  if (policy.autoIPv6) out.autoIPv6 = true;
  if (policy.stunAddr) out.stunAddr = policy.stunAddr;
  if (policy.stunAltAddr) out.stunAltAddr = policy.stunAltAddr;
  return out;
}

function syncRawFromPolicy() {
  rawJsonText.value = JSON.stringify(buildCleanPolicy(), null, 2);
  jsonError.value = '';
}

function hydratePolicy(src, { saveBaseline = false } = {}) {
  if (!src) return;
  policy.overlay = src.overlay ? { ...src.overlay } : policy.overlay;
  policy.members = (src.members || []).map((m) => ({
    id: m.id,
    name: m.name || '',
    nodeKey: m.nodeKey || '',
    ipv4: m.ipv4 || '',
    ipv6: m.ipv6 || '',
    tags: Array.isArray(m.tags) ? [...m.tags] : [],
    routes: Array.isArray(m.routes) ? [...m.routes] : [],
  }));
  policy.acl = {
    groups: src.acl?.groups ? JSON.parse(JSON.stringify(src.acl.groups)) : {},
    hosts: src.acl?.hosts ? { ...src.acl.hosts } : {},
    acls: (src.acl?.acls || []).map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: Array.isArray(r.src) ? [...r.src] : [],
      dst: Array.isArray(r.dst) ? [...r.dst] : [],
    })),
  };
  policy.dns = {
    enableMagicDNS: src.dns?.enableMagicDNS !== false,
    magicDNSSuffix: src.dns?.magicDNSSuffix || 'ack.internal',
    nameservers: Array.isArray(src.dns?.nameservers) ? [...src.dns.nameservers] : [],
  };
  policy.autoIPv6 = src.autoIPv6 === true;
  policy.stunAddr = src.stunAddr || '';
  policy.stunAltAddr = src.stunAltAddr || '';
  dirty.value = false;
  syncRawFromPolicy();
  if (saveBaseline) {
    publishedBaseline.value = JSON.parse(JSON.stringify(buildCleanPolicy()));
  }
}

async function loadTrustedState() {
  loading.value = true;
  try {
    const st = await props.bridge.trustedStatus();
    paired.value = Boolean(st?.paired);
    version.value = policyVersionText(st?.versionText ?? st?.version);
    expiresAt.value = st?.expiresAt || '';
    trustObj.value = st?.trust || null;
    pairServer.value = st?.serverUrl || props.serverUrl || '';
    if (st?.policy) hydratePolicy(st.policy, { saveBaseline: true });
    if (paired.value) await Promise.all([loadRequests(), loadKeys()]);
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    loading.value = false;
  }
}

async function loadRequests() {
  loadingReq.value = true;
  try {
    const res = await props.bridge.trustedRequests(pairServer.value || props.serverUrl);
    if (res?.ok && Array.isArray(res.items)) requests.value = res.items;
  } finally {
    loadingReq.value = false;
  }
}

async function loadKeys() {
  const request = ++keyListRequest;
  try {
    const res = await props.bridge.trustedKeys(pairServer.value || props.serverUrl);
    if (request === keyListRequest && res?.ok && Array.isArray(res.items)) keys.value = res.items;
  } catch {
    // ignore
  }
}

async function handlePair() {
  pairing.value = true;
  try {
    const res = await props.bridge.trustedPair(pairCode.value, pairServer.value || props.serverUrl);
    if (!res?.ok) {
      emit('notify', { text: res?.error || 'Pairing failed', err: true });
      return;
    }
    pairCode.value = '';
    emit('notify', { text: res.message || props.t.tnPairedOk });
    await loadTrustedState();
  } finally {
    pairing.value = false;
  }
}

function commitChange() {
  if (immediateDisabled.value) return false;
  return executePublish(publishedBaseline.value);
}

function selectPolicyTab(tab) {
  if (dirty.value && tab !== subTab.value) {
    emit('notify', { text: props.t.polFinishEdits });
    return;
  }
  subTab.value = tab;
}

// Group & Host modals
function openGroupModal(existingName = '') {
  if (immediateDisabled.value) return;
  aliasDialogRef.value?.openGroup(existingName);
}

function saveGroupModal(key, values) {
  if (immediateDisabled.value) return;
  policy.acl.groups[key] = values;
  void commitChange();
}

function deleteGroup(name) {
  if (immediateDisabled.value) return;
  delete policy.acl.groups[name];
  void commitChange();
}

function openHostModal(existingName = '') {
  if (immediateDisabled.value) return;
  aliasDialogRef.value?.openHost(existingName);
}

function saveHostModal(name, cidr) {
  if (immediateDisabled.value) return;
  policy.acl.hosts[name] = cidr;
  void commitChange();
}

function deleteHost(name) {
  if (immediateDisabled.value) return;
  delete policy.acl.hosts[name];
  void commitChange();
}

// Keys handlers
async function createEnrollmentKey({ label, reusable, ttlHours }) {
  const res = await props.bridge.trustedKeyCreate(
    label || 'device',
    reusable,
    ttlHours,
    pairServer.value || props.serverUrl,
  );
  if (!res?.ok) {
    throw new Error(res?.error || 'Key creation failed');
  }
  return res.key?.key || res.key?.secret || JSON.stringify(res.key);
}

async function handleRevokeKey(k) {
  const res = await props.bridge.trustedKeyRevoke(k.id, pairServer.value || props.serverUrl);
  if (!res?.ok) {
    emit('notify', { text: res?.error || 'Revoke failed', err: true });
    return;
  }
  await loadKeys();
}

function suggestedMemberName(hostname) {
  const label = String(hostname || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-').slice(0, 63).replace(/^-+|-+$/g, '');
  const baseName = label && label !== 'localhost' ? label : 'node';
  const names = new Set(policy.members.map((member) => member.name));
  let name = baseName;
  for (let n = 2; names.has(name); n++) {
    const suffix = `-${n}`;
    name = baseName.slice(0, 63 - suffix.length).replace(/-+$/, '') + suffix;
  }
  return name;
}

async function openApproveModal(req, quick = false) {
  if (immediateDisabled.value || preparingApproval.value || policy.members.some((member) => member.nodeKey === req.nodeKey)) return;
  preparingApproval.value = true;
  const base = version.value;
  try {
    const input = JSON.stringify({
      nodeKey: req.nodeKey,
      name: suggestedMemberName(req.hostname),
      draft: buildCleanPolicy(),
    });
    const result = await props.bridge.trustedPrepareMember(input, pairServer.value || props.serverUrl);
    if (!result?.ok || !result.member) throw new Error(result?.error || props.t.memPrepareFailed);
    if (subTab.value === 'members' && version.value === base && !immediateDisabled.value) {
      memberModalsRef.value?.openApprove(req, result.member, quick);
    }
  } catch (err) {
    emit('notify', { text: err.message, err: true });
  } finally {
    preparingApproval.value = false;
  }
}

async function handleRejectRequest(req) {
  if (!req?.nodeKey || rejectingKey.value || typeof props.bridge.trustedRequestReject !== 'function') return;
  const label = req.hostname || String(req.nodeKey).slice(0, 18);
  const prompt = (props.t.memRejectConfirm || 'Reject and block {0}?').replace('{0}', label);
  if (!window.confirm(prompt)) return;
  rejectingKey.value = req.nodeKey;
  try {
    const res = await props.bridge.trustedRequestReject(req.nodeKey, pairServer.value || props.serverUrl);
    if (!res?.ok) throw new Error(res?.error || props.t.memRejectFailed || 'Reject failed');
    emit('notify', { text: props.t.memRejectedToast || 'Join request rejected' });
    await loadRequests();
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    rejectingKey.value = '';
  }
}

function applyApprovedMember({ id, req, name, ipv4, ipv6, tags, routes }) {
  if (immediateDisabled.value || policy.members.some((member) => member.nodeKey === req.nodeKey)) return;
  policy.members.push({
    id,
    name,
    nodeKey: req.nodeKey,
    ipv4,
    ipv6,
    tags,
    routes,
  });
  void commitChange();
}

function openEditMemberModal(member, idx) {
  if (immediateDisabled.value) return;
  memberModalsRef.value?.openEditMember(member, idx);
}

function openExitSetup(member) {
  if (immediateDisabled.value) return;
  exitDialogRef.value?.open(member, policy.members, async (selected) => {
    if (immediateDisabled.value) throw new Error(props.t.memPublishFailed);
    const next = policyWithIPv4Exit(policy, member.nodeKey, selected);
    if (!next) throw new Error(props.t.exitSetup.invalid);
    if (next === policy) return;
    policy.members = next.members;
    policy.acl = next.acl;
    if (!await commitChange()) throw new Error(props.t.memPublishFailed);
  });
}

function applyEditedMember({ idx, name, ipv4, ipv6, tags, routes }) {
  if (immediateDisabled.value || idx < 0 || idx >= policy.members.length) return;
  policy.members[idx] = { ...policy.members[idx], name, ipv4, ipv6, tags, routes };
  void commitChange();
}

function removeMember(nodeKey) {
  if (immediateDisabled.value) return;
  const idx = policy.members.findIndex((member) => member.nodeKey === nodeKey);
  if (idx < 0) return;
  policy.members.splice(idx, 1);
  void commitChange();
}

function discardChanges() {
  if (policyBusy.value || !publishedBaseline.value) return;
  hydratePolicy(publishedBaseline.value);
  emit('notify', { text: props.t.polDiscarded });
}

async function handlePublish() {
  if (!hasSignedVersion.value || policyBusy.value) return false;
  if (subTab.value === 'json') {
    try {
      const parsed = JSON.parse(rawJsonText.value);
      hydratePolicy(parsed);
      dirty.value = true;
    } catch (e) {
      jsonError.value = String(e.message || e);
      return false;
    }
  }
  return executePublish();
}

async function executePublish(rollback = null) {
  publishing.value = true;
  try {
    const json = JSON.stringify(buildCleanPolicy());
    const res = await props.bridge.trustedApply(json, validFor.value, pairServer.value || props.serverUrl, version.value);
    if (!res?.ok) {
      throw new Error(res?.error || props.t.memPublishFailed);
    }
    await loadTrustedState();
    emit('notify', { text: props.t.tnPublishSuccess });
    emit('published');
    return true;
  } catch (err) {
    if (rollback) hydratePolicy(rollback);
    emit('notify', { text: String(err?.message || err), err: true });
    return false;
  } finally {
    publishing.value = false;
  }
}

async function handleRenew() {
  if (policyBusy.value || dirty.value) return;
  renewing.value = true;
  try {
    const res = await props.bridge.trustedRenew(validFor.value, pairServer.value || props.serverUrl);
    if (!res?.ok) {
      emit('notify', { text: res?.error || 'Renew failed', err: true });
      return;
    }
    emit('notify', { text: props.t.tnRenewSuccess });
    await loadTrustedState();
  } finally {
    renewing.value = false;
  }
}

function copyTrustJson() {
  if (!trustObj.value) return;
  emit('copy', JSON.stringify(trustObj.value, null, 2));
}

function exportPolicyJsonFile() {
  downloadText(
    JSON.stringify(buildCleanPolicy(), null, 2),
    'acktier-policy.json',
    'application/json',
  );
}

function triggerImportPolicy() {
  importFileRef.value?.click();
}

async function handleImportPolicyFile(ev) {
  const file = ev.target?.files?.[0];
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    if (subTab.value !== 'json') return;
    if (policyBusy.value) throw new Error(props.t.tnPublishing);
    hydratePolicy(parsed);
    dirty.value = true;
    emit('notify', { text: props.t.polImportOk });
  } catch {
    emit('notify', { text: props.t.polImportErr, err: true });
  } finally {
    ev.target.value = '';
  }
}

function memberLabel(sel) {
  const m = String(sel || '').match(/^node:(\d+)$/i);
  if (!m) return sel;
  const found = policy.members.find((x) => Number(x.id) === Number(m[1]));
  return found ? `${found.name} (${sel})` : sel;
}

watch(subTab, (next) => {
  if (next === 'json') syncRawFromPolicy();
});

onMounted(loadTrustedState);
</script>

<template>
  <div class="policy-page">
    <!-- UNPAIRED STATE -->
    <section v-if="!paired && !loading" class="sheet pane-block pair-pane">
      <h2 class="sec-heading">{{ t.tnUnpairedTitle }}</h2>
      <p class="sec-desc" style="max-width: 62ch;">{{ t.tnUnpairedDesc }}</p>

      <form class="pair-form" @submit.prevent="handlePair">
        <div class="field-group">
          <label class="field-label" for="tn-srv">{{ t.lblServerUrl }}</label>
          <input id="tn-srv" v-model="pairServer" type="url" class="field-input" required placeholder="https://mesh.example.com:8443" />
        </div>
        <div class="field-group">
          <label class="field-label" for="tn-code">{{ t.tnPairCode }}</label>
          <input id="tn-code" v-model="pairCode" type="text" class="field-input mono" required minlength="32" maxlength="64" placeholder="32-character code from /admin/" />
        </div>
        <button type="submit" class="btn btn-primary" :disabled="pairing">
          {{ pairing ? t.tnPairing : t.tnPairBtn }}
        </button>
      </form>
    </section>

    <!-- PAIRED TRUSTED NODE STUDIO -->
    <template v-else>
      <!-- Top 5 Floating Policy KPI Cards -->
      <PolicyTopKpis
        :t="t"
        :simulate-hits="bridge.mode === 'sim'"
        :signed="hasSignedVersion"
        :expired="expired"
        :rule-count="policy.acl.acls.length"
        :allow-count="allowCount"
        :drop-count="dropCount"
        :group-count="groupEntries.length"
        :host-count="hostEntries.length"
        :member-count="policy.members.length"
        :total-hits="totalPolicyHits"
        :drop-hits="dropPolicyHits"
      />

      <p v-if="policyBusy" class="pane-block sec-desc" role="status">{{ t.tnPublishing }}</p>
      <div class="pol-studio" :inert="policyBusy">
          <div class="sheet pol-main">
            <div class="pane-block sub-bar">
              <div class="seg-control" role="tablist" :aria-label="t.navPolicy">
                <button
                  v-for="item in [
                    { id: 'acl', label: `${t.tnSubAcl} (${policy.acl.acls.length})` },
                    { id: 'members', label: `${t.tnSubMembers} (${policy.members.length})` },
                    { id: 'keys', label: `${t.tnSubKeys} (${keys.length})` },
                    { id: 'dns', label: t.tnSubDns },
                    { id: 'json', label: t.tnSubJson },
                  ]"
                  :key="item.id"
                  type="button"
                  role="tab"
                  :aria-selected="subTab === item.id"
                  class="seg-option"
                  :class="{ active: subTab === item.id }"
                  @click="selectPolicyTab(item.id)"
                >
                  {{ item.label }}
                </button>
              </div>
            </div>

            <!-- Signing metadata and draft actions -->
            <div class="sign-strip num">
              <div class="sign-meta">
                <span v-if="trustObj?.publicKey">{{ t.tnPubKey }}: <strong>{{ trustObj.publicKey.slice(0, 18) }}…</strong></span>
                <span v-if="expiresAt">{{ expiresAt.slice(0, 16).replace('T', ' ') }} UTC</span>
                <span v-if="dirty" class="dirty-note">· {{ t.tnDirtyHint }}</span>
              </div>
              <div class="sign-ops">
                <select v-model="validFor" class="field-select ttl-select num" :aria-label="t.tnValidFor">
                  <option value="24h">24h</option>
                  <option value="168h">7d</option>
                  <option value="720h">30d</option>
                </select>
                <button type="button" class="btn-link" @click="copyTrustJson">{{ t.tnExportTrust }}</button>
                <button type="button" class="btn-link" :disabled="dirty || publishing || renewing" @click="handleRenew">{{ t.tnRenew }}</button>
                <button v-if="dirty && publishedBaseline" type="button" class="btn-link danger" @click="discardChanges">{{ t.polDiscardBtn }}</button>
                <button v-if="dirty" type="button" class="btn btn-primary btn-sm" :disabled="publishing || !hasSignedVersion" @click="handlePublish">
                  {{ publishing ? t.tnPublishing : t.tnPublish }}
                </button>
              </div>
            </div>
            <p v-if="paired && !loading && !version" class="pane-block sec-desc" role="status">{{ t.tnVersionUnavailable }}</p>

            <!-- SUB-TAB 1: CLEAN ACL TABLE -->
            <template v-if="subTab === 'acl'">
              <AclSmartEditor
                :policy="policy"
                :simulate-hits="bridge.mode === 'sim'"
                :base-policy="publishedBaseline"
                :dirty="dirty"
                :disabled="immediateDisabled"
                :t="t"
                :total-hits="totalPolicyHits"
                :drop-hits="dropPolicyHits"
                @dirty="commitChange"
                @notify="(m) => emit('notify', m)"
              />
            </template>

      <!-- SUB-TAB 2: MEMBERS & JOIN REQUESTS -->
      <div v-else-if="subTab === 'members'" class="members-workspace">
        <section class="pane-block member-requests">
          <div class="section-bar">
            <h3 class="sub-heading">{{ t.tnPendingTitle }} ({{ requests.length }})</h3>
            <button type="button" class="btn btn-sm" :disabled="loadingReq" @click="loadRequests">{{ t.tnRefreshReq }}</button>
          </div>
          <p class="sec-desc requests-note">{{ requests.length ? t.tnPendingHint : t.tnPendingEmpty }}</p>
          <ul v-if="requests.length" class="requests-list">
            <li v-for="req in requests" :key="req.nodeKey" class="request-item">
              <div class="request-meta">
                <strong>{{ req.hostname || req.id }}</strong>
                <code class="mono sec-desc" :title="t.tnPubKey">{{ String(req.nodeKey || '').slice(0, 24) }}…</code>
                <span v-if="req.os" class="sec-desc">{{ req.os }}</span>
              </div>
              <div v-if="req.advertisedRoutes?.length" class="chip-row" :aria-label="t.tnRoutes">
                <code v-for="route in req.advertisedRoutes" :key="route" class="mini-chip">{{ route }}</code>
              </div>
              <div class="request-actions">
                <button type="button" class="btn btn-primary btn-sm" :disabled="immediateDisabled || preparingApproval || rejectingKey === req.nodeKey" @click="openApproveModal(req, true)">{{ t.memQuickApprove || t.memReviewBtn }}</button>
                <button type="button" class="btn btn-sm" :disabled="immediateDisabled || preparingApproval || rejectingKey === req.nodeKey" @click="openApproveModal(req)">{{ t.memCustomizeBtn || t.tnEdit }}</button>
                <button v-if="typeof bridge.trustedRequestReject === 'function'" type="button" class="btn btn-sm btn-danger" :disabled="preparingApproval || rejectingKey === req.nodeKey" @click="handleRejectRequest(req)">{{ t.memRejectBtn || 'Reject' }}</button>
              </div>
            </li>
          </ul>
        </section>

        <PolicyMembersTable
          class="members-table"
          :members="policy.members"
          :online-by-key="onlineByKey"
          :labels="memberTableLabels"
          @edit="openEditMemberModal"
          @remove="(member) => memberModalsRef?.openRemoveMember(member)"
          @setup-exit="openExitSetup"
        />
      </div>

      <!-- SUB-TAB 3: SHARED ENROLLMENT KEYS PANEL -->
      <EnrollmentKeysPanel
        v-else-if="subTab === 'keys'"
        :keys="keys"
        :loading="loading"
        :framed="false"
        :allow-direct-invite="false"
        :show-trust-action="Boolean(trustObj)"
        :server-url="pairServer || serverUrl || 'https://ctrl.acktier.net:443'"
        :create-key="createEnrollmentKey"
        :revoke-key="handleRevokeKey"
        :labels="keysLabels"
        @created="loadKeys"
        @copy="emit('notify', { text: t.copyOk })"
        @trust-action="copyTrustJson"
      />

      <!-- SUB-TAB 4: SHARED DNS & STUN FORM -->
      <template v-else-if="subTab === 'dns'">
        <section class="pane-block">
          <PolicyDnsForm
            v-model:enable-magic-d-n-s="policy.dns.enableMagicDNS"
            v-model:magic-d-n-s-suffix="policy.dns.magicDNSSuffix"
            v-model:nameservers-text="nameserversText"
            v-model:stun-addr="policy.stunAddr"
            v-model:stun-alt-addr="policy.stunAltAddr"
            :labels="dnsLabels"
            @change="dirty = true"
          />
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px;">
            <button v-if="dirty && publishedBaseline" type="button" class="btn-link danger" @click="discardChanges">{{ t.polDiscardBtn }}</button>
            <button type="button" class="btn btn-primary btn-sm" :disabled="publishing || !dirty || !hasSignedVersion" @click="handlePublish">
              {{ publishing ? t.tnPublishing : t.tnPublish }}
            </button>
          </div>
        </section>
      </template>

      <!-- SUB-TAB 5: RAW POLICY.JSON -->
      <template v-else-if="subTab === 'json'">
        <section class="pane-block">
          <div class="section-bar" style="margin-bottom: 12px;">
            <p class="sec-desc">{{ t.tnJsonHint }}</p>
            <div class="policy-file-ops">
              <button type="button" class="btn btn-sm" @click="triggerImportPolicy">{{ t.polImportPolicy }}</button>
              <button type="button" class="btn btn-sm" @click="exportPolicyJsonFile">{{ t.polExportJson }}</button>
              <input ref="importFileRef" type="file" accept=".json,application/json" hidden @change="handleImportPolicyFile" />
            </div>
          </div>
          <dl v-if="hasSignedVersion" class="kv-list num">
            <div class="kv-row">
              <dt class="kv-key">{{ t.tnVersion }}</dt>
              <dd class="kv-val">
                <code class="mono" style="overflow-wrap: anywhere;">{{ version }}</code>
                <button type="button" class="btn-link accent" @click="emit('copy', version)">{{ t.logsCopy }}</button>
              </dd>
            </div>
          </dl>
          <textarea v-model="rawJsonText" rows="16" class="field-textarea mono" @input="dirty = true"></textarea>
          <p v-if="jsonError" style="color: var(--status-err); margin: 8px 0 0; font-size: var(--text-sm);">{{ jsonError }}</p>
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 12px;">
            <button v-if="dirty && publishedBaseline" type="button" class="btn-link danger" @click="discardChanges">{{ t.polDiscardBtn }}</button>
            <button type="button" class="btn btn-primary btn-sm" :disabled="publishing || !hasSignedVersion" @click="handlePublish">
              {{ publishing ? t.tnPublishing : t.tnPublish }}
            </button>
          </div>
        </section>
      </template>
          </div>

          <!-- Separate floating Groups & Hosts card directly below ACL table -->
          <div v-if="subTab === 'acl'" class="sheet alias-split">
            <section class="pane-block alias-col">
              <div class="section-bar">
                <h3 class="sub-heading heading-ico">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" />
                    <path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" />
                  </svg>
                  <span>{{ t.tnGroupsTitle }} ({{ groupEntries.length }})</span>
                </h3>
                <button type="button" class="btn btn-sm" @click="openGroupModal()">{{ t.tnAddGroup }}</button>
              </div>
              <div v-if="groupEntries.length" class="alias-list">
                <div v-for="[gname, gvals] in groupEntries" :key="gname" class="alias-item">
                  <div class="alias-main">
                    <div class="alias-title-row">
                      <code class="alias-key">{{ gname }}</code>
                      <span class="alias-cnt num">{{ (gvals || []).length }}</span>
                    </div>
                    <div v-if="gvals?.length" class="alias-chips">
                      <span v-for="(item, gi) in gvals" :key="gi" class="alias-chip">{{ memberLabel(item) }}</span>
                    </div>
                    <span v-else class="sec-desc">—</span>
                  </div>
                  <div class="alias-ops">
                    <button type="button" class="btn-link accent" @click="openGroupModal(gname)">{{ t.tnEdit }}</button>
                    <button type="button" class="btn-link danger" @click="deleteGroup(gname)">{{ t.tnRevoke }}</button>
                  </div>
                </div>
              </div>
              <p v-else class="sec-desc" style="margin-top: 10px;">—</p>
            </section>

            <section class="pane-block alias-col">
              <div class="section-bar">
                <h3 class="sub-heading heading-ico">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8M12 17v4" />
                  </svg>
                  <span>{{ t.tnHostsTitle }} ({{ hostEntries.length }})</span>
                </h3>
                <button type="button" class="btn btn-sm" @click="openHostModal()">{{ t.tnAddHost }}</button>
              </div>
              <div v-if="hostEntries.length" class="alias-list num">
                <div v-for="[hname, hcidr] in hostEntries" :key="hname" class="alias-item is-host">
                  <div class="alias-main is-inline">
                    <code class="alias-key is-host">{{ hname }}</code>
                    <code class="cidr-chip">{{ hcidr }}</code>
                  </div>
                  <div class="alias-ops">
                    <button type="button" class="btn-link accent" @click="openHostModal(hname)">{{ t.tnEdit }}</button>
                    <button type="button" class="btn-link danger" @click="deleteHost(hname)">{{ t.tnRevoke }}</button>
                  </div>
                </div>
              </div>
              <p v-else class="sec-desc" style="margin-top: 10px;">—</p>
            </section>
          </div>
      </div>
    </template>

    <!-- MODAL: ADD / EDIT GROUP & HOST ALIAS -->
    <AclGroupHostDialogs
      ref="aliasDialogRef"
      :members="policy.members || []"
      :groups="policy.acl?.groups || {}"
      :hosts="policy.acl?.hosts || {}"
      :labels="aliasLabels"
      @save-group="saveGroupModal"
      @save-host="saveHostModal"
    />

    <PolicyMemberModals
      ref="memberModalsRef"
      :t="t"
      :publishing="policyBusy"
      @approve="applyApprovedMember"
      @save-member="applyEditedMember"
      @remove-member="removeMember"
      @copy="(v) => emit('copy', v)"
    />
    <PolicyExitDialog ref="exitDialogRef" :labels="t.exitSetup" />
  </div>
</template>

<style scoped>
.pair-pane { max-width: 580px; }
.pair-form { margin-top: 16px; }
.policy-page, .pol-studio { display: flex; flex-direction: column; gap: var(--panel-gap); }
.pol-studio { min-width: 0; }
.pol-main { min-width: 0; }

.sign-strip {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  padding: 8px var(--panel-inset);
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  font-size: 0.75rem;
  color: var(--text-muted);
}
.sign-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; }
.sign-ops,
.policy-file-ops { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.btn-sm { padding: 5px 11px; font-size: 0.76rem; }
.ttl-select {
  width: auto !important;
  height: 28px !important;
  line-height: 26px !important;
  padding: 0 24px 0 8px !important;
  font-size: 0.75rem;
}
.dirty-note { color: var(--status-warn); font-weight: 600; }
.sub-bar {
  padding-top: 10px;
  padding-bottom: 10px;
  background: var(--bg-surface);
}
.section-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}
.sub-heading {
  margin: 0;
  font-size: var(--text-body);
  font-weight: 700;
}
.heading-ico { display: inline-flex; align-items: center; gap: 7px; color: var(--text-main); }
.heading-ico svg { color: var(--text-muted); flex-shrink: 0; }
.members-workspace { display: grid; grid-template-columns: minmax(0, 1fr); }
.members-workspace > .pane-block { min-width: 0; border-block-end: 0; }
.members-workspace > .members-table { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 1020px) {
  .members-workspace { grid-template-columns: minmax(0, 1fr) minmax(285px, 30%); }
  .members-workspace > .members-table { grid-area: 1 / 1; border-block-start: 0; }
  .member-requests { grid-area: 1 / 2; border-inline-start: 1px solid var(--border-hairline); }
}
.requests-note { margin: 6px 0 0; }
.requests-list { list-style: none; margin: 10px 0 0; padding: 0; }
.request-item { display: grid; gap: 6px; padding: 8px 0; border-block-start: 1px solid var(--border-hairline); }
.request-item:last-child { padding-block-end: 0; }
.request-meta, .request-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; }
.request-meta > * { min-width: 0; overflow-wrap: anywhere; }
.alias-split { display: grid; grid-template-columns: minmax(0, 1fr); }
.alias-col { border-block-end: 0; }
.alias-col + .alias-col { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 780px) {
  .alias-split { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .alias-col + .alias-col { border-block-start: 0; border-inline-start: 1px solid var(--border-hairline); }
}
.alias-list { display: flex; flex-direction: column; margin-top: 10px; }
.alias-item { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--border-hairline); }
.alias-item.is-host { align-items: center; }
.alias-item:last-child { border-bottom: none; padding-bottom: 0; }
.alias-main { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 6px; }
.alias-main.is-inline { flex-direction: row; flex-wrap: wrap; align-items: center; gap: 8px; }
.alias-title-row { display: flex; align-items: center; gap: 6px; }
.alias-key { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.76rem; font-weight: 700; background: color-mix(in srgb, var(--accent) 10%, var(--bg-panel-alt)); border: 1px solid color-mix(in srgb, var(--accent) 26%, var(--border-hairline)); color: var(--text-main); }
.alias-key.is-host { background: var(--bg-panel-alt); border-color: var(--border-hairline); }
.alias-cnt { font-size: 0.68rem; font-weight: 700; color: var(--text-muted); padding: 1px 6px; border-radius: 999px; background: color-mix(in srgb, var(--text-main) 6%, transparent); }
.alias-chips { display: flex; flex-wrap: wrap; gap: 5px; }
.alias-chip, .cidr-chip { display: inline-flex; align-items: center; white-space: nowrap; padding: 2px 7px; border-radius: 6px; font-size: 0.74rem; background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); color: var(--text-main); }
.cidr-chip { font-family: var(--font-mono, ui-monospace, monospace); color: var(--text-muted); }
.alias-ops { flex-shrink: 0; display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; }
.mini-chip { display: inline-block; padding: 1px 7px; border-radius: 5px; font-size: 0.72rem; background: var(--bg-subtle); border: 1px solid var(--border-hairline); color: var(--text-main); }
</style>
