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
import { computePolicyDiff } from '../utils/aclPolicy.js';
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
const memberModalsRef = ref(null);
const exitDialogRef = ref(null);
let reviewedPublish;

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
  colNode: props.t.colNode,
  colOverlay: props.t.colOverlay,
  colTags: props.t.tnTags,
  colRoutes: props.t.tnRoutes,
  colActions: props.t.colActions,
  setupExit: props.t.exitSetup.title,
  edit: props.t.tnEdit,
  remove: props.t.tnRevoke,
  empty: props.t.memEmptyList,
}));

const dnsLabels = computed(() => ({
  enableMagicDNS: props.t.tnDnsEnable,
  magicDNSSuffix: props.t.tnDnsSuffix,
  upstreamDns: props.t.tnDnsServers,
  primaryStun: props.t.tnStunPrimary,
  secondaryStun: props.t.tnStunAlt,
}));

const keysLabels = computed(() => ({
  title: props.t.tnKeyCreateTitle,
  subtitle: props.t.keySubtitle,
  createBtn: props.t.tnKeyIssue,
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
const totalPolicyHits = computed(() => Number(props.status?.gatewayProxiedPkts || 0));
const dropPolicyHits = computed(() => Number(props.status?.aclDroppedIn || 0) + Number(props.status?.aclDroppedOut || 0));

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

// Group & Host modals
function openGroupModal(existingName = '') {
  aliasDialogRef.value?.openGroup(existingName);
}

function saveGroupModal(key, values) {
  policy.acl.groups[key] = values;
  dirty.value = true;
}

function deleteGroup(name) {
  delete policy.acl.groups[name];
  dirty.value = true;
}

function openHostModal(existingName = '') {
  aliasDialogRef.value?.openHost(existingName);
}

function saveHostModal(name, cidr) {
  policy.acl.hosts[name] = cidr;
  dirty.value = true;
}

function deleteHost(name) {
  delete policy.acl.hosts[name];
  dirty.value = true;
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

function allocateNextMemberIP() {
  const pool = policy.overlay?.ipv4Pool || '10.77.77.0/24';
  const prefix = pool.split('/')[0].split('.').slice(0, 3).join('.');
  const used = new Set(policy.members.map((m) => m.ipv4));
  for (let i = 1; i <= 250; i++) {
    if (i === 53) continue;
    const candidate = `${prefix}.${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return `${prefix}.100`;
}

function openApproveModal(req) {
  memberModalsRef.value?.openApprove(req, allocateNextMemberIP());
}

function applyApprovedMember({ req, name, ipv4, ipv6, tags, routes }) {
  const maxId = policy.members.reduce((acc, m) => Math.max(acc, Number(m.id || 0)), 0);
  policy.members.push({
    id: maxId + 1,
    name: name || req.hostname || `node-${maxId + 1}`,
    nodeKey: req.nodeKey,
    ipv4: ipv4 || allocateNextMemberIP(),
    ipv6: ipv6 || '',
    tags: tags || [],
    routes: routes || [],
  });
  requests.value = requests.value.filter((r) => r.nodeKey !== req.nodeKey);
  dirty.value = true;
}

function openEditMemberModal(member, idx) {
  memberModalsRef.value?.openEditMember(member, idx);
}

function openExitSetup(member) {
  exitDialogRef.value?.open(member, policy.members, (selected) => {
    const next = policyWithIPv4Exit(policy, member.nodeKey, selected);
    if (!next) throw new Error(props.t.exitSetup.invalid);
    if (next === policy) return;
    policy.members = next.members;
    policy.acl = next.acl;
    dirty.value = true;
    emit('notify', { text: props.t.exitSetup.saved });
  });
}

function applyEditedMember({ idx, name, ipv4, ipv6, tags, routes }) {
  if (idx < 0 || idx >= policy.members.length) return;
  policy.members[idx] = { ...policy.members[idx], name, ipv4, ipv6, tags, routes };
  dirty.value = true;
}

function removeMember(_member, idx) {
  policy.members.splice(idx, 1);
  dirty.value = true;
}

function discardChanges() {
  if (!publishedBaseline.value) return;
  hydratePolicy(publishedBaseline.value);
  emit('notify', { text: props.t.polDiscarded });
}

function handlePublish() {
  if (!hasSignedVersion.value) return;
  let nextPolicy;
  if (subTab.value === 'json') {
    try {
      const parsed = JSON.parse(rawJsonText.value);
      hydratePolicy(parsed);
      dirty.value = true;
      nextPolicy = buildCleanPolicy();
    } catch (e) {
      jsonError.value = String(e.message || e);
      return;
    }
  } else {
    nextPolicy = buildCleanPolicy();
  }
  const diff = computePolicyDiff(publishedBaseline.value, nextPolicy);
  reviewedPublish = { json: JSON.stringify(nextPolicy), version: version.value, validFor: validFor.value };
  memberModalsRef.value?.openPublishDiff(diff, validFor.value);
}

async function executePublish() {
  if (!reviewedPublish || publishing.value) return;
  const { json, version: base, validFor: ttl } = reviewedPublish;
  reviewedPublish = null;
  publishing.value = true;
  try {
    const res = await props.bridge.trustedApply(json, ttl, pairServer.value || props.serverUrl, base);
    if (!res?.ok) {
      emit('notify', { text: res?.error || 'Publish failed', err: true });
      return;
    }
    dirty.value = false;
    emit('notify', { text: props.t.tnPublishSuccess });
    await loadTrustedState();
    emit('published');
  } finally {
    publishing.value = false;
  }
}

async function handleRenew() {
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

      <div class="pol-studio">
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
                  @click="subTab = item.id"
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
                <button type="button" class="btn btn-primary btn-sm" :disabled="publishing || !hasSignedVersion" @click="handlePublish">
                  {{ publishing ? t.tnPublishing : t.tnPublish }}
                </button>
              </div>
            </div>
            <p v-if="paired && !loading && !version" class="pane-block sec-desc" role="status">{{ t.tnVersionUnavailable }}</p>

            <!-- SUB-TAB 1: CLEAN ACL TABLE -->
            <template v-if="subTab === 'acl'">
              <AclSmartEditor
                :policy="policy"
                :base-policy="publishedBaseline"
                :dirty="dirty"
                :t="t"
                :total-hits="totalPolicyHits"
                :drop-hits="dropPolicyHits"
                @dirty="dirty = true"
                @notify="(m) => emit('notify', m)"
              />
            </template>

      <!-- SUB-TAB 2: MEMBERS & JOIN REQUESTS -->
      <template v-else-if="subTab === 'members'">
        <section class="pane-block">
          <div class="section-bar">
            <div>
              <h3 class="sub-heading">{{ t.tnPendingTitle }}</h3>
              <p class="sec-desc">{{ t.tnPendingHint }}</p>
            </div>
            <button type="button" class="btn btn-sm" :disabled="loadingReq" @click="loadRequests">{{ t.tnRefreshReq }}</button>
          </div>

          <div v-if="requests.length" class="req-list">
            <div v-for="req in requests" :key="req.nodeKey" class="req-row">
              <div>
                <strong>{{ req.hostname || req.id }}</strong>
                <span class="sub-muted"> · {{ req.os || 'linux' }}</span>
                <div class="mono key-line">{{ req.nodeKey }}</div>
                <div v-if="req.advertisedRoutes?.length" class="chip-row">
                  <code v-for="rt in req.advertisedRoutes" :key="rt" class="mini-chip">{{ rt }}</code>
                </div>
              </div>
              <button type="button" class="btn btn-primary btn-sm" @click="openApproveModal(req)">{{ t.memReviewBtn }}</button>
            </div>
          </div>
          <p v-else class="sec-desc" style="margin-top: 10px;">{{ t.tnPendingEmpty }}</p>
        </section>

        <PolicyMembersTable
          :members="policy.members"
          :labels="memberTableLabels"
          @edit="openEditMemberModal"
          @remove="removeMember"
          @setup-exit="openExitSetup"
        />
      </template>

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
          <textarea v-model="rawJsonText" rows="18" class="field-textarea mono" @input="dirty = true"></textarea>
          <p v-if="jsonError" style="color: var(--status-err); margin: 8px 0 0; font-size: var(--text-sm);">{{ jsonError }}</p>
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
                  <span>{{ t.tnGroupsTitle }}</span>
                </h3>
                <button type="button" class="btn btn-sm" @click="openGroupModal()">{{ t.tnAddGroup }}</button>
              </div>
              <dl class="kv-list">
                <div v-for="[gname, gvals] in groupEntries" :key="gname" class="kv-row">
                  <dt class="kv-key alias-k"><strong>{{ gname }}</strong></dt>
                  <dd class="kv-val alias-val">
                    <span class="alias-desc">{{ (gvals || []).map(memberLabel).join(', ') }}</span>
                    <button type="button" class="btn-link accent" style="padding: 0 4px;" @click="openGroupModal(gname)">{{ t.tnEdit }}</button>
                    <button type="button" class="btn-link danger" style="padding: 0 4px;" @click="deleteGroup(gname)">{{ t.tnRevoke }}</button>
                  </dd>
                </div>
              </dl>
            </section>

            <section class="pane-block alias-col">
              <div class="section-bar">
                <h3 class="sub-heading heading-ico">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8M12 17v4" />
                  </svg>
                  <span>{{ t.tnHostsTitle }}</span>
                </h3>
                <button type="button" class="btn btn-sm" @click="openHostModal()">{{ t.tnAddHost }}</button>
              </div>
              <dl class="kv-list num">
                <div v-for="[hname, hcidr] in hostEntries" :key="hname" class="kv-row">
                  <dt class="kv-key alias-k"><strong>{{ hname }}</strong></dt>
                  <dd class="kv-val alias-val">
                    <span class="alias-desc">{{ hcidr }}</span>
                    <button type="button" class="btn-link accent" style="padding: 0 4px;" @click="openHostModal(hname)">{{ t.tnEdit }}</button>
                    <button type="button" class="btn-link danger" style="padding: 0 4px;" @click="deleteHost(hname)">{{ t.tnRevoke }}</button>
                  </dd>
                </div>
              </dl>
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
      :publishing="publishing"
      @approve="applyApprovedMember"
      @save-member="applyEditedMember"
      @confirm-publish="executePublish"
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
.cell-input {
  width: 100%;
  min-width: 120px;
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  font-size: var(--text-sm);
}
.alias-split {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
}
.alias-col { border-block-end: 0; }
.alias-col + .alias-col { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 780px) {
  .alias-split {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .alias-col + .alias-col {
    border-block-start: 0;
    border-inline-start: 1px solid var(--border-hairline);
  }
}
.alias-k { white-space: nowrap; flex-shrink: 0; }
.alias-desc { font-size: 0.76rem; color: var(--text-muted); text-align: left; word-break: normal; overflow-wrap: break-word; line-height: 1.45; }
.alias-val {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
  min-width: 0;
  word-break: normal;
}
.alias-val .btn-link { flex-shrink: 0; white-space: nowrap; }
.req-list { margin-top: 12px; }
.req-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-hairline);
}
.req-row:last-child { border-bottom: none; }
.key-line {
  font-size: var(--text-sm);
  color: var(--text-muted);
  word-break: break-all;
  margin-top: 3px;
}
.sub-muted {
  color: var(--text-muted);
  font-size: var(--text-sm);
  font-weight: 400;
}
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.mini-chip {
  display: inline-block; padding: 1px 7px; border-radius: 5px; font-size: 0.72rem;
  background: var(--bg-subtle); border: 1px solid var(--border-hairline); color: var(--text-main);
}
dd { margin: 0; }
</style>
