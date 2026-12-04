<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import PolicyExitDialog from '../../../../../web/shared/PolicyExitDialog.vue';
import { policyWithIPv4Exit } from '../../../../../web/shared/exit_policy.js';
import { policyVersionText } from '../../../../../web/shared/policy_version.js';
import AclSmartEditor from './AclSmartEditor.vue';
import PolicyMemberModals from './PolicyMemberModals.vue';
import PolicyMembersTable from './PolicyMembersTable.vue';
import PolicyTopKpis from './PolicyTopKpis.vue';
import { computePolicyDiff, memberSelector, mergeGroupMembers, splitGroupMembers } from '../utils/aclPolicy.js';
import { downloadText } from '../utils/download.js';
import { useDialogClose } from '../utils/useDialog.js';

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
const groupDialogRef = ref(null);
const hostDialogRef = ref(null);
const keyDialogRef = ref(null);
const closeGroupModal = useDialogClose(groupDialogRef);
const closeHostModal = useDialogClose(hostDialogRef);
const closeKeyModal = useDialogClose(keyDialogRef);

const groupForm = reactive({ name: '', selectedNodes: [], extraSelectors: '', originalByCanonical: {} });
const hostForm = reactive({ name: '', cidr: '' });
const keyForm = reactive({ label: '', reusable: false, ttlHours: 24 });

const requests = ref([]);
const keys = ref([]);
const loadingReq = ref(false);
const newlyCreatedKey = ref('');

const groupEntries = computed(() => Object.entries(policy.acl.groups || {}));
const hostEntries = computed(() => Object.entries(policy.acl.hosts || {}));
const allowCount = computed(() => (policy.acl.acls || []).filter((r) => (r.action || 'accept') === 'accept').length);
const dropCount = computed(() => (policy.acl.acls || []).filter((r) => r.action === 'drop').length);
const totalPolicyHits = computed(() => Number(props.status?.gatewayProxiedPkts || 0));
const dropPolicyHits = computed(() => Number(props.status?.aclDroppedIn || 0) + Number(props.status?.aclDroppedOut || 0));

const nameserversText = computed({
  get: () => (policy.dns.nameservers || []).join(', '),
  set: (v) => {
    policy.dns.nameservers = parseCsv(v);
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
  try {
    const res = await props.bridge.trustedKeys(pairServer.value || props.serverUrl);
    if (res?.ok && Array.isArray(res.items)) keys.value = res.items;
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

// Group modal
function openGroupModal(existingName = '') {
  if (existingName && policy.acl.groups[existingName]) {
    const { selectedNodes, extra, originalByCanonical } = splitGroupMembers(policy.acl.groups[existingName], policy.members || []);
    groupForm.name = existingName;
    groupForm.selectedNodes = selectedNodes;
    groupForm.extraSelectors = extra.join(', ');
    groupForm.originalByCanonical = originalByCanonical;
  } else {
    groupForm.name = '';
    groupForm.selectedNodes = [];
    groupForm.extraSelectors = '';
    groupForm.originalByCanonical = {};
  }
  groupDialogRef.value?.showModal();
}

async function saveGroupModal() {
  const raw = groupForm.name.trim();
  if (!raw) return;
  const key = raw.startsWith('group:') ? raw : `group:${raw}`;
  policy.acl.groups[key] = mergeGroupMembers(groupForm.selectedNodes, parseCsv(groupForm.extraSelectors), groupForm.originalByCanonical);
  dirty.value = true;
  await closeGroupModal();
}

function deleteGroup(name) {
  delete policy.acl.groups[name];
  dirty.value = true;
}

// Host modal
function openHostModal(existingName = '') {
  hostForm.name = existingName || '';
  hostForm.cidr = existingName ? policy.acl.hosts[existingName] || '' : '';
  hostDialogRef.value?.showModal();
}

async function saveHostModal() {
  const name = hostForm.name.trim();
  const cidr = hostForm.cidr.trim();
  if (!name || !cidr) return;
  policy.acl.hosts[name] = cidr;
  dirty.value = true;
  await closeHostModal();
}

function deleteHost(name) {
  delete policy.acl.hosts[name];
  dirty.value = true;
}

// Key modal
function openKeyModal() {
  keyForm.label = '';
  keyForm.reusable = false;
  keyForm.ttlHours = 24;
  keyDialogRef.value?.showModal();
}

async function submitKeyModal() {
  const res = await props.bridge.trustedKeyCreate(
    keyForm.label || 'device',
    keyForm.reusable,
    keyForm.ttlHours,
    pairServer.value || props.serverUrl,
  );
  if (!res?.ok) {
    emit('notify', { text: res?.error || 'Key creation failed', err: true });
    return;
  }
  newlyCreatedKey.value = res.key?.key || res.key?.secret || JSON.stringify(res.key);
  await closeKeyModal();
  await loadKeys();
}

async function handleRevokeKey(id) {
  const res = await props.bridge.trustedKeyRevoke(id, pairServer.value || props.serverUrl);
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

function removeMember(idx) {
  policy.members.splice(idx, 1);
  dirty.value = true;
}

function discardChanges() {
  if (!publishedBaseline.value) return;
  hydratePolicy(publishedBaseline.value);
  emit('notify', { text: props.t.polDiscarded });
}

const joinCommandSnippet = computed(() => {
  if (!newlyCreatedKey.value) return '';
  const srv = pairServer.value || props.serverUrl || 'https://ctrl.acktier.net:443';
  return `acktierd up --server ${srv} --auth-key ${newlyCreatedKey.value}`;
});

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
          :t="t"
          @edit="openEditMemberModal"
          @revoke="removeMember"
          @setup-exit="openExitSetup"
        />
      </template>

      <!-- SUB-TAB 3: ENROLLMENT KEYS (CLEAN LIST + MODAL CREATE) -->
      <template v-else-if="subTab === 'keys'">
        <section class="pane-block">
          <div class="section-bar">
            <h3 class="sub-heading">{{ t.tnKeyCreateTitle }}</h3>
            <button type="button" class="btn btn-primary btn-sm" @click="openKeyModal">{{ t.tnKeyIssue }}</button>
          </div>

          <div v-if="newlyCreatedKey" class="secret-banner">
            <span>{{ t.tnKeyCreatedNote }}</span>
            <div class="secret-row">
              <code class="mono">{{ newlyCreatedKey }}</code>
              <button type="button" class="btn-link accent" @click="emit('copy', newlyCreatedKey)">{{ t.logsCopy }}</button>
            </div>
            <div class="join-cmd-box">
              <span class="sub-muted">{{ t.keyJoinCmdLabel }}</span>
              <div class="secret-row">
                <code class="mono">{{ joinCommandSnippet }}</code>
                <button type="button" class="btn-link accent" @click="emit('copy', joinCommandSnippet)">{{ t.keyJoinCmdCopy }}</button>
              </div>
            </div>
          </div>

          <dl class="kv-list num" style="margin-top: 14px;">
            <div v-for="k in keys" :key="k.id" class="kv-row">
              <dt class="kv-key">
                <strong>{{ k.label || k.id }}</strong> · {{ k.reusable ? 'Reusable' : 'One-time' }} · Used {{ k.usedCount || 0 }}
              </dt>
              <dd class="kv-val alias-val">
                <span>{{ (k.expiresAt || '').slice(0, 16).replace('T', ' ') }}</span>
                <span v-if="k.revoked" class="sub-muted">{{ t.tnKeyRevoked }}</span>
                <button v-else type="button" class="btn-link danger" style="padding: 0 4px;" @click="handleRevokeKey(k.id)">
                  {{ t.tnKeyRevoke }}
                </button>
              </dd>
            </div>
          </dl>
        </section>
      </template>

      <!-- SUB-TAB 4: DNS & STUN -->
      <template v-else-if="subTab === 'dns'">
        <section class="pane-block" style="max-width: 620px;">
          <label class="check-line">
            <span>{{ t.tnDnsEnable }}</span>
            <input v-model="policy.dns.enableMagicDNS" type="checkbox" @change="dirty = true" />
          </label>
          <div class="field-group" style="margin-top: 14px;">
            <label class="field-label" for="tn-dns-suffix">{{ t.tnDnsSuffix }}</label>
            <input id="tn-dns-suffix" v-model="policy.dns.magicDNSSuffix" type="text" class="field-input" @input="dirty = true" />
          </div>
          <div class="field-group">
            <label class="field-label" for="tn-dns-ns">{{ t.tnDnsServers }}</label>
            <input id="tn-dns-ns" v-model="nameserversText" type="text" class="field-input num" placeholder="1.1.1.1, 223.5.5.5" />
          </div>
          <div class="field-group">
            <label class="field-label" for="tn-stun">{{ t.tnStunPrimary }}</label>
            <input id="tn-stun" v-model="policy.stunAddr" type="text" class="field-input num" placeholder="203.0.113.10:3478" @input="dirty = true" />
          </div>
          <div class="field-group">
            <label class="field-label" for="tn-stun-alt">{{ t.tnStunAlt }}</label>
            <input id="tn-stun-alt" v-model="policy.stunAltAddr" type="text" class="field-input num" placeholder="203.0.113.10:3479" @input="dirty = true" />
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

    <!-- MODAL: ADD / EDIT GROUP -->
    <dialog ref="groupDialogRef" class="cockpit-dialog" closedby="any" aria-labelledby="dlg-grp-title">
      <form class="dialog-inner" @submit.prevent="saveGroupModal">
        <h1 id="dlg-grp-title" class="dialog-title">{{ t.tnAddGroup }}</h1>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="grp-name">{{ t.tnGroupsTitle }}</label>
          <input id="grp-name" v-model="groupForm.name" type="text" class="field-input" autofocus required placeholder="group:ops" />
        </div>
        <div class="field-group" style="margin: 0;">
          <span class="field-label">{{ t.tnPickNodes }}</span>
          <div class="node-checks num">
            <template v-for="m in policy.members" :key="memberSelector(m) || m.name">
              <label v-if="memberSelector(m)" class="check-line">
                <span>{{ m.name }} ({{ memberSelector(m) }} · {{ m.ipv4 }})</span>
                <input v-model="groupForm.selectedNodes" type="checkbox" :value="memberSelector(m)" />
              </label>
            </template>
          </div>
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="grp-extra">{{ t.tnTags }} / CIDR</label>
          <input id="grp-extra" v-model="groupForm.extraSelectors" type="text" class="field-input" placeholder="tag:admin, 10.77.0.0/24" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeGroupModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ t.tnSaveRule }}</button>
        </div>
      </form>
    </dialog>

    <!-- MODAL: ADD / EDIT HOST ALIAS -->
    <dialog ref="hostDialogRef" class="cockpit-dialog" closedby="any" aria-labelledby="dlg-host-title">
      <form class="dialog-inner" @submit.prevent="saveHostModal">
        <h1 id="dlg-host-title" class="dialog-title">{{ t.tnAddHost }}</h1>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="host-name">{{ t.tnHostsTitle }}</label>
          <input id="host-name" v-model="hostForm.name" type="text" class="field-input" autofocus required placeholder="home-lan" />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="host-cidr">IP / CIDR</label>
          <input id="host-cidr" v-model="hostForm.cidr" type="text" class="field-input num" required placeholder="192.168.10.0/24" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeHostModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ t.tnSaveRule }}</button>
        </div>
      </form>
    </dialog>

    <!-- MODAL: CREATE ENROLLMENT KEY -->
    <dialog ref="keyDialogRef" class="cockpit-dialog" closedby="any" aria-labelledby="dlg-key-title">
      <form class="dialog-inner" @submit.prevent="submitKeyModal">
        <h1 id="dlg-key-title" class="dialog-title">{{ t.tnKeyCreateTitle }}</h1>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="key-lbl">{{ t.tnKeyLabel }}</label>
          <input id="key-lbl" v-model="keyForm.label" type="text" class="field-input" autofocus required placeholder="openwrt-branch" />
        </div>
        <div class="field-group" style="margin: 0;">
          <label class="field-label" for="key-ttl">{{ t.tnKeyTtl }}</label>
          <input id="key-ttl" v-model.number="keyForm.ttlHours" type="number" min="1" max="8760" class="field-input num" />
        </div>
        <label class="check-line">
          <span>{{ t.tnKeyReusable }}</span>
          <input v-model="keyForm.reusable" type="checkbox" />
        </label>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeKeyModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ t.tnKeyIssue }}</button>
        </div>
      </form>
    </dialog>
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
.secret-banner {
  margin-top: 14px;
  padding: 12px 14px;
  border-left: 3px solid var(--accent);
  background: var(--accent-tint);
  font-size: var(--text-sm);
}
.secret-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 6px;
  word-break: break-all;
}
.node-checks {
  max-height: 200px;
  overflow: auto;
  border: 1px solid var(--border-hairline);
  border-radius: 7px;
  padding: 0 12px;
}
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.mini-chip {
  display: inline-block; padding: 1px 7px; border-radius: 5px; font-size: 0.72rem;
  background: var(--bg-subtle); border: 1px solid var(--border-hairline); color: var(--text-main);
}
.join-cmd-box {
  margin-top: 10px; padding-top: 10px;
  border-top: 1px solid color-mix(in srgb, var(--accent) 24%, transparent);
}
dd { margin: 0; }
</style>
