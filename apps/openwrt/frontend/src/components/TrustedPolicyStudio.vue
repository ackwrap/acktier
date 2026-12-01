<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import AclSmartEditor from './AclSmartEditor.vue';
import PolicyInsightsRail from './PolicyInsightsRail.vue';
import PolicyLeftRail from './PolicyLeftRail.vue';
import PolicyTopKpis from './PolicyTopKpis.vue';
import { attachDialogLightDismiss, closeDialogSmooth } from '../utils/dialog';

const props = defineProps({
  bridge: { type: Object, required: true },
  t: { type: Object, required: true },
  status: { type: Object, default: null },
  logsText: { type: String, default: '' },
  serverUrl: { type: String, default: '' },
});

const emit = defineEmits(['notify', 'copy', 'published', 'open-logs']);

const loading = ref(false);
const paired = ref(false);
const version = ref(0);
const expiresAt = ref('');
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
  stunAddr: '',
  stunAltAddr: '',
});

const rawJsonText = ref('');
const jsonError = ref('');

// Modal & editor refs for Group, Host, Key, ACL, Import
const aclEditorRef = ref(null);
const importFileRef = ref(null);
const groupDialogRef = ref(null);
const hostDialogRef = ref(null);
const keyDialogRef = ref(null);

const groupForm = reactive({ name: '', selectedNodes: [], extraSelectors: '' });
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
  if (policy.stunAddr) out.stunAddr = policy.stunAddr;
  if (policy.stunAltAddr) out.stunAltAddr = policy.stunAltAddr;
  return out;
}

function syncRawFromPolicy() {
  rawJsonText.value = JSON.stringify(buildCleanPolicy(), null, 2);
  jsonError.value = '';
}

function hydratePolicy(src) {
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
  policy.stunAddr = src.stunAddr || '';
  policy.stunAltAddr = src.stunAltAddr || '';
  dirty.value = false;
  syncRawFromPolicy();
}

async function loadTrustedState() {
  loading.value = true;
  try {
    const st = await props.bridge.trustedStatus();
    paired.value = Boolean(st?.paired);
    version.value = Number(st?.version || 0);
    expiresAt.value = st?.expiresAt || '';
    trustObj.value = st?.trust || null;
    pairServer.value = st?.serverUrl || props.serverUrl || '';
    if (st?.policy) hydratePolicy(st.policy);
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
    const items = policy.acl.groups[existingName];
    groupForm.name = existingName;
    groupForm.selectedNodes = items.filter((s) => /^node:\d+$/i.test(s));
    groupForm.extraSelectors = items.filter((s) => !/^node:\d+$/i.test(s)).join(', ');
  } else {
    groupForm.name = '';
    groupForm.selectedNodes = [];
    groupForm.extraSelectors = '';
  }
  groupDialogRef.value?.showModal();
}

async function closeGroupModal() {
  await closeDialogSmooth(groupDialogRef.value);
}

async function saveGroupModal() {
  const raw = groupForm.name.trim();
  if (!raw) return;
  const key = raw.startsWith('group:') ? raw : `group:${raw}`;
  const combined = [...new Set([...groupForm.selectedNodes, ...parseCsv(groupForm.extraSelectors)])];
  policy.acl.groups[key] = combined;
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

async function closeHostModal() {
  await closeDialogSmooth(hostDialogRef.value);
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

async function closeKeyModal() {
  await closeDialogSmooth(keyDialogRef.value);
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

function approveRequest(req) {
  const maxId = policy.members.reduce((acc, m) => Math.max(acc, Number(m.id || 0)), 0);
  policy.members.push({
    id: maxId + 1,
    name: req.hostname || `node-${maxId + 1}`,
    nodeKey: req.nodeKey,
    ipv4: allocateNextMemberIP(),
    ipv6: '',
    tags: [],
    routes: [],
  });
  requests.value = requests.value.filter((r) => r.nodeKey !== req.nodeKey);
  dirty.value = true;
}

function removeMember(idx) {
  policy.members.splice(idx, 1);
  dirty.value = true;
}

function updateMemberList(idx, field, val) {
  policy.members[idx][field] = parseCsv(val);
  dirty.value = true;
}

async function handlePublish() {
  let payloadStr;
  if (subTab.value === 'json') {
    try {
      const parsed = JSON.parse(rawJsonText.value);
      hydratePolicy(parsed);
      payloadStr = JSON.stringify(parsed, null, 2);
    } catch (e) {
      jsonError.value = String(e.message || e);
      return;
    }
  } else {
    payloadStr = JSON.stringify(buildCleanPolicy(), null, 2);
  }

  publishing.value = true;
  try {
    const res = await props.bridge.trustedApply(payloadStr, validFor.value, pairServer.value || props.serverUrl);
    if (!res?.ok) {
      emit('notify', { text: res?.error || 'Publish failed', err: true });
      return;
    }
    dirty.value = false;
    emit('notify', { text: res.message || 'Policy signed and published' });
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
    emit('notify', { text: res.message || 'Authorization renewed' });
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
  const json = JSON.stringify(buildCleanPolicy(), null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `acktier-policy-v${version.value || 1}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

async function openQuickAddRule() {
  subTab.value = 'acl';
  await nextTick();
  aclEditorRef.value?.openCreateRule();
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

let detachGroup = null;
let detachHost = null;
let detachKey = null;

onMounted(() => {
  loadTrustedState();
  if (groupDialogRef.value) {
    detachGroup = attachDialogLightDismiss(groupDialogRef.value, closeGroupModal);
    groupDialogRef.value.addEventListener('close', () => { groupDialogRef.value.returnValue = ''; });
  }
  if (hostDialogRef.value) {
    detachHost = attachDialogLightDismiss(hostDialogRef.value, closeHostModal);
    hostDialogRef.value.addEventListener('close', () => { hostDialogRef.value.returnValue = ''; });
  }
  if (keyDialogRef.value) {
    detachKey = attachDialogLightDismiss(keyDialogRef.value, closeKeyModal);
    keyDialogRef.value.addEventListener('close', () => { keyDialogRef.value.returnValue = ''; });
  }
});

onBeforeUnmount(() => {
  if (detachGroup) detachGroup();
  if (detachHost) detachHost();
  if (detachKey) detachKey();
});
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
      <input ref="importFileRef" type="file" accept=".json,application/json" hidden @change="handleImportPolicyFile" />

      <!-- Top 5 Floating Policy KPI Cards -->
      <PolicyTopKpis
        :t="t"
        :version="version"
        :valid-for="validFor"
        :rule-count="policy.acl.acls.length"
        :allow-count="allowCount"
        :drop-count="dropCount"
        :group-count="groupEntries.length"
        :host-count="hostEntries.length"
        :member-count="policy.members.length"
        :total-hits="totalPolicyHits"
        :drop-hits="dropPolicyHits"
      />

      <!-- 3-Column Policy Studio: Left Nav & Quick Ops | Center Rules + Aliases | Right Analytics -->
      <div class="pol-studio">
        <PolicyLeftRail
          :t="t"
          :sub-tab="subTab"
          :publishing="publishing"
          @select="(id) => (subTab = id)"
          @add-rule="openQuickAddRule"
          @import-policy="triggerImportPolicy"
          @export-policy="exportPolicyJsonFile"
          @sync-all="handlePublish"
        />

        <div class="pol-center">
          <div class="sheet pol-main">
            <div class="pane-block sub-bar">
              <div class="seg-control" role="tablist">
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

            <!-- Compact Ed25519 signing & version strip -->
            <div class="sign-strip num">
              <div class="sign-meta">
                <span>{{ t.tnVersion }} <strong>v{{ version }}</strong></span>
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
                <button type="button" class="btn-link" :disabled="renewing" @click="handleRenew">{{ t.tnRenew }}</button>
                <button type="button" class="btn btn-primary btn-sm" :disabled="publishing" @click="handlePublish">
                  {{ publishing ? t.tnPublishing : t.tnPublish }}
                </button>
              </div>
            </div>

            <!-- SUB-TAB 1: CLEAN ACL TABLE -->
            <template v-if="subTab === 'acl'">
              <AclSmartEditor
                ref="aclEditorRef"
                :policy="policy"
                :t="t"
                :total-hits="totalPolicyHits"
                :drop-hits="dropPolicyHits"
                @dirty="dirty = true"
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
            <button type="button" class="btn" :disabled="loadingReq" @click="loadRequests">{{ t.tnRefreshReq }}</button>
          </div>

          <div v-if="requests.length" class="req-list">
            <div v-for="req in requests" :key="req.nodeKey" class="req-row">
              <div>
                <strong>{{ req.hostname || req.id }}</strong>
                <span class="sub-muted"> · {{ req.os || 'linux' }}</span>
                <div class="mono key-line">{{ req.nodeKey }}</div>
              </div>
              <button type="button" class="btn" @click="approveRequest(req)">{{ t.tnApproveMember }}</button>
            </div>
          </div>
          <p v-else class="sec-desc" style="margin-top: 10px;">{{ t.tnPendingEmpty }}</p>
        </section>

        <section class="pane-block">
          <h3 class="sub-heading">{{ t.tnApprovedMembers }}</h3>
          <div tabindex="0" role="region" aria-label="Authorized members" class="table-wrapper" style="margin-top: 12px;">
            <table class="mesh-table num">
              <thead>
                <tr>
                  <th scope="col">{{ t.colNode }}</th>
                  <th scope="col">{{ t.colOverlay }}</th>
                  <th scope="col">{{ t.tnTags }}</th>
                  <th scope="col">{{ t.tnRoutes }}</th>
                  <th scope="col">{{ t.colActions }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(m, idx) in policy.members" :key="m.nodeKey + idx">
                  <th scope="row">
                    <div>{{ m.name }} (#{{ m.id }})</div>
                    <div class="sub-muted mono">{{ String(m.nodeKey || '').slice(0, 22) }}…</div>
                  </th>
                  <td>{{ m.ipv4 }}</td>
                  <td>
                    <input :value="(m.tags || []).join(', ')" type="text" class="cell-input" placeholder="tag:router, tag:exit" @input="updateMemberList(idx, 'tags', $event.target.value)" />
                  </td>
                  <td>
                    <input :value="(m.routes || []).join(', ')" type="text" class="cell-input" placeholder="0.0.0.0/0, 192.168.1.0/24" @input="updateMemberList(idx, 'routes', $event.target.value)" />
                  </td>
                  <td>
                    <button type="button" class="btn-link danger" @click="removeMember(idx)">{{ t.tnRevoke }}</button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </template>

      <!-- SUB-TAB 3: ENROLLMENT KEYS (CLEAN LIST + MODAL CREATE) -->
      <template v-else-if="subTab === 'keys'">
        <section class="pane-block">
          <div class="section-bar">
            <h3 class="sub-heading">{{ t.tnKeyCreateTitle }}</h3>
            <button type="button" class="btn btn-primary" @click="openKeyModal">{{ t.tnKeyIssue }}</button>
          </div>

          <div v-if="newlyCreatedKey" class="secret-banner">
            <span>{{ t.tnKeyCreatedNote }}</span>
            <div class="secret-row">
              <code class="mono">{{ newlyCreatedKey }}</code>
              <button type="button" class="btn-link accent" @click="emit('copy', newlyCreatedKey)">{{ t.logsCopy }}</button>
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
          <p class="sec-desc" style="margin: 0 0 12px;">{{ t.tnJsonHint }}</p>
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

        <PolicyInsightsRail
          :t="t"
          :acls="policy.acl.acls"
          :logs-text="logsText"
          :total-hits="totalPolicyHits"
          :drop-hits="dropPolicyHits"
          @open-logs="emit('open-logs')"
        />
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
            <label v-for="m in policy.members" :key="m.id" class="check-line">
              <span>{{ m.name }} (node:{{ m.id }} · {{ m.ipv4 }})</span>
              <input v-model="groupForm.selectedNodes" type="checkbox" :value="`node:${m.id}`" />
            </label>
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
  </div>
</template>

<style scoped>
.pair-pane { max-width: 580px; }
.pair-form { margin-top: 16px; }
.policy-page { display: flex; flex-direction: column; gap: 10px; }
.pol-studio { display: grid; grid-template-columns: 1fr; gap: 10px; align-items: start; }
@container (min-width: 1120px) { .pol-studio { grid-template-columns: 184px minmax(0, 1fr) 266px; } }
.pol-center { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.pol-main { min-width: 0; }

.sign-strip {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 12px;
  padding: 8px 16px;
  border-bottom: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  font-size: 0.75rem;
  color: var(--text-muted);
}
.sign-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; }
.sign-ops { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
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
  grid-template-columns: 1fr;
}
.alias-col { padding: 14px 16px; }
@container (min-width: 780px) {
  .alias-split {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .alias-split > section:first-child {
    border-right: 1px solid var(--border-hairline);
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
dd { margin: 0; }
</style>
