<script setup>
import { computed, onMounted, reactive, ref, useId, watch } from 'vue';
import { downloadText } from '../utils/download.js';

const props = defineProps({
  bridge: { type: Object, required: true },
  status: { type: Object, default: null },
  config: { type: Object, default: null },
  daemonRunning: Boolean,
  t: { type: Object, required: true },
});

const emit = defineEmits(['notify', 'copy', 'refresh']);
const uid = useId();

const loading = ref(false);
const busy = ref(false);
const p2pState = ref(null);
const activePanel = ref('create');
const importFileInput = ref(null);

const defaultHost = computed(() => props.status?.selfName || props.config?.hostname || '');
const createForm = reactive({ hostname: '', autoIpv6: true, relaysText: '' });
const joinForm = reactive({ invite: '', hostname: '' });
const inviteForm = reactive({ ttlSeconds: 3600, autoApprove: false });
const inviteResult = ref(null);
const revokeKey = ref('');
const exportPassphrase = ref('');
const exportedRecoveryJson = ref('');
const importForm = reactive({
  jsonText: '',
  passphrase: '',
  hostname: '',
  autoIpv6: true,
  relaysText: '',
  minVersion: '',
});

const effectiveP2P = computed(() => {
  const fromStatus = props.status?.decentralized;
  const local = p2pState.value;
  if (local && typeof local.enabled === 'boolean') return local;
  if (fromStatus && typeof fromStatus.enabled === 'boolean') return fromStatus;
  return {
    enabled: props.status?.networkMode === 'decentralized',
    isAdmin: false,
    networkId: '',
    policyVersion: 0,
    pendingApproval: false,
    pendingJoins: [],
    relays: [],
  };
});

const isDecentralized = computed(() =>
  Boolean(effectiveP2P.value.enabled || props.status?.networkMode === 'decentralized'),
);
const isAdmin = computed(() => Boolean(effectiveP2P.value.enabled && effectiveP2P.value.isAdmin));
const pendingJoins = computed(() =>
  Array.isArray(effectiveP2P.value.pendingJoins) ? effectiveP2P.value.pendingJoins : [],
);
const configuredRelays = computed(() =>
  Array.isArray(effectiveP2P.value.relays) ? effectiveP2P.value.relays.filter(Boolean) : [],
);
const knownPeers = computed(() =>
  (props.status?.peers || []).filter((p) => p.nodePublicKey || p.nodeKey),
);

const panelTabs = computed(() => {
  const tabs = [
    { id: 'create', label: props.t.p2pTabCreate },
    { id: 'join', label: props.t.p2pTabJoin },
  ];
  if (isAdmin.value) tabs.push({ id: 'admin', label: props.t.p2pTabAdmin, badge: pendingJoins.value.length });
  tabs.push({ id: 'recovery', label: props.t.p2pTabRecovery });
  return tabs;
});

watch(defaultHost, (host) => {
  if (!host) return;
  if (!createForm.hostname) createForm.hostname = host;
  if (!joinForm.hostname) joinForm.hostname = host;
  if (!importForm.hostname) importForm.hostname = host;
}, { immediate: true });

watch(() => props.status?.decentralized, (next) => {
  if (next && typeof next.enabled === 'boolean') p2pState.value = next;
});

watch(isAdmin, (admin) => {
  if (admin && activePanel.value === 'create') activePanel.value = 'admin';
  if (!admin && activePanel.value === 'admin') activePanel.value = 'create';
});

function parseRelays(raw) {
  return String(raw || '')
    .split(/[\n,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function shortKey(key) {
  const s = String(key || '');
  return s.length > 26 ? `${s.slice(0, 16)}…${s.slice(-6)}` : s;
}

function formatTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function hasError(res) {
  return !res || Boolean(res.error) || res.ok === false;
}

async function fetchStatus(reportError = false) {
  if (typeof props.bridge.p2pStatus !== 'function') return;
  loading.value = true;
  try {
    const res = await props.bridge.p2pStatus();
    if (hasError(res)) {
      if (reportError) emit('notify', { text: res?.error || props.t.p2pErrActionFailed, err: true });
      return;
    }
    p2pState.value = res;
    if (res.enabled && res.isAdmin) activePanel.value = 'admin';
  } catch (err) {
    if (reportError) emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    loading.value = false;
  }
}

async function runP2PAction(fn, onSuccess) {
  if (busy.value) return;
  busy.value = true;
  try {
    const res = await fn();
    if (hasError(res)) {
      emit('notify', { text: res?.error || props.t.p2pErrActionFailed, err: true });
      return;
    }
    onSuccess(res);
    emit('refresh');
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  } finally {
    busy.value = false;
  }
}

function handleCreateNetwork() {
  if (typeof props.bridge.p2pInit !== 'function') return;
  return runP2PAction(
    () => props.bridge.p2pInit({
      hostname: createForm.hostname.trim(),
      autoIpv6: Boolean(createForm.autoIpv6),
      relays: parseRelays(createForm.relaysText),
    }),
    (res) => {
      p2pState.value = res;
      inviteResult.value = null;
      activePanel.value = res.isAdmin ? 'admin' : 'create';
      emit('notify', { text: props.t.p2pCreateOk, err: false });
    },
  );
}

function handleJoinNetwork() {
  if (typeof props.bridge.p2pJoin !== 'function') return;
  const invite = joinForm.invite.trim();
  if (!invite) {
    emit('notify', { text: props.t.p2pErrInviteRequired, err: true });
    return;
  }
  return runP2PAction(
    () => props.bridge.p2pJoin({
      invite,
      hostname: joinForm.hostname.trim(),
    }),
    (res) => {
      p2pState.value = res;
      joinForm.invite = '';
      emit('notify', {
        text: res.pendingApproval ? props.t.p2pJoinPendingToast : props.t.p2pJoinOk,
        err: false,
      });
    },
  );
}

function handleGenerateInvite() {
  if (typeof props.bridge.p2pInvite !== 'function') return;
  const ttl = Math.max(60, Number(inviteForm.ttlSeconds || 3600));
  return runP2PAction(
    () => props.bridge.p2pInvite({
      ttlSeconds: ttl,
      autoApprove: Boolean(inviteForm.autoApprove),
    }),
    (res) => {
      inviteResult.value = res;
      emit('notify', { text: props.t.p2pInviteGeneratedOk, err: false });
    },
  );
}

function handleApprove(nodeKey) {
  if (typeof props.bridge.p2pApprove !== 'function' || !nodeKey) return;
  return runP2PAction(
    () => props.bridge.p2pApprove(nodeKey),
    (res) => {
      p2pState.value = res;
      emit('notify', { text: props.t.p2pApproveOk, err: false });
    },
  );
}

function handleRevoke() {
  if (typeof props.bridge.p2pRevoke !== 'function') return;
  const key = revokeKey.value.trim();
  if (!key) {
    emit('notify', { text: props.t.p2pErrNodeKeyRequired, err: true });
    return;
  }
  const msg = props.t.p2pRevokeConfirm.replace('{0}', shortKey(key));
  if (!window.confirm(msg)) return;
  return runP2PAction(
    () => props.bridge.p2pRevoke(key),
    (res) => {
      p2pState.value = res;
      revokeKey.value = '';
      emit('notify', { text: props.t.p2pRevokeOk, err: false });
    },
  );
}

function handleExportRecovery() {
  if (typeof props.bridge.p2pRecoveryExport !== 'function') return;
  if (!exportPassphrase.value) {
    emit('notify', { text: props.t.p2pErrPassphraseRequired, err: true });
    return;
  }
  return runP2PAction(
    () => props.bridge.p2pRecoveryExport({ passphrase: exportPassphrase.value }),
    (res) => {
      const payload = res.recovery ?? res;
      exportedRecoveryJson.value = JSON.stringify(payload, null, 2);
      exportPassphrase.value = '';
      emit('notify', { text: props.t.p2pExportOk, err: false });
    },
  );
}

function downloadRecoveryJson() {
  if (!exportedRecoveryJson.value) return;
  const date = new Date().toISOString().slice(0, 10);
  const net = effectiveP2P.value.networkId || 'mesh';
  downloadText(exportedRecoveryJson.value, `acktier-p2p-recovery-${net}-${date}.json`, 'application/json');
}

async function handleLoadRecoveryFile(event) {
  const file = event.target.files?.[0];
  event.target.value = '';
  if (!file) return;
  try {
    importForm.jsonText = await file.text();
  } catch (err) {
    emit('notify', { text: String(err?.message || err), err: true });
  }
}

function handleImportRecovery() {
  if (typeof props.bridge.p2pRecoveryImport !== 'function') return;
  if (!importForm.passphrase) {
    emit('notify', { text: props.t.p2pErrPassphraseRequired, err: true });
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(importForm.jsonText);
  } catch {
    emit('notify', { text: props.t.p2pImportInvalidJson, err: true });
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    emit('notify', { text: props.t.p2pImportInvalidJson, err: true });
    return;
  }
  const recovery = parsed.recovery && typeof parsed.recovery === 'object' && !Array.isArray(parsed.recovery)
    ? parsed.recovery
    : parsed;
  const minVer = Number(importForm.minVersion);
  return runP2PAction(
    () => props.bridge.p2pRecoveryImport({
      recovery,
      passphrase: importForm.passphrase,
      hostname: importForm.hostname.trim(),
      autoIpv6: Boolean(importForm.autoIpv6),
      relays: parseRelays(importForm.relaysText),
      minVersion: Number.isFinite(minVer) && minVer > 0 ? Math.floor(minVer) : 0,
    }),
    (res) => {
      p2pState.value = res;
      importForm.passphrase = '';
      importForm.jsonText = '';
      activePanel.value = res.isAdmin ? 'admin' : 'recovery';
      emit('notify', { text: props.t.p2pImportOk, err: false });
    },
  );
}

onMounted(() => {
  if (props.daemonRunning) fetchStatus(false);
});
</script>

<template>
  <section class="sheet pane-block p2p-studio">
    <div class="p2p-head">
      <div class="p2p-title-block">
        <div class="p2p-title-row">
          <h3 class="sec-heading">{{ t.p2pTitle }}</h3>
          <span class="p2p-pill" :class="isDecentralized ? 'is-p2p' : 'is-center'">
            <span class="dot" :class="isDecentralized ? 'ok' : ''"></span>
            {{ isDecentralized ? t.p2pModeDecentralized : t.p2pModeCenter }}
          </span>
          <span v-if="isDecentralized" class="p2p-pill" :class="isAdmin ? 'is-admin' : 'is-member'">
            {{ isAdmin ? t.p2pRoleAdmin : t.p2pRoleMember }}
          </span>
          <span v-if="effectiveP2P.pendingApproval" class="p2p-pill is-warn">
            {{ t.p2pPendingApproval }}
          </span>
        </div>
        <p class="sec-desc p2p-subtitle">{{ t.p2pSubtitle }}</p>
      </div>
      <div class="p2p-head-actions">
        <button type="button" class="btn btn-sm" :disabled="loading || busy" @click="fetchStatus(true)">
          {{ t.p2pRefresh }}
        </button>
      </div>
    </div>

    <dl v-if="isDecentralized" class="p2p-meta-grid num">
      <div class="p2p-meta-item">
        <dt>{{ t.p2pNetworkId }}</dt>
        <dd>
          <button
            v-if="effectiveP2P.networkId"
            type="button"
            class="meta-copy mono"
            @click="emit('copy', effectiveP2P.networkId)"
          >
            {{ effectiveP2P.networkId }}
          </button>
          <span v-else>—</span>
        </dd>
      </div>
      <div class="p2p-meta-item">
        <dt>{{ t.p2pPolicyVersion }}</dt>
        <dd class="mono">v{{ effectiveP2P.policyVersion ?? 0 }}</dd>
      </div>
      <div class="p2p-meta-item">
        <dt>{{ t.p2pPendingSectionTitle }}</dt>
        <dd>{{ pendingJoins.length }}</dd>
      </div>
      <div v-if="configuredRelays.length" class="p2p-meta-item">
        <dt>{{ t.p2pRelaysConfigured }}</dt>
        <dd class="mono">{{ configuredRelays.join(', ') }}</dd>
      </div>
    </dl>

    <div class="p2p-tabs-bar">
      <div class="seg-control" role="tablist" :aria-label="t.p2pTitle">
        <button
          v-for="tab in panelTabs"
          :key="tab.id"
          type="button"
          role="tab"
          class="seg-option"
          :class="{ active: activePanel === tab.id }"
          :aria-selected="activePanel === tab.id"
          @click="activePanel = tab.id"
        >
          <span>{{ tab.label }}</span>
          <span v-if="tab.badge > 0" class="p2p-tab-badge num">{{ tab.badge }}</span>
        </button>
      </div>
    </div>

    <!-- Panel 1: Create Zero-Center Network -->
    <form v-if="activePanel === 'create'" class="p2p-panel" @submit.prevent="handleCreateNetwork">
      <h4 class="p2p-subhead">{{ t.p2pCreateTitle }}</h4>
      <p class="sec-desc">{{ t.p2pCreateDesc }}</p>
      <div class="p2p-form-grid">
        <div class="field-group">
          <label class="field-label" :for="`${uid}-create-host`">{{ t.p2pHostnameLabel }}</label>
          <input
            :id="`${uid}-create-host`"
            v-model="createForm.hostname"
            type="text"
            class="field-input"
            :placeholder="t.p2pHostnamePlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-create-relays`">{{ t.p2pRelaysLabel }}</label>
          <input
            :id="`${uid}-create-relays`"
            v-model="createForm.relaysText"
            type="text"
            class="field-input mono"
            :placeholder="t.p2pRelaysPlaceholder"
            :disabled="busy"
          />
        </div>
      </div>
      <label class="check-line p2p-check">
        <span>{{ t.p2pAutoIpv6Label }}</span>
        <input v-model="createForm.autoIpv6" type="checkbox" class="toggle-switch" :disabled="busy" />
      </label>
      <div class="p2p-actions">
        <button type="submit" class="btn btn-primary btn-sm" :disabled="busy">
          {{ busy ? t.p2pCreating : t.p2pCreateBtn }}
        </button>
      </div>
    </form>

    <!-- Panel 2: Join Existing Zero-Center Network -->
    <form v-else-if="activePanel === 'join'" class="p2p-panel" @submit.prevent="handleJoinNetwork">
      <h4 class="p2p-subhead">{{ t.p2pJoinTitle }}</h4>
      <p class="sec-desc">{{ t.p2pJoinDesc }}</p>
      <div class="p2p-form-grid">
        <div class="field-group p2p-span-2">
          <label class="field-label" :for="`${uid}-join-uri`">{{ t.p2pInviteUriLabel }}</label>
          <input
            :id="`${uid}-join-uri`"
            v-model="joinForm.invite"
            type="text"
            class="field-input mono"
            required
            :placeholder="t.p2pInviteUriPlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-join-host`">{{ t.p2pHostnameLabel }}</label>
          <input
            :id="`${uid}-join-host`"
            v-model="joinForm.hostname"
            type="text"
            class="field-input"
            :placeholder="t.p2pHostnamePlaceholder"
            :disabled="busy"
          />
        </div>
      </div>
      <div class="p2p-actions">
        <button type="submit" class="btn btn-primary btn-sm" :disabled="busy || !joinForm.invite.trim()">
          {{ busy ? t.p2pJoining : t.p2pJoinBtn }}
        </button>
      </div>
    </form>

    <!-- Panel 3: Admin Controls -->
    <div v-else-if="activePanel === 'admin' && isAdmin" class="p2p-admin-grid">
      <!-- 3a: Generate Invite -->
      <form class="p2p-subcard" @submit.prevent="handleGenerateInvite">
        <h4 class="p2p-subhead">{{ t.p2pInviteSectionTitle }}</h4>
        <div class="p2p-inline-row">
          <div class="field-group p2p-grow">
            <label class="field-label" :for="`${uid}-ttl`">{{ t.p2pInviteTtlLabel }}</label>
            <input
              :id="`${uid}-ttl`"
              v-model.number="inviteForm.ttlSeconds"
              type="number"
              min="60"
              class="field-input num"
              :disabled="busy"
            />
          </div>
          <div class="p2p-presets">
            <button type="button" class="btn btn-sm" @click="inviteForm.ttlSeconds = 900">{{ t.p2pInviteTtl15m }}</button>
            <button type="button" class="btn btn-sm" @click="inviteForm.ttlSeconds = 3600">{{ t.p2pInviteTtl1h }}</button>
            <button type="button" class="btn btn-sm" @click="inviteForm.ttlSeconds = 86400">{{ t.p2pInviteTtl24h }}</button>
            <button type="button" class="btn btn-sm" @click="inviteForm.ttlSeconds = 604800">{{ t.p2pInviteTtl7d }}</button>
          </div>
        </div>
        <label class="check-line p2p-check">
          <span>{{ t.p2pInviteAutoApprove }}</span>
          <input v-model="inviteForm.autoApprove" type="checkbox" class="toggle-switch" :disabled="busy" />
        </label>
        <div class="p2p-actions">
          <button type="submit" class="btn btn-primary btn-sm" :disabled="busy">
            {{ busy ? t.p2pInviteGenerating : t.p2pInviteGenerateBtn }}
          </button>
        </div>

        <div v-if="inviteResult?.uri" class="p2p-result-box">
          <div class="p2p-result-row">
            <span class="p2p-result-lbl">{{ t.p2pInviteResultUri }}</span>
            <button type="button" class="btn btn-sm" @click="emit('copy', inviteResult.uri)">
              {{ t.keyCopyText }}
            </button>
          </div>
          <code class="p2p-code mono">{{ inviteResult.uri }}</code>
          <div class="p2p-result-meta num">
            <span v-if="inviteResult.joinCode">
              {{ t.p2pInviteResultCode }}:
              <button type="button" class="meta-copy mono" @click="emit('copy', inviteResult.joinCode)">
                {{ inviteResult.joinCode }}
              </button>
            </span>
            <span v-if="inviteResult.expiresAt">
              {{ t.p2pInviteResultExpires }}: {{ formatTime(inviteResult.expiresAt) }}
            </span>
            <span class="p2p-pill" :class="inviteResult.autoApprove ? 'is-p2p' : 'is-center'">
              {{ inviteResult.autoApprove ? t.p2pInviteAutoOn : t.p2pInviteAutoOff }}
            </span>
          </div>
        </div>
      </form>

      <!-- 3b: Pending Joins -->
      <div class="p2p-subcard">
        <div class="p2p-subhead-row">
          <h4 class="p2p-subhead">{{ t.p2pPendingSectionTitle }}</h4>
          <span class="p2p-pill is-center num">{{ pendingJoins.length }}</span>
        </div>
        <div v-if="pendingJoins.length" class="p2p-table-wrap">
          <table class="p2p-table num">
            <thead>
              <tr>
                <th>{{ t.p2pPendingColHost }}</th>
                <th>{{ t.p2pPendingColKey }}</th>
                <th>{{ t.p2pPendingColTime }}</th>
                <th>{{ t.p2pPendingColAction }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in pendingJoins" :key="item.nodeKey">
                <td><strong>{{ item.hostname || '—' }}</strong></td>
                <td>
                  <button type="button" class="meta-copy mono" :title="item.nodeKey" @click="emit('copy', item.nodeKey)">
                    {{ shortKey(item.nodeKey) }}
                  </button>
                </td>
                <td>{{ formatTime(item.requestedAt) }}</td>
                <td>
                  <button type="button" class="btn btn-primary btn-sm" :disabled="busy" @click="handleApprove(item.nodeKey)">
                    {{ t.p2pApproveBtn }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="sec-desc">{{ t.p2pPendingEmpty }}</p>
      </div>

      <!-- 3c: Revoke Peer -->
      <form class="p2p-subcard p2p-span-2" @submit.prevent="handleRevoke">
        <h4 class="p2p-subhead">{{ t.p2pRevokeSectionTitle }}</h4>
        <p class="sec-desc">{{ t.p2pRevokeDesc }}</p>
        <div class="p2p-form-grid">
          <div v-if="knownPeers.length" class="field-group">
            <label class="field-label" :for="`${uid}-rev-pick`">{{ t.p2pRevokePickPeer }}</label>
            <select
              :id="`${uid}-rev-pick`"
              class="field-select"
              :disabled="busy"
              @change="(e) => { if (e.target.value) revokeKey = e.target.value; }"
            >
              <option value="">{{ t.p2pRevokePickPlaceholder }}</option>
              <option v-for="p in knownPeers" :key="p.nodePublicKey || p.nodeKey" :value="p.nodePublicKey || p.nodeKey">
                {{ p.name || p.hostname }} ({{ shortKey(p.nodePublicKey || p.nodeKey) }})
              </option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label" :for="`${uid}-rev-key`">{{ t.p2pRevokeKeyLabel }}</label>
            <input
              :id="`${uid}-rev-key`"
              v-model="revokeKey"
              type="text"
              class="field-input mono"
              :placeholder="t.p2pRevokeKeyPlaceholder"
              :disabled="busy"
            />
          </div>
        </div>
        <div class="p2p-actions">
          <button type="submit" class="btn btn-danger btn-sm" :disabled="busy || !revokeKey.trim()">
            {{ t.p2pRevokeBtn }}
          </button>
        </div>
      </form>
    </div>

    <!-- Panel 4: Owner Recovery (Export + Import) -->
    <div v-else class="p2p-admin-grid">
      <form v-if="isAdmin" class="p2p-subcard" @submit.prevent="handleExportRecovery">
        <h4 class="p2p-subhead">{{ t.p2pExportTitle }}</h4>
        <p class="sec-desc">{{ t.p2pExportDesc }}</p>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-exp-pass`">{{ t.p2pPassphraseLabel }}</label>
          <input
            :id="`${uid}-exp-pass`"
            v-model="exportPassphrase"
            type="password"
            autocomplete="new-password"
            class="field-input"
            :placeholder="t.p2pPassphrasePlaceholder"
            :disabled="busy"
          />
        </div>
        <div class="p2p-actions">
          <button type="submit" class="btn btn-primary btn-sm" :disabled="busy || !exportPassphrase">
            {{ busy ? t.p2pExporting : t.p2pExportBtn }}
          </button>
        </div>
        <div v-if="exportedRecoveryJson" class="p2p-result-box">
          <div class="p2p-result-row">
            <span class="p2p-result-lbl">{{ t.p2pImportJsonLabel }}</span>
            <div class="p2p-btn-row">
              <button type="button" class="btn btn-sm" @click="emit('copy', exportedRecoveryJson)">{{ t.keyCopyText }}</button>
              <button type="button" class="btn btn-sm" @click="downloadRecoveryJson">{{ t.p2pExportDownload }}</button>
            </div>
          </div>
          <textarea :value="exportedRecoveryJson" readonly rows="6" class="field-textarea mono"></textarea>
        </div>
      </form>

      <form class="p2p-subcard" :class="{ 'p2p-span-2': !isAdmin }" @submit.prevent="handleImportRecovery">
        <div class="p2p-subhead-row">
          <h4 class="p2p-subhead">{{ t.p2pImportTitle }}</h4>
          <button type="button" class="btn btn-sm" :disabled="busy" @click="importFileInput?.click()">
            {{ t.p2pImportFileBtn }}
          </button>
          <input ref="importFileInput" type="file" accept="application/json,.json" hidden @change="handleLoadRecoveryFile" />
        </div>
        <p class="sec-desc">{{ t.p2pImportDesc }}</p>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-imp-json`">{{ t.p2pImportJsonLabel }}</label>
          <textarea
            :id="`${uid}-imp-json`"
            v-model="importForm.jsonText"
            rows="5"
            class="field-textarea mono"
            :placeholder="t.p2pImportJsonPlaceholder"
            :disabled="busy"
          ></textarea>
        </div>
        <div class="p2p-form-grid">
          <div class="field-group">
            <label class="field-label" :for="`${uid}-imp-pass`">{{ t.p2pPassphraseLabel }}</label>
            <input
              :id="`${uid}-imp-pass`"
              v-model="importForm.passphrase"
              type="password"
              autocomplete="current-password"
              class="field-input"
              :placeholder="t.p2pPassphrasePlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="field-group">
            <label class="field-label" :for="`${uid}-imp-host`">{{ t.p2pHostnameLabel }}</label>
            <input
              :id="`${uid}-imp-host`"
              v-model="importForm.hostname"
              type="text"
              class="field-input"
              :placeholder="t.p2pHostnamePlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="field-group">
            <label class="field-label" :for="`${uid}-imp-relays`">{{ t.p2pRelaysLabel }}</label>
            <input
              :id="`${uid}-imp-relays`"
              v-model="importForm.relaysText"
              type="text"
              class="field-input mono"
              :placeholder="t.p2pRelaysPlaceholder"
              :disabled="busy"
            />
          </div>
          <div class="field-group">
            <label class="field-label" :for="`${uid}-imp-ver`">{{ t.p2pImportMinVersionLabel }}</label>
            <input
              :id="`${uid}-imp-ver`"
              v-model="importForm.minVersion"
              type="number"
              min="0"
              class="field-input num"
              placeholder="0"
              :disabled="busy"
            />
          </div>
        </div>
        <label class="check-line p2p-check">
          <span>{{ t.p2pAutoIpv6Label }}</span>
          <input v-model="importForm.autoIpv6" type="checkbox" class="toggle-switch" :disabled="busy" />
        </label>
        <div class="p2p-actions">
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            :disabled="busy || !importForm.jsonText.trim() || !importForm.passphrase"
          >
            {{ busy ? t.p2pImporting : t.p2pImportBtn }}
          </button>
        </div>
      </form>
    </div>
  </section>
</template>

<style scoped>
.p2p-studio {
  display: grid;
  gap: 12px;
  container-type: inline-size;
}
.p2p-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px 16px;
}
.p2p-title-block { display: grid; gap: 4px; min-width: 0; }
.p2p-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.p2p-subtitle { margin: 0; }
.p2p-head-actions { display: flex; align-items: center; gap: 8px; }
.p2p-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 700;
  white-space: nowrap;
}
.p2p-pill.is-p2p { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.p2p-pill.is-center { background: var(--bg-subtle); color: var(--text-muted); }
.p2p-pill.is-admin { background: color-mix(in srgb, var(--status-mesh) 14%, transparent); color: var(--status-mesh); }
.p2p-pill.is-member { background: color-mix(in srgb, var(--accent) 12%, transparent); color: var(--accent); }
.p2p-pill.is-warn { background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn); }
.p2p-meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
  gap: 8px 12px;
  margin: 0;
  padding-top: 10px;
  border-top: 1px solid var(--border-faint);
}
.p2p-meta-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 11px;
  border-radius: 9px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  min-width: 0;
}
.p2p-meta-item dt { margin: 0; font-size: var(--text-sm); color: var(--text-muted); white-space: nowrap; }
.p2p-meta-item dd { margin: 0; font-size: var(--text-sm); font-weight: 700; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.p2p-tabs-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.p2p-tab-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  margin-inline-start: 6px;
  border-radius: 999px;
  background: var(--status-warn);
  color: #ffffff;
  font-size: 0.7rem;
  font-weight: 700;
}
.p2p-panel,
.p2p-subcard {
  display: grid;
  gap: 10px;
  padding: 14px;
  border-radius: 10px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
}
.p2p-admin-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
}
@container (min-width: 780px) {
  .p2p-admin-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .p2p-span-2 { grid-column: 1 / -1; }
}
.p2p-subhead { margin: 0; font-size: var(--text-sm); font-weight: 700; }
.p2p-subhead-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.p2p-form-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px 12px;
}
@container (min-width: 520px) {
  .p2p-form-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.p2p-form-grid .field-group { margin: 0; }
.p2p-inline-row { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 8px; }
.p2p-grow { flex: 1 1 140px; margin: 0; }
.p2p-presets, .p2p-btn-row, .p2p-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.p2p-check {
  margin: 0;
  padding: 8px 12px;
  border-radius: 9px;
  background: var(--bg-surface);
  border: 1px solid var(--border-faint);
}
.p2p-result-box {
  display: grid;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 9px;
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
}
.p2p-result-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
.p2p-result-lbl { font-size: var(--text-sm); font-weight: 700; color: var(--text-muted); }
.p2p-code {
  display: block;
  padding: 8px 10px;
  border-radius: 7px;
  background: var(--bg-subtle);
  font-size: 0.78rem;
  word-break: break-all;
}
.p2p-result-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 14px;
  font-size: 0.76rem;
  color: var(--text-muted);
}
.p2p-table-wrap { overflow-x: auto; }
.p2p-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.8rem;
}
.p2p-table th,
.p2p-table td {
  padding: 7px 8px;
  text-align: left;
  border-bottom: 1px solid var(--border-faint);
  vertical-align: middle;
}
.p2p-table th { color: var(--text-muted); font-weight: 600; font-size: 0.74rem; }
</style>
