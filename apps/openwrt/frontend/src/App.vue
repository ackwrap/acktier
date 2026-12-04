<script setup>
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { messages } from './i18n';
import { formatPeerRtt, summarizePeers } from './utils/peers.js';
import { useDialogClose } from './utils/useDialog.js';
import AckTierLogo from './components/AckTierLogo.vue';
import OverviewKpiRow from './components/OverviewKpiRow.vue';
import OverviewAnalyticsRow from './components/OverviewAnalyticsRow.vue';
import MeshTopologyCanvas from './components/MeshTopologyCanvas.vue';

// Lazy-loaded tabs: only fetched on demand when clicked (ordinary nodes never download TrustedPolicyStudio)
const PeerMatrixTable = defineAsyncComponent(() => import('./components/PeerMatrixTable.vue'));
const ExitLinkSettings = defineAsyncComponent(() => import('./components/ExitLinkSettings.vue'));
const TrustedPolicyStudio = defineAsyncComponent(() => import('./components/TrustedPolicyStudio.vue'));
const NetCheckLab = defineAsyncComponent(() => import('./components/NetCheckLab.vue'));
const ConfigStudio = defineAsyncComponent(() => import('./components/ConfigStudio.vue'));
const LogConsole = defineAsyncComponent(() => import('./components/LogConsole.vue'));

const props = defineProps({
  bridge: { type: Object, required: true },
});

const bridge = props.bridge;

const locale = ref(bridge.locale === 'en' ? 'en' : 'zh');
// Default to crisp Architectural Cool Stone Light unless LuCI host is dark
const theme = ref(bridge.mode === 'luci' && bridge.initialTheme === 'dark' ? 'dark' : 'light');
const userOverrodeTheme = ref(false);
const activeTab = ref('radar');

const daemonRunning = ref(false);
const status = ref(null);
const mesh = ref(null);
const config = ref(null);
const netcheckData = ref(null);
const scanning = ref(false);
const dnsResult = ref(null);
const dnsError = ref('');
const logsText = ref('');
const logsPaused = ref(false);

const busyAction = ref(false);
const savingConfig = ref(false);
const isTrustedNode = ref(false);
const simLargeScale = ref(false);
const selectedOverviewPeer = ref(null);
const pingBusy = ref('');
const lastPing = ref(null);
const pingMap = reactive({});

const selectedExit = ref('');
const allowLan = ref(true);
const exitBypass = ref('');

const savedExitBypass = (data) => (data?.exitBypass || []).join(', ');

const POLL_MS = 2500;
const rxSeries = ref(bridge.mode === 'sim' ? [1.8, 3.2, 4.5, 4.1, 5.8, 7.1, 6.4, 8.2] : []);
const rttSeries = ref(bridge.mode === 'sim' ? [34, 33, 32, 34, 31, 30, 32, 31] : []);
let lastTotalBytes = 0;
let lastSampleAt = null;
let overviewRequest = null;

const toasts = ref([]);
let toastSeq = 0;

function notify(text, err = false) {
  const id = ++toastSeq;
  toasts.value.push({ id, text, err });
  setTimeout(() => {
    toasts.value = toasts.value.filter((x) => x.id !== id);
  }, 3000);
}

const t = computed(() => messages[locale.value] || messages.zh);

const stateMeta = computed(() => {
  if (!daemonRunning.value) return { label: t.value.stateOffline, dot: 'err' };
  const s = status.value?.state;
  if (s === 'Running') return { label: t.value.stateRunning, dot: 'ok' };
  if (s === 'WaitingForControl') return { label: t.value.stateWaiting, dot: 'warn' };
  return { label: t.value.stateStopped, dot: 'err' };
});

const stateLabel = computed(() =>
  [stateMeta.value.label, status.value?.ipv4].filter(Boolean).join(' · '),
);

const peerMetrics = computed(() => summarizePeers(status.value?.peers || []));

const exitCandidates = computed(() => (status.value?.peers || []).filter((p) => p.online));

const transportList = computed(() => {
  const map = status.value?.activeProtocols || {};
  return [
    { key: 'udp', label: 'UDP Direct', short: 'UDP', addr: map.udp || '' },
    { key: 'hy2', label: 'Hysteria 2', short: 'HY2', addr: map.hy2 || '' },
    { key: 'anytls', label: 'AnyTLS', short: 'AnyTLS', addr: map.anytls || '' },
    { key: 'tcp', label: 'TCP Direct', short: 'TCP', addr: map.tcp || '' },
  ];
});

function shortPort(addr) {
  if (!addr) return 'off';
  const idx = addr.lastIndexOf(':');
  return idx >= 0 ? addr.slice(idx) : addr;
}

const navTabs = computed(() => {
  const list = [
    { id: 'radar', label: t.value.navRadar },
    { id: 'peers', label: t.value.navPeers },
  ];
  if (isTrustedNode.value) {
    list.push({ id: 'policy', label: t.value.navPolicy });
  }
  list.push(
    { id: 'lab', label: t.value.navLab },
    { id: 'config', label: t.value.navConfig },
    { id: 'logs', label: t.value.navLogs },
  );
  return list;
});

async function copyText(val) {
  if (!val) return;
  try {
    await navigator.clipboard.writeText(String(val));
    notify(t.value.copyOk);
  } catch {
    notify(String(val));
  }
}

async function loadOverview() {
  try {
    const res = await bridge.overview();
    daemonRunning.value = Boolean(res?.daemonRunning);
    if (daemonRunning.value && res?.status && !res.status.error) {
      // Keep unsaved exit changes while the server snapshot is being refreshed.
      if (selectedExit.value === (status.value?.exitNode || '')) {
        selectedExit.value = res.status.exitNode || '';
      }
      if (allowLan.value === (status.value?.allowLanAccess !== false)) {
        allowLan.value = res.status.allowLanAccess !== false;
      }
      if (exitBypass.value === savedExitBypass(status.value)) {
        exitBypass.value = savedExitBypass(res.status);
      }
      status.value = res.status;

      const curTotal = peerMetrics.value.totalBytes;
      const sampleAt = performance.now();
      if (lastSampleAt !== null && sampleAt > lastSampleAt && curTotal >= lastTotalBytes) {
        const mbps = ((curTotal - lastTotalBytes) * 8) / (sampleAt - lastSampleAt) / 1000;
        rxSeries.value = [...rxSeries.value.slice(-15), Number(mbps.toFixed(1))];
      }
      lastTotalBytes = curTotal;
      lastSampleAt = sampleAt;

      if (res.status.centerRelayRttMs) {
        rttSeries.value = [...rttSeries.value.slice(-15), Number(res.status.centerRelayRttMs)];
      }
    } else {
      status.value = null;
    }
    if (!status.value?.networkAuthorized) netcheckData.value = null;
    if (res?.mesh && !res.mesh.error) {
      mesh.value = res.mesh;
    }
  } catch (err) {
    status.value = null;
    netcheckData.value = null;
    notify(String(err?.message || err), true);
  }
}

function refreshOverview() {
  overviewRequest ??= loadOverview().finally(() => { overviewRequest = null; });
  return overviewRequest;
}

async function refreshOverviewAfterAction() {
  // An in-flight poll may have read the state before the action completed.
  if (overviewRequest) await overviewRequest;
  return refreshOverview();
}

async function refreshConfig() {
  try {
    const cfg = await bridge.getConfig();
    if (cfg) config.value = cfg;
  } catch {
    // ignore
  }
}

async function refreshLogs() {
  try {
    const res = await bridge.logs(140);
    if (res?.logs !== undefined) logsText.value = res.logs;
  } catch {
    // ignore
  }
}

async function refreshTrustedRole() {
  try {
    if (typeof bridge.trustedStatus !== 'function') {
      isTrustedNode.value = false;
      return;
    }
    const res = await bridge.trustedStatus();
    isTrustedNode.value = Boolean(res?.paired);
    if (!isTrustedNode.value && activeTab.value === 'policy') {
      activeTab.value = 'radar';
    }
  } catch {
    isTrustedNode.value = false;
  }
}

async function toggleSimTrustedMode() {
  if (typeof bridge.setSimTrustedMode !== 'function') return;
  bridge.setSimTrustedMode(!isTrustedNode.value);
  await refreshTrustedRole();
}

async function toggleSimScale() {
  if (typeof bridge.setSimScale !== 'function') return;
  simLargeScale.value = bridge.setSimScale(!simLargeScale.value);
  await refreshOverviewAfterAction();
}

async function runDaemonAction(action, successMessage) {
  if (busyAction.value) return;
  busyAction.value = true;
  try {
    const res = await action();
    if (res?.error) notify(res.error, true);
    else notify(successMessage);
    await refreshOverviewAfterAction();
  } catch (err) {
    notify(String(err?.message || err), true);
  } finally {
    busyAction.value = false;
  }
}

function handleUp(payload) {
  return runDaemonAction(
    () => bridge.up(payload || {
      serverUrl: config.value?.server_url || status.value?.serverUrl || '',
      authKey: config.value?.auth_key || '',
      hostname: config.value?.hostname || '',
      exitNode: selectedExit.value,
      allowLanAccess: allowLan.value,
    }),
    t.value.toastConnected,
  );
}

function handleDown() {
  return runDaemonAction(() => bridge.down(), t.value.toastDisconnected);
}

function handleRestart() {
  return runDaemonAction(() => bridge.service('restart'), t.value.toastSaved);
}

function handleSetExit(nodeName) {
  const target = nodeName !== undefined ? nodeName : selectedExit.value;
  const bypass = nodeName === undefined && exitBypass.value !== savedExitBypass(status.value)
    ? exitBypass.value.split(/[,;\n]+/).map((value) => value.trim()).filter(Boolean)
    : undefined;
  selectedExit.value = target;
  return runDaemonAction(() => bridge.setExitNode(target, allowLan.value, bypass), t.value.toastExitUpdated);
}

function handlePeerTransport(peer, protocol) {
  return runDaemonAction(() => bridge.setPeerTransport(peer, protocol), t.value.peerTransportSaved);
}

async function handlePing(target) {
  pingBusy.value = target;
  try {
    const res = await bridge.ping(target, 3000);
    if (res?.error) {
      notify(res.error, true);
    } else {
      lastPing.value = res;
      pingMap[target] = res;
      notify(`${res.targetName}: ${res.rttMillis} ms (${res.via})`);
    }
  } finally {
    pingBusy.value = '';
  }
}

async function handleNetCheck() {
  if (scanning.value || status.value?.networkAuthorized !== true) return;
  scanning.value = true;
  try {
    const res = await bridge.netcheck();
    if (res?.error) notify(res.error, true);
    else {
      await refreshOverviewAfterAction();
      if (status.value?.networkAuthorized === true) netcheckData.value = res;
    }
  } catch (err) {
    notify(String(err?.message || err), true);
  } finally {
    scanning.value = false;
  }
}

watch(activeTab, (tab) => {
  if (tab === 'lab' && !netcheckData.value) handleNetCheck();
});

async function handleLookupDns(name) {
  dnsResult.value = null;
  dnsError.value = '';
  const res = await bridge.dns(name);
  if (res?.error) dnsError.value = res.error;
  else dnsResult.value = res;
}

async function handleTriggerRoam() {
  const res = await bridge.networkChange();
  if (res?.error) notify(res.error, true);
  else notify(t.value.toastRoamTriggered);
  await Promise.all([
    refreshOverviewAfterAction(),
    activeTab.value === 'lab' ? handleNetCheck() : Promise.resolve(),
  ]);
}

async function handleSaveConfig(nextCfg) {
  savingConfig.value = true;
  try {
    const res = await bridge.setConfig(nextCfg);
    if (res?.error) notify(res.error, true);
    else notify(t.value.toastSaved);
    await refreshConfig();
    await refreshOverviewAfterAction();
  } finally {
    savingConfig.value = false;
  }
}

const joinDialogRef = ref(null);
const trustDialogRef = ref(null);
const pairDialogRef = ref(null);
const closeJoinModal = useDialogClose(joinDialogRef);
const closeTrustModal = useDialogClose(trustDialogRef);
const closePairModal = useDialogClose(pairDialogRef);
const joinForm = reactive({ serverUrl: '', authKey: '', hostname: '' });
const trustText = ref('');
const pairForm = reactive({ serverUrl: '', code: '' });
const pairingBusy = ref(false);

function openJoinModal() {
  joinForm.serverUrl = config.value?.server_url || status.value?.serverUrl || '';
  joinForm.hostname = config.value?.hostname || status.value?.selfName || 'openwrt-router';
  joinForm.authKey = '';
  joinDialogRef.value?.showModal();
}

async function submitJoinModal() {
  await closeJoinModal();
  await handleUp({
    serverUrl: joinForm.serverUrl,
    authKey: joinForm.authKey,
    hostname: joinForm.hostname,
    allowLanAccess: allowLan.value,
  });
}

function openTrustModal() {
  trustDialogRef.value?.showModal();
}

async function submitTrustModal() {
  const res = await bridge.saveTrust(trustText.value);
  if (res?.error) {
    notify(res.error, true);
    return;
  }
  notify(t.value.toastTrustSaved);
  await closeTrustModal();
  await refreshConfig();
}

function openPairModal() {
  pairForm.serverUrl = config.value?.server_url || status.value?.serverUrl || '';
  pairForm.code = '';
  pairDialogRef.value?.showModal();
}

async function submitPairModal() {
  pairingBusy.value = true;
  try {
    const res = await bridge.trustedPair(pairForm.code, pairForm.serverUrl);
    if (!res?.ok) {
      notify(res?.error || 'Pairing failed', true);
      return;
    }
    notify(res.message || t.value.tnPairedOk);
    await closePairModal();
    await refreshTrustedRole();
    if (isTrustedNode.value) activeTab.value = 'policy';
  } finally {
    pairingBusy.value = false;
  }
}

function toggleTheme() {
  userOverrodeTheme.value = true;
  theme.value = theme.value === 'dark' ? 'light' : 'dark';
}

let pollTimer = null;
let unmounted = false;
let mediaQuery = null;

function onMediaChange(ev) {
  if (!userOverrodeTheme.value) theme.value = ev.matches ? 'dark' : 'light';
}

async function poll() {
  await Promise.all([
    refreshOverview(),
    activeTab.value === 'logs' && !logsPaused.value ? refreshLogs() : null,
  ]);
  if (!unmounted) pollTimer = setTimeout(poll, POLL_MS);
}

onMounted(() => {
  refreshOverview();
  refreshConfig();
  refreshLogs();
  refreshTrustedRole();
  pollTimer = setTimeout(poll, POLL_MS);

  if (bridge.mode === 'luci') {
    mediaQuery = window.matchMedia?.('(prefers-color-scheme: dark)');
    mediaQuery?.addEventListener?.('change', onMediaChange);
  }
});

onBeforeUnmount(() => {
  unmounted = true;
  clearTimeout(pollTimer);
  mediaQuery?.removeEventListener?.('change', onMediaChange);
});
</script>

<template>
  <div class="cockpit-root" :data-theme="theme">
    <!-- Single-line architectural top bar -->
    <header class="topbar">
      <div class="topbar-inner topbar-with-nav">
        <div class="brand-lockup">
          <AckTierLogo :size="30" />
          <h1 class="brand-wordmark">{{ t.brandTitle }}</h1>
        </div>
        <div class="topbar-status">
          <span class="status-inline" :title="stateLabel">
            <span class="dot" :class="stateMeta.dot"></span>
            <span class="topbar-status-label">{{ stateLabel }}</span>
          </span>
          <span class="brand-badge" :title="t.brandBadge">
            <span class="topbar-status-label">{{ t.brandBadge }}</span>
          </span>
        </div>

        <nav class="main-nav" role="tablist" aria-label="AckTier OpenWrt Navigation">
          <button
            v-for="tab in navTabs"
            :key="tab.id"
            type="button"
            role="tab"
            :aria-selected="activeTab === tab.id"
            class="nav-item"
            :class="{ active: activeTab === tab.id }"
            @click="activeTab = tab.id"
          >
            {{ tab.label }}
          </button>
        </nav>

        <div class="topbar-right">
          <button
            type="button"
            class="theme-toggle-btn"
            :aria-label="theme === 'dark' ? t.themeLight : t.themeDark"
            :title="theme === 'dark' ? t.themeLight : t.themeDark"
            @click="toggleTheme"
          >
            <svg v-if="theme === 'dark'" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
            </svg>
            <svg v-else width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
            </svg>
            <span>{{ theme === 'dark' ? t.themeLight : t.themeDark }}</span>
          </button>

          <button type="button" class="btn btn-sm" @click="openJoinModal">
            {{ t.btnQuickJoin }}
          </button>
        </div>
      </div>
    </header>

    <!-- Immediate live workspace -->
    <main class="workspace">
      <template v-if="activeTab === 'radar'">
        <!-- Band 1 & 2: 5 Floating KPI Cards + Adaptive 6th-Slot Exit Node & Listeners Card -->
        <OverviewKpiRow
          :t="t"
          :status="status"
          :peer-metrics="peerMetrics"
          :rx-series="rxSeries"
          :rtt-series="rttSeries"
        >
          <section class="sheet command-bar-sheet command-slot num">
            <div class="command-bar">
              <div class="cmd-exit">
                <span class="cmd-label">{{ t.exitBarLabel }}</span>
                <select
                  v-model="selectedExit"
                  class="field-select cmd-select num"
                  :aria-label="t.exitBarLabel"
                >
                  <option value="">{{ t.exitNone }}</option>
                  <option v-for="p in exitCandidates" :key="p.name" :value="p.name">
                    {{ p.name }} ({{ p.ipv4 }}) · {{ formatPeerRtt(p) }}
                  </option>
                </select>
                <label class="cmd-check">
                  <input v-model="allowLan" type="checkbox" />
                  <span>{{ t.allowLan }}</span>
                </label>
                <button type="button" class="btn btn-primary btn-sm cmd-apply" :disabled="busyAction" @click="handleSetExit()">
                  {{ t.applyExit }}
                </button>
              </div>

              <label class="field-group cmd-bypass">
                <span class="field-label">{{ t.exitBypass }}</span>
                <input
                  v-model="exitBypass"
                  class="field-input num"
                  placeholder="192.168.100.0/24, 192.168.8.0/24"
                  :title="t.exitBypassHint"
                  :disabled="busyAction"
                />
              </label>

              <div class="cmd-listeners" :aria-label="t.transportsTitle">
                <span
                  v-for="tr in transportList"
                  :key="tr.key"
                  class="cmd-tr"
                  :title="`${tr.label}: ${tr.addr || 'Disabled'}`"
                >
                  <span class="dot" :class="tr.addr ? 'ok' : ''"></span>
                  <span class="cmd-tr-name">{{ tr.short }}</span>
                  <span class="cmd-tr-port">{{ shortPort(tr.addr) }}</span>
                </span>
              </div>
            </div>
          </section>
        </OverviewKpiRow>

        <ExitLinkSettings
          v-if="status?.networkAuthorized && selectedExit"
          :status="status"
          :exit="selectedExit"
          :transports="transportList"
          :can-set-peer-transport="typeof bridge.setPeerTransport === 'function'"
          :transport-busy="busyAction"
          :t="t"
          @set-peer-transport="handlePeerTransport"
        />

        <!-- Band 3: Unified Seamless Mesh Topology | Node Detail Card -->
        <MeshTopologyCanvas
          :status="status"
          :peer-metrics="peerMetrics"
          :t="t"
          :ping-busy="pingBusy"
          :last-ping="lastPing"
          :transports="transportList"
          @ping="handlePing"
          @set-exit="handleSetExit"
          @open-lab="activeTab = 'lab'"
          @copy="copyText"
          @select-peer="selectedOverviewPeer = $event"
        />

        <!-- Band 4: 3 Live Analytics Cards (Mesh Traffic / Peer Quality / Recent Events) -->
        <OverviewAnalyticsRow
          :t="t"
          :rx-series="rxSeries"
          :selected-peer="selectedOverviewPeer"
          :logs-text="logsText"
          @open-logs="activeTab = 'logs'"
        />

        <!-- Band 5: Full-Width Identity & Controls Footer -->
        <section class="sheet footer-bar-sheet">
          <footer class="meta-footer num">
            <span>
              {{ t.virtualIp }}:
              <button type="button" class="meta-copy" @click="copyText(status?.ipv4)">{{ status?.ipv4 || '-' }}</button>
            </span>
            <span>
              {{ t.virtualIp6 }}:
              <button type="button" class="meta-copy" @click="copyText(status?.ipv6)">{{ status?.ipv6 || '-' }}</button>
            </span>
            <span>
              {{ t.nodeKey }}:
              <button type="button" class="meta-copy" @click="copyText(status?.selfNodeKey)">
                {{ status?.selfNodeKey ? status.selfNodeKey.slice(0, 20) + '…' : '-' }}
              </button>
            </span>
            <span>{{ t.tunDev }}: {{ status?.tunName || 'acktier0' }}</span>
            <span>{{ t.magicDns }}: {{ status?.magicDNSSuffix || 'acktier.internal' }}</span>
            <span>{{ t.revision }} #{{ status?.revision ?? 0 }}</span>
            <span style="margin-left: auto;">
              <template v-if="bridge.mode === 'sim'">
                <button type="button" class="btn-link" style="padding: 0;" @click="toggleSimScale">
                  {{ simLargeScale ? t.simScaleNormal : t.simScale200 }}
                </button>
                ·
                <button type="button" class="btn-link" style="padding: 0;" @click="toggleSimTrustedMode">
                  {{ isTrustedNode ? t.tnSimSwitchNormal : t.tnSimSwitchTrusted }}
                </button>
                ·
              </template>
              <button type="button" class="btn-link" style="padding: 0;" @click="handleRestart">{{ t.btnRestart }}</button>
              ·
              <button type="button" class="btn-link" style="padding: 0;" @click="openTrustModal">{{ t.btnTrust }}</button>
            </span>
          </footer>
        </section>
      </template>

      <PeerMatrixTable
        v-else-if="activeTab === 'peers'"
        :status="status"
        :peer-metrics="peerMetrics"
        :mesh="mesh"
        :t="t"
        :ping-busy="pingBusy"
        :ping-map="pingMap"
        :transports="transportList"
        :can-set-peer-transport="typeof bridge.setPeerTransport === 'function'"
        :transport-busy="busyAction"
        @ping="handlePing"
        @set-exit="handleSetExit"
        @set-peer-transport="handlePeerTransport"
      />

      <TrustedPolicyStudio
        v-else-if="activeTab === 'policy' && isTrustedNode"
        :bridge="bridge"
        :t="t"
        :status="status"
        :server-url="config?.server_url || status?.serverUrl || ''"
        @notify="notify($event.text, $event.err)"
        @copy="copyText"
        @published="refreshOverviewAfterAction"
      />

      <NetCheckLab
        v-else-if="activeTab === 'lab'"
        :t="t"
        :status="status"
        :netcheck-data="netcheckData"
        :scanning="scanning"
        :dns-result="dnsResult"
        :dns-error="dnsError"
        :ping-busy="pingBusy"
        :last-ping="lastPing"
        @run-netcheck="handleNetCheck"
        @lookup-dns="handleLookupDns"
        @trigger-roam="handleTriggerRoam"
        @ping="handlePing"
        @copy="copyText"
      />

      <ConfigStudio
        v-else-if="activeTab === 'config'"
        :config="config"
        :status="status"
        :t="t"
        :locale="locale"
        :saving="savingConfig"
        :is-trusted-node="isTrustedNode"
        @save="handleSaveConfig"
        @restart="handleRestart"
        @notify="notify($event.text, $event.err)"
        @open-trust="openTrustModal"
        @open-pair="openPairModal"
        @set-locale="(v) => (locale = v)"
      />

      <LogConsole
        v-else-if="activeTab === 'logs'"
        :logs-text="logsText"
        :t="t"
        :paused="logsPaused"
        @refresh="refreshLogs"
        @toggle-pause="logsPaused = !logsPaused"
        @copy="copyText"
      />
    </main>

    <!-- Native Modal 1: Quick Join -->
    <dialog
      ref="joinDialogRef"
      class="cockpit-dialog"
      closedby="any"
      aria-labelledby="dlg-join-title"
    >
      <form class="dialog-inner" @submit.prevent="submitJoinModal">
        <h1 id="dlg-join-title" class="dialog-title">{{ t.dlgJoinTitle }}</h1>
        <div class="field-group">
          <label class="field-label" for="join-srv">{{ t.lblServerUrl }}</label>
          <input id="join-srv" v-model="joinForm.serverUrl" type="url" class="field-input" autofocus required placeholder="https://ctrl.example.com" />
        </div>
        <div class="field-group">
          <label class="field-label" for="join-key">{{ t.lblAuthKey }}</label>
          <input id="join-key" v-model="joinForm.authKey" type="password" class="field-input" autocomplete="off" placeholder="ak_live_..." />
        </div>
        <div class="field-group">
          <label class="field-label" for="join-host">{{ t.lblHostname }}</label>
          <input id="join-host" v-model="joinForm.hostname" type="text" class="field-input" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeJoinModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ t.dlgConfirm }}</button>
        </div>
      </form>
    </dialog>

    <!-- Native Modal 2: Owner Trust -->
    <dialog
      ref="trustDialogRef"
      class="cockpit-dialog"
      closedby="any"
      aria-labelledby="dlg-trust-title"
    >
      <form class="dialog-inner" @submit.prevent="submitTrustModal">
        <h1 id="dlg-trust-title" class="dialog-title">{{ t.dlgTrustTitle }}</h1>
        <p class="sec-desc">{{ t.dlgTrustDesc }}</p>
        <textarea
          v-model="trustText"
          rows="8"
          class="field-textarea mono"
          autofocus
          placeholder='{"ownerPublicKey":"...","version":1}'
        ></textarea>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeTrustModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ t.dlgSaveTrust }}</button>
        </div>
      </form>
    </dialog>

    <!-- Native Modal 3: Pair as Trusted Node -->
    <dialog
      ref="pairDialogRef"
      class="cockpit-dialog"
      closedby="any"
      aria-labelledby="dlg-pair-title"
    >
      <form class="dialog-inner" @submit.prevent="submitPairModal">
        <h1 id="dlg-pair-title" class="dialog-title">{{ t.tnUnpairedTitle }}</h1>
        <p class="sec-desc">{{ t.tnUnpairedDesc }}</p>
        <div class="field-group">
          <label class="field-label" for="pair-srv">{{ t.lblServerUrl }}</label>
          <input id="pair-srv" v-model="pairForm.serverUrl" type="url" class="field-input" required placeholder="https://mesh.example.com:8443" />
        </div>
        <div class="field-group">
          <label class="field-label" for="pair-code">{{ t.tnPairCode }}</label>
          <input id="pair-code" v-model="pairForm.code" type="text" class="field-input mono" autofocus required minlength="32" maxlength="64" placeholder="32-character code from /admin/" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closePairModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary" :disabled="pairingBusy">
            {{ pairingBusy ? t.tnPairing : t.tnPairBtn }}
          </button>
        </div>
      </form>
    </dialog>

    <!-- Toast Notifications -->
    <div class="toast-stack" aria-live="polite">
      <div v-for="item in toasts" :key="item.id" class="toast-item" :class="{ err: item.err }">
        {{ item.text }}
      </div>
    </div>
  </div>
</template>

<style scoped>
/* Adaptive 6th-slot Exit Node card: fills the empty slot in 2-col tablet & 3-col narrow desktop, full-width bar on 5-col wide desktop & mobile */
.command-slot {
  grid-column: 1 / -1;
}

.command-slot .cmd-bypass {
  flex: 1 1 210px;
  align-self: stretch;
  min-width: 0;
  margin: 0;
}

@container (min-width: 680px) and (max-width: 1119px) {
  .command-slot {
    grid-column: auto;
    display: flex;
    flex-direction: column;
  }
  .command-slot .command-bar {
    flex: 1;
    padding: 9px 13px;
    flex-direction: column;
    align-items: stretch;
    justify-content: space-between;
    gap: 6px;
  }
  .command-slot .cmd-exit {
    display: flex;
    flex-wrap: wrap;
    gap: 5px 7px;
    align-items: center;
  }
  .command-slot .cmd-label {
    order: 1;
    margin-right: auto;
    font-size: 0.74rem;
    color: var(--text-muted);
    font-weight: 600;
  }
  .command-slot .cmd-check {
    order: 2;
    font-size: 0.71rem;
  }
  .command-slot .cmd-select {
    order: 3;
    flex: 1 1 calc(100% - 66px);
    width: 0;
    min-width: 0;
    height: 28px;
    line-height: 26px;
    font-size: 0.74rem;
    padding-inline: 8px 20px;
  }
  .command-slot .cmd-apply {
    order: 4;
    flex: 0 0 auto;
    padding: 4px 12px;
    font-size: 0.73rem;
    height: 28px;
  }
  .command-slot .cmd-listeners {
    gap: 2px 6px;
    font-size: 0.65rem;
    justify-content: space-between;
  }
  .command-slot .cmd-bypass { flex: 0 0 auto; }
  .command-slot .cmd-tr { gap: 3px; }
  .command-slot .dot { width: 5px; height: 5px; }
}
</style>
