<script setup>
import { computed, defineAsyncComponent, onBeforeUnmount, onBeforeUpdate, onMounted, reactive, ref, useId, useSlots, watch } from 'vue';
import { messages } from './i18n.js';
import { canShowPolicy, configGroups, hasMethod } from './api/capabilities.js';
import { formatPeerRtt, summarizePeers } from './utils/peers.js';
import { useDialogClose } from './utils/useDialog.js';
import { useOverviewTelemetry } from './utils/overviewTelemetry.js';
import AckTierLogo from '../../../../web/shared/AckTierLogo.vue';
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
const ExitBypassDialog = defineAsyncComponent(() => import('./components/ExitBypassDialog.vue'));

const props = defineProps({
  bridge: { type: Object, required: true },
});

const bridge = props.bridge;
const slots = useSlots();
const hasPolicySlot = ref(Boolean(slots.policy));
const uid = useId();
const supports = (capability, method) => hasMethod(bridge, capability, method);

const locale = ref(bridge.locale === 'en' ? 'en' : 'zh');
const showThemeToggle = bridge.mode === 'luci' || bridge.mode === 'sim';
const theme = ref(bridge.initialTheme === 'dark' ? 'dark' : 'light');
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
const blockDirectBypass = ref(false);
const exitBypassList = ref([]);
const bypassDialogRef = ref(null);
const exitBypassPreview = computed(() => {
  const list = exitBypassList.value;
  if (!list.length) return t.value.exitBypassEmpty;
  return list.length <= 2 ? list.join(', ') : `${list.slice(0, 2).join(', ')} +${list.length - 2}`;
});

const POLL_MS = 2500;
const { trafficSamples, rxSeries, rttSeries, probes, observe, recordProbe } = useOverviewTelemetry();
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
const settings = computed(() => configGroups(bridge));
const showListeners = computed(() => bridge.capabilities?.configuration !== false
  && Boolean(bridge.transportListeners));
const showConfig = computed(() => settings.value.length > 0 || showListeners.value || supports('p2p', 'p2pStatus'));
const canSaveConfig = computed(() => settings.value.length > 0 && bridge.capabilities?.saveConfig !== false
  && typeof bridge.configuration?.save === 'function');
const showLogs = computed(() => supports('logs'));
const showLab = computed(() => bridge.capabilities?.diagnostics !== false
  && ['netcheck', 'ping', 'dns', 'networkChange'].some((method) => supports(method)));
const showPolicy = computed(() => canShowPolicy(bridge, hasPolicySlot.value, isTrustedNode.value));
const joinDefaults = computed(() => bridge.joinDefaults?.(config.value) || {});
const serverUrl = computed(() => joinDefaults.value.serverUrl || status.value?.serverUrl || '');
const isDecentralized = computed(() => status.value?.networkMode === 'decentralized' || Boolean(status.value?.decentralized?.enabled));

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

const exitCandidates = computed(() => (status.value?.peers || []).filter((p) => p.online || p.name === selectedExit.value));

const transportList = computed(() => {
  const map = status.value?.activeProtocols || {};
  const errors = status.value?.transportListenErrors || {};
  return [
    { key: 'udp', label: 'UDP Direct', short: 'UDP', addr: map.udp || '' },
    { key: 'hy2', label: 'Hysteria 2', short: 'HY2', addr: map.hy2 || '' },
    { key: 'anytls', label: 'AnyTLS', short: 'AnyTLS', addr: map.anytls || '' },
    { key: 'tcp', label: 'TCP Direct', short: 'TCP', addr: map.tcp || '' },
  ].map(entry => ({ ...entry, error: errors[entry.key] || '' }));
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
  if (showPolicy.value) list.push({ id: 'policy', label: t.value.navPolicy });
  if (showLab.value) list.push({ id: 'lab', label: t.value.navLab });
  if (showConfig.value) list.push({ id: 'config', label: t.value.navConfig });
  if (showLogs.value) list.push({ id: 'logs', label: t.value.navLogs });
  return list;
});

watch(navTabs, (tabs) => {
  if (!tabs.some((tab) => tab.id === activeTab.value)) activeTab.value = 'radar';
});
onBeforeUpdate(() => {
  hasPolicySlot.value = Boolean(slots.policy);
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
      if (blockDirectBypass.value === (status.value?.blockDirectBypass === true)) {
        blockDirectBypass.value = res.status.blockDirectBypass === true;
      }
      exitBypassList.value = [...(res.status.exitBypass || [])];
      status.value = res.status;
    } else {
      status.value = null;
    }
    if (!status.value?.networkAuthorized) netcheckData.value = null;
    mesh.value = status.value && !res?.mesh?.error ? res?.mesh ?? null : null;
  } catch (err) {
    status.value = null;
    mesh.value = null;
    netcheckData.value = null;
    notify(String(err?.message || err), true);
  } finally {
    observe(status.value);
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
  if (!settings.value.length) return;
  try {
    const cfg = await bridge.configuration.load();
    if (showConfig.value) config.value = cfg;
  } catch (err) {
    notify(String(err?.message || err), true);
  }
}

async function refreshLogs(reportError = false) {
  if (!showLogs.value) return;
  try {
    const res = await bridge.logs(140);
    if (res?.error) throw new Error(res.error);
    if (showLogs.value && typeof res?.logs === 'string') logsText.value = res.logs;
  } catch (err) {
    if (reportError) notify(String(err?.message || err), true);
  }
}

watch(showConfig, (enabled) => {
  if (enabled) refreshConfig();
  else config.value = null;
});
watch(showLogs, (enabled) => {
  if (enabled) refreshLogs();
  else logsText.value = '';
});

async function refreshTrustedRole() {
  try {
    if (bridge.capabilities?.policy !== 'trusted-node' || typeof bridge.trustedStatus !== 'function') {
      isTrustedNode.value = false;
      return;
    }
    const res = await bridge.trustedStatus();
    isTrustedNode.value = Boolean(res?.paired);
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

async function runDaemonAction(action, successMessage, verify) {
  if (busyAction.value || savingConfig.value) return;
  busyAction.value = true;
  try {
    const res = await action();
    await refreshOverviewAfterAction();
    const error = res?.error || verify?.(status.value);
    if (error) notify(error, true);
    else notify(res?.pendingApproval ? t.value.toastJoinPending : successMessage);
  } catch (err) {
    notify(String(err?.message || err), true);
  } finally {
    busyAction.value = false;
  }
}

function handleRestart() {
  if (!supports('restart')) return;
  if (status.value?.exitNode && !window.confirm(t.value.confirmRestartWithExit)) return;
  return runDaemonAction(() => bridge.restart(), t.value.toastRestarted);
}

async function handleSetExit(target = selectedExit.value, explicitBypass, strictBypass) {
  if (!supports('setExitNode') || busyAction.value || savingConfig.value) return;
  selectedExit.value = target;
  await runDaemonAction(
    () => bridge.setExitNode(target, allowLan.value, explicitBypass, strictBypass),
    t.value.toastExitUpdated,
    (st) => st && (st.exitNode || '') === target && st.exitSystemRoutes === Boolean(target)
      ? st.exitNodeWarning : t.value.toastExitUnconfirmed,
  );
  if (status.value) {
    selectedExit.value = status.value.exitNode || '';
    allowLan.value = status.value.allowLanAccess !== false;
    blockDirectBypass.value = status.value.blockDirectBypass === true;
    exitBypassList.value = [...(status.value.exitBypass || [])];
  }
}

function handlePeerTransport(peer, protocol) {
  if (!supports('setPeerTransport')) return;
  const msg = protocol === 'auto' ? (t.value.peerTransportAutoSaved || t.value.peerTransportSaved) : t.value.peerTransportSaved;
  return runDaemonAction(() => bridge.setPeerTransport(peer, protocol), msg);
}

function handlePeerRelay(peer, relay, hops) {
  if (!supports('setPeerRelay')) return;
  return runDaemonAction(
    () => (Array.isArray(hops) && hops.length ? bridge.setPeerRelay(peer, relay, hops) : bridge.setPeerRelay(peer, relay)),
    t.value.peerRelaySaved,
  );
}

async function handlePing(target) {
  if (!supports('ping')) return;
  pingBusy.value = target;
  try {
    const res = await bridge.ping(target, 3000);
    if (res?.error) {
      notify(res.error, true);
    } else {
      lastPing.value = res;
      pingMap[target] = res;
      recordProbe(target, res);
      notify(`${res.targetName}: ${res.rttMillis} ms (${res.via})`);
    }
  } catch (err) {
    notify(String(err?.message || err), true);
  } finally {
    pingBusy.value = '';
  }
}

async function handleNetCheck() {
  if (!showLab.value || !supports('netcheck') || scanning.value || status.value?.networkAuthorized !== true) return;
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
  if (tab === 'logs') refreshLogs(true);
});

async function handleLookupDns(name) {
  if (!showLab.value || !supports('dns')) return;
  dnsResult.value = null;
  dnsError.value = '';
  try {
    const res = await bridge.dns(name);
    if (res?.error) dnsError.value = res.error;
    else dnsResult.value = res;
  } catch (err) {
    dnsError.value = String(err?.message || err);
  }
}

async function handleTriggerRoam() {
  if (!showLab.value || !supports('networkChange')) return;
  await runDaemonAction(() => bridge.networkChange(), t.value.toastRoamTriggered);
  if (activeTab.value === 'lab') await handleNetCheck();
}

async function handleSaveConfig(nextCfg, listeners) {
  if (savingConfig.value || busyAction.value) return false;
  if (nextCfg ? !canSaveConfig.value : !listeners || !bridge.transportListeners?.save) return false;
  savingConfig.value = true;
  try {
    const saveConfig = (cfg) => (listeners ? bridge.configuration.saveWithListeners(cfg, listeners) : bridge.configuration.save(cfg));
    let res = nextCfg ? await saveConfig(nextCfg) : await bridge.transportListeners.save(listeners);
    if (res?.confirmExitRestart && nextCfg) {
      if (!window.confirm(t.value.confirmRestartWithExit)) return false;
      res = await saveConfig({ ...nextCfg, confirmExitRestart: true });
    }
    if (res?.error || res?.ok === false) throw new Error(res?.error || t.value.transportListenerSaveFailed);
    if (res?.restartFailed) notify(t.value.configRestartFailed, true);
    else if (!nextCfg) notify(res?.appliedLive ? t.value.configAppliedLive : t.value.transportListenerSaved);
    else if (res?.restarted === false) notify(res.daemonRunning ? t.value.configAppliedLive : t.value.configSaved);
    else notify(bridge.configuration.saveAndRestart ? t.value.toastSaved : t.value.configSaved);
    await refreshConfig();
    await refreshOverviewAfterAction();
    return true;
  } catch (err) {
    notify(String(err?.message || err), true);
    await refreshOverviewAfterAction();
    return false;
  } finally {
    savingConfig.value = false;
  }
}

async function handleDeleteEnrollment() {
  if (!supports('deleteEnrollment') || busyAction.value || savingConfig.value) return false;
  busyAction.value = true;
  try {
    const res = await bridge.deleteEnrollment();
    if (res?.ok !== true) throw new Error(res?.error || t.value.deleteEnrollmentFailed);
    selectedExit.value = '';
    exitBypassList.value = [];
    blockDirectBypass.value = false;
    allowLan.value = true;
    selectedOverviewPeer.value = null;
    lastPing.value = null;
    for (const key of Object.keys(pingMap)) delete pingMap[key];
    config.value = null;
    await Promise.all([refreshConfig(), refreshOverviewAfterAction(), refreshTrustedRole()]);
    notify(t.value.deleteEnrollmentDone);
    return true;
  } catch (err) {
    notify(String(err?.message || err), true);
    await Promise.all([refreshConfig(), refreshOverviewAfterAction()]);
    return false;
  } finally {
    busyAction.value = false;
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
  joinForm.serverUrl = serverUrl.value;
  joinForm.hostname = joinDefaults.value.hostname || status.value?.selfName || '';
  joinForm.authKey = '';
  joinDialogRef.value?.showModal();
}

const pendingJoin = ref(null);
const allowInsecureHttp = computed(() => Boolean(config.value?.insecure_http));
const isNonLoopbackHttp = (raw) => {
  try { const u = new URL(String(raw || '').trim()), h = u.hostname.toLowerCase(); return u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]', '::1'].includes(h); } catch { return false; }
};

async function submitJoinModal() {
  if (!supports('join', 'up')) return;
  if (!allowInsecureHttp.value && isNonLoopbackHttp(joinForm.serverUrl)) {
    notify(t.value.joinHttpBlocked, true);
    await closeJoinModal();
    activeTab.value = 'config';
    return;
  }
  await closeJoinModal();
  const payload = {
    serverUrl: joinForm.serverUrl,
    authKey: joinForm.authKey,
    hostname: joinForm.hostname,
    allowLanAccess: allowLan.value,
    trustOnFirstUse: true,
    ...(allowInsecureHttp.value ? { allowInsecureHttp: true } : {}),
  };
  await runDaemonAction(async () => {
    const res = await bridge.up(payload);
    if (typeof res?.error === 'string' && res.error.includes('waiting for owner approval')) {
      pendingJoin.value = { serverUrl: payload.serverUrl, hostname: payload.hostname };
      return { pendingApproval: true };
    }
    pendingJoin.value = null;
    return res;
  }, t.value.toastConnected);
}

function openTrustModal() {
  trustDialogRef.value?.showModal();
}

async function submitTrustModal() {
  if (!supports('saveTrust')) return;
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
  pairForm.serverUrl = serverUrl.value;
  pairForm.code = '';
  pairDialogRef.value?.showModal();
}

async function submitPairModal() {
  if (!supports('trustedPair')) return;
  pairingBusy.value = true;
  try {
    const res = await bridge.trustedPair(pairForm.code, pairForm.serverUrl);
    if (!res?.ok) {
      notify(res?.error || 'Pairing failed', true);
      return;
    }
    notify(res.message || t.value.tnPairedOk);
    await closePairModal();
    await Promise.all([refreshTrustedRole(), refreshConfig(), refreshOverviewAfterAction()]);
    if (showPolicy.value) activeTab.value = 'policy';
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
  if (pendingJoin.value && !busyAction.value && !status.value?.networkAuthorized) {
    const res = await bridge.up({ ...pendingJoin.value, allowLanAccess: allowLan.value, trustOnFirstUse: true, ...(allowInsecureHttp.value ? { allowInsecureHttp: true } : {}) }).catch(() => null);
    if (res && !res.error) {
      pendingJoin.value = null;
      notify(t.value.toastConnected);
    }
  } else if (status.value?.networkAuthorized) {
    pendingJoin.value = null;
  }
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
  <div class="cockpit-root" :data-theme="showThemeToggle ? theme : undefined">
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
          <span class="brand-badge" :title="isDecentralized ? t.p2pNoCenterNeeded : t.brandBadge">
            <span class="topbar-status-label">{{ isDecentralized ? t.p2pModeBadge : t.brandBadge }}</span>
          </span>
        </div>

        <nav class="main-nav" role="tablist" :aria-label="t.navLabel">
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
            v-if="showThemeToggle"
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

          <button v-if="supports('join', 'up')" type="button" class="btn btn-sm" :disabled="busyAction || savingConfig" @click="openJoinModal">
            {{ t.btnQuickJoin }}
          </button>
        </div>
      </div>
    </header>

    <!-- Immediate live workspace -->
    <main class="workspace">
      <template v-if="activeTab === 'radar'">
        <OverviewKpiRow :t="t" :status="status" :peer-metrics="peerMetrics" :rx-series="rxSeries" :rtt-series="rttSeries">
          <section class="command-slot num">
            <div class="command-bar">
              <div v-if="supports('setExitNode')" class="cmd-exit">
                <span class="cmd-label">{{ t.exitBarLabel }}</span>
                <select v-model="selectedExit" class="field-select cmd-select num" :aria-label="t.exitBarLabel" :disabled="busyAction || savingConfig" @change="handleSetExit()">
                  <option value="">{{ t.exitNone }}</option>
                  <option v-if="selectedExit && !exitCandidates.some(p => p.name === selectedExit)" :value="selectedExit">{{ selectedExit }}</option>
                  <option v-for="p in exitCandidates" :key="p.name" :value="p.name">
                    {{ p.name }} ({{ p.ipv4 }}) · {{ formatPeerRtt(p) }}
                  </option>
                </select>
                <label class="cmd-check">
                  <input v-model="allowLan" type="checkbox" :disabled="busyAction || savingConfig" @change="handleSetExit()" />
                  <span>{{ t.allowLan }}</span>
                </label>
                <label class="cmd-check">
                  <input v-model="blockDirectBypass" type="checkbox" :disabled="busyAction || savingConfig" @change="handleSetExit(selectedExit, undefined, blockDirectBypass)" />
                  <span>{{ t.blockDirectBypass }}</span>
                </label>
                <button type="button" class="btn btn-sm" :disabled="busyAction || savingConfig" :title="exitBypassPreview" @click="bypassDialogRef?.open()">
                  {{ t.exitBypass }} ({{ exitBypassList.length }}) · {{ t.exitBypassEdit }}
                </button>
              </div>

              <div class="cmd-listeners" :aria-label="t.transportsTitle">
                <span
                  v-for="tr in transportList"
                  :key="tr.key"
                  class="cmd-tr"
                  :title="`${tr.label}: ${tr.error || tr.addr || t.cfgEnabledOff}`"
                >
                  <span class="dot" :class="tr.addr ? 'ok' : tr.error ? 'err' : ''"></span>
                  <span class="cmd-tr-name">{{ tr.short }}</span>
                  <span class="cmd-tr-port">{{ tr.error ? t.transportListenerFailed : shortPort(tr.addr) }}</span>
                </span>
              </div>
            </div>
          </section>
        </OverviewKpiRow>

        <OverviewAnalyticsRow
          :t="t"
          :traffic-samples="trafficSamples"
          :selected-peer="selectedOverviewPeer"
          :peer-probes="probes.get(selectedOverviewPeer?.name)"
          :logs-text="logsText"
          :show-logs="showLogs"
          @open-logs="activeTab = 'logs'"
        />

        <ExitLinkSettings
          v-if="status?.networkAuthorized && (supports('setExitNode') ? selectedExit : status.exitNode)"
          :status="status"
          :exit="supports('setExitNode') ? selectedExit : status.exitNode"
          :transports="transportList"
          :can-set-peer-transport="supports('setPeerTransport')"
          :transport-busy="busyAction"
          :t="t"
          @set-peer-transport="handlePeerTransport"
        />

        <MeshTopologyCanvas
          :status="status"
          :peer-metrics="peerMetrics"
          :t="t"
          :ping-busy="pingBusy"
          :last-ping="lastPing"
          :transports="transportList"
          :can-ping="supports('ping')"
          :can-set-exit="supports('setExitNode')"
          :can-open-lab="showLab"
          @ping="handlePing"
          @set-exit="handleSetExit"
          @open-lab="activeTab = 'lab'"
          @copy="copyText"
          @select-peer="selectedOverviewPeer = $event"
        />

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
            <span>{{ t.tunDev }}: {{ status?.tunName || '—' }}</span>
            <span>{{ t.magicDns }}: {{ status?.magicDNSSuffix || '—' }}</span>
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
              <button v-if="supports('restart')" type="button" class="btn-link" style="padding: 0;" @click="handleRestart">{{ t.btnRestart }}</button>
              <template v-if="supports('restart') && supports('saveTrust')"> · </template>
              <button v-if="supports('saveTrust')" type="button" class="btn-link" style="padding: 0;" @click="openTrustModal">{{ t.btnTrust }}</button>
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
        :can-set-peer-transport="supports('setPeerTransport')"
        :can-set-peer-relay="supports('setPeerRelay')"
        :can-ping="supports('ping')"
        :can-set-exit="supports('setExitNode')"
        :transport-busy="busyAction"
        @ping="handlePing"
        @set-exit="handleSetExit"
        @set-peer-transport="handlePeerTransport"
        @set-peer-relay="handlePeerRelay"
      />

      <template v-else-if="activeTab === 'policy' && showPolicy">
        <slot name="policy" :bridge="bridge" :status="status" :locale="locale" :messages="t" :refresh="refreshOverviewAfterAction">
          <TrustedPolicyStudio
            v-if="bridge.capabilities?.policy === 'trusted-node' && isTrustedNode"
            :bridge="bridge"
            :t="t"
            :status="status"
            :server-url="serverUrl"
            @notify="notify($event.text, $event.err)"
            @copy="copyText"
            @published="refreshOverviewAfterAction"
          />
        </slot>
      </template>

      <NetCheckLab
        v-else-if="activeTab === 'lab' && showLab"
        :t="t"
        :status="status"
        :netcheck-data="netcheckData"
        :scanning="scanning"
        :dns-result="dnsResult"
        :dns-error="dnsError"
        :ping-busy="pingBusy"
        :last-ping="lastPing"
        :can-ping="supports('ping')"
        :can-check="supports('netcheck')"
        :can-lookup-dns="supports('dns')"
        :can-roam="supports('networkChange')"
        @run-netcheck="handleNetCheck"
        @lookup-dns="handleLookupDns"
        @trigger-roam="handleTriggerRoam"
        @ping="handlePing"
        @copy="copyText"
      />

      <ConfigStudio
        v-else-if="activeTab === 'config' && showConfig"
        :bridge="bridge"
        :config="config"
        :schema="bridge.configuration || {}"
        :transport-listeners="showListeners ? bridge.transportListeners : null"
        :groups="settings"
        :daemon-running="daemonRunning"
        :status="status"
        :t="t"
        :locale="locale"
        :saving="savingConfig || busyAction"
        :can-save="canSaveConfig"
        :can-restart="supports('restart')"
        :can-import-trust="supports('saveTrust')"
        :can-pair="supports('trustedPair') && !isTrustedNode"
        :delete-enrollment="supports('deleteEnrollment') ? handleDeleteEnrollment : null"
        :save-changes="handleSaveConfig"
        @restart="handleRestart"
        @notify="notify($event.text, $event.err)"
        @open-trust="openTrustModal"
        @open-pair="openPairModal"
        @copy="copyText"
        @refresh="refreshOverviewAfterAction"
        @set-locale="(v) => (locale = v)"
      />

      <LogConsole
        v-else-if="activeTab === 'logs' && showLogs"
        :logs-text="logsText"
        :t="t"
        :paused="logsPaused"
        @refresh="refreshLogs(true)"
        @toggle-pause="logsPaused = !logsPaused"
        @copy="copyText"
      />
    </main>

    <ExitBypassDialog
      v-if="supports('setExitNode')"
      ref="bypassDialogRef"
      :t="t"
      :items="exitBypassList"
      :busy="busyAction || savingConfig"
      @save="(items) => handleSetExit(selectedExit, items)"
    />

    <!-- Native Modal 1: Quick Join -->
    <dialog
      v-if="supports('join', 'up')"
      ref="joinDialogRef"
      class="cockpit-dialog"
      closedby="any"
      :aria-labelledby="`${uid}-join`"
    >
      <form class="dialog-inner" @submit.prevent="submitJoinModal">
        <h1 :id="`${uid}-join`" class="dialog-title">{{ t.dlgJoinTitle }}</h1>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-join-srv`">{{ t.lblServerUrl }}</label>
          <input :id="`${uid}-join-srv`" v-model="joinForm.serverUrl" type="url" class="field-input" autofocus required placeholder="https://ctrl.example.com" />
          <p v-if="!allowInsecureHttp && isNonLoopbackHttp(joinForm.serverUrl)" class="sec-desc" style="color:var(--warn)">{{ t.joinHttpBlocked }}</p>
        </div>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-join-key`">{{ t.joinCodeOptional }}</label>
          <input :id="`${uid}-join-key`" v-model.trim="joinForm.authKey" type="password" class="field-input" autocomplete="off" placeholder="ak_live_..." />
          <p v-if="!joinForm.authKey" class="sec-desc">{{ t.joinNoCodeHint }}</p>
        </div>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-join-host`">{{ t.lblHostname }}</label>
          <input :id="`${uid}-join-host`" v-model="joinForm.hostname" type="text" class="field-input" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeJoinModal">{{ t.dlgCancel }}</button>
          <button type="submit" class="btn btn-primary">{{ joinForm.authKey ? t.dlgConfirm : t.joinRequest }}</button>
        </div>
      </form>
    </dialog>

    <!-- Native Modal 2: Owner Trust -->
    <dialog
      v-if="supports('saveTrust')"
      ref="trustDialogRef"
      class="cockpit-dialog"
      closedby="any"
      :aria-labelledby="`${uid}-trust`"
    >
      <form class="dialog-inner" @submit.prevent="submitTrustModal">
        <h1 :id="`${uid}-trust`" class="dialog-title">{{ t.dlgTrustTitle }}</h1>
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
      v-if="supports('trustedPair')"
      ref="pairDialogRef"
      class="cockpit-dialog"
      closedby="any"
      :aria-labelledby="`${uid}-pair`"
    >
      <form class="dialog-inner" @submit.prevent="submitPairModal">
        <h1 :id="`${uid}-pair`" class="dialog-title">{{ t.tnUnpairedTitle }}</h1>
        <p class="sec-desc">{{ t.tnUnpairedDesc }}</p>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-pair-srv`">{{ t.lblServerUrl }}</label>
          <input :id="`${uid}-pair-srv`" v-model="pairForm.serverUrl" type="url" class="field-input" required placeholder="https://mesh.example.com:8443" />
        </div>
        <div class="field-group">
          <label class="field-label" :for="`${uid}-pair-code`">{{ t.tnPairCode }}</label>
          <input :id="`${uid}-pair-code`" v-model="pairForm.code" type="text" class="field-input mono" autofocus required minlength="32" maxlength="64" placeholder="32-character code from /admin/" />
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
.command-slot {
  grid-column: 1 / -1;
}
.command-slot .command-bar { border-block-start: 0; }

@container (min-width: 680px) and (max-width: 1119px) {
  .command-slot {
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
  .command-slot .cmd-listeners {
    gap: 2px 6px;
    font-size: 0.65rem;
    justify-content: space-between;
  }
  .command-slot .cmd-tr { gap: 3px; }
  .command-slot .dot { width: 5px; height: 5px; }
}
</style>
