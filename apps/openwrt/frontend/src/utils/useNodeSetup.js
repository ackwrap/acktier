import { computed, ref } from 'vue';

export function isNonLoopbackHttp(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    const h = u.hostname.toLowerCase();
    return u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]', '::1'].includes(h);
  } catch {
    return false;
  }
}

export function useNodeSetup({
  bridge,
  supports,
  serverUrl,
  joinDefaults,
  status,
  config,
  allowLan,
  busyAction,
  showPolicy,
  activeTab,
  t,
  notify,
  runDaemonAction,
  refreshConfig,
  refreshTrustedRole,
  refreshOverviewAfterAction,
}) {
  const setupDialogsRef = ref(null);
  const pairingBusy = ref(false);
  const pendingJoin = ref(null);
  const allowInsecureHttp = computed(() => Boolean(config.value?.insecure_http));

  function openJoinModal() {
    setupDialogsRef.value?.openJoin({
      serverUrl: serverUrl.value,
      hostname: joinDefaults.value.hostname || status.value?.selfName || '',
    });
  }

  async function submitJoinModal(form) {
    if (!supports('join', 'up')) return;
    if (!allowInsecureHttp.value && isNonLoopbackHttp(form.serverUrl)) {
      notify(t.value.joinHttpBlocked, true);
      await setupDialogsRef.value?.closeJoin();
      activeTab.value = 'config';
      return;
    }
    await setupDialogsRef.value?.closeJoin();
    const payload = {
      serverUrl: form.serverUrl,
      authKey: form.authKey,
      hostname: form.hostname,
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
    setupDialogsRef.value?.openTrust();
  }

  async function submitTrustModal(text) {
    if (!supports('saveTrust')) return;
    const res = await bridge.saveTrust(text);
    if (res?.error) {
      notify(res.error, true);
      return;
    }
    notify(t.value.toastTrustSaved);
    await setupDialogsRef.value?.closeTrust();
    await refreshConfig();
  }

  function openPairModal() {
    setupDialogsRef.value?.openPair(serverUrl.value);
  }

  async function submitPairModal(form) {
    if (!supports('trustedPair')) return;
    pairingBusy.value = true;
    try {
      const res = await bridge.trustedPair(form.code, form.serverUrl);
      if (!res?.ok) {
        notify(res?.error || 'Pairing failed', true);
        return;
      }
      notify(res.message || t.value.tnPairedOk);
      await setupDialogsRef.value?.closePair();
      await Promise.all([refreshTrustedRole(), refreshConfig(), refreshOverviewAfterAction()]);
      if (showPolicy.value) activeTab.value = 'policy';
    } finally {
      pairingBusy.value = false;
    }
  }

  async function retryPendingJoin() {
    if (pendingJoin.value && !busyAction.value && !status.value?.networkAuthorized) {
      const req = {
        ...pendingJoin.value,
        allowLanAccess: allowLan.value,
        trustOnFirstUse: true,
        ...(allowInsecureHttp.value ? { allowInsecureHttp: true } : {}),
      };
      const res = await bridge.up(req).catch(() => null);
      if (res && !res.error) {
        pendingJoin.value = null;
        notify(t.value.toastConnected);
      }
    } else if (status.value?.networkAuthorized) {
      pendingJoin.value = null;
    }
  }

  return {
    setupDialogsRef,
    pairingBusy,
    allowInsecureHttp,
    openJoinModal,
    submitJoinModal,
    openTrustModal,
    submitTrustModal,
    openPairModal,
    submitPairModal,
    retryPendingJoin,
  };
}
