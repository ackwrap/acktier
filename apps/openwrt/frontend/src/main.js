import { mountAckTierClient } from './client.js';
import { resolveBridge } from './api/bridge.js';
import { adaptOpenWrtBridge } from './api/openwrt.js';

export async function mountOpenWrtClient(mountEl, externalBridge) {
  return mountAckTierClient(mountEl, { bridge: adaptOpenWrtBridge(await resolveBridge(externalBridge)) });
}

if (import.meta.env.DEV) {
  const standaloneEl = document.getElementById('app');
  if (standaloneEl) mountOpenWrtClient(standaloneEl, null);
}
