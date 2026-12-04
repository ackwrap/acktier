import { mountAckTierClient } from './client.js';
import { resolveBridge } from './api/bridge.js';
import { adaptOpenWrtBridge } from './api/openwrt.js';

// Production LuCI entry: called by htdocs/luci-static/resources/view/acktier/index.js inside Shadow DOM
window.MountAckTierOpenWrt = async (mountEl, externalBridge) => {
  return mountAckTierClient(mountEl, { bridge: adaptOpenWrtBridge(await resolveBridge(externalBridge)) });
};

// Standalone / Vite dev preview auto-mount
const standaloneEl = document.getElementById('app');
if (standaloneEl) {
  window.MountAckTierOpenWrt(standaloneEl, null);
}
