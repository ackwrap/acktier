import { createApp } from 'vue';
import App from './App.vue';
import { resolveBridge } from './api/bridge';
import '../../../../web/shared/cockpit.css';

// Production LuCI entry: called by htdocs/luci-static/resources/view/acktier/index.js inside Shadow DOM
window.MountAckTierOpenWrt = async (mountEl, externalBridge) => {
  const bridge = await resolveBridge(externalBridge);
  const app = createApp(App, { bridge });
  app.mount(mountEl);
  return app;
};

// Standalone / Vite dev preview auto-mount
const standaloneEl = document.getElementById('app');
if (standaloneEl) {
  window.MountAckTierOpenWrt(standaloneEl, null);
}
