import { createApp, h, onBeforeUnmount, shallowRef } from 'vue';
import { AckTierClient, mountAckTierClient } from './client.js';
import { resolveBridge } from './api/bridge.js';
import { adaptOpenWrtBridge } from './api/openwrt.js';
import './luci-i18n.js';
import './luci.css';

export async function mountOpenWrtClient(mountEl, externalBridge) {
  const { appearance, ...rpc } = await resolveBridge(externalBridge);
  const bridge = adaptOpenWrtBridge(rpc);
  if (!appearance) return mountAckTierClient(mountEl, { bridge });

  const app = createApp({
    setup() {
      const active = shallowRef(appearance.read());
      const unsubscribe = appearance.subscribe((next) => {
        if (next.locale !== active.value.locale || next.theme !== active.value.theme) active.value = next;
      });
      onBeforeUnmount(unsubscribe);
      return () => {
        const { locale, theme } = active.value;
        return h(AckTierClient, {
          key: locale,
          bridge: { ...bridge, locale },
          class: 'luci-cockpit',
          'data-theme': theme,
        });
      };
    },
  });
  app.mount(mountEl);
  return app;
}

if (import.meta.env.DEV) {
  const standaloneEl = document.getElementById('app');
  if (standaloneEl) mountOpenWrtClient(standaloneEl, null);
}
