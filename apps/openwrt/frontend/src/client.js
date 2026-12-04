import { createApp, h } from 'vue';
import AckTierClient from './App.vue';
import '../../../../web/shared/cockpit.css';

export { AckTierClient };
export { messages } from './i18n.js';
export { automaticListenAddress, transportListenerFields, transportListenerValues } from './transport_listeners.js';

export function mountAckTierClient(target, { bridge, policy } = {}) {
  if (typeof bridge?.overview !== 'function') {
    throw new TypeError('AckTier requires bridge.overview()');
  }
  const app = createApp({
    render: () => h(AckTierClient, { bridge }, policy ? { policy } : undefined),
  });
  app.mount(target);
  return app;
}
