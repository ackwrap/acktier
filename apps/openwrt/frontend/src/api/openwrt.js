import { automaticListenAddress, transportListenerFields } from '../transport_listeners.js';
import { bindP2PBridge } from './bridge.js';

const field = (key, labelKey, initial, options = {}) => ({
  key, labelKey, default: initial, ...options,
});

const groups = [
  {
    labelKey: 'secCore',
    fields: [
      field('enabled', 'lblEnabled', true, { type: 'checkbox', summary: true }),
      field('server_url', 'lblServerUrl', '', { type: 'url', placeholder: 'https://ctrl.example.com' }),
      field('hostname', 'lblHostname', '', { placeholder: 'openwrt-router' }),
      field('auth_key', 'lblAuthKey', '', { type: 'password', placeholder: 'ak_live_...' }),
      field('tls_ca', 'lblTlsCa', '', { placeholder: '/etc/acktier/ca.pem' }),
      field('owner_trust', 'lblOwnerTrust', '/etc/acktier/owner-trust.json'),
    ],
  },
  {
    labelKey: 'secNetwork',
    fields: [
      field('tun_mode', 'lblTunMode', 'auto', { type: 'select', options: ['auto', { value: 'os', label: 'os (/dev/net/tun)' }, 'memory'] }),
      field('ifname', 'lblIfname', 'acktier0', { summary: true }),
      field('mtu', 'lblMtu', 1280, { type: 'number', min: 1280, max: 65535 }),
      field('exit_forwarding', 'lblExitFwd', 'auto', { type: 'select', options: ['auto', 'kernel', 'userspace'], summary: true }),
      field('advertised_routes', 'lblAdvertisedRoutes', '', { placeholder: '192.168.1.0/24', capability: 'advertiseRoutes' }),
      field('firewall_masquerade', 'lblFirewallMasq', true, { type: 'checkbox', summary: true }),
      field('block_direct_bypass', 'lblBlockDirectBypass', false, { type: 'checkbox', summary: true }),
      field('exit_no_fallback', 'lblExitNoFallback', false, {
        type: 'checkbox',
        summary: true,
        requiresExit: true,
        confirmEnable: true,
      }),
      field('upnp', 'lblUpnp', true, { type: 'checkbox', summary: true }),
      field('lan_discovery', 'lblLanDiscovery', true, { type: 'checkbox', summary: true }),
    ],
  },
  {
    labelKey: 'secRelay',
    fields: [
      field('relay_mode', 'lblRelayMode', 'auto', { type: 'select', options: ['auto', 'on', 'off'] }),
      field('relay_max_mbps', 'lblMaxRelay', '0', { type: 'number', min: 0 }),
      field('control_lease_ttl', 'lblLeaseTtl', '4h', { placeholder: '4h' }),
      field('insecure_http', 'lblInsecureHttp', false, { type: 'checkbox' }),
    ],
  },
];

// Both LuCI and its local simulator implement the OpenWrt RPC shape.
export function adaptOpenWrtBridge(rpc) {
  const p2p = bindP2PBridge(rpc);
  return {
    ...rpc,
    ...p2p,
    capabilities: { policy: 'trusted-node', advertiseRoutes: true, p2p: typeof p2p.p2pStatus === 'function' },
    configuration: {
      titleKey: 'configTitle',
      source: 'UCI · OpenWrt',
      saveAndRestart: true,
      backup: true,
      backupName: 'acktier-openwrt-uci',
      groups,
      load: () => rpc.getConfig(),
      save: (values) => rpc.setConfig(values),
      saveWithListeners(values, listeners) {
        const addresses = Object.fromEntries(transportListenerFields.map(({ protocol }) =>
          [`${protocol}_addr`, listeners[protocol] || 'off'],
        ));
        return rpc.setConfig({ ...values, ...addresses });
      },
    },
    transportListeners: {
      async load() {
        const config = await rpc.getConfig();
        if (config?.error) throw new Error(config.error);
        return Object.fromEntries(transportListenerFields.map(({ protocol }) => {
          const address = config?.[`${protocol}_addr`];
          return [protocol, address === 'off' ? '' : address || automaticListenAddress];
        }));
      },
      save: typeof rpc.setTransportListeners === 'function'
        ? (values) => rpc.setTransportListeners(values)
        : undefined,
    },
    restart: () => rpc.service('restart'),
    joinDefaults: (values) => ({
      serverUrl: values?.server_url,
      hostname: values?.hostname || 'openwrt-router',
    }),
  };
}
