export const transportListenerFields = Object.freeze([
  Object.freeze({ protocol: 'udp', label: 'UDP' }),
  Object.freeze({ protocol: 'hy2', label: 'HY2' }),
  Object.freeze({ protocol: 'anytls', label: 'AnyTLS' }),
  Object.freeze({ protocol: 'tcp', label: 'TCP' }),
]);

export const automaticListenAddress = '0.0.0.0:0';

export function transportListenerValues(values, defaults) {
  return Object.fromEntries(transportListenerFields.map(({ protocol }) => [
    protocol, values?.[protocol] ?? defaults?.[protocol] ?? '',
  ]));
}

export function validListenAddress(address) {
  const match = /^(?:\[[^\]\s]+\]|[^:\s[\]]*):(\d{1,5})$/.exec(address);
  return match !== null && Number(match[1]) <= 65535;
}

export function shortPort(addr) {
  if (!addr) return 'off';
  const idx = addr.lastIndexOf(':');
  return idx >= 0 ? addr.slice(idx) : addr;
}

export function buildTransportStatusList(status) {
  const map = status?.activeProtocols || {};
  const errors = status?.transportListenErrors || {};
  return [
    { key: 'udp', label: 'UDP Direct', short: 'UDP', addr: map.udp || '' },
    { key: 'hy2', label: 'Hysteria 2', short: 'HY2', addr: map.hy2 || '' },
    { key: 'anytls', label: 'AnyTLS', short: 'AnyTLS', addr: map.anytls || '' },
    { key: 'tcp', label: 'TCP Direct', short: 'TCP', addr: map.tcp || '' },
  ].map((entry) => ({ ...entry, error: errors[entry.key] || '' }));
}
