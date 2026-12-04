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
