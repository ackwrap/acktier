const types = new Map([
  ['full-cone', 'Full cone NAT'],
  ['address-restricted-cone', 'Address-restricted cone NAT'],
  ['port-restricted-cone', 'Port-restricted cone NAT'],
  ['symmetric', 'Symmetric NAT'],
  ['port-restricted', 'Inbound port-restricted'],
  ['public-address', 'Public IPv4 (untranslated)'],
  ['no-reply', 'No UDP probe response'],
]);

const mappings = new Map([
  ['single-endpoint', 'One endpoint measured'],
  ['unchanged-tested-endpoints', 'Same mapping across tested endpoints'],
  ['unchanged-same-address', 'Same mapping across ports on one IP'],
  ['endpoint-independent', 'Endpoint-independent mapping'],
  ['destination-dependent', 'Mapping changes with destination'],
  ['public-address', 'Local IPv4 and port preserved'],
  ['no-reply', 'No UDP probe response'],
]);

const filters = new Map([
  ['endpoint-independent', 'Alternate IP and port allowed'],
  ['address-restricted', 'Source IP restricted'],
  ['port-restricted', 'Source port restricted'],
  ['other-port-allowed', 'Alternate port allowed; IP unconfirmed'],
  ['other-address-allowed', 'Alternate IP reply received'],
  ['other-address-blocked', 'Alternate IP blocked; port unconfirmed'],
]);

export function natLabels(report, translate) {
  if (!report) return { type: '—', mapping: '—', filtering: '—' };
  return {
    type: translate(types.get(report.type) ?? 'Type unconfirmed'),
    mapping: translate(mappings.get(report.mapping) ?? 'Not measured'),
    filtering: translate(filters.get(report.filtering) ?? 'Not measured'),
  };
}
