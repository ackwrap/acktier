import 'package:material_ui/material_ui.dart';

import '../l10n.dart';

String natTypeLabel(BuildContext context, Map? report) {
  if (report == null) return '—';
  return tr(context, switch (report['type']) {
    'full-cone' => 'Full cone NAT',
    'address-restricted-cone' => 'Address-restricted cone NAT',
    'port-restricted-cone' => 'Port-restricted cone NAT',
    'symmetric' => 'Symmetric NAT',
    'port-restricted' => 'Inbound port-restricted',
    'public-address' => 'Public IPv4 (untranslated)',
    'no-reply' => 'No UDP probe response',
    _ => 'Type unconfirmed',
  });
}

String natMappingLabel(BuildContext context, Map? report) =>
    tr(context, switch (report?['mapping']) {
      'single-endpoint' => 'One endpoint measured',
      'unchanged-tested-endpoints' => 'Same mapping across tested endpoints',
      'unchanged-same-address' => 'Same mapping across ports on one IP',
      'endpoint-independent' => 'Endpoint-independent mapping',
      'destination-dependent' => 'Mapping changes with destination',
      'public-address' => 'Local IPv4 and port preserved',
      'no-reply' => 'No UDP probe response',
      _ => 'Not measured',
    });

String natFilteringLabel(BuildContext context, Map? report) =>
    tr(context, switch (report?['filtering']) {
      'endpoint-independent' => 'Alternate IP and port allowed',
      'address-restricted' => 'Source IP restricted',
      'port-restricted' => 'Source port restricted',
      'other-port-allowed' => 'Alternate port allowed; IP unconfirmed',
      'other-address-allowed' => 'Alternate IP reply received',
      'other-address-blocked' => 'Alternate IP blocked; port unconfirmed',
      _ => 'Not measured',
    });
