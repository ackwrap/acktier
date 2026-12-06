import 'package:flutter/widgets.dart';

import '../l10n.dart';
import '../services/center.dart';

String netMapRelayName(Json? status) => status?['controlMapPath'] == 'relay'
    ? '${status?['controlViaRelay'] ?? ''}'.trim()
    : '';

String? netMapPathLabel(BuildContext context, Json? status) {
  switch (status?['controlMapPath']) {
    case 'direct':
      return tr(context, 'NetMap: direct');
    case 'disconnected':
      return tr(context, 'NetMap: disconnected');
    case 'relay':
      final name = netMapRelayName(status);
      if (name.isNotEmpty) return '${tr(context, 'NetMap via')} $name';
  }
  return null;
}
