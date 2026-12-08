import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'cockpit_widgets.dart';
import 'theme.dart';

/// Immutable snapshot of all direct-bypass settings managed in the Direct
/// Bypass dialog (`exitBypass`, `exitBypassDomains`, `exitBypassCn`,
/// `exitBypassDns`).
@immutable
class ExitBypassSettings {
  const ExitBypassSettings({
    this.ips = const [],
    this.domains = const [],
    this.bypassCn = false,
    this.directDns = const [],
  });

  factory ExitBypassSettings.fromStatus(Map<String, dynamic>? status) {
    List<String> readList(String key) => (status?[key] as List? ?? const [])
        .map((item) => '$item'.trim())
        .where((item) => item.isNotEmpty)
        .toList(growable: false);
    return ExitBypassSettings(
      ips: readList('exitBypass'),
      domains: readList('exitBypassDomains'),
      bypassCn: status?['exitBypassCn'] == true,
      directDns: readList('exitBypassDns'),
    );
  }

  final List<String> ips;
  final List<String> domains;
  final bool bypassCn;
  final List<String> directDns;

  int get totalRuleCount => ips.length + domains.length + (bypassCn ? 1 : 0);

  bool get isEmpty =>
      ips.isEmpty && domains.isEmpty && !bypassCn && directDns.isEmpty;

  bool get hasDomainSectionConfig =>
      bypassCn || domains.isNotEmpty || directDns.isNotEmpty;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ExitBypassSettings &&
          other.bypassCn == bypassCn &&
          listEquals(other.ips, ips) &&
          listEquals(other.domains, domains) &&
          listEquals(other.directDns, directDns);

  @override
  int get hashCode => Object.hash(
    bypassCn,
    Object.hashAll(ips),
    Object.hashAll(domains),
    Object.hashAll(directDns),
  );
}

/// Validates a strict IPv4/IPv6 host address or CIDR block (`ip/prefix`).
bool isValidExitBypassIpOrCidr(String raw) {
  final s = raw.trim();
  if (s.isEmpty) return false;
  final slash = s.indexOf('/');
  if (slash < 0) {
    return InternetAddress.tryParse(s) != null;
  }
  final ip = InternetAddress.tryParse(s.substring(0, slash));
  final prefix = int.tryParse(s.substring(slash + 1));
  if (ip == null || prefix == null) return false;
  final maxBits = ip.type == InternetAddressType.IPv6 ? 128 : 32;
  return prefix > 0 && prefix <= maxBits;
}

bool _isValidTldLabel(String label) {
  if (label.length < 2 || label.length > 63) return false;
  if (RegExp(r'^[a-z]{2,63}$').hasMatch(label)) return true;
  return label.startsWith('xn--') &&
      !label.endsWith('-') &&
      RegExp(r'^xn--[a-z0-9-]{1,59}$').hasMatch(label);
}

bool _isValidBypassDomainHost(String host) {
  if (host.isEmpty || host.length > 253) return false;
  if (InternetAddress.tryParse(host) != null) return false;
  final labels = host.split('.');
  if (labels.length < 2) return false;
  final labelPattern = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  for (final label in labels) {
    if (label.isEmpty || label.length > 63 || !labelPattern.hasMatch(label)) {
      return false;
    }
  }
  return _isValidTldLabel(labels.last);
}

/// Validates and normalizes a domain direct-bypass rule:
/// - `example.com`, `.baidu.com`, `*.baidu.com` -> `baidu.com`
/// - `.cn`, `*.cn`, `cn` -> `.cn`
/// - `full:api.example.com`, `=api.example.com` -> `full:api.example.com`
/// - `keyword:bilibili` -> `keyword:bilibili`
/// Returns `null` for invalid rules, URLs, paths, or IP/CIDR addresses.
String? normalizeExitBypassDomainRule(String raw) {
  var s = raw.trim().toLowerCase();
  if (s.isEmpty) return null;
  if (s.contains('://') ||
      s.contains('/') ||
      s.contains('?') ||
      s.contains('#') ||
      RegExp(r'\s').hasMatch(s)) {
    return null;
  }
  if (s.length > 1 && s.endsWith('.')) {
    s = s.substring(0, s.length - 1);
  }
  if (s.startsWith('keyword:')) {
    final kw = s.substring('keyword:'.length).trim();
    if (kw.isEmpty ||
        kw.length > 128 ||
        kw.contains('..') ||
        !RegExp(r'^[a-z0-9._-]+$').hasMatch(kw) ||
        !RegExp(r'[a-z0-9]').hasMatch(kw) ||
        InternetAddress.tryParse(kw) != null) {
      return null;
    }
    return 'keyword:$kw';
  }
  if (s.startsWith('full:') || s.startsWith('=')) {
    var host = (s.startsWith('full:')
            ? s.substring('full:'.length)
            : s.substring(1))
        .trim();
    if (host.length > 1 && host.endsWith('.')) {
      host = host.substring(0, host.length - 1);
    }
    if (!_isValidBypassDomainHost(host)) return null;
    return 'full:$host';
  }
  if (s.startsWith('domain:')) {
    s = s.substring('domain:'.length).trim();
  } else if (s.startsWith('suffix:')) {
    s = s.substring('suffix:'.length).trim();
  }
  if (s.contains(':')) return null;
  if (s.startsWith('*.')) {
    s = s.substring(2);
  } else if (s.startsWith('.')) {
    s = s.substring(1);
  }
  if (s.isEmpty || s.startsWith('.') || s.startsWith('*')) return null;
  if (!s.contains('.')) {
    return _isValidTldLabel(s) ? '.$s' : null;
  }
  return _isValidBypassDomainHost(s) ? s : null;
}

/// Validates an optional direct DNS server address (`IPv4`, `IPv6`,
/// `IPv4:port`, or `[IPv6]:port`).
String? normalizeExitBypassDirectDns(String raw) {
  final s = raw.trim();
  if (s.isEmpty) return null;
  if (s.startsWith('[')) {
    final close = s.indexOf(']');
    if (close <= 1) return null;
    final host = s.substring(1, close);
    final ip = InternetAddress.tryParse(host);
    if (ip == null || ip.type != InternetAddressType.IPv6) return null;
    if (close == s.length - 1) return host;
    if (s[close + 1] != ':') return null;
    final port = int.tryParse(s.substring(close + 2));
    if (port == null || port < 1 || port > 65535) return null;
    return '[$host]:$port';
  }
  if (InternetAddress.tryParse(s) != null) return s;
  final colon = s.indexOf(':');
  if (colon > 0 && colon == s.lastIndexOf(':')) {
    final host = s.substring(0, colon);
    final ip = InternetAddress.tryParse(host);
    final port = int.tryParse(s.substring(colon + 1));
    if (ip != null &&
        ip.type == InternetAddressType.IPv4 &&
        port != null &&
        port >= 1 &&
        port <= 65535) {
      return '$host:$port';
    }
  }
  return null;
}

/// Formats the summary badge shown on the right side of the Domain & CN card
/// header (e.g. `CN + 2 domains` / `CN 直连 + 2 条域名`).
String formatExitBypassDomainBadge(
  BuildContext context, {
  required bool bypassCn,
  required int domainCount,
  required int dnsCount,
}) {
  final isZh = Localizations.localeOf(context).languageCode == 'zh';
  final parts = <String>[
    if (bypassCn) tr(context, 'CN'),
    if (domainCount > 0)
      isZh
          ? '$domainCount 条域名'
          : '$domainCount ${domainCount == 1 ? 'domain' : 'domains'}',
  ];
  if (parts.isEmpty && dnsCount > 0) {
    return '${tr(context, 'Custom DNS')} ($dnsCount)';
  }
  return parts.join(' + ');
}

/// Formats the compact preview text for the Overview direct-bypass field.
String formatExitBypassPreview(
  BuildContext context,
  ExitBypassSettings settings,
) {
  final tokens = <String>[
    if (settings.bypassCn) tr(context, 'CN'),
    ...settings.domains,
    ...settings.ips,
  ];
  if (tokens.isEmpty) {
    if (settings.directDns.isNotEmpty) {
      return 'DNS: ${settings.directDns.join(', ')}';
    }
    return tr(context, 'No direct exceptions configured');
  }
  if (tokens.length <= 3) return tokens.join(', ');
  return '${tokens.take(3).join(', ')} +${tokens.length - 3}';
}

/// Collapsible section inside the Direct Bypass dialog for configuring
/// one-click China mainland bypass, domain rules, and optional custom direct
/// DNS.
class ExitBypassDomainSection extends StatelessWidget {
  const ExitBypassDomainSection({
    super.key,
    required this.expanded,
    required this.onToggleExpanded,
    required this.bypassCn,
    required this.onBypassCnChanged,
    required this.domains,
    required this.domainController,
    required this.domainError,
    required this.onDomainInputChanged,
    required this.onAddDomains,
    required this.onRemoveDomain,
    required this.directDns,
    required this.dnsController,
    required this.dnsError,
    required this.onDnsInputChanged,
    required this.onAddDns,
    required this.onRemoveDns,
  });

  final bool expanded;
  final VoidCallback onToggleExpanded;
  final bool bypassCn;
  final ValueChanged<bool> onBypassCnChanged;
  final List<String> domains;
  final TextEditingController domainController;
  final String? domainError;
  final ValueChanged<String> onDomainInputChanged;
  final VoidCallback onAddDomains;
  final ValueChanged<String> onRemoveDomain;
  final List<String> directDns;
  final TextEditingController dnsController;
  final String? dnsError;
  final ValueChanged<String> onDnsInputChanged;
  final VoidCallback onAddDns;
  final ValueChanged<String> onRemoveDns;

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final hasActive = bypassCn || domains.isNotEmpty || directDns.isNotEmpty;
    final badgeText = hasActive
        ? formatExitBypassDomainBadge(
            context,
            bypassCn: bypassCn,
            domainCount: domains.length,
            dnsCount: directDns.length,
          )
        : tr(context, 'Click to configure');

    return Container(
      decoration: BoxDecoration(
        color: p.cardSubtle.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: hasActive ? p.teal.withValues(alpha: 0.45) : p.border,
        ),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          InkWell(
            key: const ValueKey('exit-bypass-domain-header'),
            borderRadius: expanded
                ? const BorderRadius.vertical(top: Radius.circular(11))
                : BorderRadius.circular(11),
            onTap: onToggleExpanded,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
              child: Row(
                spacing: 8,
                children: [
                  Icon(Icons.language_rounded, size: 18, color: p.teal),
                  Expanded(
                    child: Text(
                      tr(context, 'Direct rules'),
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  if (hasActive)
                    CockpitStatusPill(
                      label: badgeText,
                      tone: PillTone.info,
                      compact: true,
                    )
                  else
                    Text(
                      badgeText,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: p.muted,
                      ),
                    ),
                  Icon(
                    expanded
                        ? Icons.expand_less_rounded
                        : Icons.expand_more_rounded,
                    size: 20,
                    color: p.muted,
                  ),
                ],
              ),
            ),
          ),
          if (expanded) ...[
            Divider(height: 1, color: p.border),
            Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                spacing: 12,
                children: [
                  InkWell(
                    borderRadius: BorderRadius.circular(10),
                    onTap: () => onBypassCnChanged(!bypassCn),
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 10,
                      ),
                      decoration: BoxDecoration(
                        color: theme.colorScheme.surface,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: p.border),
                      ),
                      child: Row(
                        spacing: 10,
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              spacing: 2,
                              children: [
                                Text(
                                  tr(
                                    context,
                                    'Bypass China mainland (CN domains & IPs)',
                                  ),
                                  style: theme.textTheme.bodyMedium?.copyWith(
                                    fontSize: 13,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  tr(
                                    context,
                                    'Route .cn, major mainland sites, and China mainland IP ranges directly',
                                  ),
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    fontSize: 11.5,
                                    color: p.muted,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          Switch(
                            key: const ValueKey('exit-bypass-cn-switch'),
                            value: bypassCn,
                            onChanged: onBypassCnChanged,
                          ),
                        ],
                      ),
                    ),
                  ),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 8,
                    children: [
                      Expanded(
                        child: TextField(
                          key: const ValueKey('exit-bypass-domain-input'),
                          controller: domainController,
                          decoration: InputDecoration(
                            labelText: tr(
                              context,
                              'Add direct domain or suffix',
                            ),
                            hintText:
                                'baidu.com, *.cn, full:api.example.com, keyword:bilibili',
                            errorText: domainError,
                            isDense: true,
                          ),
                          onChanged: onDomainInputChanged,
                          onSubmitted: (_) => onAddDomains(),
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: FilledButton.tonalIcon(
                          key: const ValueKey('exit-bypass-domain-add'),
                          onPressed: onAddDomains,
                          icon: const Icon(Icons.add_rounded, size: 18),
                          label: Text(tr(context, 'Add')),
                        ),
                      ),
                    ],
                  ),
                  if (domains.isNotEmpty)
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (final rule in domains)
                          InputChip(
                            label: Text(
                              rule,
                              style: theme.textTheme.bodySmall?.copyWith(
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            deleteIcon: const Icon(
                              Icons.close_rounded,
                              size: 16,
                            ),
                            onDeleted: () => onRemoveDomain(rule),
                          ),
                      ],
                    ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 6,
                    children: [
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        spacing: 8,
                        children: [
                          Expanded(
                            child: TextField(
                              key: const ValueKey('exit-bypass-dns-input'),
                              controller: dnsController,
                              decoration: InputDecoration(
                                labelText: tr(
                                  context,
                                  'Custom direct DNS (blank uses physical NIC DNS)',
                                ),
                                hintText: '223.5.5.5, 119.29.29.29',
                                errorText: dnsError,
                                isDense: true,
                              ),
                              onChanged: onDnsInputChanged,
                              onSubmitted: (_) => onAddDns(),
                            ),
                          ),
                          Padding(
                            padding: const EdgeInsets.only(top: 4),
                            child: FilledButton.tonalIcon(
                              key: const ValueKey('exit-bypass-dns-add'),
                              onPressed: onAddDns,
                              icon: const Icon(Icons.add_rounded, size: 18),
                              label: Text(tr(context, 'Add')),
                            ),
                          ),
                        ],
                      ),
                      if (directDns.isNotEmpty)
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            for (final dns in directDns)
                              InputChip(
                                label: Text(
                                  dns,
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    fontFamily: 'monospace',
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                deleteIcon: const Icon(
                                  Icons.close_rounded,
                                  size: 16,
                                ),
                                onDeleted: () => onRemoveDns(dns),
                              ),
                          ],
                        ),
                      Text(
                        tr(
                          context,
                          'Matched domains resolve via physical NIC / direct DNS so domestic CDNs stay local.',
                        ),
                        style: theme.textTheme.bodySmall?.copyWith(
                          fontSize: 11.5,
                          color: p.muted,
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}
