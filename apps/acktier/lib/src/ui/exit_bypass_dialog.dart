import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import 'exit_bypass_domain_section.dart';
import 'theme.dart';

export 'exit_bypass_domain_section.dart'
    show
        ExitBypassDomainSection,
        ExitBypassSettings,
        formatExitBypassDomainBadge,
        formatExitBypassPreview,
        isValidExitBypassIpOrCidr,
        normalizeExitBypassDirectDns,
        normalizeExitBypassDomainRule;

/// Opens the modal dialog for managing direct-bypass IP/CIDR exceptions,
/// one-click China mainland bypass, domain rules, and optional custom direct
/// DNS.
Future<ExitBypassSettings?> showExitBypassSettingsDialog(
  BuildContext context, {
  ExitBypassSettings initialSettings = const ExitBypassSettings(),
}) {
  return showDialog<ExitBypassSettings>(
    context: context,
    builder: (context) => _ExitBypassDialog(initialSettings: initialSettings),
  );
}

/// Legacy IP/CIDR-only wrapper preserved for backward compatibility.
Future<List<String>?> showExitBypassDialog(
  BuildContext context, {
  required List<String> initialItems,
}) async {
  final result = await showExitBypassSettingsDialog(
    context,
    initialSettings: ExitBypassSettings(ips: initialItems),
  );
  return result?.ips;
}

class _ExitBypassDialog extends StatefulWidget {
  const _ExitBypassDialog({required this.initialSettings});

  final ExitBypassSettings initialSettings;

  @override
  State<_ExitBypassDialog> createState() => _ExitBypassDialogState();
}

class _ExitBypassDialogState extends State<_ExitBypassDialog> {
  final _ipInput = TextEditingController();
  final _domainInput = TextEditingController();
  final _dnsInput = TextEditingController();

  late final List<String> _ips = List<String>.from(widget.initialSettings.ips);
  late final List<String> _domains = List<String>.from(
    widget.initialSettings.domains,
  );
  late bool _bypassCn = widget.initialSettings.bypassCn;
  late final List<String> _directDns = List<String>.from(
    widget.initialSettings.directDns,
  );

  // Always collapsed initially whenever the dialog opens; user clicks to expand.
  bool _domainExpanded = false;

  String? _ipError;
  String? _domainError;
  String? _dnsError;

  @override
  void dispose() {
    _ipInput.dispose();
    _domainInput.dispose();
    _dnsInput.dispose();
    super.dispose();
  }

  List<String> _tokenize(String text) => text
      .split(RegExp(r'[\s,;]+'))
      .map((item) => item.trim())
      .where((item) => item.isNotEmpty)
      .toList(growable: false);

  bool _looksLikeDomainInput(String token) {
    if (normalizeExitBypassDomainRule(token) != null) return true;
    final lower = token.toLowerCase();
    return !lower.contains(':') && RegExp(r'[a-z]').hasMatch(lower);
  }

  void _addIps() {
    final tokens = _tokenize(_ipInput.text);
    if (tokens.isEmpty) return;
    final invalid = <String>[];
    var sawDomainLike = false;
    var added = 0;
    for (final token in tokens) {
      if (!isValidExitBypassIpOrCidr(token)) {
        invalid.add(token);
        if (_looksLikeDomainInput(token)) sawDomainLike = true;
        continue;
      }
      if (_ips.any((e) => e.toLowerCase() == token.toLowerCase())) {
        continue;
      }
      _ips.add(token);
      added++;
    }
    setState(() {
      if (invalid.isNotEmpty) {
        _ipError = sawDomainLike
            ? tr(
                context,
                'Enter IP/CIDR here. For domains, expand "Direct rules" below.',
              )
            : '${tr(context, 'Invalid IP or CIDR')}: ${invalid.join(', ')}';
      } else if (added == 0) {
        _ipError = tr(context, 'Already added');
      } else {
        _ipError = null;
        _ipInput.clear();
      }
    });
  }

  void _addDomains() {
    final tokens = _tokenize(_domainInput.text);
    if (tokens.isEmpty) return;
    final invalid = <String>[];
    var sawIpLike = false;
    var added = 0;
    for (final token in tokens) {
      final normalized = normalizeExitBypassDomainRule(token);
      if (normalized == null) {
        invalid.add(token);
        if (isValidExitBypassIpOrCidr(token)) sawIpLike = true;
        continue;
      }
      if (_domains.any((e) => e.toLowerCase() == normalized)) {
        continue;
      }
      _domains.add(normalized);
      added++;
    }
    setState(() {
      if (invalid.isNotEmpty) {
        _domainError = sawIpLike
            ? tr(context, 'Enter domains here. Add IP/CIDR in the box above.')
            : '${tr(context, 'Invalid domain rule')}: ${invalid.join(', ')}';
      } else if (added == 0) {
        _domainError = tr(context, 'Already added');
      } else {
        _domainError = null;
        _domainInput.clear();
      }
    });
  }

  void _addDns() {
    final tokens = _tokenize(_dnsInput.text);
    if (tokens.isEmpty) return;
    final invalid = <String>[];
    var added = 0;
    for (final token in tokens) {
      final normalized = normalizeExitBypassDirectDns(token);
      if (normalized == null) {
        invalid.add(token);
        continue;
      }
      if (_directDns.any((e) => e.toLowerCase() == normalized.toLowerCase())) {
        continue;
      }
      _directDns.add(normalized);
      added++;
    }
    setState(() {
      if (invalid.isNotEmpty) {
        _dnsError =
            '${tr(context, 'Invalid direct DNS server')}: ${invalid.join(', ')}';
      } else if (added == 0) {
        _dnsError = tr(context, 'Already added');
      } else {
        _dnsError = null;
        _dnsInput.clear();
      }
    });
  }

  bool get _hasAnyConfig =>
      _ips.isNotEmpty ||
      _domains.isNotEmpty ||
      _bypassCn ||
      _directDns.isNotEmpty;

  void _clearAll() {
    setState(() {
      _ips.clear();
      _domains.clear();
      _bypassCn = false;
      _directDns.clear();
      _ipError = null;
      _domainError = null;
      _dnsError = null;
    });
  }

  void _submit() {
    if (_ipInput.text.trim().isNotEmpty) {
      _addIps();
      if (_ipError != null) return;
    }
    if (_domainInput.text.trim().isNotEmpty) {
      _addDomains();
      if (_domainError != null) {
        setState(() => _domainExpanded = true);
        return;
      }
    }
    if (_dnsInput.text.trim().isNotEmpty) {
      _addDns();
      if (_dnsError != null) {
        setState(() => _domainExpanded = true);
        return;
      }
    }
    Navigator.of(context).pop(
      ExitBypassSettings(
        ips: List<String>.unmodifiable(_ips),
        domains: List<String>.unmodifiable(_domains),
        bypassCn: _bypassCn,
        directDns: List<String>.unmodifiable(_directDns),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    return AlertDialog(
      title: Row(
        spacing: 8,
        children: [
          Icon(Icons.alt_route_rounded, size: 20, color: p.teal),
          Expanded(
            child: Text(
              tr(context, 'Direct bypass'),
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              Text(
                tr(context, 'IP / CIDR exceptions'),
                style: theme.textTheme.labelMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                  color: p.ink,
                ),
              ),
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: 8,
                children: [
                  Expanded(
                    child: TextField(
                      key: const ValueKey('exit-bypass-ip-input'),
                      controller: _ipInput,
                      autofocus: true,
                      decoration: InputDecoration(
                        labelText: tr(
                          context,
                          'Add IP or CIDR (comma or newline separated)',
                        ),
                        hintText: '192.168.100.0/24',
                        errorText: _ipError,
                        isDense: true,
                      ),
                      onChanged: (_) {
                        if (_ipError != null) setState(() => _ipError = null);
                      },
                      onSubmitted: (_) => _addIps(),
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: FilledButton.tonalIcon(
                      key: const ValueKey('exit-bypass-ip-add'),
                      onPressed: _addIps,
                      icon: const Icon(Icons.add_rounded, size: 18),
                      label: Text(tr(context, 'Add')),
                    ),
                  ),
                ],
              ),
              if (_ips.isEmpty)
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 16,
                  ),
                  decoration: BoxDecoration(
                    color: theme.colorScheme.surfaceContainerLow,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: theme.dividerColor),
                  ),
                  child: Text(
                    tr(context, 'No direct exceptions configured'),
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                )
              else
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 180),
                  child: SingleChildScrollView(
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (final item in _ips)
                          InputChip(
                            label: Text(
                              item,
                              style: theme.textTheme.bodySmall?.copyWith(
                                fontFamily: 'monospace',
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            deleteIcon: const Icon(
                              Icons.close_rounded,
                              size: 16,
                            ),
                            onDeleted: () => setState(() => _ips.remove(item)),
                          ),
                      ],
                    ),
                  ),
                ),
              ExitBypassDomainSection(
                expanded: _domainExpanded,
                onToggleExpanded: () =>
                    setState(() => _domainExpanded = !_domainExpanded),
                bypassCn: _bypassCn,
                onBypassCnChanged: (next) => setState(() => _bypassCn = next),
                domains: _domains,
                domainController: _domainInput,
                domainError: _domainError,
                onDomainInputChanged: (_) {
                  if (_domainError != null) {
                    setState(() => _domainError = null);
                  }
                },
                onAddDomains: _addDomains,
                onRemoveDomain: (rule) => setState(() => _domains.remove(rule)),
                directDns: _directDns,
                dnsController: _dnsInput,
                dnsError: _dnsError,
                onDnsInputChanged: (_) {
                  if (_dnsError != null) setState(() => _dnsError = null);
                },
                onAddDns: _addDns,
                onRemoveDns: (dns) => setState(() => _directDns.remove(dns)),
              ),
            ],
          ),
        ),
      ),
      actions: [
        if (_hasAnyConfig)
          TextButton(
            onPressed: _clearAll,
            child: Text(tr(context, 'Clear all')),
          ),
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton(
          onPressed: _submit,
          child: Text(tr(context, 'Save & apply')),
        ),
      ],
    );
  }
}
