import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

/// Masks any embedded credentials in a proxy URL while keeping scheme and host.
String redactProxyUrl(String raw) {
  final trimmed = raw.trim();
  if (trimmed.isEmpty) return '';
  final schemeEnd = trimmed.indexOf('://');
  if (schemeEnd < 0) return trimmed;
  final rest = trimmed.substring(schemeEnd + 3);
  final slash = rest.indexOf('/');
  final authority = slash >= 0 ? rest.substring(0, slash) : rest;
  final at = authority.lastIndexOf('@');
  if (at < 0) return trimmed;
  final userInfo = authority.substring(0, at);
  final colon = userInfo.indexOf(':');
  final maskedInfo =
      colon > 0 ? '${userInfo.substring(0, colon)}:***' : '***';
  final hostPart = authority.substring(at + 1);
  final tail = slash >= 0 ? rest.substring(slash) : '';
  return '${trimmed.substring(0, schemeEnd + 3)}$maskedInfo@$hostPart$tail';
}

/// Desktop configuration card for routing exit traffic through an upstream
/// SOCKS5 proxy list or `sub2proxy` HTTP Feed API random proxy pool.
class ExitUpstreamCard extends StatefulWidget {
  const ExitUpstreamCard({
    super.key,
    this.status,
    this.busy = false,
    required this.onApply,
    this.onRotate,
  });

  final Json? status;
  final bool busy;
  final Future<Json?> Function(Json body) onApply;
  final Future<Json?> Function()? onRotate;

  @override
  State<ExitUpstreamCard> createState() => _ExitUpstreamCardState();
}

class _ExitUpstreamCardState extends State<ExitUpstreamCard> {
  final _sub2proxyCtrl = TextEditingController();
  final _proxiesCtrl = TextEditingController();
  final _dnsCtrl = TextEditingController();
  String _mode = 'random';
  Json? _overrideStatus;
  bool _actionBusy = false;
  bool _dirty = false;
  bool _syncing = false;
  Object? _error;

  Json? get _upstream => _overrideStatus ?? widget.status;
  bool get _isBusy => widget.busy || _actionBusy;

  @override
  void initState() {
    super.initState();
    _syncFromStatus(_upstream);
    _sub2proxyCtrl.addListener(_markDirty);
    _proxiesCtrl.addListener(_markDirty);
    _dnsCtrl.addListener(_markDirty);
  }

  void _markDirty() {
    if (!_syncing) _dirty = true;
  }

  @override
  void didUpdateWidget(ExitUpstreamCard oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.status != widget.status) {
      _overrideStatus = null;
      if (!_dirty && !_actionBusy) {
        _syncFromStatus(_upstream);
      }
    }
  }

  void _syncFromStatus(Json? data) {
    _syncing = true;
    try {
      final sub2proxy = '${data?['sub2proxy'] ?? ''}'.trim();
      final proxies = _stringList(data?['proxies']).join('\n');
      final dns = _stringList(data?['dnsServers']).join(', ');
      final mode = '${data?['mode'] ?? ''}'.trim() == 'per-flow'
          ? 'per-flow'
          : 'random';
      if (_sub2proxyCtrl.text != sub2proxy) _sub2proxyCtrl.text = sub2proxy;
      if (_proxiesCtrl.text != proxies) _proxiesCtrl.text = proxies;
      if (_dnsCtrl.text != dns) _dnsCtrl.text = dns;
      _mode = mode;
    } finally {
      _syncing = false;
    }
  }

  static List<String> _stringList(Object? raw) => (raw is List ? raw : const [])
      .map((e) => '$e'.trim())
      .where((e) => e.isNotEmpty)
      .toList(growable: false);

  static List<String> _parseEntries(String raw) => raw
      .split(RegExp(r'[,;\r\n]+'))
      .map((s) => s.trim())
      .where((s) => s.isNotEmpty)
      .toList(growable: false);

  Future<void> _handleApply() async {
    if (_isBusy) return;
    final sub2proxy = _sub2proxyCtrl.text.trim();
    final proxies = _parseEntries(_proxiesCtrl.text);
    final dnsServers = _parseEntries(_dnsCtrl.text);
    final payload = <String, dynamic>{
      'proxies': proxies,
      'sub2proxy': sub2proxy,
      'mode': _mode,
      'dnsServers': dnsServers,
    };
    await _runUpstreamAction(
      () => widget.onApply(payload),
      syncFields: true,
      noticeBuilder: (res) => res['enabled'] == true
          ? 'Exit upstream proxy updated'
          : 'Exit upstream proxy cleared',
    );
  }

  Future<void> _handleRotate() async {
    final rotate = widget.onRotate;
    if (_isBusy || rotate == null) return;
    await _runUpstreamAction(
      rotate,
      syncFields: false,
      noticeBuilder: (_) => 'Switched to a new upstream proxy',
    );
  }

  Future<void> _handleClear() async {
    if (_isBusy) return;
    await _runUpstreamAction(
      () => widget.onApply(const <String, dynamic>{}),
      syncFields: true,
      noticeBuilder: (_) => 'Exit upstream proxy cleared',
    );
  }

  Future<void> _runUpstreamAction(
    Future<Json?> Function() task, {
    required bool syncFields,
    required String Function(Json result) noticeBuilder,
  }) async {
    setState(() {
      _actionBusy = true;
      _error = null;
    });
    try {
      final updated = await task();
      if (!mounted) return;
      if (updated == null) return;
      setState(() {
        _overrideStatus = updated;
        if (syncFields) {
          _dirty = false;
          _syncFromStatus(updated);
        }
      });
      showNotice(context, noticeBuilder(updated));
    } catch (error) {
      if (!mounted) return;
      setState(() => _error = error);
      showNotice(context, describeFailure(context, error));
    } finally {
      if (mounted) setState(() => _actionBusy = false);
    }
  }

  @override
  void dispose() {
    _sub2proxyCtrl.removeListener(_markDirty);
    _proxiesCtrl.removeListener(_markDirty);
    _dnsCtrl.removeListener(_markDirty);
    _sub2proxyCtrl.dispose();
    _proxiesCtrl.dispose();
    _dnsCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final data = _upstream;
    final enabled = data?['enabled'] == true;
    final poolSize = (data?['poolSize'] as num?)?.toInt() ?? 0;
    final activeMode = '${data?['mode'] ?? ''}'.trim() == 'per-flow'
        ? 'per-flow'
        : 'random';
    final activeProxy = redactProxyUrl('${data?['activeProxy'] ?? ''}');
    final activeNodeName = '${data?['activeNodeName'] ?? ''}'.trim();
    final activePool = '${data?['activePool'] ?? ''}'.trim();
    final activeGroup = '${data?['activeGroup'] ?? ''}'.trim();
    final activeExitIp = '${data?['activeExitIp'] ?? ''}'.trim();
    final activeCountry = '${data?['activeCountry'] ?? ''}'.trim();
    final lastRefresh = '${data?['lastRefresh'] ?? ''}'.trim();
    final lastError = '${data?['lastError'] ?? ''}'.trim();
    final waiting = enabled && poolSize == 0;
    final activeLabel = waiting ? 'Waiting for a proxy' : 'Active';

    final exitIpDisplay = switch ((
      activeExitIp.isNotEmpty,
      activeCountry.isNotEmpty,
    )) {
      (true, true) => '$activeExitIp ($activeCountry)',
      (true, false) => activeExitIp,
      (false, true) => activeCountry,
      _ => '',
    };

    return CockpitSectionCard(
      padding: const EdgeInsets.all(20),
      spacing: 12,
      icon: Icons.alt_route_rounded,
      title: 'Exit upstream proxy',
      subtitle:
          'Outbound TCP, UDP, and exit DNS use the upstream SOCKS5 / sub2proxy proxy pool while ICMP stays on this machine\'s NIC.',
      trailing: CockpitStatusPill(
        label: tr(context, enabled ? activeLabel : 'Not configured'),
        tone: waiting ? PillTone.warn : enabled ? PillTone.ok : PillTone.neutral,
        dot: enabled,
        compact: true,
      ),
      children: [
        if (_actionBusy) const LinearProgressIndicator(),
        if (_error case final error?) FailureText(error),
        if (lastError.isNotEmpty)
          CockpitNoticeBanner(tone: PillTone.warn, message: lastError),
        if (enabled)
          CockpitInsetBox(
            tone: lastError.isNotEmpty ? PillTone.warn : PillTone.ok,
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 8,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    CockpitStatusPill(
                      label: tr(context, activeLabel),
                      tone: waiting ? PillTone.warn : PillTone.ok,
                      dot: true,
                      compact: true,
                    ),
                    if (poolSize > 0)
                      CockpitStatusPill(
                        label:
                            '$poolSize ${tr(context, poolSize == 1 ? 'proxy' : 'proxies')}',
                        tone: PillTone.info,
                        compact: true,
                      ),
                    CockpitStatusPill(
                      label: tr(
                        context,
                        activeMode == 'per-flow'
                            ? 'Per-connection random'
                            : 'Sticky random',
                      ),
                      tone: PillTone.neutral,
                      compact: true,
                    ),
                  ],
                ),
                if (activeProxy.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Active proxy',
                    value: activeProxy,
                    monospace: true,
                    copyable: true,
                  ),
                if (activeNodeName.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Active node',
                    value: activeNodeName,
                    divider: activeProxy.isNotEmpty,
                  ),
                if (activePool.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Proxy pool',
                    value: activePool,
                    monospace: true,
                    divider: activeProxy.isNotEmpty || activeNodeName.isNotEmpty,
                  ),
                if (activeGroup.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Node group',
                    value: activeGroup,
                    divider:
                        activeProxy.isNotEmpty ||
                        activeNodeName.isNotEmpty ||
                        activePool.isNotEmpty,
                  ),
                if (activeMode == 'per-flow' || exitIpDisplay.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Exit IP (feed-reported)',
                    value: activeMode == 'per-flow'
                        ? tr(context, 'Assigned per connection; no fixed IP')
                        : exitIpDisplay,
                    monospace: true,
                    divider:
                        activeProxy.isNotEmpty ||
                        activeNodeName.isNotEmpty ||
                        activePool.isNotEmpty ||
                        activeGroup.isNotEmpty,
                  ),
                if (lastRefresh.isNotEmpty)
                  CockpitMetaRow(
                    label: 'Last refresh',
                    value: lastRefresh,
                    monospace: true,
                    divider: true,
                  ),
              ],
            ),
          ),
        CockpitResponsiveGrid(
          minItemWidth: 300,
          maxColumns: 2,
          spacing: 12,
          children: [
            CockpitField(
              key: const ValueKey('exit_upstream_sub2proxy'),
              controller: _sub2proxyCtrl,
              monospace: true,
              enabled: !_isBusy,
              label: tr(context, 'sub2proxy Feed API URL'),
              hint: tr(context, 'http://127.0.0.1:38470 or auto'),
              helperText: tr(
                context,
                'Enable HTTP Feed API in sub2proxy Settings, or enter "auto" for local discovery.',
              ),
            ),
            CockpitSelectField<String>(
              fieldKey: const ValueKey('exit_upstream_mode'),
              value: _mode,
              label: tr(context, 'Pool selection mode'),
              items: [
                DropdownMenuItem(
                  value: 'random',
                  child: Text(tr(context, 'Sticky random (rotate on demand)')),
                ),
                DropdownMenuItem(
                  value: 'per-flow',
                  child: Text(tr(context, 'Per-connection random')),
                ),
              ],
              onChanged: _isBusy
                  ? null
                  : (v) {
                      if (v != null) {
                        setState(() {
                          _mode = v;
                          _dirty = true;
                        });
                      }
                    },
            ),
          ],
        ),
        CockpitResponsiveGrid(
          minItemWidth: 300,
          maxColumns: 2,
          spacing: 12,
          children: [
            CockpitField(
              key: const ValueKey('exit_upstream_proxies'),
              controller: _proxiesCtrl,
              monospace: true,
              enabled: !_isBusy,
              minLines: 1,
              maxLines: 3,
              label: tr(context, 'SOCKS5 proxy URL(s)'),
              hint: 'socks5://127.0.0.1:20000',
              helperText: tr(
                context,
                'Optional comma- or newline-separated socks5://[user:pass@]host:port entries.',
              ),
            ),
            CockpitField(
              key: const ValueKey('exit_upstream_dns'),
              controller: _dnsCtrl,
              monospace: true,
              enabled: !_isBusy,
              label: tr(context, 'Upstream DNS servers'),
              hint: '1.1.1.1:53, 8.8.8.8:53',
              helperText: tr(
                context,
                'Optional DNS servers queried through the upstream proxy.',
              ),
            ),
          ],
        ),
        ButtonRow(
          children: [
            CockpitActionButton(
              key: const ValueKey('exit_upstream_apply'),
              label: tr(context, 'Apply upstream'),
              icon: Icons.check_rounded,
              onPressed: _isBusy ? null : _handleApply,
            ),
            OutlinedButton.icon(
              key: const ValueKey('exit_upstream_rotate'),
              onPressed: !_isBusy && enabled && activeMode == 'random' && poolSize > 1 && widget.onRotate != null
                  ? _handleRotate
                  : null,
              icon: const Icon(Icons.shuffle_rounded, size: 17),
              label: Text(tr(context, 'Random switch')),
            ),
            OutlinedButton.icon(
              key: const ValueKey('exit_upstream_clear'),
              onPressed: !_isBusy && enabled ? _handleClear : null,
              icon: const Icon(Icons.clear_rounded, size: 17),
              label: Text(tr(context, 'Clear upstream')),
            ),
          ],
        ),
      ],
    );
  }
}
