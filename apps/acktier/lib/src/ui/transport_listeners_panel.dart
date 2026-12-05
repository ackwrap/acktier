import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart' show Json;
import '../services/transport_listeners.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

class TransportListenersPanel extends StatefulWidget {
  const TransportListenersPanel({
    super.key,
    required this.configuration,
    this.status,
  });

  final TransportListenerConfiguration configuration;
  final Json? status;

  @override
  State<TransportListenersPanel> createState() =>
      _TransportListenersPanelState();
}

class _TransportListenersPanelState extends State<TransportListenersPanel> {
  final _form = GlobalKey<FormState>();
  final _addresses = {
    for (final p in TransportListenerProtocol.values)
      p: TextEditingController(),
  };
  final _enabled = <TransportListenerProtocol, bool>{};
  bool _busy = false;
  bool _ready = false;
  bool _saved = false;
  Object? _error;
  int _loadGeneration = 0;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(TransportListenersPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.configuration != widget.configuration) _load();
  }

  Future<void> _load() async {
    final generation = ++_loadGeneration;
    setState(() {
      _ready = false;
      _busy = true;
      _saved = false;
      _error = null;
    });
    try {
      final settings = await widget.configuration.load();
      if (!mounted || generation != _loadGeneration) return;
      for (final protocol in TransportListenerProtocol.values) {
        final value = settings.address(protocol);
        _enabled[protocol] = value.isNotEmpty;
        _addresses[protocol]!.text = value;
      }
      setState(() => _ready = true);
    } on Object catch (error) {
      if (mounted && generation == _loadGeneration) {
        setState(() => _error = error);
      }
    } finally {
      if (mounted && generation == _loadGeneration) {
        setState(() => _busy = false);
      }
    }
  }

  String? _validate(String? value) {
    final address = value?.trim() ?? '';
    if (address.isEmpty) return null;
    final pattern = RegExp(r'^(?:\[[^\]\s]+\]|[^:\s\[\]]*):(\d{1,5})$');
    final port = int.tryParse(pattern.firstMatch(address)?.group(1) ?? '');
    if (port == null || port > 65535) {
      return tr(context, 'Enter a listen address with a port from 0 to 65535.');
    }
    return null;
  }

  Future<void> _save() async {
    final save = widget.configuration.save;
    if (save == null || _busy || !_form.currentState!.validate()) return;
    final generation = _loadGeneration;
    final settings = TransportListeners.fromJson({
      for (final protocol in TransportListenerProtocol.values)
        protocol.name: _enabled[protocol] == true
            ? (_addresses[protocol]!.text.trim().isEmpty
                  ? TransportListeners.automaticAddress
                  : _addresses[protocol]!.text.trim())
            : '',
    });
    setState(() {
      _saved = false;
      _busy = true;
      _error = null;
    });
    try {
      await save(settings);
      if (mounted && generation == _loadGeneration) {
        setState(() => _saved = true);
      }
    } on Object catch (error) {
      if (mounted && generation == _loadGeneration) {
        setState(() => _error = error);
      }
    } finally {
      if (mounted && generation == _loadGeneration) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  void dispose() {
    for (final address in _addresses.values) {
      address.dispose();
    }
    super.dispose();
  }

  Widget _protocolTile(
    TransportListenerProtocol protocol, {
    required bool canEdit,
    Object? error,
  }) {
    final p = CockpitPalette.of(context);
    final theme = Theme.of(context);
    final enabled = _enabled[protocol] == true;
    return Material(
      color: p.cardSubtle,
      clipBehavior: Clip.antiAlias,
      shape: RoundedRectangleBorder(
        side: BorderSide(color: p.border),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 0, 10, 0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SwitchListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              title: Text(protocol.label, style: theme.textTheme.titleSmall),
              value: enabled,
              onChanged: canEdit
                  ? (value) => setState(() {
                      _enabled[protocol] = value;
                      _saved = false;
                    })
                  : null,
            ),
            if (enabled)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: TextFormField(
                  controller: _addresses[protocol],
                  enabled: canEdit,
                  validator: _validate,
                  onChanged: (_) {
                    if (_saved) setState(() => _saved = false);
                  },
                  decoration: InputDecoration(
                    isDense: true,
                    labelText:
                        '${protocol.label} · ${tr(context, 'Listen address and port')}',
                    hintText: TransportListeners.automaticAddress,
                  ),
                ),
              ),
            if (error case final String message)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Text(
                  '${tr(context, 'Listen failed')}: $message',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.error,
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final canEdit = !_busy && widget.configuration.save != null;
    final errors = widget.status?['transportListenErrors'] as Map?;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Form(
          key: _form,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 10,
            children: [
              CockpitPanelHeader(
                icon: Icons.settings_ethernet_rounded,
                title: 'Transport protocols',
                subtitle:
                    'Applies on next start. Port 0 selects an automatic port.',
                trailing: _ready && widget.configuration.save != null
                    ? CockpitActionButton(
                        compact: true,
                        label: tr(context, 'Save transport protocols'),
                        onPressed: canEdit ? _save : null,
                      )
                    : null,
              ),
              if (_error case final error?) FailureText(error),
              if (_busy) const LinearProgressIndicator(),
              if (_ready)
                LayoutBuilder(
                  builder: (context, bounds) => CockpitResponsiveGrid(
                    minItemWidth: 208,
                    maxColumns: bounds.maxWidth >= 862 ? 4 : 2,
                    spacing: 10,
                    children: [
                      for (final protocol in TransportListenerProtocol.values)
                        _protocolTile(
                          protocol,
                          canEdit: canEdit,
                          error: errors?[protocol.name],
                        ),
                    ],
                  ),
                ),
              if (!_ready && !_busy)
                OutlinedButton(
                  onPressed: _load,
                  child: Text(tr(context, 'Retry')),
                ),
              if (_saved) Text(tr(context, 'Saved for the next node start.')),
            ],
          ),
        ),
      ),
    );
  }
}

class TransportListenerStatus extends StatelessWidget {
  const TransportListenerStatus({
    super.key,
    required this.status,
    this.showEmpty = false,
    this.inline = false,
  });

  final Json? status;
  final bool showEmpty;
  final bool inline;

  Widget _indicator(BuildContext context, String label, PillTone tone) {
    if (!inline) {
      return CockpitStatusPill(
        label: label,
        tone: tone,
        compact: true,
        dot: true,
      );
    }
    final p = CockpitPalette.of(context);
    return Row(
      mainAxisSize: MainAxisSize.min,
      spacing: 4,
      children: [
        Icon(
          Icons.circle,
          size: 6,
          color: tone == PillTone.ok ? p.ok : p.danger,
        ),
        Text(label, style: Theme.of(context).textTheme.labelSmall),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final active = status?['activeProtocols'] as Map?;
    final errors = status?['transportListenErrors'] as Map?;
    if (showEmpty &&
        !TransportListenerProtocol.values.any(
          (p) =>
              (active?[p.name] as String?)?.isNotEmpty == true ||
              (errors?[p.name] as String?)?.isNotEmpty == true,
        )) {
      return Text(tr(context, 'No active listeners'));
    }
    return Wrap(
      spacing: 6,
      runSpacing: 5,
      children: [
        for (final protocol in TransportListenerProtocol.values)
          if (errors?[protocol.name] case final String error)
            Tooltip(
              message: error,
              child: _indicator(
                context,
                '${protocol.label} ${tr(context, 'Listen failed')}',
                PillTone.danger,
              ),
            )
          else if (active?[protocol.name] case final String address
              when address.isNotEmpty)
            Tooltip(
              message: address,
              child: _indicator(
                context,
                '${protocol.label} ${address.substring(address.lastIndexOf(':').clamp(0, address.length))}',
                PillTone.ok,
              ),
            ),
      ],
    );
  }
}
