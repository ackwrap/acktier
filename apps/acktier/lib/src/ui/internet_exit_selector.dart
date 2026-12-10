import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/node_backend.dart';
import 'cockpit_forms.dart';
import 'country_flags.dart';
import 'theme.dart';

class InternetExitSelector extends StatefulWidget {
  const InternetExitSelector({
    super.key,
    required this.backend,
    required this.target,
    required this.busy,
  });
  final LocalNodeBackend backend;
  final String target;
  final bool busy;
  @override
  State<InternetExitSelector> createState() => InternetExitSelectorState();
}

class InternetExitSelectorState extends State<InternetExitSelector> {
  Json? catalogue;
  String saved = '', draft = '';
  bool applying = false;
  String? error;
  int generation = 0;
  Timer? refresh;
  bool get hasChanges => draft != saved;

  @override
  void initState() {
    super.initState();
    unawaited(load());
    refresh = Timer.periodic(const Duration(minutes: 1), (_) {
      if (!applying) unawaited(load());
    });
  }

  @override
  void didUpdateWidget(InternetExitSelector oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.target != widget.target ||
        oldWidget.backend != widget.backend) {
      saved = draft = '';
      catalogue = null;
      error = null;
      applying = false;
      unawaited(load());
    }
  }

  @override
  void dispose() {
    refresh?.cancel();
    super.dispose();
  }

  Future<void> load() async {
    final seq = ++generation;
    try {
      final result = await widget.backend.internetExits(widget.target);
      if (!mounted || seq != generation) return;
      setState(() {
        final value = '${result['selected'] ?? ''}';
        if (draft == saved || value != saved) draft = value;
        saved = value;
        catalogue = result;
        if (error == 'Exit catalogue unavailable') error = null;
      });
    } catch (_) {
      if (mounted && seq == generation && catalogue != null) {
        setState(() => error = 'Exit catalogue unavailable');
      }
    }
  }

  Future<bool> apply() async {
    if (applying) return false;
    if (draft == saved) return true;
    final seq = ++generation;
    setState(() {
      applying = true;
      error = null;
    });
    try {
      final result = await widget.backend.internetExits(
        widget.target,
        id: draft,
        expected: saved,
      );
      if (!mounted || seq != generation) return false;
      if (result['selected'] != draft) throw StateError('unconfirmed');
      setState(() {
        saved = draft;
        applying = false;
      });
      return true;
    } catch (_) {
      if (mounted && seq == generation) {
        setState(() {
          applying = false;
          error = 'Exit selection was not confirmed';
        });
        await load();
      }
      return false;
    }
  }

  @override
  Widget build(BuildContext context) {
    if (catalogue?['enabled'] != true && saved.isEmpty) {
      return const SizedBox.shrink();
    }
    final defaultName = tr(context, 'Follow exit default');
    final options =
        <String, ({String name, String label, String detail, bool enabled})>{
          '': (
            name: defaultName,
            label: defaultName,
            detail: '',
            enabled: true,
          ),
        };
    final choices = (catalogue?['choices'] as List? ?? []).whereType<Map>();
    for (final kind in ['direct', 'node', 'group', 'custom']) {
      for (final item in choices.where((e) => e['kind'] == kind)) {
        final id = '${item['id']}';
        final down = item['status'] == 'unavailable';
        final name = kind == 'direct'
            ? tr(context, 'Exit host direct')
            : '${item['name']}';
        final detail = [
          if (kind == 'group') tr(context, 'Auto group'),
          if (item['port'] case final String port when port.isNotEmpty) port,
          if (down)
            tr(context, 'Unavailable')
          else ...[
            if (item['tcpVerified'] == true) 'TCP ✓',
            if (item['udpVerified'] == true) 'UDP ✓',
          ],
        ].join(' · ');
        final label = [
          name,
          if (kind == 'custom') tr(context, 'Custom SOCKS5'),
          if (kind == 'node' || kind == 'group') 'sub2proxy',
          if (detail.isNotEmpty) detail,
        ].join(' · ');
        options[id] = (
          name: name,
          label: label,
          detail: detail,
          enabled: !down,
        );
      }
    }
    for (final id in [saved, draft]) {
      options.putIfAbsent(id, () {
        final name = tr(context, 'Selected exit unavailable');
        return (name: name, label: name, detail: '', enabled: false);
      });
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        CockpitSelectField<String>(
          label: tr(context, 'Internet exit'),
          value: draft,
          items: [
            for (final e in options.entries)
              DropdownMenuItem(
                value: e.key,
                enabled: e.value.enabled,
                child: Text.rich(
                  countryFlagText(e.value.label),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
          ],
          selectedItemBuilder: (context) => [
            for (final option in options.values)
              Tooltip(
                message: option.label,
                excludeFromSemantics: true,
                child: Row(
                  spacing: 8,
                  children: [
                    Expanded(
                      flex: 2,
                      child: Text.rich(
                        countryFlagText(option.name),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (option.detail.isNotEmpty)
                      Flexible(
                        child: Align(
                          alignment: AlignmentDirectional.centerEnd,
                          child: Text(
                            option.detail,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 12,
                              color: CockpitPalette.of(context).muted,
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ),
          ],
          onChanged: widget.busy || applying
              ? null
              : (v) {
                  if (v != null) setState(() => draft = v);
                },
        ),
        if (error != null) Text(tr(context, error!)),
      ],
    );
  }
}
