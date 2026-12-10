import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/node_backend.dart';
import 'country_flags.dart';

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
        if(error=='Exit catalogue unavailable') error=null;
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
    final labels = <String, String>{'': tr(context, 'Follow exit default')};
    final unavailable = <String>{};
    final choices = (catalogue?['choices'] as List? ?? []).whereType<Map>();
    for (final kind in ['direct', 'node', 'group', 'custom']) {
      for (final item in choices.where((e) => e['kind'] == kind)) {
        final id = '${item['id']}';
        final name = '${item['name']}';
        final port = item['port'];
        final label = switch (kind) {
          'direct' => tr(context, 'Exit host direct'),
          'custom' => '${tr(context, 'Custom SOCKS5')} · $name',
          _ =>
            'sub2proxy · $name${kind == 'group' ? ' (${tr(context, 'Auto group')})' : ''}${port == null ? '' : ' · $port'}',
        };
        final down = item['status'] == 'unavailable';
        if (down) unavailable.add(id);
        final verified = [
          if (item['tcpVerified'] == true) 'TCP ✓',
          if (item['udpVerified'] == true) 'UDP ✓',
        ];
        labels[id] = down
            ? '$label (${tr(context, 'Unavailable')})'
            : [label, ...verified].join(' · ');
      }
    }
    for (final id in [saved, draft]) {
      if (!labels.containsKey(id)) {
        labels[id] = tr(context, 'Selected exit unavailable');
        unavailable.add(id);
      }
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        InputDecorator(
          decoration: InputDecoration(labelText: tr(context, 'Internet exit')),
          child: DropdownButtonHideUnderline(
            child: DropdownButton<String>(
              isExpanded: true,
              value: draft,
              items: [
                for (final e in labels.entries)
                  DropdownMenuItem(
                    value: e.key,
                    enabled: !unavailable.contains(e.key),
                    child: Text.rich(
                      countryFlagText(e.value),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
              ],
              onChanged: widget.busy || applying
                  ? null
                  : (v) {
                      if (v != null) setState(() => draft = v);
                    },
            ),
          ),
        ),
        if (error != null) Text(tr(context, error!)),
      ],
    );
  }
}
