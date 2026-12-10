import 'dart:convert';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/node_backend.dart';

class ExitPublicationEditor extends StatefulWidget {
  const ExitPublicationEditor({super.key, required this.backend});
  final LocalNodeBackend backend;
  @override
  State<ExitPublicationEditor> createState() => _ExitPublicationEditorState();
}

class _ExitPublicationEditorState extends State<ExitPublicationEditor> {
  final feed = TextEditingController(), custom = TextEditingController();
  bool enabled = false, direct = false, busy = false, editing = false;
  String? error;
  @override
  void dispose() {
    feed.dispose();
    custom.dispose();
    super.dispose();
  }

  @override
  void didUpdateWidget(ExitPublicationEditor oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.backend != oldWidget.backend) {
      editing = false;
      busy = false;
      error = null;
      feed.clear();
      custom.clear();
    }
  }

  Future<void> edit({bool save = false}) async {
    final backend = widget.backend;
    setState(() {
      busy = true;
      error = null;
    });
    try {
      Json? config;
      if (save) {
        final entries = jsonDecode(custom.text);
        if (entries is! List) {
          throw const FormatException('Expected a JSON array');
        }
        config = {
          'enabled': enabled,
          'allowDirect': direct,
          'feed': feed.text.trim(),
          'custom': entries,
        };
      }
      final data = await backend.exitPublication(config);
      if (!mounted || widget.backend != backend) return;
      setState(() {
        busy = false;
        enabled = data['enabled'] == true;
        direct = data['allowDirect'] == true;
        feed.text = '${data['feed'] ?? ''}';
        custom.text = const JsonEncoder.withIndent('  ')
            .convert(data['custom'] ?? []);
        editing = !save;
      });
    } catch (e) {
      if (mounted && widget.backend == backend) {
        setState(() {
          error = '$e';
          busy = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) => Card(
    child: Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            tr(context, 'Publish Internet exits'),
            style: Theme.of(context).textTheme.titleMedium,
          ),
          if (editing) ...[
            SwitchListTile(
              title: Text(tr(context, 'Allow clients to choose')),
              value: enabled,
              onChanged: busy ? null : (v) => setState(() => enabled = v),
            ),
            SwitchListTile(
              title: Text(tr(context, 'Allow host direct')),
              value: direct,
              onChanged: busy ? null : (v) => setState(() => direct = v),
            ),
            TextField(
              controller: feed,
              enabled: !busy,
              decoration: const InputDecoration(
                labelText: 'sub2proxy Feed',
                hintText: 'auto',
              ),
            ),
            TextField(
              controller: custom,
              enabled: !busy,
              minLines: 3,
              maxLines: 10,
              decoration: InputDecoration(
                labelText: tr(context, 'Custom proxies (JSON)'),
                helperText: '[{"id":"office","name":"Office","url":"socks5://127.0.0.1:1080"}]',
                helperMaxLines: 3,
              ),
            ),
          ],
          if (error != null) Text(error!),
          Align(
            alignment: Alignment.centerRight,
            child: TextButton(
              onPressed: busy ? null : () => edit(save: editing),
              child: Text(tr(context, editing ? 'Apply' : 'Edit')),
            ),
          ),
        ],
      ),
    ),
  );
}
