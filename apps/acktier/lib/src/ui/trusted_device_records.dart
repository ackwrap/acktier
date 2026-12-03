import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/desktop.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

class TrustedDeviceRecords extends StatefulWidget {
  const TrustedDeviceRecords({
    super.key,
    required this.node,
    required this.version,
    required this.active,
    required this.stagedKeys,
    required this.onApprove,
  });

  final TrustedNode node;
  final int version;
  final bool active;
  final Set<Object?> stagedKeys;
  final ValueChanged<Json>? onApprove;

  @override
  State<TrustedDeviceRecords> createState() => _TrustedDeviceRecordsState();
}

class _TrustedDeviceRecordsState extends State<TrustedDeviceRecords> {
  ({List<Json> requests, List<Json> devices})? _records;
  Timer? _poll;
  bool _loading = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _updatePolling();
  }

  @override
  void didUpdateWidget(TrustedDeviceRecords oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.active != widget.active) {
      _updatePolling();
    } else if (widget.active && oldWidget.version != widget.version) {
      unawaited(_refresh());
    }
  }

  @override
  void dispose() {
    _poll?.cancel();
    super.dispose();
  }

  void _updatePolling() {
    _poll?.cancel();
    if (!widget.active) return;
    unawaited(_refresh());
    _poll = Timer.periodic(const Duration(seconds: 5), (_) {
      unawaited(_refresh());
    });
  }

  Future<void> _refresh() async {
    if (_loading) return;
    setState(() => _loading = true);
    final node = widget.node;
    try {
      final lists = await Future.wait([
        node.list('requests'),
        node.list('nodes'),
      ]);
      if (!mounted) return;
      setState(() {
        _records = (requests: lists[0], devices: lists[1]);
        _error = null;
      });
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final data = _records;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            CockpitPanelHeader(
              icon: Icons.how_to_reg_outlined,
              title: 'Pending requests',
              trailing: OutlinedButton.icon(
                onPressed: _loading ? null : _refresh,
                style: compactCockpitButtonStyle(context),
                icon: const Icon(Icons.refresh_rounded, size: 16),
                label: Text(tr(context, 'Refresh')),
              ),
            ),
            if (_loading && data == null) const LinearProgressIndicator(),
            if (_error case final error?) FailureText(error),
            if (data != null) ...[
              if (data.requests.isEmpty)
                const EmptyState(icon: Icons.how_to_reg_outlined)
              else
                for (final request in data.requests)
                  RecordTile(
                    title: '${request['hostname'] ?? request['nodeKey']}',
                    subtitle: '${request['nodeKey']}',
                    icon: Icons.devices_outlined,
                    trailingBadge:
                        widget.stagedKeys.contains(request['nodeKey'])
                        ? CockpitStatusPill(
                            label: tr(context, 'Added to draft'),
                            tone: PillTone.info,
                            compact: true,
                          )
                        : OutlinedButton.icon(
                            onPressed:
                                _error != null || widget.onApprove == null
                                ? null
                                : () => widget.onApprove!(request),
                            style: compactCockpitButtonStyle(context),
                            icon: const Icon(
                              Icons.how_to_reg_outlined,
                              size: 16,
                            ),
                            label: Text(tr(context, 'Approve device')),
                          ),
                    record: request,
                  ),
              const Divider(),
              const CockpitPanelHeader(
                icon: Icons.devices_outlined,
                title: 'Registered devices',
              ),
              if (data.devices.isEmpty)
                const EmptyState(icon: Icons.devices_outlined)
              else
                for (final device in data.devices)
                  RecordTile(
                    title:
                        '${device['name'] ?? device['hostname'] ?? device['nodeKey']}',
                    subtitle: '${device['ipv4'] ?? device['nodeKey']}',
                    icon: Icons.devices_outlined,
                    trailingBadge: CockpitStatusPill(
                      label: tr(context, switch (device['online']) {
                        true => 'Online',
                        false => 'Offline',
                        _ => 'Unknown',
                      }),
                      tone: device['online'] == true
                          ? PillTone.ok
                          : PillTone.neutral,
                      dot: true,
                      compact: true,
                    ),
                    record: device,
                  ),
            ],
          ],
        ),
      ),
    );
  }
}

Future<({String key, String name})?> confirmTrustedDevice(
  BuildContext context,
  Json request,
) {
  final key = request['nodeKey'];
  if (key is! String || key.isEmpty) return Future.value(null);
  final form = GlobalKey<FormState>();
  final label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$');
  final hostname = '${request['hostname'] ?? ''}'.trim().toLowerCase();
  var name = label.hasMatch(hostname) && hostname != 'localhost'
      ? hostname
      : '';
  return showDialog<({String key, String name})>(
    context: context,
    builder: (context) => AlertDialog(
      title: Text(tr(context, 'Approve device')),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: Form(
          key: form,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            spacing: 12,
            children: [
              Text(
                tr(
                  context,
                  'Check the public key directly on the device before approving it.',
                ),
              ),
              SelectableText(key),
              TextFormField(
                decoration: InputDecoration(
                  labelText: tr(context, 'Public key from the device'),
                ),
                validator: (value) => value?.trim() == key
                    ? null
                    : tr(context, 'The public keys do not match.'),
              ),
              TextFormField(
                initialValue: name,
                decoration: InputDecoration(
                  labelText: tr(context, 'Name'),
                  hintText: 'device',
                ),
                onChanged: (value) => name = value.trim().toLowerCase(),
                validator: (_) =>
                    (name.isEmpty ||
                        label.hasMatch(name) && name != 'localhost')
                    ? null
                    : tr(context, 'Use a valid device hostname.'),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Cancel')),
        ),
        FilledButton(
          onPressed: () {
            if (form.currentState!.validate()) {
              Navigator.pop(context, (key: key, name: name));
            }
          },
          child: Text(tr(context, 'Add to policy draft')),
        ),
      ],
    ),
  );
}
