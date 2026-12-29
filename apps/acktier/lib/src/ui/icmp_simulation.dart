import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';

class IcmpSimulationButton extends StatelessWidget {
  const IcmpSimulationButton({
    super.key,
    required this.config,
    required this.save,
  });

  final Json config;
  final Future<void> Function(Json) save;

  @override
  Widget build(BuildContext context) {
    final enabled = config['enabled'] == true;
    final label = tr(context, 'System ping simulation');
    return OutlinedButton.icon(
      key: const ValueKey('icmp-simulation'),
      icon: Icon(enabled ? Icons.timer : Icons.timer_outlined, size: 16),
      label: Text(
        enabled ? '$label · ${config['minMs']}–${config['maxMs']} ms' : label,
      ),
      onPressed: () => showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _IcmpDialog(config: config, save: save),
      ),
    );
  }
}

class _IcmpDialog extends StatefulWidget {
  const _IcmpDialog({required this.config, required this.save});
  final Json config;
  final Future<void> Function(Json) save;
  @override
  State<_IcmpDialog> createState() => _IcmpDialogState();
}

class _IcmpDialogState extends State<_IcmpDialog> {
  late bool enabled = widget.config['enabled'] == true;
  late final low = TextEditingController(
    text: widget.config['minMs'].toString(),
  );
  late final high = TextEditingController(
    text: widget.config['maxMs'].toString(),
  );
  bool busy = false;
  String? error;

  @override
  void dispose() {
    low.dispose();
    high.dispose();
    super.dispose();
  }

  Future<void> apply() async {
    if (busy) return;
    final min = int.tryParse(low.text);
    final max = int.tryParse(high.text);
    final valid =
        min != null && max != null && min >= 1 && min <= max && max <= 60000;
    if (enabled && !valid) {
      setState(() {
        error = tr(
          context,
          'Enter 1–60000 ms. The minimum cannot exceed the maximum.',
        );
      });
      return;
    }
    setState(() {
      busy = true;
      error = null;
    });
    try {
      await widget.save({
        'enabled': enabled,
        'minMs': valid ? min : widget.config['minMs'],
        'maxMs': valid ? max : widget.config['maxMs'],
      });
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          busy = false;
          error = describeFailure(context, e);
        });
      }
    }
  }

  Widget input(String label, TextEditingController controller) => TextField(
    controller: controller,
    enabled: enabled && !busy,
    keyboardType: TextInputType.number,
    inputFormatters: [FilteringTextInputFormatter.digitsOnly],
    decoration: InputDecoration(labelText: tr(context, label)),
  );

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: !busy,
      child: AlertDialog(
        title: Text(tr(context, 'System ping simulation')),
        content: SizedBox(
          width: 380,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: [
                Text(
                  tr(
                    context,
                    'Only simulate system pings to public IPs via an exit node. Pings to mesh and subnet IPs use the real path. AckTier still shows measured latency. Simulated replies only confirm the exit node is online.',
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(tr(context, 'Simulate ICMP delay')),
                  value: enabled,
                  onChanged: busy
                      ? null
                      : (v) => setState(() {
                          enabled = v;
                          error = null;
                        }),
                ),
                Row(
                  spacing: 12,
                  children: [
                    Expanded(child: input('Minimum (ms)', low)),
                    Expanded(child: input('Maximum (ms)', high)),
                  ],
                ),
                if (error != null)
                  Text(
                    error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: busy ? null : () => Navigator.of(context).pop(),
            child: Text(tr(context, 'Cancel')),
          ),
          FilledButton(
            onPressed: busy ? null : apply,
            child: busy
                ? const SizedBox.square(
                    dimension: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : Text(tr(context, 'Apply')),
          ),
        ],
      ),
    );
  }
}
