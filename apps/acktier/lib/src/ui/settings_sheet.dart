import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/center.dart';
import '../services/managed.dart';
import 'cockpit_widgets.dart';
import 'shared.dart';
import 'theme.dart';

Future<void> showCenterSettingsDialog(
  BuildContext context, {
  required CenterClient client,
  required CenterSession session,
  required VoidCallback signOut,
}) => showDialog<void>(
  context: context,
  builder: (_) => _CenterSettingsDialog(
    client: client,
    session: session,
    signOut: signOut,
  ),
);

class _CenterSettingsDialog extends StatefulWidget {
  const _CenterSettingsDialog({
    required this.client,
    required this.session,
    required this.signOut,
  });

  final CenterClient client;
  final CenterSession session;
  final VoidCallback signOut;

  @override
  State<_CenterSettingsDialog> createState() => _CenterSettingsDialogState();
}

class _CenterSettingsDialogState extends State<_CenterSettingsDialog> {
  final _form = GlobalKey<FormState>();
  final _current = TextEditingController();
  final _next = TextEditingController();
  final _confirm = TextEditingController();
  bool _busy = false;
  Object? _error;
  bool _changed = false;

  @override
  void dispose() {
    _current.dispose();
    _next.dispose();
    _confirm.dispose();
    super.dispose();
  }

  Future<void> _submitPassword() async {
    if (_busy || !_form.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
      _changed = false;
    });
    try {
      await ManagedNetwork(widget.client).changePassword(
        currentPassword: _current.text,
        newPassword: _next.text,
      );
      if (!mounted) return;
      _current.clear();
      _next.clear();
      _confirm.clear();
      setState(() => _changed = true);
    } catch (error) {
      if (mounted) setState(() => _error = error);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = CockpitPalette.of(context);

    return AlertDialog(
      title: Row(
        spacing: 10,
        children: [
          Container(
            width: 30,
            height: 30,
            decoration: BoxDecoration(
              color: p.teal.withValues(alpha: .12),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Icon(Icons.tune_rounded, size: 17, color: p.teal),
          ),
          Expanded(child: Text(tr(context, 'Settings & security'))),
        ],
      ),
      scrollable: true,
      content: SizedBox(
        width: 480,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          spacing: 16,
          children: [
            const CockpitInsetBox(
              padding: EdgeInsets.all(14),
              radius: 12,
              child: CockpitPreferencesSection(compactToggle: false),
            ),
            CockpitInsetBox(
              padding: const EdgeInsets.all(14),
              radius: 12,
              child: Form(
                key: _form,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 10,
                  children: [
                    Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        Text(
                          tr(context, 'Change administrator password'),
                          style: Theme.of(context).textTheme.titleSmall,
                        ),
                        CockpitStatusPill(
                          label: widget.client.origin.authority,
                          tone: PillTone.neutral,
                          compact: true,
                        ),
                      ],
                    ),
                    if (_error case final error?) FailureText(error),
                    if (_changed)
                      CockpitNoticeBanner(
                        message: tr(context, 'Administrator password updated.'),
                        tone: PillTone.ok,
                      ),
                    CockpitField(
                      controller: _current,
                      obscureText: true,
                      readOnly: _busy,
                      label: tr(context, 'Current password'),
                      validator: (v) => requiredText(context, v),
                    ),
                    CockpitField(
                      controller: _next,
                      obscureText: true,
                      readOnly: _busy,
                      label: tr(context, 'New password'),
                      validator: (v) {
                        final missing = requiredText(context, v);
                        if (missing != null) return missing;
                        if (v!.length < 8) {
                          return tr(
                            context,
                            'Use at least 8 characters for the new password.',
                          );
                        }
                        return null;
                      },
                    ),
                    CockpitField(
                      controller: _confirm,
                      obscureText: true,
                      readOnly: _busy,
                      label: tr(context, 'Confirm new password'),
                      validator: (v) => v != _next.text
                          ? tr(context, 'Passwords do not match.')
                          : null,
                    ),
                    Align(
                      alignment: AlignmentDirectional.centerEnd,
                      child: CockpitActionButton(
                        onPressed: _busy ? null : _submitPassword,
                        icon: Icons.lock_reset_rounded,
                        label: tr(context, 'Update password'),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
      actions: [
        OutlinedButton.icon(
          onPressed: () {
            Navigator.pop(context);
            widget.signOut();
          },
          style: OutlinedButton.styleFrom(
            foregroundColor: p.danger,
            side: BorderSide(color: p.danger.withValues(alpha: .42)),
          ),
          icon: const Icon(Icons.logout_rounded, size: 16),
          label: Text(tr(context, 'Sign out')),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context),
          child: Text(tr(context, 'Close')),
        ),
      ],
    );
  }
}
