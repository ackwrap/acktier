import 'package:material_ui/material_ui.dart';

import '../l10n.dart';
import '../services/managed.dart';

class PolicySourceField extends StatelessWidget {
  const PolicySourceField({
    super.key,
    this.controller,
    this.readOnly = false,
    this.minLines = 6,
    this.maxLines = 14,
    this.onChanged,
    this.onSaved,
  });

  final TextEditingController? controller;
  final bool readOnly;
  final int minLines;
  final int maxLines;
  final ValueChanged<String>? onChanged;
  final FormFieldSetter<String>? onSaved;

  @override
  Widget build(BuildContext context) => TextFormField(
    controller: controller,
    readOnly: readOnly,
    autocorrect: false,
    enableSuggestions: false,
    minLines: minLines,
    maxLines: maxLines,
    style: const TextStyle(fontFamily: 'monospace'),
    decoration: InputDecoration(
      border: const OutlineInputBorder(),
      labelText: tr(context, 'Policy source'),
    ),
    validator: (value) => parsePolicy(value ?? '') == null
        ? tr(context, 'Provide a JSON policy with members, ACL, and DNS.')
        : null,
    onChanged: onChanged,
    onSaved: onSaved,
  );
}
