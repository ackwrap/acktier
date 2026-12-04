import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../l10n.dart';
import 'brand.dart';
import 'cockpit_controls.dart';
import 'theme.dart';

class SignInFrame extends StatelessWidget {
  const SignInFrame({super.key, required this.form, this.onBack});

  final Widget form;
  final VoidCallback? onBack;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = CockpitPalette.of(context);
    final dark = theme.brightness == Brightness.dark;

    final content = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Wrap(
          alignment: WrapAlignment.spaceBetween,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 10,
          runSpacing: 8,
          children: [
            Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 12,
              runSpacing: 6,
              children: [
                if (onBack != null)
                  OutlinedButton.icon(
                    onPressed: onBack,
                    style: compactCockpitButtonStyle(context),
                    icon: const Icon(Icons.arrow_back_rounded, size: 16),
                    label: Text(tr(context, 'Back')),
                  ),
                const BrandLockup(markSize: 28),
              ],
            ),
            const Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                CockpitThemeToggle(compact: true),
                CockpitLanguageButton(),
              ],
            ),
          ],
        ),
        const SizedBox(height: 20),
        Divider(height: 1, color: p.border),
        const SizedBox(height: 22),
        form,
      ],
    );

    return AnnotatedRegion<SystemUiOverlayStyle>(
      value: dark ? SystemUiOverlayStyle.light : SystemUiOverlayStyle.dark,
      child: Scaffold(
        body: DecoratedBox(
          decoration: BoxDecoration(
            gradient: RadialGradient(
              center: const Alignment(0, -0.8),
              radius: 1.35,
              colors: dark
                  ? [
                      p.teal.withValues(alpha: .14),
                      p.indigo.withValues(alpha: .08),
                      p.canvas,
                    ]
                  : [
                      p.teal.withValues(alpha: .09),
                      p.indigo.withValues(alpha: .05),
                      p.canvas,
                    ],
            ),
          ),
          child: SafeArea(
            child: LayoutBuilder(
              builder: (context, size) {
                const inset = 20.0;
                return SingleChildScrollView(
                  padding: const EdgeInsets.all(inset),
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      minHeight: math.max(0, size.maxHeight - inset * 2),
                    ),
                    child: Align(
                      alignment: const Alignment(0, -0.18),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 460),
                        child: Card(
                          elevation: dark ? 0 : 3,
                          shadowColor: p.shadow,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(18),
                            side: BorderSide(color: p.border),
                          ),
                          child: Padding(
                            padding: const EdgeInsets.all(24),
                            child: content,
                          ),
                        ),
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}
