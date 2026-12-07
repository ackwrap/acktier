import '../services/center.dart' show Json;

/// Unified 3-tier global exit protection policy backed by the existing
/// `blockDirectBypass` and `exitNoFallback` daemon flags.
enum ExitProtectionLevel {
  off(
    blockDirectBypass: false,
    exitNoFallback: false,
    labelKey: 'Off',
    descriptionKey:
        'No extra bypass blocking or disconnect protection; keeps the selected exit node.',
  ),
  runtimeOnly(
    blockDirectBypass: true,
    exitNoFallback: false,
    labelKey: 'Block bypass while connected',
    descriptionKey:
        'Blocks public Internet bypass while the exit tunnel is active, without disconnect blocking.',
  ),
  strictNoFallback(
    blockDirectBypass: true,
    exitNoFallback: true,
    labelKey: 'Block bypass and block direct fallback',
    descriptionKey:
        'Includes runtime bypass blocking; keeps blocking direct fallback if the exit fails.',
  );

  const ExitProtectionLevel({
    required this.blockDirectBypass,
    required this.exitNoFallback,
    required this.labelKey,
    required this.descriptionKey,
  });

  final bool blockDirectBypass;
  final bool exitNoFallback;
  final String labelKey;
  final String descriptionKey;
}

/// Maps all 4 legacy `(blockDirectBypass, exitNoFallback)` combinations into
/// the unified 3-tier selector:
/// - `(false, false)` -> [ExitProtectionLevel.off]
/// - `(true, false)` -> [ExitProtectionLevel.runtimeOnly]
/// - `(false, true)` and `(true, true)` -> [ExitProtectionLevel.strictNoFallback]
ExitProtectionLevel exitProtectionFromFlags({
  required bool blockDirectBypass,
  required bool exitNoFallback,
}) {
  if (exitNoFallback) return ExitProtectionLevel.strictNoFallback;
  if (blockDirectBypass) return ExitProtectionLevel.runtimeOnly;
  return ExitProtectionLevel.off;
}

ExitProtectionLevel exitProtectionFromStatus(Json? status) =>
    exitProtectionFromFlags(
      blockDirectBypass: status?['blockDirectBypass'] == true,
      exitNoFallback: status?['exitNoFallback'] == true,
    );
