export const EXIT_PROTECTION_LEVELS = ['off', 'runtime', 'strict'];

export function exitProtectionFromFlags(blockDirectBypass, exitNoFallback) {
  if (exitNoFallback) return 'strict';
  if (blockDirectBypass) return 'runtime';
  return 'off';
}

export function exitProtectionFlags(level) {
  if (level === 'strict') return { blockDirectBypass: true, exitNoFallback: true };
  if (level === 'runtime') return { blockDirectBypass: true, exitNoFallback: false };
  return { blockDirectBypass: false, exitNoFallback: false };
}
