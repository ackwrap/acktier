export function formatBytes(value, megabyteDigits = 1) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(megabyteDigits)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}
