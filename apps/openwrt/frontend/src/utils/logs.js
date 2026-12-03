export function logLines(text) {
  return (text || '').split(/\r?\n/).filter((line) => line.trim());
}

export function parseLogLine(line) {
  const match = line.match(/^\[([A-Z]+)\]\s+(\d{2}:\d{2}:\d{2})\s+(.*)$/);
  return match ? { tag: match[1], time: match[2], message: match[3] }
    : { tag: '', time: '', message: line };
}
