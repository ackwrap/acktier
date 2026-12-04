export function topologyCable(x1, y1, x2, y2, obstacle) {
  if (obstacle && x1 < obstacle.x && x2 > obstacle.x + obstacle.w) {
    const { x, y, w, h } = obstacle;
    const rail = y + h + 16;
    return `M ${x1} ${y1} C ${x - 10} ${y1} ${x - 10} ${rail} ${x} ${rail}
      H ${x + w} C ${x + w + 10} ${rail} ${x + w + 10} ${y2} ${x2} ${y2}`;
  }
  const mid = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`;
}

export function formatPathDelivery(delivery) {
  const sent = delivery?.sentMbps;
  const delivered = delivery?.deliveredMbps;
  if (!Number.isFinite(sent) || sent <= 0 || !Number.isFinite(delivered) || delivered < 0) return '';
  return `${sent.toFixed(2)} / ${delivered.toFixed(2)} Mbps`;
}

export function formatPathLoad(load) {
  if (!Number.isFinite(load?.mbps) || !Number.isFinite(load.loss)) return '';
  return `${load.mbps.toFixed(2)} Mbps · ${(100 * load.loss).toFixed(1)}%`;
}
