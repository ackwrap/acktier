export function topologyCable(x1, y1, x2, y2) {
  const mid = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`;
}

export function verticalCable(x1, y1, x2, y2) {
  const midY = (y1 + y2) / 2;
  return `M ${x1} ${y1} C ${x1} ${midY} ${x2} ${midY} ${x2} ${y2}`;
}

export function controlSpinePaths(startX, startY, spineX, targetX, targetYs) {
  if (!targetYs.length) return [];
  const elbowY = startY + 20;
  const maxY = Math.max(...targetYs);
  const spineEndY = Math.max(elbowY, maxY);
  const paths = [
    `M ${startX} ${startY} C ${startX} ${elbowY} ${spineX} ${startY} ${spineX} ${elbowY} V ${spineEndY}`,
  ];
  for (const ty of targetYs) {
    paths.push(`M ${spineX} ${ty} H ${targetX}`);
  }
  return paths;
}

export function cableMidpoint(x1, y1, x2, y2) {
  return { x: (x1 + x2) / 2, y: (y1 + y2) / 2 };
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
