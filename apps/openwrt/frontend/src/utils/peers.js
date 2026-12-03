export const peerPathFilters = [
  { id: 'all', label: 'filterAll' },
  { id: 'direct', label: 'filterDirect' },
  { id: 'mesh', label: 'filterMesh' },
  { id: 'relay', label: 'filterRelay' },
  { id: 'offline', label: 'filterOffline' },
];

const pathTones = { direct: 'ok', mesh: 'mesh', relay: 'warn', idle: 'warn' };

export function pathKind(peer) {
  if (!peer?.online) return 'offline';
  if (peer.activePath?.startsWith('direct')) return 'direct';
  if (peer.activePath === 'peer-relay') return 'mesh';
  if (peer.activePath === 'relay') return 'relay';
  return 'idle';
}

export function topologyPathKind(peer) {
  const kind = pathKind(peer);
  // Keep online peers without an active path in the existing topology relay group.
  return kind === 'idle' ? 'relay' : kind;
}

export function pathTone(kind) {
  return pathTones[kind] || 'off';
}

export function formatPeerRtt(peer, digits = 0) {
  if (!peer?.online || !Number.isFinite(peer.rttMillis)) return '-';
  return `${peer.rttMillis.toFixed(digits)} ms`;
}

export function peerBytes(peer) {
  return Number(peer.rxBytes || 0) + Number(peer.txBytes || 0);
}

export function summarizePeers(peers) {
  const summary = {
    total: peers.length, online: 0, direct: 0, mesh: 0, relay: 0,
    idle: 0, offline: 0, totalBytes: 0, avgRtt: 0,
  };
  let rtt = 0;
  for (const peer of peers) {
    const kind = pathKind(peer);
    summary[kind]++;
    summary.totalBytes += peerBytes(peer);
    if (kind !== 'offline') {
      summary.online++;
      rtt += Number(peer.rttMillis || 0);
    }
  }
  if (summary.online) summary.avgRtt = rtt / summary.online;
  return summary;
}

export function matchesPeerQuery(peer, query) {
  return [peer.name, peer.ipv4, peer.activePath].some(
    (value) => String(value || '').toLowerCase().includes(query),
  );
}
