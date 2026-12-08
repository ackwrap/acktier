export const peerPathFilters = [
  { id: 'all', label: 'filterAll' },
  { id: 'direct', label: 'filterDirect' },
  { id: 'mesh', label: 'filterMesh' },
  { id: 'relay', label: 'filterRelay' },
  { id: 'offline', label: 'filterOffline' },
];

const pathTones = { direct: 'ok', mesh: 'mesh', relay: 'warn', idle: 'warn' };

export function matchesPeerTarget(peer, target) {
  return Boolean(target) && [peer.name, peer.ipv4, peer.ipv6, peer.nodePublicKey].includes(target);
}

export function pathKind(peer) {
  if (!peer?.online) return 'offline';
  if (peer.activePath?.startsWith('direct')) return 'direct';
  if (peer.activePath === 'peer-relay') return 'mesh';
  if (peer.activePath === 'relay') return 'relay';
  return 'idle';
}

export function peerPathChain(peer, selfName, centerRelayLabel) {
  switch (pathKind(peer)) {
    case 'direct':
      return [selfName, peer.name];
    case 'relay':
      return [selfName, centerRelayLabel, peer.name];
    case 'mesh': {
      const hops = peer.pathHops;
      if (hops?.length) return [hops[0].from || selfName, ...hops.map((hop) => hop.to)];
      return peer.meshHops?.split('->').map((name) => name.trim()).filter(Boolean) || [];
    }
    default:
      return [];
  }
}

export function pathTone(kind) {
  return pathTones[kind] || 'off';
}

export function unavailableTransport(peer, t) {
  const path = peer?.activePath;
  if (!peer?.online || !path?.startsWith('unavailable-')) return '';
  if (path === 'unavailable-direct') return t.peerDirectUnavailable;
  if (path === 'unavailable-peer-relay') return t.peerRelayUnavailable;
  const protocol = path.slice('unavailable-'.length);
  const names = { hy2: 'Hysteria2', anytls: 'AnyTLS' };
  return t.peerTransportUnavailable.replace('{0}', names[protocol] || protocol.toUpperCase());
}

export function directBlockBadge(peer, t) {
  const reason = peer?.directBlockReason;
  if (reason === 'dual_ipv4_symmetric_nat') {
    return { reason, label: t.peerBlockDualSymNat, hint: t.peerBlockDualSymNatHint };
  }
  if (reason === 'udp_blocked') {
    return { reason, label: t.peerBlockUdpBlocked, hint: t.peerBlockUdpBlockedHint };
  }
  return null;
}

export function formatPeerRtt(peer, digits = 0) {
  if (!peer?.online || !Number.isFinite(peer.rttMillis) || peer.rttMillis <= 0) return '—';
  return `${peer.rttMillis.toFixed(digits)} ms`;
}

export function peerLossRate(peer) {
  const rate = peer?.lossRate;
  return peer?.online && Number.isFinite(rate) && rate >= 0 && rate <= 1 ? rate : null;
}

export function formatPeerLoss(peer, digits = 1) {
  const rate = peerLossRate(peer);
  return rate === null ? '—' : `${(rate * 100).toFixed(digits)}%`;
}

export function peerBytes(peer) {
  return Number(peer.rxBytes || 0) + Number(peer.txBytes || 0);
}

export function summarizePeers(peers) {
  const summary = {
    total: peers.length, online: 0, direct: 0, mesh: 0, relay: 0,
    idle: 0, offline: 0, totalBytes: 0, avgRtt: null,
  };
  let rtt = 0;
  let rttCount = 0;
  for (const peer of peers) {
    const kind = pathKind(peer);
    summary[kind]++;
    summary.totalBytes += peerBytes(peer);
    if (kind !== 'offline') {
      summary.online++;
      if (Number.isFinite(peer.rttMillis) && peer.rttMillis > 0) {
        rtt += peer.rttMillis;
        rttCount++;
      }
    }
  }
  if (rttCount) summary.avgRtt = rtt / rttCount;
  return summary;
}

export function matchesPeerQuery(peer, query) {
  return [peer.name, peer.ipv4, peer.activePath].some(
    (value) => String(value || '').toLowerCase().includes(query),
  );
}
