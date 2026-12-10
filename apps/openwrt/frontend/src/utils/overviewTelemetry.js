import { computed, ref } from 'vue';

const peerID = (peer) => peer.nodePublicKey || peer.nodeKey || peer.ipv4 || peer.name;
const isCounter = (value) => Number.isFinite(value) && value >= 0;

export function measurePeerTraffic(before, after, elapsedMs) {
  if (!Array.isArray(before) || !Array.isArray(after) || !after.length
    || before.length !== after.length || !(elapsedMs > 0)) return null;
  const previous = new Map(before.map((peer) => [peerID(peer), peer]));
  let rx = 0;
  let tx = 0;
  for (const peer of after) {
    const id = peerID(peer);
    const last = id && previous.get(id);
    if (!last || ![peer.rxBytes, peer.txBytes, last.rxBytes, last.txBytes].every(isCounter)
      || peer.rxBytes < last.rxBytes || peer.txBytes < last.txBytes) return null;
    previous.delete(id);
    rx += peer.rxBytes - last.rxBytes;
    tx += peer.txBytes - last.txBytes;
  }
  return { rxMbps: rx * 8 / elapsedMs / 1000, txMbps: tx * 8 / elapsedMs / 1000 };
}

export function useOverviewTelemetry() {
  const trafficSamples = ref([]);
  const rttSeries = ref([]);
  const rxSeries = computed(() => trafficSamples.value.map((sample) => sample.rxMbps));
  let last = null;

  function reset() {
    last = null;
    trafficSamples.value = [];
    rttSeries.value = [];
  }

  function observe(status) {
    if (!status || status.networkAuthorized === false || status.state === 'Stopped') {
      reset();
      return;
    }
    const network = `${status.serverUrl || ''}|${status.selfNodePublicKey || status.selfNodeKey || ''}`;
    if (last && last.network !== network) reset();
    const at = performance.now();
    if (!last || at - last.at >= 500) {
      const peers = Array.isArray(status.peers) ? status.peers.map((peer) => ({
        nodeKey: peerID(peer), rxBytes: peer.rxBytes, txBytes: peer.txBytes,
      })) : null;
      const rate = last && measurePeerTraffic(last.peers, peers, at - last.at);
      if (last) trafficSamples.value = rate ? [...trafficSamples.value.slice(-119), { at: Date.now(), ...rate }] : [];
      last = { network, peers, at };
    }
    if (status.relayConnected && Number.isFinite(status.centerRelayRttMs) && status.centerRelayRttMs > 0) {
      rttSeries.value = [...rttSeries.value.slice(-15), status.centerRelayRttMs];
    } else {
      rttSeries.value = [];
    }
  }

  return { trafficSamples, rxSeries, rttSeries, observe };
}
