import assert from 'node:assert/strict';
import test from 'node:test';
import { measurePeerTraffic } from '../apps/openwrt/frontend/src/utils/overviewTelemetry.js';
import { formatPeerLoss, summarizePeers } from '../apps/openwrt/frontend/src/utils/peers.js';

const peer = (nodeKey, rxBytes, txBytes) => ({ nodeKey, rxBytes, txBytes });

test('local download and upload use separate measured byte deltas', () => {
  assert.deepEqual(measurePeerTraffic(
    [peer('a', 10, 20), peer('b', 50_000_000, 50_000_000)],
    [peer('b', 50_000_000, 50_000_000), peer('a', 500_010, 250_020)],
    2000,
  ), { rxMbps: 2, txMbps: 1 });
});

test('missing or reset counters are distinct from measured zero traffic', () => {
  assert.equal(measurePeerTraffic(undefined, [], 2000), null);
  assert.equal(measurePeerTraffic([peer('a', 100, 100)], [peer('a', 1, 1)], 2000), null);
  assert.equal(measurePeerTraffic([peer('a', 1, 1)], [peer('b', 1, 1)], 2000), null);
  assert.equal(measurePeerTraffic([], [], 2000), null);
  assert.deepEqual(measurePeerTraffic([peer('a', 1, 1)], [peer('a', 1, 1)], 2000),
    { rxMbps: 0, txMbps: 0 });
});

test('peer quality distinguishes absent samples from measured zero loss', () => {
  assert.equal(formatPeerLoss({ online: true }), '—');
  assert.equal(formatPeerLoss({ online: true, lossRate: 0 }), '0.0%');
  assert.equal(summarizePeers([{ online: true }, { online: true, rttMillis: 12 }]).avgRtt, 12);
  assert.equal(summarizePeers([{ online: true }]).avgRtt, null);
});
