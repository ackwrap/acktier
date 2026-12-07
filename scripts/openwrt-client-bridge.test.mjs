import assert from 'node:assert/strict';
import test from 'node:test';
import { canShowPolicy, configGroups, hasMethod } from '../apps/openwrt/frontend/src/api/capabilities.js';
import { adaptOpenWrtBridge } from '../apps/openwrt/frontend/src/api/openwrt.js';
import { createSimulatorBridge } from '../apps/openwrt/frontend/src/api/simulator.js';
import { exitProtectionFlags, exitProtectionFromFlags } from '../apps/openwrt/frontend/src/utils/exitProtection.js';

test('host methods must exist and may be explicitly denied', () => {
  const bridge = { capabilities: { setExitNode: false, ping: true }, setExitNode() {}, dns() {} };
  assert.equal(hasMethod(bridge, 'setExitNode'), false);
  assert.equal(hasMethod(bridge, 'ping'), false);
  assert.equal(hasMethod(bridge, 'dns'), true);
  assert.equal(hasMethod({ up() {} }, 'join', 'up'), true);
});

test('the center slot and the paired trusted editor have distinct availability', () => {
  assert.equal(canShowPolicy({ capabilities: { policy: 'host' } }, true, false), true);
  assert.equal(canShowPolicy({ capabilities: { policy: 'host' } }, false, true), false);
  assert.equal(canShowPolicy({ capabilities: { policy: false } }, true, true), false);
  assert.equal(canShowPolicy({ capabilities: { policy: 'trusted-node' } }, false, false), false);
  assert.equal(canShowPolicy({ capabilities: { policy: 'trusted-node' } }, false, true), true);
});

test('subnet fields require explicit permission and do not mutate the schema', () => {
  const groups = [{ fields: [{ key: 'name' }, { key: 'routes', capability: 'advertiseRoutes' }] }];
  const bridge = { configuration: { groups, load() {} } };
  assert.deepEqual(configGroups(bridge), [{ fields: [{ key: 'name' }] }]);
  bridge.capabilities = { advertiseRoutes: true };
  assert.deepEqual(configGroups(bridge), groups);
  bridge.capabilities.configuration = false;
  assert.deepEqual(configGroups(bridge), []);
});

test('OpenWrt keeps the UCI, procd, log, and route configuration surface', async () => {
  const config = { server_url: 'https://example.net', enabled: false, advertised_routes: '192.0.2.0/24' };
  const events = [];
  const bridge = adaptOpenWrtBridge({
    getConfig: async () => config,
    setConfig: async (values) => events.push(['uci', values]),
    service: async (action) => events.push(['procd', action]),
    logs: async (lines) => ({ logs: `last ${lines} lines` }),
  });
  assert.deepEqual(await bridge.configuration.load(), config);
  assert.equal(bridge.configuration.saveAndRestart, true);
  const keys = configGroups(bridge).flatMap((group) => group.fields.map(({ key }) => key));
  for (const key of ['enabled', 'server_url', 'advertised_routes']) assert.ok(keys.includes(key));
  assert.equal(keys.includes('block_direct_bypass'), false);
  assert.equal(keys.includes('exit_no_fallback'), false);
  assert.deepEqual(await bridge.transportListeners.load(), {
    udp: '0.0.0.0:0', hy2: '0.0.0.0:0', anytls: '0.0.0.0:0', tcp: '0.0.0.0:0',
  });
  await bridge.configuration.save(config);
  await bridge.restart();
  assert.deepEqual(await bridge.logs(140), { logs: 'last 140 lines' });
  assert.deepEqual(events, [['uci', config], ['procd', 'restart']]);
});

test('exit protection maps all four legacy flag combinations and three tiers', () => {
  assert.equal(exitProtectionFromFlags(false, false), 'off');
  assert.equal(exitProtectionFromFlags(true, false), 'runtime');
  assert.equal(exitProtectionFromFlags(false, true), 'strict');
  assert.equal(exitProtectionFromFlags(true, true), 'strict');

  assert.deepEqual(exitProtectionFlags('off'), { blockDirectBypass: false, exitNoFallback: false });
  assert.deepEqual(exitProtectionFlags('runtime'), { blockDirectBypass: true, exitNoFallback: false });
  assert.deepEqual(exitProtectionFlags('strict'), { blockDirectBypass: true, exitNoFallback: true });
  assert.deepEqual(exitProtectionFlags('unknown'), { blockDirectBypass: false, exitNoFallback: false });
});

test('simulator enforces exit-node guard invariants and resets guards on enrollment delete', async () => {
  const sim = createSimulatorBridge();
  const rejected = await sim.setExitNode('', true, undefined, true, true);
  assert.equal(rejected.ok, false);
  assert.match(rejected.error, /global exit node/i);

  const strict = await sim.setExitNode('tokyo-cn2-exit', true, undefined, true, true);
  assert.equal(strict.exitNode, 'tokyo-cn2-exit');
  let st = await sim.status();
  assert.equal(st.blockDirectBypass, true);
  assert.equal(st.exitNoFallback, true);

  await sim.setExitNode('', true, undefined, undefined, false);
  st = await sim.status();
  assert.equal(st.exitNode, '');
  assert.equal(st.blockDirectBypass, true);
  assert.equal(st.exitNoFallback, false);

  await sim.setExitNode('tokyo-cn2-exit', true, undefined, true, true);
  await sim.deleteEnrollment();
  const cfg = await sim.getConfig();
  assert.equal(cfg.block_direct_bypass, false);
  assert.equal(cfg.exit_no_fallback, false);
});

test('OpenWrt bridge adapts exit upstream proxy methods and capability flag', async () => {
  const withoutUpstream = adaptOpenWrtBridge({
    getConfig: async () => ({}),
    setConfig: async () => ({ ok: true }),
    service: async () => ({ ok: true }),
  });
  assert.equal(withoutUpstream.capabilities.exitUpstream, false);
  assert.equal(withoutUpstream.setExitUpstream, undefined);

  const calls = [];
  const bridge = adaptOpenWrtBridge({
    getConfig: async () => ({}),
    setConfig: async () => ({ ok: true }),
    service: async () => ({ ok: true }),
    exitUpstreamStatus: async () => ({ enabled: false, mode: 'random', poolSize: 0 }),
    setExitUpstream: async (req) => {
      calls.push(['set', req]);
      return { enabled: true, ...req, poolSize: 2, activeProxy: 'socks5://127.0.0.1:1080' };
    },
    rotateExitUpstream: async () => {
      calls.push(['rotate']);
      return { enabled: true, mode: 'random', poolSize: 2, activeProxy: 'socks5://127.0.0.1:1081' };
    },
  });
  assert.equal(bridge.capabilities.exitUpstream, true);
  assert.equal((await bridge.exitUpstreamStatus()).enabled, false);
  const saved = await bridge.setExitUpstream({
    sub2proxy: 'http://127.0.0.1:38470',
    proxies: ['socks5://127.0.0.1:1080'],
    mode: 'random',
    dnsServers: ['1.1.1.1'],
  });
  assert.equal(saved.enabled, true);
  assert.equal(saved.activeProxy, 'socks5://127.0.0.1:1080');
  const rotated = await bridge.rotateExitUpstream();
  assert.equal(rotated.activeProxy, 'socks5://127.0.0.1:1081');
  assert.deepEqual(calls, [
    ['set', {
      proxies: ['socks5://127.0.0.1:1080'],
      sub2proxy: 'http://127.0.0.1:38470',
      mode: 'random',
      dnsServers: ['1.1.1.1'],
    }],
    ['rotate'],
  ]);
});

test('simulator supports exit upstream proxy configuration, random rotation, and reset', async () => {
  const sim = createSimulatorBridge();
  const initial = await sim.exitUpstreamStatus();
  assert.equal(initial.enabled, false);
  assert.equal(initial.poolSize, 0);

  const badRotate = await sim.rotateExitUpstream();
  assert.equal(badRotate.ok, false);

  const badUrl = await sim.setExitUpstream({ proxies: ['ftp://127.0.0.1:21'] });
  assert.equal(badUrl.ok, false);

  const configured = await sim.setExitUpstream({
    sub2proxy: 'http://127.0.0.1:38470',
    proxies: ['socks5://127.0.0.1:1080'],
    mode: 'random',
    dnsServers: ['1.1.1.1', '8.8.8.8'],
  });
  assert.equal(configured.enabled, true);
  assert.equal(configured.mode, 'random');
  assert.equal(configured.poolSize, 4);
  assert.ok(configured.activeProxy.startsWith('socks5://'));
  assert.deepEqual(configured.dnsServers, ['1.1.1.1', '8.8.8.8']);

  const firstProxy = configured.activeProxy;
  const rotated = await sim.rotateExitUpstream();
  assert.equal(rotated.enabled, true);
  assert.notEqual(rotated.activeProxy, firstProxy);

  const statusSnapshot = await sim.status();
  assert.equal(statusSnapshot.exitUpstream.activeProxy, rotated.activeProxy);

  const cleared = await sim.setExitUpstream({ proxies: [], sub2proxy: '', mode: 'random', dnsServers: [] });
  assert.equal(cleared.enabled, false);
  assert.equal(cleared.poolSize, 0);
  assert.equal(cleared.activeProxy, '');

  const accounts = await sim.setExitUpstream({
    proxies: ['socks5://one:a@localhost:1080', 'socks5://two:b@localhost:1080'],
  });
  assert.deepEqual(accounts.proxies, Array(2).fill('socks5://***@localhost:1080'));
  const edited = await sim.setExitUpstream({ proxies: accounts.proxies, mode: 'per-flow' });
  assert.equal(edited.poolSize, 2);
  assert.equal(edited.activeProxy, '');
  assert.equal((await sim.rotateExitUpstream()).ok, false);
  assert.equal((await sim.setExitUpstream({ proxies: accounts.proxies.slice(0, 1) })).ok, false);
  await sim.setExitUpstream({ proxies: ['socks5://127.0.0.1:1080'] });
  assert.equal((await sim.rotateExitUpstream()).ok, false);
  await sim.deleteEnrollment();
  assert.equal((await sim.exitUpstreamStatus()).enabled, false);
});
