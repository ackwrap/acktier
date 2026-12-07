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
