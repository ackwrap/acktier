import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { canShowPolicy, configGroups, hasMethod } from '../apps/openwrt/frontend/src/api/capabilities.js';
import { adaptOpenWrtBridge } from '../apps/openwrt/frontend/src/api/openwrt.js';
import { createSimulatorBridge } from '../apps/openwrt/frontend/src/api/simulator.js';
import { messages } from '../apps/openwrt/frontend/src/i18n.js';
import {
  countExitBypassRules,
  formatExitBypassAdvBadge,
  formatExitBypassPreview,
  isValidBypassIpCidr,
  looksLikeDomainCandidate,
  normalizeBypassDnsEntry,
  normalizeBypassDomainRule,
} from '../apps/openwrt/frontend/src/utils/exitBypass.js';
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

test('exit bypass helpers normalize domains, direct DNS, and collapsed/overview summaries', () => {
  assert.equal(isValidBypassIpCidr('192.168.100.0/24'), true);
  assert.equal(isValidBypassIpCidr('2400:3200::1/128'), true);
  assert.equal(isValidBypassIpCidr('baidu.com'), false);
  assert.equal(looksLikeDomainCandidate('baidu.com'), true);
  assert.equal(looksLikeDomainCandidate('*.cn'), true);
  assert.equal(looksLikeDomainCandidate('999.999.1.1'), false);

  assert.equal(normalizeBypassDomainRule('*.baidu.com'), 'baidu.com');
  assert.equal(normalizeBypassDomainRule('.baidu.com'), 'baidu.com');
  assert.equal(normalizeBypassDomainRule('BAIDU.COM.'), 'baidu.com');
  assert.equal(normalizeBypassDomainRule('*.cn'), '.cn');
  assert.equal(normalizeBypassDomainRule('cn'), '.cn');
  assert.equal(normalizeBypassDomainRule('.cn'), '.cn');
  assert.equal(normalizeBypassDomainRule('*.xn--fiqs8s.'), '.xn--fiqs8s');
  assert.equal(normalizeBypassDomainRule('=foo.com'), 'full:foo.com');
  assert.equal(normalizeBypassDomainRule('full:API.Example.com'), 'full:api.example.com');
  assert.equal(normalizeBypassDomainRule('keyword:Bilibili'), 'keyword:bilibili');
  assert.equal(normalizeBypassDomainRule('keyword:sf-express.'), 'keyword:sf-express');

  for (const bad of ['192.168.1.1', '192.168.1.0/24', '2400:3200::1', 'http://baidu.com', 'https://foo.com/a', '1234', 'baidu.com..', 'domain:baidu.com', 'keyword:', 'keyword:a', 'keyword:-bad', 'keyword:bad_char']) {
    assert.equal(normalizeBypassDomainRule(bad), null, `expected ${bad} to be rejected`);
  }

  assert.equal(normalizeBypassDnsEntry('223.5.5.5'), '223.5.5.5');
  assert.equal(normalizeBypassDnsEntry('119.29.29.29:53'), '119.29.29.29:53');
  assert.equal(normalizeBypassDnsEntry('2400:3200::1'), '2400:3200::1');
  assert.equal(normalizeBypassDnsEntry('[2400:3200::1]:5353'), '[2400:3200::1]:5353');
  for (const badDns of ['223.5.5.0/24', 'dns.alidns.com', 'https://223.5.5.5/dns-query', '223.5.5.5:0', '223.5.5.5:70000']) {
    assert.equal(normalizeBypassDnsEntry(badDns), null, `expected ${badDns} to be rejected`);
  }

  assert.equal(countExitBypassRules({
    exitBypass: ['192.168.100.0/24'],
    exitBypassDomains: ['baidu.com', '.cn'],
  }), 3);

  assert.deepEqual(
    formatExitBypassAdvBadge({ domains: [], directDns: [] }, messages.zh),
    { active: false, text: '点击展开配置' },
  );
  assert.deepEqual(
    formatExitBypassAdvBadge({ domains: ['baidu.com', '.cn'], directDns: [] }, messages.zh),
    { active: true, text: '2 条域名' },
  );
  assert.deepEqual(
    formatExitBypassAdvBadge({ domains: ['baidu.com', '.cn'], directDns: ['223.5.5.5'] }, messages.zh),
    { active: true, text: '2 条域名 · 自定义 DNS' },
  );
  assert.deepEqual(
    formatExitBypassAdvBadge({ domains: ['baidu.com', '.cn'], directDns: ['223.5.5.5'] }, messages.en),
    { active: true, text: '2 domains · Custom DNS' },
  );

  const preview = formatExitBypassPreview({
    exitBypass: ['192.168.100.0/24'],
    exitBypassDomains: ['baidu.com', '.cn'],
    exitBypassDns: ['223.5.5.5'],
  }, messages.zh);
  assert.match(preview, /192\.168\.100\.0\/24/);
  assert.match(preview, /baidu\.com/);
  assert.match(preview, /DNS: 223\.5\.5\.5/);
});

test('LuCI exports system ping settings separately from measured RTT', async () => {
  const sim = createSimulatorBridge();
  const bridge = adaptOpenWrtBridge(sim);
  assert.equal(hasMethod(bridge, 'setIcmpSimulation'), true);
  const original = await bridge.status();
  assert.equal(original.icmpSimulation.enabled, false);
  const settings = { enabled: true, minMs: 7, maxMs: 16 };
  await bridge.setIcmpSimulation(settings);
  assert.deepEqual((await bridge.overview()).status.icmpSimulation, settings);
  await bridge.setIcmpSimulation({ ...settings, enabled: false });
  assert.equal((await bridge.status()).icmpSimulation.enabled, false);
  const rpc = readFileSync('apps/openwrt/luci-app-acktier/root/usr/libexec/rpcd/acktier', 'utf8');
  assert.match(rpc, /set_icmp_simulation\) localapi_call PUT \/local\/v1\/icmp-simulation/);
  const acl = JSON.parse(readFileSync('apps/openwrt/luci-app-acktier/root/usr/share/rpcd/acl.d/luci-app-acktier.json', 'utf8'));
  assert.ok(Object.values(acl).some((rule) => rule.write?.ubus?.acktier?.includes('set_icmp_simulation')));
});

test('simulator persists and resets exitBypassDomains and exitBypassDns', async () => {
  const sim = createSimulatorBridge();
  const badDomain = await sim.setExitNode('tokyo-cn2-exit', true, ['192.168.100.0/24'], undefined, undefined, ['http://baidu.com'], []);
  assert.equal(badDomain.ok, false);

  const badDns = await sim.setExitNode('tokyo-cn2-exit', true, ['192.168.100.0/24'], undefined, undefined, ['baidu.com'], ['dns.alidns.com']);
  assert.equal(badDns.ok, false);

  await sim.setExitNode(
    'tokyo-cn2-exit',
    true,
    ['192.168.100.0/24'],
    undefined,
    undefined,
    ['*.baidu.com', 'cn', '=api.example.com', 'keyword:bilibili', 'baidu.com'],
    ['223.5.5.5', '119.29.29.29'],
  );
  let ov = await sim.overview();
  assert.deepEqual(ov.status.exitBypass, ['192.168.100.0/24']);
  assert.deepEqual(ov.status.exitBypassDomains, ['baidu.com', '.cn', 'full:api.example.com', 'keyword:bilibili']);
  assert.deepEqual(ov.status.exitBypassDns, ['223.5.5.5', '119.29.29.29']);

  // Switching exit node without passing bypass fields preserves existing direct rules.
  await sim.setExitNode('hk-edge-gw', false);
  ov = await sim.overview();
  assert.equal(ov.status.exitNode, 'hk-edge-gw');
  assert.equal(ov.status.allowLanAccess, false);
  assert.deepEqual(ov.status.exitBypassDomains, ['baidu.com', '.cn', 'full:api.example.com', 'keyword:bilibili']);
  assert.deepEqual(ov.status.exitBypassDns, ['223.5.5.5', '119.29.29.29']);

  // Deleting enrollment resets all direct bypass rules.
  await sim.deleteEnrollment();
  const st = await sim.status();
  assert.deepEqual(st.exitBypass, []);
  assert.deepEqual(st.exitBypassDomains, []);
  assert.deepEqual(st.exitBypassDns, []);
});

test('OpenWrt rpcd bridge scripts use pure LF, stay under 1000 lines, and forward direct domain/DNS fields', () => {
  const rpcdPath = resolve('apps/openwrt/luci-app-acktier/root/usr/libexec/rpcd/acktier');
  const shareFiles = [
    'apps/openwrt/luci-app-acktier/root/usr/share/acktier/rpcd-exit.sh',
    'apps/openwrt/luci-app-acktier/root/usr/share/acktier/runtime-config.sh',
    'apps/openwrt/luci-app-acktier/root/usr/share/acktier/p2p.sh',
    'apps/openwrt/luci-app-acktier/root/usr/share/acktier/exit-upstream.sh',
  ].map((p) => resolve(p));

  for (const file of [rpcdPath, ...shareFiles]) {
    const buf = readFileSync(file);
    assert.equal(buf.includes(13), false, `${file} must use LF line endings without CR`);
    const lineCount = buf.toString('utf8').split('\n').length;
    assert.ok(lineCount <= 1000, `${file} exceeds 1000 lines (${lineCount})`);
  }
  assert.ok(readFileSync(rpcdPath, 'utf8').split('\n').length < 930, 'rpcd/acktier must stay under 930 lines');

  let hasSh = true;
  try {
    execFileSync('sh', ['-c', 'true'], { stdio: 'ignore' });
  } catch {
    hasSh = false;
  }
  if (!hasSh) return;

  const work = mkdtempSync(join(tmpdir(), 'acktier-rpcd-test-'));
  try {
    const mockJshn = join(work, 'jshn.sh');
    writeFileSync(mockJshn, [
      'JSHN_JSON=""',
      'json_init() { JSHN_JSON="{}"; }',
      'json_load() { JSHN_JSON="$1"; node -e "JSON.parse(process.argv[1])" -- "$1" >/dev/null 2>&1; }',
      'json_is_a() {',
      '  node -e "const o=JSON.parse(process.argv[1]),v=o[process.argv[2]],t=process.argv[3];process.exit((t===\\"array\\"?Array.isArray(v):t===\\"boolean\\"?typeof v===\\"boolean\\":t===\\"string\\"?typeof v===\\"string\\":typeof v===t)?0:1)" -- "$JSHN_JSON" "$1" "$2"',
      '}',
      'json_get_type() {',
      '  local __t',
      '  __t="$(node -e "const o=JSON.parse(process.argv[1]),v=o[process.argv[2]];if(v!==undefined&&v!==null)process.stdout.write(Array.isArray(v)?\\"array\\":typeof v)" -- "$JSHN_JSON" "$2")"',
      '  eval "$1=\\"\\$__t\\""',
      '}',
      'json_get_var() {',
      '  local __v',
      '  __v="$(node -e "const o=JSON.parse(process.argv[1]),v=o[process.argv[2]];if(typeof v===\\"boolean\\")process.stdout.write(v?\\"1\\":\\"0\\");else if(v!==undefined&&v!==null)process.stdout.write(String(v))" -- "$JSHN_JSON" "$2")"',
      '  eval "$1=\\"\\$__v\\""',
      '}',
      'json_add_boolean() { JSHN_JSON="$(node -e "const o=JSON.parse(process.argv[1]);o[process.argv[2]]=process.argv[3]===\\"1\\"||process.argv[3]===\\"true\\";process.stdout.write(JSON.stringify(o))" -- "$JSHN_JSON" "$1" "$2")"; }',
      'json_add_string() { JSHN_JSON="$(node -e "const o=JSON.parse(process.argv[1]);o[process.argv[2]]=process.argv[3];process.stdout.write(JSON.stringify(o))" -- "$JSHN_JSON" "$1" "$2")"; }',
      'json_dump() { printf "%s" "$JSHN_JSON"; }',
      '',
    ].join('\n'), 'utf8');

    const listJson = execFileSync('sh', [rpcdPath, 'list'], {
      env: { ...process.env, ACKTIER_JSHN_SH: mockJshn },
      encoding: 'utf8',
    });
    const methods = JSON.parse(listJson);
    assert.deepEqual(methods.set_exit_node, {
      exitNode: 'str',
      allowLanAccess: true,
      exitBypass: [],
      exitBypassDomains: [],
      exitBypassDns: [],
      blockDirectBypass: false,
      exitNoFallback: false,
    });

    const captured = join(work, 'captured.json');
    const harness = join(work, 'harness.sh');
    const shareDir = resolve('apps/openwrt/luci-app-acktier/root/usr/share/acktier');
    writeFileSync(harness, [
      'set -e',
      'sed \'/^case "\\$1" in$/,$d\' "$1" > "$2/functions.sh"',
      '. "$2/functions.sh"',
      'commit_config_options() { [ "$#" -eq 0 ]; }',
      'uci_get() { [ "$1" = exit_no_fallback ] && printf 1; }',
      'is_daemon_running() { return 0; }',
      'payload=\'{"allowLanAccess":true,"exitBypass":["192.168.100.0/24"],"exitBypassDomains":["baidu.com",".cn"],"exitBypassDns":["223.5.5.5"]}\'',
      'res="$(cap_file="$4"; localapi_call() { if [ "$1" = POST ]; then printf "%s" "$3" > "$cap_file"; printf \'{"exitNode":"tokyo-cn2-exit"}\'; elif [ "$2" = /local/v1/status ]; then cat "$cap_file"; else printf \'{"routes":[]}\'; fi; }; handle_set_exit_node "$payload")"',
      'printf "%s\\n" "$res"',
      'ov="$(cap_file="$4"; localapi_call() { if [ "$2" = /local/v1/status ]; then cat "$cap_file"; else printf \'{"routes":[]}\'; fi; }; handle_overview)"',
      'printf "%s\\n" "$ov"',
      '',
    ].join('\n'), 'utf8');

    const out = execFileSync('sh', [harness, rpcdPath, work, shareDir, captured], {
      env: { ...process.env, ACKTIER_JSHN_SH: mockJshn, ACKTIER_SHARE_DIR: shareDir },
      encoding: 'utf8',
    }).trim().split('\n');

    assert.deepEqual(JSON.parse(out[0]), { exitNode: 'tokyo-cn2-exit' });
    const forwarded = JSON.parse(readFileSync(captured, 'utf8'));
    assert.equal(Object.hasOwn(forwarded, 'exitNode'), false);
    assert.deepEqual(forwarded.exitBypass, ['192.168.100.0/24']);
    assert.deepEqual(forwarded.exitBypassDomains, ['baidu.com', '.cn']);
    assert.deepEqual(forwarded.exitBypassDns, ['223.5.5.5']);
    const overview = JSON.parse(out[1]);
    assert.equal(overview.daemonRunning, true);
    assert.deepEqual(overview.status.exitBypassDomains, ['baidu.com', '.cn']);
    assert.deepEqual(overview.status.exitBypassDns, ['223.5.5.5']);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
