import { createSimulatorP2P } from './simulator_p2p.js';
import { createSimulatorExitUpstream } from './simulator_exit_upstream.js';
import { validateExitBypassUpdate } from '../utils/exitBypass.js';

// Dual-mode API bridge:
// - On OpenWrt LuCI: routes all calls through authenticated ubus (/usr/libexec/rpcd/acktier)
// - On local dev/preview: runs a live reactive AckTier telemetry simulator matching exact LocalAPI DTOs

export function createSimulatorBridge() {
  let daemonRunning = true;
  let state = 'Running';
  let exitNode = 'tokyo-cn2-exit';
  let selfIsExitNode = false;
  let exitConflictCleared = '';
  let icmpSimulation = { enabled: false, minMs: 15, maxMs: 25 };
  const peerTransports = new Map();
  const peerRelays = new Map();
  const peerRelayChains = new Map();
  let allowLanAccess = true;
  let blockDirectBypass = false;
  let exitNoFallback = false;
  let exitBypass = [];
  let exitBypassDomains = [];
  let exitBypassDns = [];
  let revision = 48;
  let tick = 0;

  const config = {
    daemonRunning: true,
    binaryExists: true,
    trustPresent: true,
    enabled: true,
    binary: '/usr/bin/acktierd',
    state_path: '/etc/acktier/acktierd-state.json',
    api_addr: '127.0.0.1:41920',
    server_url: 'https://ctrl.acktier.net:443',
    auth_key: '',
    hostname: 'openwrt-core-gw',
    owner_trust: '/etc/acktier/owner-trust.json',
    tls_ca: '',
    tun_mode: 'auto',
    ifname: 'acktier0',
    mtu: 1280,
    exit_forwarding: 'kernel',
    relay_mode: 'auto',
    relay_max_mbps: '200',
    udp_addr: '0.0.0.0:41641',
    tcp_addr: '0.0.0.0:41642',
    hy2_addr: '0.0.0.0:41643',
    anytls_addr: '0.0.0.0:41644',
    upnp: true,
    lan_discovery: true,
    exit_node: exitNode,
    allow_lan_access: true,
    block_direct_bypass: false,
    exit_no_fallback: false,
    advertised_routes: '192.168.1.0/24, 192.168.10.0/24',
    control_lease_ttl: '4h',
    insecure_http: false,
    firewall_masquerade: true,
  };

  let simLargeScale = false;
  const basePeers = [
    {
      id: 101,
      name: 'hk-edge-gw',
      hostname: 'hk-edge-gw',
      os: 'linux',
      nodeKey: 'nodekey:7f91c2e8a4b011d9f32044e8c92a7b1109e2f1aa',
      ipv4: '10.77.0.2',
      ipv6: 'fd7a:115c:a1e0::2',
      online: true,
      canRelay: true,
      activePath: 'direct-hy2',
      directAddr: '203.0.113.18:41643',
      rttMillis: 24.6,
      lossRate: 0.002,
      effectiveCostMs: 25.1,
      rxBytes: 1842901120,
      txBytes: 912340112,
      approvedRoutes: ['10.20.0.0/16'],
    },
    {
      id: 102,
      name: 'tokyo-cn2-exit',
      hostname: 'tokyo-cn2-exit',
      os: 'linux',
      nodeKey: 'nodekey:3a82d1f49c01e6b5221849ac77d190ef88bc1022',
      ipv4: '10.77.0.5',
      ipv6: 'fd7a:115c:a1e0::5',
      online: true,
      canRelay: true,
      activePath: 'direct-udp',
      directAddr: '198.51.100.42:41641',
      rttMillis: 41.2,
      lossRate: 0.0,
      effectiveCostMs: 41.2,
      rxBytes: 6420190840,
      txBytes: 1280941200,
      approvedRoutes: ['0.0.0.0/0', '::/0'],
    },
    {
      id: 103,
      name: 'us-west-studio',
      hostname: 'us-west-studio',
      os: 'linux',
      nodeKey: 'nodekey:9b44e0a712df89103c5560be1124f790aa45d319',
      ipv4: '10.77.0.12',
      ipv6: 'fd7a:115c:a1e0::c',
      online: true,
      canRelay: false,
      activePath: 'peer-relay',
      meshHops: 'openwrt-core-gw -> hk-edge-gw -> us-west-studio',
      rttMillis: 138.4,
      lossRate: 0.004,
      effectiveCostMs: 141.0,
      rxBytes: 981204112,
      txBytes: 410982330,
      approvedRoutes: ['172.16.40.0/24'],
    },
    {
      id: 104,
      name: 'macbook-pro-m4',
      hostname: 'macbook-pro-m4',
      os: 'darwin',
      nodeKey: 'nodekey:1e07f5b288ca403199ed77012c489ba1ff209411',
      ipv4: '10.77.0.21',
      ipv6: 'fd7a:115c:a1e0::15',
      online: true,
      canRelay: false,
      activePath: 'direct-anytls',
      directAddr: '192.168.1.108:41644',
      rttMillis: 3.1,
      lossRate: 0.0,
      effectiveCostMs: 3.1,
      rxBytes: 512048900,
      txBytes: 2149081200,
    },
    {
      id: 105,
      name: 'sg-backup-node',
      hostname: 'sg-backup-node',
      os: 'linux',
      nodeKey: 'nodekey:5c12a9e044f128bb770319de88112ca940fe8812',
      ipv4: '10.77.0.28',
      ipv6: 'fd7a:115c:a1e0::1c',
      online: true,
      canRelay: true,
      activePath: 'relay',
      directBlockReason: 'dual_ipv4_symmetric_nat',
      rttMillis: 76.5,
      lossRate: 0.011,
      effectiveCostMs: 82.3,
      rxBytes: 120480900,
      txBytes: 88210400,
      approvedRoutes: ['0.0.0.0/0'],
    },
    {
      id: 106,
      name: 'home-nas-truenas',
      hostname: 'home-nas-truenas',
      os: 'linux',
      nodeKey: 'nodekey:c811b4a073de912044fa61209b3e112098fe4100',
      ipv4: '10.77.0.33',
      ipv6: 'fd7a:115c:a1e0::21',
      online: false,
      canRelay: false,
      activePath: 'idle',
      rttMillis: 0,
      lossRate: 0,
      rxBytes: 3091204400,
      txBytes: 790210440,
    },
  ];

  function buildLargePeers() {
    const regions = [
      { prefix: 'hk-edge', baseRtt: 22, relay: 'hk-edge-gw' },
      { prefix: 'tokyo-cn2', baseRtt: 40, relay: 'tokyo-cn2-exit' },
      { prefix: 'sg-edge', baseRtt: 66, relay: 'hk-edge-gw' },
      { prefix: 'sh-office', baseRtt: 11, relay: 'hk-edge-gw' },
      { prefix: 'bj-dc', baseRtt: 29, relay: 'hk-edge-gw' },
      { prefix: 'us-west', baseRtt: 136, relay: 'hk-edge-gw' },
      { prefix: 'us-east', baseRtt: 184, relay: 'tokyo-cn2-exit' },
      { prefix: 'eu-fra', baseRtt: 168, relay: 'tokyo-cn2-exit' },
      { prefix: 'uk-lon', baseRtt: 175, relay: 'tokyo-cn2-exit' },
      { prefix: 'au-syd', baseRtt: 128, relay: 'hk-edge-gw' },
    ];
    const transports = ['direct-udp', 'direct-hy2', 'direct-anytls', 'direct-tcp'];
    const osList = ['linux', 'linux', 'linux', 'darwin', 'windows'];
    const out = basePeers.map((p) => ({ ...p }));
    for (let i = basePeers.length; i < 200; i++) {
      const reg = regions[i % regions.length];
      const mod = i % 10;
      const online = mod !== 9;
      let activePath = 'idle';
      let meshHops = '';
      let directAddr = '';
      if (online) {
        if (mod < 6) {
          activePath = transports[i % transports.length];
          directAddr = `198.51.${100 + (i % 120)}.${10 + (i % 200)}:${41641 + (i % 4)}`;
        } else if (mod < 8) {
          activePath = 'peer-relay';
          meshHops = `openwrt-core-gw -> ${reg.relay} -> ${reg.prefix}-${String(i + 1).padStart(3, '0')}`;
        } else {
          activePath = 'relay';
        }
      }
      const rtt = online ? Number((reg.baseRtt + (i % 17) * 1.3 + (activePath === 'relay' ? 28 : 0)).toFixed(1)) : 0;
      out.push({
        id: 200 + i,
        name: `${reg.prefix}-${String(i + 1).padStart(3, '0')}`,
        hostname: `${reg.prefix}-${String(i + 1).padStart(3, '0')}`,
        os: osList[i % osList.length],
        nodeKey: `nodekey:${String(i).padStart(4, '0')}c2e8a4b011d9f32044e8c92a7b1109e2`,
        ipv4: `10.77.${Math.floor((i + 10) / 250)}.${((i + 10) % 250) + 1}`,
        ipv6: `fd7a:115c:a1e0::${(i + 30).toString(16)}`,
        online,
        canRelay: i % 11 === 0,
        activePath,
        directAddr,
        meshHops,
        rttMillis: rtt,
        lossRate: online ? Number(((i % 5) * 0.001).toFixed(4)) : 0,
        effectiveCostMs: rtt,
        rxBytes: (i * 19482711) % 2400000000,
        txBytes: (i * 11294813) % 1200000000,
      });
    }
    return out;
  }

  let peers = basePeers.map((p) => ({ ...p }));

  const logs = [
    '[INFO] 23:28:01 acktierd: initialized TUN device acktier0 (mtu=1280, forwarding=kernel)',
    '[INFO] 23:28:02 acktierd: pinned owner key verified (rev=48, lease=4h0m0s)',
    '[INFO] 23:28:02 transport: bound udp=:41641 tcp=:41642 hy2=:41643 anytls=:41644',
    '[MESH] 23:28:04 selector: upgraded hk-edge-gw to direct-hy2 (rtt=24.6ms, loss=0.2%)',
    '[MESH] 23:28:05 router: Dijkstra stepping-stone selected for us-west-studio via hk-edge-gw (est=138.4ms)',
    '[INFO] 23:28:06 gateway: nftables inet acktier_router forward + masquerade active on acktier0',
    '[WARN] 23:29:14 nat: symmetric NAT detected on WAN1, UPnP IGD mapping active for UDP :41641',
    '[MESH] 23:30:22 exit-node: active exit gateway set to tokyo-cn2-exit (allowLanAccess=true)',
  ];

  // Trusted Node local signer state (never exposes private Ed25519 seed)
  let trustedPaired = true;
  let trustedVersion = 48;
  let trustedExpiresAt = new Date(Date.now() + 6 * 24 * 3600 * 1000).toISOString();
  const trustedTrust = {
    publicKey: 'ed25519:4b91e07f3a2c88d1049f12c8e7a502d49f1833c6a7b11022e8a4019fc3d211ab',
    minimumVersion: 48,
    overlay: {
      ipv4Pool: '10.77.0.0/24',
      ipv6Pool: 'fd7a:115c:a1e0::/64',
      ipv4LastSubnet: '10.77.253.0',
    },
  };
  let trustedPolicy = {
    overlay: { ...trustedTrust.overlay },
    autoIPv6: true,
    members: [
      {
        id: 1,
        name: 'openwrt-core-gw',
        nodeKey: 'nodekey:a0f491cc72eb019d8374a6619d02f88c31a5e9043e129b6d4a82fd0052c34e6a',
        ipv4: '10.77.0.1',
        ipv6: 'fd7a:115c:a1e0::1',
        tags: ['tag:router', 'tag:admin'],
        routes: ['192.168.1.0/24', '192.168.10.0/24'],
      },
      {
        id: 2,
        name: 'hk-edge-gw',
        nodeKey: 'nodekey:7f91c2e8a4b011d9f32044e8c92a7b1109e2f1aa3e129b6d4a82fd0052c34e6a',
        ipv4: '10.77.0.2',
        ipv6: 'fd7a:115c:a1e0::2',
        tags: ['tag:gateway', 'tag:relay'],
        routes: ['10.20.0.0/16'],
      },
      {
        id: 5,
        name: 'tokyo-cn2-exit',
        nodeKey: 'nodekey:3a82d1f49c01e6b5221849ac77d190ef88bc10223e129b6d4a82fd0052c34e6a',
        ipv4: '10.77.0.5',
        ipv6: 'fd7a:115c:a1e0::5',
        tags: ['tag:exit', 'tag:gateway'],
        routes: ['0.0.0.0/0', '::/0'],
      },
      {
        id: 12,
        name: 'us-west-studio',
        nodeKey: 'nodekey:9b44e0a712df89103c5560be1124f790aa45d3193e129b6d4a82fd0052c34e6a',
        ipv4: '10.77.0.12',
        ipv6: 'fd7a:115c:a1e0::c',
        tags: ['tag:workstation'],
        routes: ['172.16.40.0/24'],
      },
      {
        id: 21,
        name: 'macbook-pro-m4',
        nodeKey: 'nodekey:1e07f5b288ca403199ed77012c489ba1ff2094113e129b6d4a82fd0052c34e6a',
        ipv4: '10.77.0.21',
        ipv6: 'fd7a:115c:a1e0::15',
        tags: ['tag:admin'],
        routes: [],
      },
    ],
    acl: {
      groups: {
        'group:ops': ['node:1', 'node:21'],
        'group:edge': ['node:2', 'node:5'],
      },
      hosts: {
        'home-lan': '192.168.1.0/24',
        'studio-lan': '172.16.40.0/24',
      },
      acls: [
        { action: 'accept', proto: 'tcp', src: ['group:ops'], dst: ['tag:gateway:22,443', 'home-lan:*'] },
        { action: 'accept', proto: '*', src: ['tag:router'], dst: ['*:*', 'autogroup:internet:*'] },
        { action: 'accept', proto: 'tcp', src: ['tag:workstation'], dst: ['autogroup:internet:80,443'] },
        { action: 'drop', proto: 'tcp', src: ['*'], dst: ['home-lan:445,3389'] },
      ],
    },
    dns: {
      enableMagicDNS: true,
      magicDNSSuffix: 'acktier.internal',
      nameservers: ['1.1.1.1', '223.5.5.5'],
    },
    stunAddr: '',
    stunAltAddr: '',
  };

  let pendingRequests = [
    {
      id: 'req_01j8k2a',
      hostname: 'debian-lab-node',
      os: 'linux',
      ipv6Support: 'supported',
      nodeKey: 'nodekey:6d31f8c4a092e1b744019a2f77e3c518b2d0a4ef',
      advertisedRoutes: ['192.168.50.0/24', '0.0.0.0/0'],
      createdAt: '2026-12-01T23:41:10Z',
    },
    {
      id: 'req_01j8k9c',
      hostname: 'iphone-field',
      os: 'ios',
      nodeKey: 'nodekey:2c98a1e7b54019f388d210aa65b9c014f7e2881d',
      createdAt: '2026-12-01T23:54:02Z',
    },
  ];

  let enrollmentKeys = [
    {
      id: 'key_91a8c2',
      label: 'openwrt-branch-routers',
      reusable: true,
      usedCount: 2,
      expiresAt: '2026-12-08T00:00:00Z',
      revoked: false,
    },
    {
      id: 'key_40f1b9',
      label: 'macbook-onboarding',
      reusable: false,
      usedCount: 1,
      expiresAt: '2026-12-03T12:00:00Z',
      revoked: false,
    },
  ];

  function pushLog(level, msg) {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8);
    logs.push(`[${level}] ${ts} ${msg}`);
    if (logs.length > 200) logs.shift();
  }

  function stepTelemetry() {
    if (!daemonRunning || state !== 'Running') return;
    tick += 1;
    for (const p of peers) {
      if (!p.online) continue;
      const jitter = (Math.sin(tick * 0.9 + p.id) * 1.8) + (Math.random() - 0.5) * 1.4;
      p.rttMillis = Math.max(1.2, Number((p.rttMillis + jitter * 0.25).toFixed(1)));
      p.rxBytes += Math.floor(80000 + Math.random() * 480000 * (p.name === exitNode ? 3.2 : 1));
      p.txBytes += Math.floor(40000 + Math.random() * 260000 * (p.name === exitNode ? 1.8 : 1));
    }
  }

  function sampleNat() {
    return {
      type: 'port-restricted',
      mapping: 'unchanged-same-address',
      filtering: 'port-restricted',
      publicUdpAddr: '112.90.44.19:41641',
      upnpMappedUdp: config.upnp ? '112.90.44.19:41641' : undefined,
    };
  }

  function configuredListeners() {
    return Object.fromEntries(['udp', 'hy2', 'anytls', 'tcp'].flatMap((protocol) => {
      const value = config[`${protocol}_addr`];
      return value === 'off' ? [] : [[protocol, value || '0.0.0.0:0']];
    }));
  }
  let activeListeners = configuredListeners();
  const simExitUpstream = createSimulatorExitUpstream({ pushLog });
  const simP2P = createSimulatorP2P({
    config,
    getPeers: () => peers,
    pushLog,
    onActivate: () => {
      config.enabled = true;
      daemonRunning = true;
      state = 'Running';
      activeListeners = configuredListeners();
      revision += 1;
    },
  });

  function buildStatus() {
    stepTelemetry();
    const decentralized = simP2P.getSnapshot();
    const isDecentralized = simP2P.isEnabled();
    return {
      state,
      networkMode: isDecentralized ? 'decentralized' : 'center',
      decentralized,
      exitUpstream: simExitUpstream.getSnapshot(),
      icmpSimulation: { ...icmpSimulation },
      networkAuthorized: state === 'Running' && !decentralized.pendingApproval,
      tunName: config.ifname || 'acktier0',
      selfName: config.hostname || 'openwrt-core-gw',
      selfNodeKey: 'nodekey:a0f491cc72eb019d8374a6619d02f88c31a5e904',
      ipv4: '10.77.0.1',
      ipv6: 'fd7a:115c:a1e0::1',
      serverUrl: config.server_url,
      exitNode,
      selfIsExitNode,
      ...(exitConflictCleared ? { exitConflictCleared } : {}),
      exitNodeState: exitNode ? (state === 'Running' ? 'reachable' : 'stopped') : 'off',
      exitSystemRoutes: Boolean(exitNode),
      allowLanAccess,
      blockDirectBypass,
      exitNoFallback: Boolean(exitNode) && exitNoFallback,
      exitBypass: [...exitBypass],
      exitBypassDomains: [...exitBypassDomains],
      exitBypassDns: [...exitBypassDns],
      wantRunning: state === 'Running',
      relayMode: config.relay_mode,
      canRelay: config.relay_mode !== 'off',
      maxRelayMbps: Number(config.relay_max_mbps || 0),
      relayConnected: state === 'Running',
      centerRelayRttMs: Number((32.4 + Math.sin(tick * 0.4) * 1.5).toFixed(1)),
      peerRelayedFrames: 184290 + tick * 42,
      peerRelayedBytes: 248910420 + tick * 58100,
      gatewayProxiedPkts: 942100 + tick * 215,
      gatewayForwarding: config.exit_forwarding || 'kernel',
      aclActiveRules: 14,
      aclDroppedIn: 23,
      aclDroppedOut: 4,
      nat: state === 'Running' ? sampleNat() : undefined,
      activeProtocols: activeListeners,
      magicDNSSuffix: 'acktier.internal',
      revision,
      peers: peers.map((p) => {
        const peerTransport = peerTransports.get(p.nodeKey) || 'first';
        const peerRelay = peerRelays.get(p.nodeKey) || 'auto';
        const savedChain = peerRelayChains.get(p.nodeKey);
        const relay = peers.find((candidate) => candidate.nodeKey === peerRelay);
        const directUnavailable = peerTransport === 'direct' && !p.activePath.startsWith('direct-');
        const activePath = directUnavailable ? 'unavailable-direct' : relay ? 'peer-relay' : p.activePath;
        const peerRelayHops = relay
          ? (savedChain || [
              { peer: relay.nodeKey, name: relay.name, protocol: 'auto' },
              { peer: p.nodeKey, name: p.name, protocol: 'auto' },
            ])
          : undefined;
        const chain = directUnavailable ? [] : peerRelayHops
          ? peerRelayHops.map((h) => peers.find((c) => c.nodeKey === h.peer)?.name || h.name || h.peer)
          : p.meshHops ? p.meshHops.split(' -> ').slice(1)
          : activePath.startsWith('direct-') ? [p.name] : [];
        const pathHops = chain.map((name, index) => {
          const hop = peers.find((candidate) => candidate.name === name);
          const cfgProto = peerRelayHops?.[index]?.protocol;
          const liveProto = index === 0 && hop?.activePath.startsWith('direct-')
            ? hop.activePath.slice('direct-'.length)
            : 'udp';
          return {
            from: index === 0 ? config.hostname : chain[index - 1],
            to: name,
            toKey: hop?.nodeKey,
            protocol: cfgProto && cfgProto !== 'auto' ? cfgProto : liveProto,
            configuredProtocol: cfgProto,
          };
        });
        return {
          ...p, activePath, pathHops, peerRelay,
          ...(peerRelayHops ? { peerRelayHops } : {}),
          ...(relay ? { directAddr: '', meshHops: [config.hostname, ...chain].join(' -> ') } : {}),
          ...(directUnavailable ? { meshHops: '', rttMillis: 0, lossRate: undefined } : {}),
          nodePublicKey: p.nodeKey,
          peerTransport,
        };
      }),
    };
  }

  function buildMesh() {
    return {
      canRelay: config.relay_mode !== 'off',
      peerRelayedFrames: 184290 + tick * 42,
      peerRelayedBytes: 248910420 + tick * 58100,
      routes: [
        {
          targetName: 'us-west-studio',
          targetIpv4: '10.77.0.12',
          mode: 'peer-relay',
          nextHopName: 'hk-edge-gw',
          hopChain: ['openwrt-core-gw', 'hk-edge-gw', 'us-west-studio'],
          estRttMillis: 138.4,
        },
        {
          targetName: 'tokyo-cn2-exit',
          targetIpv4: '10.77.0.5',
          mode: 'direct',
          nextHopName: 'tokyo-cn2-exit',
          hopChain: ['openwrt-core-gw', 'tokyo-cn2-exit'],
          estRttMillis: 41.2,
        },
        {
          targetName: 'hk-edge-gw',
          targetIpv4: '10.77.0.2',
          mode: 'direct',
          nextHopName: 'hk-edge-gw',
          hopChain: ['openwrt-core-gw', 'hk-edge-gw'],
          estRttMillis: 24.6,
        },
      ],
    };
  }

  return {
    mode: 'sim',
    initialTheme: typeof window !== 'undefined' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark',
    locale: 'zh',
    async overview() {
      if (!daemonRunning) return { daemonRunning: false, status: null, mesh: null };
      return { daemonRunning: true, status: buildStatus(), mesh: buildMesh() };
    },
    async status() {
      return buildStatus();
    },
    async mesh() {
      return buildMesh();
    },
    async netcheck() {
      await new Promise((r) => setTimeout(r, 420));
      return {
        nat: sampleNat(),
        relayConnected: state === 'Running',
        centerRelayRttMs: 32.1,
        localTransports: activeListeners,
        candidateCount: 5,
        candidates: [
          { protocol: 'udp', address: '112.90.44.19:41641', source: 'stun' },
          { protocol: 'udp', address: '192.168.1.1:41641', source: 'lan' },
          { protocol: 'hy2', address: '112.90.44.19:41643', source: 'upnp' },
          { protocol: 'tcp', address: '112.90.44.19:41642', source: 'upnp' },
          { protocol: 'anytls', address: '112.90.44.19:41644', source: 'upnp' },
        ],
      };
    },
    async ping(target) {
      await new Promise((r) => setTimeout(r, 180 + Math.random() * 140));
      const p = peers.find((x) => x.name === target || x.ipv4 === target);
      if (!p || !p.online) {
        return { error: `peer ${target} unreachable (timeout)` };
      }
      const rtt = Number((p.rttMillis + (Math.random() - 0.5) * 3.5).toFixed(2));
      pushLog('MESH', `ping ${p.name} (${p.ipv4}): rtt=${rtt}ms via=${p.activePath}`);
      return {
        targetName: p.name,
        targetIP: p.ipv4,
        rttMillis: rtt,
        via: p.activePath,
        endpoint: p.directAddr || p.meshHops || 'center-relay',
      };
    },
    async dns(name) {
      const clean = String(name || '').trim().toLowerCase().replace(/\.acktier\.internal$/, '');
      if (clean === config.hostname) {
        return { fqdn: `${clean}.acktier.internal`, ipv4: '10.77.0.1', ipv6: 'fd7a:115c:a1e0::1' };
      }
      const p = peers.find((x) => x.name.toLowerCase() === clean);
      if (!p) return { error: 'host not found in MagicDNS' };
      return { fqdn: `${p.name}.acktier.internal`, ipv4: p.ipv4, ipv6: p.ipv6 };
    },
    async up(req) {
      if (!config.server_url && !req?.serverUrl) return { ok: false, error: 'server URL is required' };
      if (!daemonRunning || state !== 'Running') activeListeners = configuredListeners();
      config.enabled = true;
      daemonRunning = true;
      state = 'Running';
      simP2P.reset();
      if (req?.serverUrl) config.server_url = req.serverUrl;
      if (req?.hostname) config.hostname = req.hostname;
      if (req?.exitNode !== undefined) exitNode = req.exitNode;
      revision += 1;
      pushLog('INFO', `acktierd: tunnel brought UP (server=${config.server_url}, rev=${revision})`);
      return { ok: true };
    },
    async down() {
      state = 'Stopped';
      pushLog('WARN', 'acktierd: tunnel brought DOWN by operator');
      return { state: 'Stopped' };
    },
    async deleteEnrollment() {
      daemonRunning = false;
      state = 'Stopped';
      simP2P.reset();
      simExitUpstream.reset();
      activeListeners = {};
      exitNode = '';
      selfIsExitNode = false;
      exitConflictCleared = '';
      exitBypass = [];
      exitBypassDomains = [];
      exitBypassDns = [];
      allowLanAccess = true;
      blockDirectBypass = false;
      exitNoFallback = false;
      icmpSimulation = { enabled: false, minMs: 15, maxMs: 25 };
      peerTransports.clear();
      peerRelays.clear();
      peerRelayChains.clear();
      Object.assign(config, {
        enabled: false,
        server_url: '',
        auth_key: '',
        hostname: '',
        owner_trust: '/etc/acktier/owner-trust.json',
        trustPresent: false,
        tls_ca: '',
        insecure_http: false,
        exit_node: '',
        block_direct_bypass: false,
        exit_no_fallback: false,
        advertised_routes: '',
      });
      return { ok: true, daemonRunning };
    },
    async setExitNode(node, allowLan, bypass, strictBypass, noFallback, bypassDomains, bypassDns) {
      const target = node ?? exitNode;
      if (target && selfIsExitNode) {
        return { ok: false, error: 'this device is approved as an exit node and cannot use another global exit node' };
      }
      if (!target && noFallback === true) {
        return { ok: false, error: 'exit no-fallback requires a global exit node' };
      }
      const parsed = validateExitBypassUpdate(bypass, bypassDomains, bypassDns);
      if (parsed.error) return { ok: false, error: parsed.error };
      exitNode = target;
      allowLanAccess = allowLan !== false;
      if (typeof strictBypass === 'boolean') blockDirectBypass = strictBypass;
      if (!exitNode) exitNoFallback = false;
      else if (typeof noFallback === 'boolean') exitNoFallback = noFallback;
      if (parsed.exitBypass !== undefined) exitBypass = parsed.exitBypass;
      if (parsed.exitBypassDomains !== undefined) exitBypassDomains = parsed.exitBypassDomains;
      if (parsed.exitBypassDns !== undefined) exitBypassDns = parsed.exitBypassDns;
      config.exit_node = exitNode;
      config.allow_lan_access = allowLanAccess;
      config.block_direct_bypass = blockDirectBypass;
      config.exit_no_fallback = exitNoFallback;
      pushLog('MESH', `exit-node switched to "${exitNode || 'none'}" (allowLanAccess=${allowLanAccess})`);
      return { exitNode };
    },
    async setExitProtection(expectedExit, block, noFallback) {
      if (expectedExit !== exitNode || (noFallback && !exitNode)) {
        return { error: 'Global exit node changed or was cleared' };
      }
      config.block_direct_bypass = blockDirectBypass = block;
      config.exit_no_fallback = exitNoFallback = noFallback;
      return { exitNode };
    },
    async setIcmpSimulation(settings) {
      icmpSimulation = { ...settings };
      return { ok: true };
    },
    async setPeerTransport(peer, protocol) {
      if (!['auto', 'direct', 'udp', 'tcp', 'hy2', 'anytls'].includes(protocol)) {
        return { error: 'Invalid peer transport' };
      }
      if (protocol !== 'auto' && peerRelays.has(peer)) {
        return { error: 'Restore automatic relay selection before locking a direct link' };
      }
      peerTransports.set(peer, protocol);
      return { peer, peerTransport: protocol };
    },
    async setPeerRelay(peer, relay, hops) {
      if (relay === 'auto') {
        peerRelays.delete(peer);
        peerRelayChains.delete(peer);
      } else {
        if (peerTransports.has(peer) && peerTransports.get(peer) !== 'auto') {
          return { error: 'Restore automatic transport selection before setting a relay' };
        }
        if (relay === peer || !peers.some((candidate) => candidate.nodeKey === relay && candidate.online && candidate.canRelay)) {
          return { error: 'Selected relay unavailable' };
        }
        peerRelays.set(peer, relay);
        if (Array.isArray(hops) && hops.length >= 2) {
          peerRelayChains.set(peer, hops.map((h) => ({
            peer: h.peer,
            name: peers.find((c) => c.nodeKey === h.peer)?.name || h.peer,
            protocol: h.protocol || 'auto',
          })));
        } else {
          peerRelayChains.delete(peer);
        }
      }
      return { ok: true };
    },
    async networkChange() {
      revision += 1;
      pushLog('INFO', 'roaming: network-change triggered, re-probing STUN & direct peer paths');
      return { roamingTriggered: true };
    },
    async service(action) {
      if (action === 'stop' || action === 'disable') {
        daemonRunning = false;
        state = 'Stopped';
      } else {
        daemonRunning = true;
        state = 'Running';
        activeListeners = configuredListeners();
      }
      pushLog('INFO', `procd: /etc/init.d/acktier ${action} completed`);
      return { ok: true, daemonRunning };
    },
    async getConfig() {
      return { ...config, daemonRunning };
    },
    async setConfig(next) {
      if (next.exit_no_fallback === true && !exitNode) {
        return { ok: false, error: 'exitNoFallback requires an active exit node' };
      }
      Object.assign(config, next);
      if (typeof next.block_direct_bypass === 'boolean') blockDirectBypass = next.block_direct_bypass;
      if (typeof next.exit_no_fallback === 'boolean') exitNoFallback = Boolean(exitNode) && next.exit_no_fallback;
      activeListeners = configuredListeners();
      daemonRunning = Boolean(config.enabled);
      state = daemonRunning ? 'Running' : 'Stopped';
      pushLog('INFO', `uci: committed acktier.main and reloaded procd (ifname=${config.ifname}, mtu=${config.mtu})`);
      return { ok: true, daemonRunning, restarted: false };
    },
    async setTransportListeners(values) {
      for (const protocol of ['udp', 'hy2', 'anytls', 'tcp']) {
        config[`${protocol}_addr`] = values[protocol] || 'off';
      }
      return { ok: true };
    },
    async saveTrust(content) {
      if (!content || !content.trim()) return { ok: false, error: 'empty content' };
      config.trustPresent = true;
      pushLog('INFO', `owner-trust: wrote ${content.length} bytes to ${config.owner_trust} (0600)`);
      return { ok: true, path: config.owner_trust };
    },
    async logs() {
      return { ok: true, logs: logs.join('\n') };
    },
    async trustedStatus() {
      return {
        ok: true,
        paired: trustedPaired,
        trustedDir: '/etc/acktier/trusted-node',
        version: trustedVersion,
        versionText: String(trustedVersion),
        expiresAt: trustedExpiresAt,
        serverUrl: config.server_url,
        trust: trustedPaired ? { ...trustedTrust, minimumVersion: trustedVersion } : null,
        policy: trustedPaired ? JSON.parse(JSON.stringify(trustedPolicy)) : null,
      };
    },
    async trustedPair(code, serverUrl) {
      const clean = String(code || '').trim();
      if (clean.length !== 32) {
        return { ok: false, error: 'pairing code must be 32 characters' };
      }
      if (serverUrl) config.server_url = serverUrl;
      trustedPaired = true;
      trustedVersion = Math.max(1, trustedVersion);
      pushLog('INFO', `trusted-node: paired with ${config.server_url}, active signed policy v${trustedVersion}`);
      return { ok: true, message: `Trusted node paired; policy v${trustedVersion} is active.` };
    },
    async trustedApply(policyJson, validFor, _serverUrl, expectedVersion) {
      if (expectedVersion !== String(trustedVersion)) {
        return { ok: false, error: 'Active policy changed; reload the draft before publishing.' };
      }
      let parsed;
      try {
        parsed = JSON.parse(policyJson);
      } catch (e) {
        return { ok: false, error: `invalid policy JSON: ${e.message}` };
      }
      trustedPolicy = parsed;
      trustedVersion += 1;
      revision = trustedVersion;
      const selfMember = (parsed.members || []).find((m) => m.name === config.hostname);
      const nextSelfExit = Boolean((selfMember?.routes || []).some((r) => r === '0.0.0.0/0' || r === '::/0'));
      if (nextSelfExit && !selfIsExitNode && exitNode) {
        exitConflictCleared = exitNode;
        exitNode = '';
        exitNoFallback = false;
        config.exit_node = '';
        config.exit_no_fallback = false;
      } else if (!nextSelfExit) {
        exitConflictCleared = '';
      }
      selfIsExitNode = nextSelfExit;
      const hours = parseInt(String(validFor || '168h'), 10) || 168;
      trustedExpiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
      // Remove any pending request whose nodeKey is now in approved members
      const approvedKeys = new Set((parsed.members || []).map((m) => m.nodeKey));
      pendingRequests = pendingRequests.filter((r) => !approvedKeys.has(r.nodeKey));
      pushLog(
        'INFO',
        `trusted-node: signed and published policy v${trustedVersion} (${(parsed.acl?.acls || []).length} ACL rules, ${(parsed.members || []).length} members)`,
      );
      return { ok: true, message: `Published signed policy v${trustedVersion}.` };
    },
    async trustedPrepareMember(approvalJson) {
      const { nodeKey, name, draft } = JSON.parse(approvalJson);
      const request = pendingRequests.find((item) => item.nodeKey === nodeKey);
      const members = [...draft.members, ...trustedPolicy.members];
      if (!request || members.some((member) => member.nodeKey === nodeKey)) {
        return { ok: false, error: 'This device is no longer pending.' };
      }
      const used = new Set(members.flatMap((member) => [member.ipv4, member.ipv6]));
      const id = members.reduce((max, member) => Math.max(max, member.id), 0) + 1;
      const overlay = draft.overlay || trustedPolicy.overlay;
      const [a, b, firstOctet] = overlay.ipv4Pool.split('.');
      const first = Number(firstOctet);
      const last = Number(overlay.ipv4LastSubnet?.split('.')[2] ?? firstOctet);
      const autoIPv6 = draft.autoIPv6 && request.ipv6Support === 'supported';
      const ipv6Prefix = overlay.ipv6Pool.split('/')[0];
      for (let subnet = first; subnet <= last; subnet++) {
        for (let host = 1; host < 255; host++) {
          if (subnet === first && host === 53) continue;
          const ipv4 = `${a}.${b}.${subnet}.${host}`;
          if (used.has(ipv4)) continue;
          let ipv6 = '';
          if (autoIPv6) {
            ipv6 = subnet === first ? `${ipv6Prefix}${host}` : '';
            if (!ipv6 || used.has(ipv6)) {
              for (let suffix = 1; suffix < 1024; suffix++) {
                const candidate = ipv6Prefix + suffix.toString(16);
                if (suffix !== 0x53 && !used.has(candidate)) {
                  ipv6 = candidate;
                  break;
                }
              }
              if (!ipv6 || used.has(ipv6)) return { ok: false, error: 'The automatic IPv6 pool is exhausted.' };
            }
          }
          return { ok: true, member: { id, name, nodeKey, ipv4, ipv6 } };
        }
      }
      return { ok: false, error: 'The virtual IPv4 pool is exhausted.' };
    },

    async trustedRenew(validFor) {
      trustedVersion += 1;
      const hours = parseInt(String(validFor || '168h'), 10) || 168;
      trustedExpiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
      pushLog('INFO', `trusted-node: renewed signed authorization to v${trustedVersion} (${validFor || '168h'})`);
      return { ok: true, message: `Published signed policy v${trustedVersion}.` };
    },
    async trustedRequests() {
      return { ok: true, items: pendingRequests.map((r) => ({ ...r })) };
    },
    async trustedRequestReject(nodeKey) {
      const idx = pendingRequests.findIndex((r) => r.nodeKey === nodeKey);
      if (idx < 0) return { ok: false, error: 'join request not found' };
      pendingRequests.splice(idx, 1);
      return { ok: true };
    },
    async trustedKeys() {
      return { ok: true, items: enrollmentKeys.map((k) => ({ ...k })) };
    },
    async trustedKeyCreate(label, reusable, ttlHours) {
      const id = `key_${Math.random().toString(16).slice(2, 8)}`;
      const secret = `ak_tn_${Math.random().toString(16).slice(2)}${Math.random().toString(16).slice(2)}`.slice(0, 38);
      const hours = Number(ttlHours || 24);
      const entry = {
        id,
        label: label || 'device',
        reusable: Boolean(reusable),
        usedCount: 0,
        expiresAt: new Date(Date.now() + hours * 3600 * 1000).toISOString(),
        revoked: false,
        key: secret,
      };
      enrollmentKeys = [entry, ...enrollmentKeys];
      pushLog('INFO', `trusted-node: created enrollment key "${entry.label}" (reusable=${entry.reusable})`);
      return { ok: true, key: entry };
    },
    async trustedKeyRevoke(id) {
      enrollmentKeys = enrollmentKeys.map((k) => (k.id === id ? { ...k, revoked: true } : k));
      pushLog('WARN', `trusted-node: revoked enrollment key ${id}`);
      return { ok: true };
    },
    p2pStatus: () => simP2P.p2pStatus(),
    p2pInit: (req) => simP2P.p2pInit(req),
    p2pInvite: (req) => simP2P.p2pInvite(req),
    p2pJoin: (req) => simP2P.p2pJoin(req),
    p2pApprove: (nodeKey) => simP2P.p2pApprove(nodeKey),
    p2pRevoke: (nodeKey) => simP2P.p2pRevoke(nodeKey),
    p2pRecoveryExport: (req) => simP2P.p2pRecoveryExport(req),
    p2pRecoveryImport: (req) => simP2P.p2pRecoveryImport(req),
    exitUpstreamStatus: () => simExitUpstream.exitUpstreamStatus(),
    setExitUpstream: (req) => simExitUpstream.setExitUpstream(req),
    rotateExitUpstream: () => simExitUpstream.rotateExitUpstream(),
    // Simulator-only helper for previewing normal node vs trusted node UI
    setSimTrustedMode(enabled) {
      trustedPaired = Boolean(enabled);
      return trustedPaired;
    },
    setSimScale(large) {
      simLargeScale = Boolean(large);
      peers = simLargeScale ? buildLargePeers() : basePeers.map((p) => ({ ...p }));
      return simLargeScale;
    },
    setSimSelfExit(enabled) {
      const next = Boolean(enabled);
      if (next && !selfIsExitNode && exitNode) {
        exitConflictCleared = exitNode;
        exitNode = '';
        exitNoFallback = false;
        config.exit_node = '';
        config.exit_no_fallback = false;
      } else if (!next) {
        exitConflictCleared = '';
      }
      selfIsExitNode = next;
      return selfIsExitNode;
    },
  };
}
