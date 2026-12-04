// Dev-only Vite middleware serving rich in-memory mock data for /admin/api/*.
// Never imported by src/ or included in production bundles.

function createInitialState() {
  const now = Date.now();
  const isoAgo = (ms) => new Date(now - ms).toISOString();
  const expiresAt = new Date(now + 168 * 3600 * 1000).toISOString();
  const networkId = '423b36f00fc0815757a7a3ae019d00e7f827ecfb0b952939919a9f10b81f890a';
  const ownerPub = 'nkey_owner_9f10b81f890a423b36f00fc0815757a7a3ae019d00e7f827ecfb0b';

  const nodes = [
    {
      nodeKey: 'nkey_openwrt_core_gw_01',
      status: 'member',
      name: 'openwrt-core-gw',
      memberId: 1,
      ipv4: '10.77.0.1',
      ipv6: 'fd7a:115c:a1e0::1',
      tags: ['tag:router', 'tag:edge'],
      hostname: 'openwrt-core-gw',
      os: 'linux/openwrt',
      online: true,
      reported: true,
      lastSeen: isoAgo(12_000),
      canRelay: true,
      transports: ['udp', 'hy2', 'anytls', 'tcp'],
      endpoints: 4,
      advertisedRoutes: ['192.168.1.0/24', '192.168.10.0/24'],
      approvedRoutes: ['192.168.1.0/24', '192.168.10.0/24'],
      inventory: true,
      nat: { type: 'address-restricted-cone', mapping: 'endpoint-independent', filtering: 'address-restricted' },
    },
    {
      nodeKey: 'nkey_hk_edge_gw_02',
      status: 'member',
      name: 'hk-edge-gw',
      memberId: 2,
      ipv4: '10.77.0.2',
      tags: ['tag:relay', 'tag:hk'],
      hostname: 'hk-edge-gw',
      os: 'linux',
      online: true,
      reported: true,
      lastSeen: isoAgo(18_000),
      canRelay: true,
      transports: ['udp', 'hy2', 'anytls'],
      endpoints: 3,
      advertisedRoutes: [],
      approvedRoutes: [],
      inventory: true,
      nat: { type: 'full-cone', mapping: 'endpoint-independent', filtering: 'endpoint-independent' },
    },
    {
      nodeKey: 'nkey_tokyo_cn2_exit_05',
      status: 'member',
      name: 'tokyo-cn2-exit',
      memberId: 5,
      ipv4: '10.77.0.5',
      tags: ['tag:exit', 'tag:relay'],
      hostname: 'tokyo-cn2-exit',
      os: 'linux',
      online: true,
      reported: true,
      lastSeen: isoAgo(9_000),
      canRelay: true,
      transports: ['udp', 'hy2'],
      endpoints: 2,
      advertisedRoutes: ['0.0.0.0/0'],
      approvedRoutes: ['0.0.0.0/0'],
      inventory: true,
      nat: { type: 'public-address', mapping: 'public-address', filtering: 'endpoint-independent' },
    },
    {
      nodeKey: 'nkey_us_west_studio_12',
      status: 'member',
      name: 'us-west-studio',
      memberId: 12,
      ipv4: '10.77.0.12',
      tags: ['tag:workstation'],
      hostname: 'us-west-studio',
      os: 'windows',
      online: true,
      reported: true,
      lastSeen: isoAgo(27_000),
      canRelay: false,
      transports: ['udp', 'anytls'],
      endpoints: 2,
      advertisedRoutes: [],
      approvedRoutes: [],
      inventory: false,
      nat: { type: 'symmetric', mapping: 'destination-dependent', filtering: 'port-restricted' },
    },
    {
      nodeKey: 'nkey_macbook_pro_m4_21',
      status: 'member',
      name: 'macbook-pro-m4',
      memberId: 21,
      ipv4: '10.77.0.21',
      tags: ['tag:client', 'tag:admin'],
      hostname: 'macbook-pro-m4',
      os: 'darwin',
      online: true,
      reported: true,
      lastSeen: isoAgo(6_000),
      canRelay: false,
      transports: ['udp', 'hy2', 'anytls'],
      endpoints: 3,
      advertisedRoutes: [],
      approvedRoutes: [],
      inventory: false,
      nat: { type: 'port-restricted-cone', mapping: 'endpoint-independent', filtering: 'port-restricted' },
    },
    {
      nodeKey: 'nkey_home_nas_truenas_33',
      status: 'member',
      name: 'home-nas-truenas',
      memberId: 33,
      ipv4: '10.77.0.33',
      tags: ['tag:storage'],
      hostname: 'home-nas-truenas',
      os: 'linux',
      online: false,
      reported: true,
      lastSeen: isoAgo(5400_000),
      canRelay: false,
      transports: ['udp'],
      endpoints: 1,
      advertisedRoutes: ['192.168.10.0/24'],
      approvedRoutes: ['192.168.10.0/24'],
      inventory: true,
      nat: null,
    },
    {
      nodeKey: 'nkey_pending_branch_gw_99',
      status: 'request',
      name: 'branch-openwrt-2',
      hostname: 'branch-openwrt-2',
      os: 'linux/openwrt',
      online: true,
      reported: true,
      lastSeen: isoAgo(42_000),
      canRelay: false,
      transports: ['udp', 'hy2'],
      endpoints: 2,
      advertisedRoutes: ['192.168.88.0/24'],
      approvedRoutes: [],
    },
  ];

  const links = [
    {
      a: 'nkey_openwrt_core_gw_01', b: 'nkey_hk_edge_gw_02', proto: 'hy2', rttMs: 22.2, loss: 0.002, costMs: 23.4,
      pathDelivery: { sentMbps: 120, deliveredMbps: 119.8, gap: 1 - 119.8 / 120 },
      reversePathDelivery: { sentMbps: 24, deliveredMbps: 24, gap: 0 },
    },
    { a: 'nkey_openwrt_core_gw_01', b: 'nkey_tokyo_cn2_exit_05', proto: 'udp', rttMs: 39.5, loss: 0, costMs: 39.5, pathDelivery: { sentMbps: 96, deliveredMbps: 96, gap: 0 } },
    { a: 'nkey_openwrt_core_gw_01', b: 'nkey_macbook_pro_m4_21', proto: 'anytls', rttMs: 3.7, loss: 0, costMs: 4.1, pathDelivery: { sentMbps: 240, deliveredMbps: 240, gap: 0 } },
    { a: 'nkey_hk_edge_gw_02', b: 'nkey_us_west_studio_12', proto: 'udp', rttMs: 114.8, loss: 0.004, costMs: 118.2, pathDelivery: { sentMbps: 80, deliveredMbps: 79.7, gap: 1 - 79.7 / 80 } },
    { a: 'nkey_hk_edge_gw_02', b: 'nkey_tokyo_cn2_exit_05', proto: 'hy2', rttMs: 41.2, loss: 0.001, costMs: 42.0, pathDelivery: { sentMbps: 64, deliveredMbps: 63.9, gap: 1 - 63.9 / 64 } },
    { a: 'nkey_macbook_pro_m4_21', b: 'nkey_tokyo_cn2_exit_05', proto: 'udp', rttMs: 43.6, loss: 0, costMs: 44.0, pathDelivery: { sentMbps: 50, deliveredMbps: 50, gap: 0 } },
    { a: 'nkey_macbook_pro_m4_21', b: 'nkey_hk_edge_gw_02', proto: 'anytls', rttMs: 24.5, loss: 0.002, costMs: 25.3, pathDelivery: { sentMbps: 42, deliveredMbps: 41.9, gap: 1 - 41.9 / 42 } },
    { a: 'nkey_tokyo_cn2_exit_05', b: 'nkey_us_west_studio_12', proto: 'tcp', rttMs: 121.0, loss: 0.006, costMs: 129.0, pathDelivery: { sentMbps: 30, deliveredMbps: 29.8, gap: 1 - 29.8 / 30 } },
  ];

  const basePolicy = {
    overlay: { ipv4Pool: '10.77.0.0/16', ipv6Pool: 'fd7a:115c:a1e0::/48', ipv4LastSubnet: '10.77.253.0' },
    members: nodes.filter((n) => n.status === 'member').map((n) => ({
      id: n.memberId,
      name: n.name,
      nodeKey: n.nodeKey,
      ipv4: n.ipv4,
      ...(n.ipv6 ? { ipv6: n.ipv6 } : {}),
      tags: n.tags,
      routes: n.approvedRoutes,
    })),
    acl: {
      groups: { 'group:admins': ['tag:admin', 'node:21'], 'group:gateways': ['node:1', 'node:2', 'node:5'] },
      hosts: { 'office-lan': '192.168.1.0/24', 'nas-lan': '192.168.10.0/24' },
      acls: [
        { action: 'accept', proto: '*', src: ['group:admins'], dst: ['*:*'] },
        { action: 'accept', proto: 'tcp', src: ['node:12'], dst: ['node:1:22,80,443', 'autogroup:internet:*'] },
        { action: 'drop', proto: 'tcp', src: ['*'], dst: ['*:445,3389'] },
        { action: 'accept', proto: 'icmp', src: ['*'], dst: ['*:*'] },
      ],
    },
    dns: { enableMagicDNS: true, magicDNSSuffix: 'ack.internal', nameservers: ['1.1.1.1', '223.5.5.5'] },
    autoIPv6: false,
    stunAddr: '198.51.100.10:3478',
    stunAltAddr: '198.51.100.10:3479',
  };

  const drafts = [
    {
      id: 'draft_main',
      name: 'prod-mesh-v12',
      note: 'Add office-lan & exit policy rules',
      baseVersion: 12,
      revision: 3,
      updatedAt: isoAgo(180_000),
      policy: JSON.parse(JSON.stringify(basePolicy)),
    },
  ];

  const keys = [
    { id: 'key_inv_01a9f2', label: 'macbook-air-invite', state: 'active', reusable: false, direct: true, usedCount: 0, expiresAt: new Date(now + 24 * 3600_000).toISOString() },
    { id: 'key_req_88c3e1', label: 'openwrt-branches', state: 'active', reusable: true, direct: false, usedCount: 1, expiresAt: new Date(now + 720 * 3600_000).toISOString() },
  ];

  const audit = [
    { at: isoAgo(60_000), actor: 'web-admin', action: 'invitation.create', target: 'key_inv_01a9f2', result: 'success', detail: 'macbook-air-invite (24h)' },
    { at: isoAgo(240_000), actor: 'managed-center', action: 'authorization.publish', target: 'v12', result: 'success', detail: '6 members · 4 rules' },
    { at: isoAgo(900_000), actor: 'node:openwrt-core-gw', action: 'node.register', target: 'node:1', result: 'success', detail: '10.77.0.1' },
    { at: isoAgo(1800_000), actor: 'web-admin', action: 'draft.update', target: 'draft_main', result: 'success', detail: 'base=v12 Updated ACL rules' },
  ];

  return {
    authenticated: true,
    ownerMode: 'managed',
    networkId,
    ownerPub,
    expiresAt,
    publishedAt: isoAgo(240_000),
    version: 12,
    revision: 48,
    nodes,
    links,
    snapshot: JSON.parse(JSON.stringify(basePolicy)),
    drafts,
    keys,
    delegation: { enabled: false, publicKey: '', label: '', updatedAt: '' },
    audit,
  };
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve({});
      }
    });
  });
}

function json(res, status, data) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(data));
}

export function mockAdminApiPlugin() {
  const st = createInitialState();

  return {
    name: 'acktier-admin-mock-api',
    configureServer(server) {
      server.middlewares.use('/admin/api', async (req, res, next) => {
        const url = new URL(req.url || '/', 'http://127.0.0.1');
        const path = url.pathname.replace(/^\/+/, '');
        const method = (req.method || 'GET').toUpperCase();

        if (path === 'session' && method === 'GET') {
          return json(res, 200, {
            authenticated: st.authenticated,
            setupPending: false,
            ownerMode: st.ownerMode,
            passwordConfigured: true,
            csrf: 'mock-csrf-token',
            networkId: st.networkId,
          });
        }
        if (path === 'login' && method === 'POST') {
          st.authenticated = true;
          return json(res, 200, { authenticated: true, setupPending: false, ownerMode: st.ownerMode, passwordConfigured: true, csrf: 'mock-csrf-token' });
        }
        if (path === 'logout' && method === 'POST') {
          st.authenticated = false;
          return json(res, 200, { authenticated: false, setupPending: false, ownerMode: st.ownerMode, passwordConfigured: true });
        }
        if (path === 'overview' && method === 'GET') {
          const members = st.nodes.filter((n) => n.status === 'member');
          const requests = st.nodes.filter((n) => n.status === 'request');
          return json(res, 200, {
            networkId: st.networkId,
            ownerMode: st.ownerMode,
            minimumVersion: st.version,
            authorization: {
              version: st.version,
              versionText: String(st.version),
              expiresAt: st.expiresAt,
              expired: false,
              members: st.snapshot.members.length,
              rules: st.snapshot.acl.acls.length,
              digest: 'sha256:9d4a2b8f7e1c4a90b6d3f12e88a1c7d4b3f5e601a2b3c4d5e6f7a8b9c0d1e2f3',
            },
            counts: {
              requests: requests.length,
              members: members.length,
              membersOnline: members.filter((m) => m.online).length,
              records: st.nodes.length,
              drafts: st.drafts.length,
              keysActive: st.keys.filter((k) => k.state === 'active').length,
            },
            relay: { clients: 3, frames: 42810, bytes: 38420912, signalingOnly: false },
            center: {
              publicHost: 'ctrl.acktier.mock',
              relayAddr: 'ctrl.acktier.mock:443',
              stunAddr: '198.51.100.10:3478',
              stunAltAddr: '198.51.100.10:3479',
              useTLS: true,
              disableRelayData: false,
            },
            revision: st.revision,
            topology: {
              nodes: members.map((m) => ({ key: m.nodeKey, name: m.name, hostname: m.hostname, ip: m.ipv4, online: m.online, canRelay: m.canRelay, nat: m.nat || {} })),
              links: st.links,
            },
            recentAudit: st.audit.slice(0, 6),
            serverTime: new Date().toISOString(),
          });
        }
        if (path === 'nodes' && method === 'GET') {
          const statusFilter = url.searchParams.get('status') || '';
          const q = (url.searchParams.get('q') || '').trim().toLowerCase();
          const items = st.nodes.filter((n) => (!statusFilter || n.status === statusFilter) && (!q || `${n.name} ${n.ipv4 || ''} ${n.nodeKey}`.toLowerCase().includes(q)));
          return json(res, 200, { items, total: items.length, page: 1, size: 25 });
        }
        if (path.startsWith('nodes/') && path.endsWith('/rename') && method === 'POST') {
          if (st.ownerMode !== 'managed') {
            return json(res, 403, { error: { code: 'trusted_node_required', message: 'The center is read-only in trusted node mode.' } });
          }
          const key = decodeURIComponent(path.slice(6, -7));
          const body = await readBody(req);
          const clean = String(body.name || '').trim().toLowerCase();
          if (clean === 'localhost' || clean.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(clean)) {
            return json(res, 400, { error: { code: 'bad_name', message: 'Invalid DNS name' } });
          }
          const node = st.nodes.find((n) => n.status === 'member' && n.nodeKey === key);
          if (!node) return json(res, 404, { error: { code: 'not_found', message: 'Not found' } });
          if (st.nodes.some((n) => n.status === 'member' && n.nodeKey !== key && n.name === clean)) {
            return json(res, 409, { error: { code: 'duplicate_name', message: 'Duplicate name' } });
          }
          const oldName = node.name;
          if (oldName === clean) return json(res, 200, { ok: true, version: st.version, versionText: String(st.version), name: clean });
          node.name = clean;
          for (const m of st.snapshot.members) {
            if (m.nodeKey === key) m.name = clean;
          }
          st.version += 1;
          st.revision += 1;
          st.publishedAt = new Date().toISOString();
          st.audit.unshift({ at: st.publishedAt, actor: 'web-admin', action: 'member.rename', target: key, result: 'success', detail: `${oldName} -> ${clean}` });
          return json(res, 200, { ok: true, version: st.version, versionText: String(st.version), name: clean });
        }
        if (path.startsWith('nodes/') && method === 'GET') {
          const key = decodeURIComponent(path.slice(6));
          const found = st.nodes.find((n) => n.nodeKey === key);
          if (!found) return json(res, 404, { error: 'not found' });
          return json(res, 200, {
            nodeKey: found.nodeKey,
            signed: found.status === 'member' ? { id: found.memberId, name: found.name, ipv4: found.ipv4, ipv6: found.ipv6, tags: found.tags, routes: found.approvedRoutes } : null,
            reported: found.reported ? { hostname: found.hostname, os: found.os, online: found.online, lastSeen: found.lastSeen, advertisedRoutes: found.advertisedRoutes, transportPorts: { udp: 41641, hy2: 41643 }, nat: found.nat } : null,
            inventory: found.inventory ? { transports: [{ proto: 'udp', port: 41641 }], routes: found.advertisedRoutes, note: 'Mock inventory', updatedAt: found.lastSeen } : null,
            flags: { revoked: found.status === 'revoked' },
          });
        }
        if (path === 'requests' && method === 'GET') {
          const items = st.nodes.filter((n) => n.status === 'request');
          return json(res, 200, { items, total: items.length });
        }
        if (path === 'keys' && method === 'GET') {
          return json(res, 200, st.keys);
        }
        if (path === 'keys' && method === 'POST') {
          const body = await readBody(req);
          const id = `key_${Math.random().toString(16).slice(2, 10)}`;
          const secret = `${body.direct ? 'ak_inv_' : 'ak_live_'}${Math.random().toString(16).slice(2)}${Math.random().toString(16).slice(2)}`.slice(0, 42);
          const row = {
            id,
            label: body.label || 'device',
            state: 'active',
            reusable: Boolean(body.reusable),
            direct: Boolean(body.direct),
            usedCount: 0,
            expiresAt: new Date(Date.now() + Number(body.ttlHours || 24) * 3600_000).toISOString(),
          };
          st.keys.unshift(row);
          st.audit.unshift({ at: new Date().toISOString(), actor: 'web-admin', action: body.direct ? 'invitation.create' : 'key.create', target: id, result: 'success', detail: row.label });
          return json(res, 201, { key: secret, row });
        }
        if (/^keys\/[^/]+\/revoke$/.test(path) && method === 'POST') {
          const id = decodeURIComponent(path.split('/')[1]);
          const found = st.keys.find((k) => k.id === id);
          if (found) found.state = 'revoked';
          return json(res, 200, { ok: true });
        }
        if (path === 'trust' && method === 'GET') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ ownerPublicKey: st.ownerPub, version: st.version }, null, 2));
          return;
        }
        if (path === 'policy/active' && method === 'GET') {
          return json(res, 200, {
            ownerMode: st.ownerMode,
            authorization: { version: st.version, expiresAt: st.expiresAt, expired: false, members: st.snapshot.members.length, rules: st.snapshot.acl.acls.length },
            snapshot: st.snapshot,
          });
        }
        if (path === 'drafts' && method === 'GET') {
          return json(res, 200, st.drafts.map(({ policy, ...meta }) => ({ ...meta, members: policy.members.length })));
        }
        if (path === 'drafts' && method === 'POST') {
          const body = await readBody(req);
          const draft = {
            id: `draft_${Date.now().toString(36)}`,
            name: body.name || 'New draft',
            note: body.note || '',
            baseVersion: st.version,
            revision: 1,
            updatedAt: new Date().toISOString(),
            policy: body.policy || JSON.parse(JSON.stringify(st.snapshot)),
          };
          st.drafts.unshift(draft);
          return json(res, 201, { draft, analysis: { valid: true, issues: [] } });
        }
        if (/^drafts\/[^/]+$/.test(path) && method === 'GET') {
          const id = decodeURIComponent(path.split('/')[1]);
          const draft = st.drafts.find((d) => d.id === id) || st.drafts[0];
          return json(res, 200, { draft, analysis: { valid: true, issues: [] } });
        }
        if (/^drafts\/[^/]+$/.test(path) && method === 'PUT') {
          const id = decodeURIComponent(path.split('/')[1].split('@')[0]);
          const body = await readBody(req);
          const draft = st.drafts.find((d) => d.id === id);
          if (draft) {
            if (body.name) draft.name = body.name;
            if (body.note !== undefined) draft.note = body.note;
            if (body.policy) draft.policy = body.policy;
            draft.revision += 1;
            draft.updatedAt = new Date().toISOString();
          }
          return json(res, 200, { draft, analysis: { valid: true, issues: [] } });
        }
        if (path.endsWith('/preview-access') && method === 'POST') {
          const items = st.snapshot.members.slice(1).map((m, i) => ({
            name: m.name,
            ip: m.ipv4,
            published: { action: i % 2 === 0 ? 'accept' : 'drop', rule: i + 1 },
            draft: { action: 'accept', rule: 1 },
          }));
          return json(res, 200, { hasPublished: true, publishedExpired: false, items, total: items.length, page: 1, pages: 1 });
        }
        if (path === 'authorization/history' && method === 'GET') {
          return json(res, 200, [{
            version: st.version,
            versionText: String(st.version),
            publishedAt: st.publishedAt,
            expiresAt: st.expiresAt,
            expired: Date.parse(st.expiresAt) <= Date.now(),
            members: st.snapshot.members.length,
            rules: st.snapshot.acl.acls.length,
            active: true,
          }]);
        }
        if (path === 'delegation' && method === 'GET') {
          return json(res, 200, st.delegation);
        }
        if (path === 'delegation' && method === 'PUT') {
          st.delegation = { enabled: true, publicKey: 'ctrl_ed25519_mock_a1b2c3d4e5f6', label: 'ops-cli', updatedAt: new Date().toISOString() };
          return json(res, 200, st.delegation);
        }
        if (path === 'delegation' && method === 'DELETE') {
          st.delegation = { enabled: false, publicKey: '', label: '', updatedAt: '' };
          return json(res, 200, st.delegation);
        }
        if (path === 'password' && method === 'POST') {
          return json(res, 200, { ok: true, csrf: 'mock-csrf-token-rotated' });
        }
        if (path === 'audit' && method === 'GET') {
          return json(res, 200, { items: st.audit, total: st.audit.length, page: 1, size: 25 });
        }

        return next();
      });
    },
  };
}
