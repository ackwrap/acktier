// Interactive Exit Upstream Proxy simulator matching LocalAPI /local/v1/exit-upstream* DTOs.

const SIM_FEED_NODES = [
  {
    proxy: 'socks5://127.0.0.1:10801',
    nodeName: 'JP-Tokyo-IEPL-01',
    pool: 'sub2proxy',
    group: 'Asia-Premium',
    exitIp: '203.0.113.41',
    country: 'JP',
  },
  {
    proxy: 'socks5://127.0.0.1:10802',
    nodeName: 'SG-BGP-Edge-04',
    pool: 'sub2proxy',
    group: 'Asia-Premium',
    exitIp: '198.51.100.77',
    country: 'SG',
  },
  {
    proxy: 'socks5://127.0.0.1:10803',
    nodeName: 'DE-Frankfurt-Core-02',
    pool: 'sub2proxy',
    group: 'Europe-Fast',
    exitIp: '192.0.2.93',
    country: 'DE',
  },
];

function cleanList(items) {
  if (!Array.isArray(items)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of items) {
    const val = String(raw || '').trim();
    if (!val || seen.has(val)) continue;
    seen.add(val);
    out.push(val);
  }
  return out;
}

function displayURL(raw) {
  return raw.replace(/(\/\/)[^/?#]*@/, '$1***@')
    .replace(/#.*/, '').replace(/\?(?!alive=1$).+$/, '?***');
}

export function createSimulatorExitUpstream({ pushLog }) {
  let pool = [];
  let state = {
    enabled: false,
    mode: 'random',
    sub2proxy: '',
    proxies: [],
    poolSize: 0,
    activeProxy: '',
    activeNodeName: '',
    activePool: '',
    activeGroup: '',
    activeExitIp: '',
    activeCountry: '',
    dnsServers: [],
    lastRefresh: '',
    lastError: '',
  };

  function snapshot() {
    return {
      ...state,
      activeProxy: displayURL(state.activeProxy),
      sub2proxy: displayURL(state.sub2proxy),
      proxies: state.proxies.map(displayURL),
      dnsServers: [...state.dnsServers],
    };
  }

  function applyEntry(entry) {
    state.activeProxy = entry?.proxy || '';
    state.activeNodeName = entry?.nodeName || '';
    state.activePool = entry?.pool || '';
    state.activeGroup = entry?.group || '';
    state.activeExitIp = entry?.exitIp || '';
    state.activeCountry = entry?.country || '';
  }

  function pickEntry(excludeProxy = '') {
    if (!pool.length) return null;
    const candidates = pool.length > 1 && excludeProxy
      ? pool.filter((item) => item.proxy !== excludeProxy)
      : pool;
    const list = candidates.length ? candidates : pool;
    return list[Math.floor(Math.random() * list.length)];
  }

  return {
    getSnapshot: snapshot,
    reset() {
      pool = [];
      state = {
        enabled: false,
        mode: 'random',
        sub2proxy: '',
        proxies: [],
        poolSize: 0,
        activeProxy: '',
        activeNodeName: '',
        activePool: '',
        activeGroup: '',
        activeExitIp: '',
        activeCountry: '',
        dnsServers: [],
        lastRefresh: '',
        lastError: '',
      };
    },
    async exitUpstreamStatus() {
      return snapshot();
    },
    async setExitUpstream(req = {}) {
      let sub2proxy = String(req.sub2proxy || '').trim();
      if (sub2proxy === displayURL(state.sub2proxy)) sub2proxy = state.sub2proxy;
      const entries = Array.isArray(req.proxies) ? req.proxies.map(p => String(p).trim()) : [];
      const unchanged = entries.length === state.proxies.length
        && entries.every((p, i) => p === displayURL(state.proxies[i]));
      const resolved = [];
      for (const raw of entries) {
        if (!unchanged && raw.includes('://***@')) {
          const matches = state.proxies.filter(p => displayURL(p) === raw);
          if (matches.length !== 1) return { ok: false, error: 're-enter credentials for the masked proxy' };
          resolved.push(matches[0]);
        } else {
          resolved.push(raw);
        }
      }
      const proxies = unchanged ? state.proxies : cleanList(resolved);
      const dnsServers = cleanList(req.dnsServers);
      const rawMode = String(req.mode || '').trim().toLowerCase();
      const mode = rawMode || 'random';

      if (mode !== 'random' && mode !== 'per-flow') {
        return { ok: false, error: `unsupported exit upstream mode "${mode}" (expected random or per-flow)` };
      }
      if (sub2proxy && sub2proxy !== 'auto' && !/^https?:\/\/\S+$/i.test(sub2proxy)) {
        return { ok: false, error: 'sub2proxy URL must start with http:// or https://' };
      }
      for (const proxy of proxies) {
        if (!/^socks5h?:\/\/\S+$/i.test(proxy)) {
          return { ok: false, error: 'invalid SOCKS5 proxy URL' };
        }
      }

      const nextPool = [];
      if (sub2proxy) {
        for (const node of SIM_FEED_NODES) nextPool.push({ ...node });
      }
      for (const proxy of proxies) {
        if (!nextPool.some((item) => item.proxy === proxy)) {
          nextPool.push({
            proxy,
            nodeName: '',
            pool: 'static',
            group: '',
            exitIp: '',
            country: '',
          });
        }
      }

      pool = nextPool;
      const now = new Date().toISOString();
      state.mode = mode;
      state.sub2proxy = sub2proxy;
      state.proxies = proxies;
      state.dnsServers = dnsServers;
      state.poolSize = pool.length;
      state.lastRefresh = now;
      state.lastError = '';

      if (!pool.length) {
        state.enabled = false;
        applyEntry(null);
        pushLog('INFO', 'exit-upstream: cleared upstream proxy configuration');
        return snapshot();
      }

      state.enabled = true;
      applyEntry(mode === 'per-flow' ? null : pickEntry());
      pushLog('MESH', `exit-upstream: enabled (mode=${mode}, pool=${pool.length})`);
      return snapshot();
    },
    async rotateExitUpstream() {
      if (!state.enabled || !pool.length) {
        return { ok: false, error: 'exit upstream proxy is not active' };
      }
      if (state.mode === 'per-flow' || pool.length < 2) {
        return { ok: false, error: 'no other fixed upstream proxy is available' };
      }
      const next = pickEntry(state.activeProxy);
      applyEntry(next);
      state.lastRefresh = new Date().toISOString();
      state.lastError = '';
      pushLog('MESH', `exit-upstream: rotated active proxy to ${displayURL(next.proxy)}`);
      return snapshot();
    },
  };
}
