// Interactive Zero-Center P2P state simulator matching LocalAPI /local/v1/p2p/* DTOs.

function randomHex(len) {
  let out = '';
  while (out.length < len) out += Math.random().toString(16).slice(2);
  return out.slice(0, len);
}

export function createSimulatorP2P({ config, getPeers, pushLog, onActivate }) {
  let state = {
    enabled: false,
    isAdmin: false,
    networkId: '',
    policyVersion: 0,
    pendingApproval: false,
    pendingJoins: [],
    relays: [],
  };

  function snapshot() {
    return {
      enabled: state.enabled,
      isAdmin: state.isAdmin,
      networkId: state.networkId,
      policyVersion: state.policyVersion,
      pendingApproval: state.pendingApproval,
      pendingJoins: state.pendingJoins.map((item) => ({ ...item })),
      relays: [...state.relays],
    };
  }

  return {
    isEnabled: () => state.enabled,
    getSnapshot: snapshot,
    reset() {
      state = {
        enabled: false,
        isAdmin: false,
        networkId: '',
        policyVersion: 0,
        pendingApproval: false,
        pendingJoins: [],
        relays: [],
      };
    },
    async p2pStatus() {
      return snapshot();
    },
    async p2pInit(req = {}) {
      const hostname = String(req.hostname || config.hostname || 'openwrt-core-gw').trim();
      const relays = Array.isArray(req.relays)
        ? req.relays.map((s) => String(s || '').trim()).filter(Boolean)
        : [];
      config.hostname = hostname;
      state = {
        enabled: true,
        isAdmin: true,
        networkId: `p2p_${randomHex(16)}`,
        policyVersion: 1,
        pendingApproval: false,
        pendingJoins: [
          {
            nodeKey: `nodekey:${randomHex(40)}`,
            hostname: 'branch-openwrt-ipv6',
            requestedAt: new Date().toISOString(),
          },
        ],
        relays,
      };
      onActivate?.(hostname);
      pushLog('INFO', `p2p: initialized zero-center mesh ${state.networkId} (autoIpv6=${req.autoIpv6 !== false})`);
      return snapshot();
    },
    async p2pInvite(req = {}) {
      if (!state.enabled || !state.isAdmin) {
        return { ok: false, error: 'decentralized admin mode is not active' };
      }
      const ttl = Math.max(60, Number(req.ttlSeconds || 3600));
      const autoApprove = Boolean(req.autoApprove);
      const joinCode = `akp2p_${randomHex(24)}`;
      const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
      const uri = `acktier-p2p://v1/${state.networkId}?code=${joinCode}&auto=${autoApprove ? '1' : '0'}`;
      pushLog('INFO', `p2p: generated invite URI (ttl=${ttl}s, autoApprove=${autoApprove})`);
      return { uri, joinCode, networkId: state.networkId, expiresAt, autoApprove };
    },
    async p2pJoin(req = {}) {
      const invite = String(req.invite || '').trim();
      if (!invite.startsWith('acktier-p2p://v1/')) {
        return { ok: false, error: 'invalid invite URI (expected acktier-p2p://v1/...)' };
      }
      const hostname = String(req.hostname || config.hostname || 'openwrt-core-gw').trim();
      const body = invite.slice('acktier-p2p://v1/'.length);
      const networkId = body.split('?')[0] || `p2p_${randomHex(16)}`;
      const autoApproved = invite.includes('auto=1');
      config.hostname = hostname;
      state = {
        enabled: true,
        isAdmin: false,
        networkId,
        policyVersion: Math.max(1, state.policyVersion || 1),
        pendingApproval: !autoApproved,
        pendingJoins: [],
        relays: [],
      };
      onActivate?.(hostname);
      pushLog('INFO', `p2p: joined decentralized mesh ${networkId} (pendingApproval=${state.pendingApproval})`);
      return snapshot();
    },
    async p2pApprove(req) {
      const nodeKey = String(typeof req === 'object' ? req?.nodeKey : req || '').trim();
      if (!state.enabled || !state.isAdmin) {
        return { ok: false, error: 'decentralized admin mode is not active' };
      }
      if (!nodeKey) return { ok: false, error: 'nodeKey is required' };
      const idx = state.pendingJoins.findIndex((item) => item.nodeKey === nodeKey);
      if (idx >= 0) state.pendingJoins.splice(idx, 1);
      state.policyVersion += 1;
      pushLog('INFO', `p2p: approved member ${nodeKey.slice(0, 20)}… (policy v${state.policyVersion})`);
      return snapshot();
    },
    async p2pRevoke(req) {
      const nodeKey = String(typeof req === 'object' ? req?.nodeKey : req || '').trim();
      if (!state.enabled || !state.isAdmin) {
        return { ok: false, error: 'decentralized admin mode is not active' };
      }
      if (!nodeKey) return { ok: false, error: 'nodeKey is required' };
      state.pendingJoins = state.pendingJoins.filter((item) => item.nodeKey !== nodeKey);
      const peers = getPeers?.() || [];
      const peerIdx = peers.findIndex((p) => p.nodeKey === nodeKey);
      if (peerIdx >= 0) peers.splice(peerIdx, 1);
      state.policyVersion += 1;
      pushLog('WARN', `p2p: revoked member ${nodeKey.slice(0, 20)}… (policy v${state.policyVersion})`);
      return snapshot();
    },
    async p2pRecoveryExport(req) {
      const passphrase = String(typeof req === 'object' ? req?.passphrase : req || '');
      if (!state.enabled || !state.isAdmin) {
        return { ok: false, error: 'decentralized admin mode is not active' };
      }
      if (passphrase.length < 6) {
        return { ok: false, error: 'passphrase must be at least 6 characters' };
      }
      const recovery = {
        format: 'acktier-p2p-recovery-v1',
        networkId: state.networkId,
        policyVersion: state.policyVersion,
        kdf: 'argon2id',
        cipher: 'chacha20poly1305',
        salt: randomHex(32),
        nonce: randomHex(24),
        ciphertext: btoa(JSON.stringify({ networkId: state.networkId, policyVersion: state.policyVersion })),
        exportedAt: new Date().toISOString(),
      };
      pushLog('INFO', `p2p: exported encrypted owner recovery bundle for ${state.networkId}`);
      return { recovery };
    },
    async p2pRecoveryImport(req = {}) {
      const recovery = req.recovery;
      const passphrase = String(req.passphrase || '');
      if (!recovery || typeof recovery !== 'object' || Array.isArray(recovery)) {
        return { ok: false, error: 'recovery JSON object is required' };
      }
      if (passphrase.length < 6) {
        return { ok: false, error: 'passphrase must be at least 6 characters' };
      }
      const hostname = String(req.hostname || config.hostname || 'openwrt-core-gw').trim();
      const relays = Array.isArray(req.relays)
        ? req.relays.map((s) => String(s || '').trim()).filter(Boolean)
        : [];
      const minVer = Number(req.minVersion || 0);
      const baseVer = Number(recovery.policyVersion || 1);
      config.hostname = hostname;
      state = {
        enabled: true,
        isAdmin: true,
        networkId: String(recovery.networkId || `p2p_${randomHex(16)}`),
        policyVersion: Math.max(baseVer, minVer) + 1,
        pendingApproval: false,
        pendingJoins: [],
        relays,
      };
      onActivate?.(hostname);
      pushLog('INFO', `p2p: restored decentralized owner authority for ${state.networkId} (v${state.policyVersion})`);
      return snapshot();
    },
  };
}
