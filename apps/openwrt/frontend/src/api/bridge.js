// Thin dual-mode bridge loader:
// On OpenWrt LuCI, returns the ubus bridge synchronously so the local simulator chunk is never downloaded.
export const P2P_BRIDGE_METHODS = [
  'p2pStatus',
  'p2pInit',
  'p2pInvite',
  'p2pJoin',
  'p2pApprove',
  'p2pRevoke',
  'p2pRecoveryExport',
  'p2pRecoveryImport',
];

export const EXIT_UPSTREAM_BRIDGE_METHODS = [
  'exitUpstreamStatus',
  'setExitUpstream',
  'rotateExitUpstream',
];

export function bindP2PBridge(rpc) {
  const api = {};
  if (typeof rpc?.p2pStatus === 'function') api.p2pStatus = () => rpc.p2pStatus();
  if (typeof rpc?.p2pInit === 'function') api.p2pInit = (req = {}) => rpc.p2pInit(req);
  if (typeof rpc?.p2pInvite === 'function') api.p2pInvite = (req = {}) => rpc.p2pInvite(req);
  if (typeof rpc?.p2pJoin === 'function') api.p2pJoin = (req = {}) => rpc.p2pJoin(req);
  if (typeof rpc?.p2pApprove === 'function') {
    api.p2pApprove = (nodeKey) => rpc.p2pApprove(typeof nodeKey === 'object' ? nodeKey?.nodeKey : nodeKey);
  }
  if (typeof rpc?.p2pRevoke === 'function') {
    api.p2pRevoke = (nodeKey) => rpc.p2pRevoke(typeof nodeKey === 'object' ? nodeKey?.nodeKey : nodeKey);
  }
  if (typeof rpc?.p2pRecoveryExport === 'function') {
    api.p2pRecoveryExport = (passphrase) => rpc.p2pRecoveryExport(
      typeof passphrase === 'object' ? passphrase : { passphrase },
    );
  }
  if (typeof rpc?.p2pRecoveryImport === 'function') {
    api.p2pRecoveryImport = (req = {}) => rpc.p2pRecoveryImport(req);
  }
  return api;
}

export function bindExitUpstreamBridge(rpc) {
  const api = {};
  if (typeof rpc?.exitUpstreamStatus === 'function') {
    api.exitUpstreamStatus = () => rpc.exitUpstreamStatus();
  }
  if (typeof rpc?.setExitUpstream === 'function') {
    api.setExitUpstream = (req = {}) => rpc.setExitUpstream({
      proxies: Array.isArray(req.proxies) ? req.proxies : [],
      sub2proxy: String(req.sub2proxy || ''),
      mode: String(req.mode || ''),
      dnsServers: Array.isArray(req.dnsServers) ? req.dnsServers : [],
    });
  }
  if (typeof rpc?.rotateExitUpstream === 'function') {
    api.rotateExitUpstream = () => rpc.rotateExitUpstream();
  }
  return api;
}

export async function resolveBridge(externalBridge) {
  if (externalBridge && typeof externalBridge.overview === 'function') {
    return externalBridge;
  }
  const mod = await import('./simulator.js');
  return mod.createSimulatorBridge();
}
