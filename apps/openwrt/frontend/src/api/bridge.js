// Thin dual-mode bridge loader:
// On OpenWrt LuCI, returns the ubus bridge synchronously so the local simulator chunk is never downloaded.
export async function resolveBridge(externalBridge) {
  if (externalBridge && typeof externalBridge.overview === 'function') {
    return externalBridge;
  }
  const mod = await import('./simulator.js');
  return mod.createSimulatorBridge();
}
