'use strict';
'require view';
'require rpc';

/*
 * AckTier OpenWrt LuCI Shell View (Apache-2.0)
 * Mounts the compiled Vue 3 Cyber-Mesh Cockpit inside an isolated Shadow DOM host
 * so aggressive LuCI themes (Argon, Bootstrap, Material) never break layout or colors.
 */

const rpcCall = {
	overview: rpc.declare({ object: 'acktier', method: 'overview' }),
	netcheck: rpc.declare({ object: 'acktier', method: 'netcheck' }),
	ping: rpc.declare({ object: 'acktier', method: 'ping', params: ['target', 'timeoutMs'] }),
	dns: rpc.declare({ object: 'acktier', method: 'dns', params: ['name'] }),
	up: rpc.declare({
		object: 'acktier',
		method: 'up',
		params: ['serverUrl', 'authKey', 'hostname', 'exitNode', 'allowLanAccess', 'relayMode', 'maxRelayMbps', 'canRelay', 'allowInsecureHttp']
	}),
	down: rpc.declare({ object: 'acktier', method: 'down' }),
	deleteEnrollment: rpc.declare({ object: 'acktier', method: 'delete_enrollment', params: ['confirm'] }),
	setExitNode: rpc.declare({ object: 'acktier', method: 'set_exit_node', params: ['exitNode', 'allowLanAccess', 'exitBypass'] }),
	setPeerTransport: rpc.declare({ object: 'acktier', method: 'set_peer_transport', params: ['peer', 'peerTransport'] }),
	networkChange: rpc.declare({ object: 'acktier', method: 'network_change' }),
	service: rpc.declare({ object: 'acktier', method: 'service', params: ['action'] }),
	getConfig: rpc.declare({ object: 'acktier', method: 'get_config' }),
	setTransportListeners: rpc.declare({ object: 'acktier', method: 'set_transport_listeners', params: ['udp', 'hy2', 'anytls', 'tcp'] }),
	saveTrust: rpc.declare({ object: 'acktier', method: 'save_trust', params: ['content'] }),
	logs: rpc.declare({ object: 'acktier', method: 'logs', params: ['lines'] }),
	trustedStatus: rpc.declare({ object: 'acktier', method: 'trusted_status' }),
	trustedPair: rpc.declare({ object: 'acktier', method: 'trusted_pair', params: ['code', 'serverUrl'] }),
	trustedApply: rpc.declare({ object: 'acktier', method: 'trusted_apply', params: ['policyJson', 'validFor', 'serverUrl', 'expectedVersion'] }),
	trustedPrepareMember: rpc.declare({ object: 'acktier', method: 'trusted_prepare_member', params: ['approvalJson', 'serverUrl'] }),
	trustedRenew: rpc.declare({ object: 'acktier', method: 'trusted_renew', params: ['validFor', 'serverUrl'] }),
	trustedRequests: rpc.declare({ object: 'acktier', method: 'trusted_requests', params: ['serverUrl'] }),
	trustedKeys: rpc.declare({ object: 'acktier', method: 'trusted_keys', params: ['serverUrl'] }),
	trustedKeyCreate: rpc.declare({ object: 'acktier', method: 'trusted_key_create', params: ['label', 'reusable', 'ttlHours', 'serverUrl'] }),
	trustedKeyRevoke: rpc.declare({ object: 'acktier', method: 'trusted_key_revoke', params: ['id', 'serverUrl'] })
};

function detectLuciDarkTheme() {
	try {
		const bg = getComputedStyle(document.body).backgroundColor || '';
		const m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
		if (m) {
			const lum = (0.299 * +m[1] + 0.587 * +m[2] + 0.114 * +m[3]) / 255;
			return lum < 0.45;
		}
	} catch (_) {
		// Fall back to prefers-color-scheme
	}
	return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	render: function () {
		const host = E('div', {
			id: 'acktier-openwrt-host',
			style: 'display:block;width:100%;min-height:760px;'
		});

		const shadow = host.attachShadow({ mode: 'open' });
		const assetVer = '0.1.3';

		const cssLink = document.createElement('link');
		cssLink.rel = 'stylesheet';
		cssLink.href = L.resource('acktier/app.css') + '?v=' + assetVer;
		shadow.appendChild(cssLink);

		const mountEl = document.createElement('div');
		mountEl.id = 'acktier-app';
		shadow.appendChild(mountEl);

		const bridge = {
			mode: 'luci',
			initialTheme: detectLuciDarkTheme() ? 'dark' : 'light',
			locale: 'zh',
			overview: () => rpcCall.overview(),
			netcheck: () => rpcCall.netcheck(),
			ping: (target, timeoutMs) => rpcCall.ping(target, timeoutMs || 3000),
			dns: (name) => rpcCall.dns(name),
			up: (req) => rpcCall.up(
				req.serverUrl || '',
				req.authKey || '',
				req.hostname || '',
				req.exitNode || '',
				req.allowLanAccess !== false,
				req.relayMode || 'auto',
				Number(req.maxRelayMbps || 0),
				Boolean(req.canRelay),
				Boolean(req.allowInsecureHttp)
			),
			down: () => rpcCall.down(),
			deleteEnrollment: () => rpcCall.deleteEnrollment(true),
			setExitNode: (exitNode, allowLanAccess, exitBypass) => rpcCall.setExitNode(exitNode || '', allowLanAccess !== false, exitBypass ?? null),
			setPeerTransport: (peer, peerTransport) => rpcCall.setPeerTransport(peer, peerTransport),
			networkChange: () => rpcCall.networkChange(),
			service: (action) => rpcCall.service(action),
			getConfig: () => rpcCall.getConfig(),
			setConfig: (cfg) => rpc.declare({ object: 'acktier', method: 'set_config', params: Object.keys(cfg) }).apply(null, Object.values(cfg)),
			setTransportListeners: (values) => rpcCall.setTransportListeners(values.udp, values.hy2, values.anytls, values.tcp),
			saveTrust: (content) => rpcCall.saveTrust(content),
			logs: (lines) => rpcCall.logs(lines || 120),
			trustedStatus: () => rpcCall.trustedStatus(),
			trustedPair: (code, serverUrl) => rpcCall.trustedPair(code || '', serverUrl || ''),
			trustedApply: (policyJson, validFor, serverUrl, expectedVersion) => rpcCall.trustedApply(policyJson || '', validFor || '168h', serverUrl || '', String(expectedVersion)),
			trustedPrepareMember: (approvalJson, serverUrl) => rpcCall.trustedPrepareMember(approvalJson, serverUrl || ''),
			trustedRenew: (validFor, serverUrl) => rpcCall.trustedRenew(validFor || '168h', serverUrl || ''),
			trustedRequests: (serverUrl) => rpcCall.trustedRequests(serverUrl || ''),
			trustedKeys: (serverUrl) => rpcCall.trustedKeys(serverUrl || ''),
			trustedKeyCreate: (label, reusable, ttlHours, serverUrl) => rpcCall.trustedKeyCreate(label || 'device', Boolean(reusable), Number(ttlHours || 24), serverUrl || ''),
			trustedKeyRevoke: (id, serverUrl) => rpcCall.trustedKeyRevoke(id || '', serverUrl || '')
		};

		const mountApp = () => {
			if (typeof window.MountAckTierOpenWrt === 'function') {
				window.MountAckTierOpenWrt(mountEl, bridge);
			}
		};

		if (typeof window.MountAckTierOpenWrt === 'function') {
			mountApp();
		} else {
			const script = document.createElement('script');
			script.type = 'module';
			script.src = L.resource('acktier/app.js') + '?v=' + assetVer;
			script.onload = mountApp;
			script.onerror = function () {
				mountEl.innerHTML = '<div style="padding:24px;font-family:monospace;color:#f87171;">Failed to load AckTier OpenWrt UI bundle (acktier/app.js). Run npm run build in apps/openwrt/frontend.</div>';
			};
			document.head.appendChild(script);
		}

		return host;
	}
});
