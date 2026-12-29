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
	exitChoices: rpc.declare({object:'acktier',method:'exit_choices',params:['target']}),
	setExitChoice: rpc.declare({object:'acktier',method:'set_exit_choice',params:['target','expected','id']}),
	exitPublication: rpc.declare({object:'acktier',method:'exit_publication'}),
	setExitPublication: rpc.declare({object:'acktier',method:'set_exit_publication',params:['enabled','allowDirect','feed','custom']}),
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
	setExitNode: rpc.declare({
		object: 'acktier',
		method: 'set_exit_node',
		params: ['exitNode', 'allowLanAccess', 'exitBypass', 'blockDirectBypass', 'exitNoFallback', 'exitBypassDomains', 'exitBypassDns']
	}),
	setExitProtection: rpc.declare({ object: 'acktier', method: 'set_exit_protection', params: ['exitNode', 'blockDirectBypass', 'exitNoFallback'] }),
	setIcmpSimulation: rpc.declare({ object: 'acktier', method: 'set_icmp_simulation', params: ['enabled', 'minMs', 'maxMs'] }),
	setPeerTransport: rpc.declare({ object: 'acktier', method: 'set_peer_transport', params: ['peer', 'peerTransport'] }),
	setPeerRelay: rpc.declare({ object: 'acktier', method: 'set_peer_relay', params: ['peer', 'peerRelay', 'hops'] }),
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
	trustedKeyRevoke: rpc.declare({ object: 'acktier', method: 'trusted_key_revoke', params: ['id', 'serverUrl'] }),
	trustedRequestReject: rpc.declare({ object: 'acktier', method: 'trusted_request_reject', params: ['nodeKey', 'serverUrl'] }),
	p2pStatus: rpc.declare({ object: 'acktier', method: 'p2p_status' }),
	p2pInit: rpc.declare({ object: 'acktier', method: 'p2p_init', params: ['hostname', 'autoIpv6', 'relays'] }),
	p2pInvite: rpc.declare({ object: 'acktier', method: 'p2p_invite', params: ['ttlSeconds', 'autoApprove'] }),
	p2pJoin: rpc.declare({ object: 'acktier', method: 'p2p_join', params: ['invite', 'hostname'] }),
	p2pApprove: rpc.declare({ object: 'acktier', method: 'p2p_approve', params: ['nodeKey'] }),
	p2pRevoke: rpc.declare({ object: 'acktier', method: 'p2p_revoke', params: ['nodeKey'] }),
	p2pRecoveryExport: rpc.declare({ object: 'acktier', method: 'p2p_recovery_export', params: ['passphrase'] }),
	p2pRecoveryImport: rpc.declare({ object: 'acktier', method: 'p2p_recovery_import', params: ['recovery', 'passphrase', 'hostname', 'autoIpv6', 'relays', 'minVersion'] }),
	exitUpstreamStatus: rpc.declare({ object: 'acktier', method: 'exit_upstream_status' }),
	setExitUpstream: rpc.declare({ object: 'acktier', method: 'set_exit_upstream', params: ['proxies', 'sub2proxy', 'mode', 'dnsServers'] }),
	rotateExitUpstream: rpc.declare({ object: 'acktier', method: 'rotate_exit_upstream' })
};

function luciAppearance(host) {
	const preference = window.matchMedia('(prefers-color-scheme: dark)');
	const swatch = document.createElement('canvas');
	swatch.width = swatch.height = 1;
	const pixel = swatch.getContext('2d', { willReadFrequently: true });

	function read() {
		const surface = host.parentElement || document.body;
		const schemes = getComputedStyle(surface).getPropertyValue('color-scheme').match(/\b(?:light|dark)\b/g);
		let dark = schemes?.length === 1 ? schemes[0] === 'dark' : preference.matches;
		if (pixel) {
			const backgrounds = [];
			for (let element = surface; element; element = element.parentElement) {
				backgrounds.unshift(getComputedStyle(element).backgroundColor);
			}
			// Composite transparent containers over the page's default canvas color.
			pixel.fillStyle = dark ? '#121212' : '#fff';
			pixel.fillRect(0, 0, 1, 1);
			for (const background of backgrounds) {
				pixel.fillStyle = background;
				pixel.fillRect(0, 0, 1, 1);
			}
			const [r, g, b] = pixel.getImageData(0, 0, 1, 1).data;
			dark = 0.2126 * r + 0.7152 * g + 0.0722 * b < 128;
		}
		return {
			locale: /^zh(?:[-_]|$)/i.test(document.documentElement.lang) ? 'zh' : 'en',
			theme: dark ? 'dark' : 'light',
		};
	}

	return {
		read,
		subscribe(listener) {
			const update = () => listener(read());
			const finishTransition = (event) => {
				if (event.propertyName === 'background-color' && event.target.contains(host)) update();
			};
			const observer = new MutationObserver(update);
			for (let element = host.parentElement; element; element = element.parentElement) {
				observer.observe(element, { attributes: true });
			}
			observer.observe(document.head, {
				childList: true,
				subtree: true,
				attributes: true,
				attributeFilter: ['href', 'media', 'disabled'],
			});
			document.head.addEventListener('load', update, true);
			document.addEventListener('transitionend', finishTransition);
			preference.addEventListener('change', update);
			update();
			return () => {
				observer.disconnect();
				document.head.removeEventListener('load', update, true);
				document.removeEventListener('transitionend', finishTransition);
				preference.removeEventListener('change', update);
			};
		},
	};
}

async function mountApp(shadow, mountEl, bridge) {
	const response = await fetch(L.resource('acktier/manifest.json'), { cache: 'no-store' });
	if (!response.ok) throw new Error(`AckTier asset manifest: HTTP ${response.status}`);
	const manifest = await response.json();
	const entry = manifest['src/main.js']?.file;
	const stylesheet = manifest['style.css']?.file;
	if (!entry || !stylesheet) throw new Error('AckTier asset manifest is missing the entry or stylesheet');

	const cssLink = document.createElement('link');
	cssLink.rel = 'stylesheet';
	cssLink.href = L.resource(`acktier/${stylesheet}`);
	const stylesReady = new Promise((resolve, reject) => {
		cssLink.onload = resolve;
		cssLink.onerror = () => reject(new Error(`Failed to load ${stylesheet}`));
		shadow.prepend(cssLink);
	});
	const [client] = await Promise.all([import(L.resource(`acktier/${entry}`)), stylesReady]);
	await client.mountOpenWrtClient(mountEl, bridge);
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

		const mountEl = document.createElement('div');
		mountEl.id = 'acktier-app';
		shadow.appendChild(mountEl);

		const bridge = {
			appearance: luciAppearance(host),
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
			exitChoices: target => rpcCall.exitChoices(target),
			setExitChoice: (target,expected,id) => rpcCall.setExitChoice(target,expected,id),
			exitPublication: () => rpcCall.exitPublication(),
			setExitPublication: cfg => rpcCall.setExitPublication(cfg.enabled,cfg.allowDirect,cfg.feed,cfg.custom),
			deleteEnrollment: () => rpcCall.deleteEnrollment(true),
			setExitNode: (exitNode, allowLanAccess, exitBypass, blockDirectBypass, exitNoFallback, exitBypassDomains, exitBypassDns) => {
				const args = [
					exitNode,
					allowLanAccess !== false,
					exitBypass ?? null,
					typeof blockDirectBypass === 'boolean' ? blockDirectBypass : null,
					typeof exitNoFallback === 'boolean' ? exitNoFallback : null
				];
				if (exitBypassDomains !== undefined || exitBypassDns !== undefined) {
					args.push(
						Array.isArray(exitBypassDomains) ? exitBypassDomains : null,
						Array.isArray(exitBypassDns) ? exitBypassDns : null
					);
				}
				return rpcCall.setExitNode.apply(null, args);
			},
			setExitProtection: (expectedExit, block, noFallback) => rpcCall.setExitProtection(expectedExit, block, noFallback),
			setIcmpSimulation: ({ enabled, minMs, maxMs }) => rpcCall.setIcmpSimulation(enabled, minMs, maxMs),
			setPeerTransport: (peer, peerTransport) => rpcCall.setPeerTransport(peer, peerTransport),
			setPeerRelay: (peer, peerRelay, hops) => rpcCall.setPeerRelay(peer, peerRelay, Array.isArray(hops) && hops.length ? hops : null),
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
			trustedKeyRevoke: (id, serverUrl) => rpcCall.trustedKeyRevoke(id || '', serverUrl || ''),
			trustedRequestReject: (nodeKey, serverUrl) => rpcCall.trustedRequestReject(nodeKey || '', serverUrl || ''),
			p2pStatus: () => rpcCall.p2pStatus(),
			p2pInit: (req = {}) => rpcCall.p2pInit(
				req.hostname || '',
				req.autoIpv6 !== false,
				Array.isArray(req.relays) ? req.relays : []
			),
			p2pInvite: (req = {}) => rpcCall.p2pInvite(
				Number(req.ttlSeconds || 3600),
				Boolean(req.autoApprove)
			),
			p2pJoin: (req = {}) => rpcCall.p2pJoin(
				req.invite || '',
				req.hostname || ''
			),
			p2pApprove: (req) => rpcCall.p2pApprove(typeof req === 'object' ? req?.nodeKey || '' : req || ''),
			p2pRevoke: (req) => rpcCall.p2pRevoke(typeof req === 'object' ? req?.nodeKey || '' : req || ''),
			p2pRecoveryExport: (req = {}) => rpcCall.p2pRecoveryExport(
				typeof req === 'string' ? req : req?.passphrase || ''
			),
			p2pRecoveryImport: (req = {}) => rpcCall.p2pRecoveryImport(
				req.recovery && typeof req.recovery === 'object' ? req.recovery : {},
				req.passphrase || '',
				req.hostname || '',
				req.autoIpv6 !== false,
				Array.isArray(req.relays) ? req.relays : [],
				Number(req.minVersion || 0)
			),
			exitUpstreamStatus: () => rpcCall.exitUpstreamStatus(),
			setExitUpstream: (req = {}) => rpcCall.setExitUpstream(
				Array.isArray(req.proxies) ? req.proxies : [],
				req.sub2proxy || '',
				req.mode || '',
				Array.isArray(req.dnsServers) ? req.dnsServers : []
			),
			rotateExitUpstream: () => rpcCall.rotateExitUpstream()
		};

		mountApp(shadow, mountEl, bridge).catch((error) => {
			console.error('Failed to load AckTier OpenWrt UI bundle:', error);
			mountEl.textContent = _('Failed to load AckTier OpenWrt UI bundle.');
		});

		return host;
	}
});
