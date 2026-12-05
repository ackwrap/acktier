// Shared pure ACL policy utilities used by Center Web UI and OpenWrt LuCI (zero DOM/network dependencies).

const overlaySelector = 'autogroup:overlay';

export const ACL_PORT_PRESETS = [
  { label: '* (All)', val: '*' },
  { label: 'HTTPS 443', val: '443' },
  { label: 'HTTP/S 80,443', val: '80,443' },
  { label: 'SSH 22', val: '22' },
  { label: 'SSH+HTTPS 22,443', val: '22,443' },
  { label: 'DNS 53', val: '53' },
  { label: 'SMB/RDP 445,3389', val: '445,3389' },
];

export function aclProtocol(raw) {
  const name = String(raw ?? '').trim().toLowerCase();
  if (name === '' || name === '*') return '*';
  if (['any', 'tcp', 'udp', 'icmp', 'gre'].includes(name)) return name === 'any' ? '*' : name;
  if (/^\d+$/.test(name) && Number(name) >= 0 && Number(name) <= 255) return String(Number(name));
  return '';
}

export function usesBusinessPorts(protocol) {
  const p = aclProtocol(protocol);
  return ['tcp', 'udp', '*', '6', '17', '0'].includes(p);
}

export function isIPv6Address(value) {
  const raw = String(value || '').trim();
  const zone = raw.indexOf('%');
  if (zone === raw.length - 1) return false;
  const ip = zone < 0 ? raw : raw.slice(0, zone);
  if (!ip.includes(':') || !/^[a-f0-9:.]+$/i.test(ip)) return false;
  try {
    new URL(`http://[${ip}]/`);
    return true;
  } catch {
    return false;
  }
}

export function isIPv6OrPrefix(value) {
  const raw = String(value || '').trim();
  if (isIPv6Address(raw)) return true;
  const slash = raw.lastIndexOf('/');
  if (slash < 0 || raw.includes('%')) return false;
  const bits = raw.slice(slash + 1);
  return /^(0|[1-9]\d{0,2})$/.test(bits) && Number(bits) <= 128 && isIPv6Address(raw.slice(0, slash));
}

export function isIPv4OrCidr(str) {
  return /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(String(str || '').trim());
}

const bareSelectorPrefix = /^(tag|group|node|id|nodekey|autogroup)$/i;
const hex64Re = /^(?:nodekey:|mkey:)?([0-9a-f]{64})$/i;

export function normalizeNodeKey(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = hex64Re.exec(s);
  if (m) return `nodekey:${m[1].toLowerCase()}`;
  return s.toLowerCase();
}

export function memberSelector(member) {
  if (!member) return '';
  const id = Number(member.id);
  if (Number.isInteger(id) && id > 0) return `node:${id}`;
  const nk = normalizeNodeKey(member.nodeKey);
  if (nk && nk.startsWith('nodekey:') && !/^nodekey:0+$/.test(nk)) return nk;
  const rawNk = String(member.nodeKey || '').trim();
  if (rawNk) return rawNk.startsWith('nodekey:') ? rawNk : `nodekey:${rawNk}`;
  return '';
}

export function memberMatchesSelector(member, sel) {
  if (!member) return false;
  const s = String(sel || '').trim();
  const id = Number(member.id);
  const nm = s.match(/^(?:node|id):(\d+)$/i);
  if (nm && Number.isInteger(id) && id > 0 && Number(nm[1]) === id) return true;
  if (s.toLowerCase().startsWith('nodekey:') && member.nodeKey) {
    return normalizeNodeKey(s) === normalizeNodeKey(member.nodeKey);
  }
  return false;
}

export function findMemberBySelector(members, sel) {
  return (members || []).find((m) => memberMatchesSelector(m, sel)) || null;
}

export function validBusinessPorts(ports) {
  const raw = String(ports || '').trim();
  if (raw === '*') return true;
  if (!raw) return false;
  return raw.split(',').every((part) => {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
    if (!m) return false;
    const first = Number(m[1]);
    const last = Number(m[2] ?? m[1]);
    return first >= 1 && last <= 65535 && first <= last;
  });
}

export function hasExplicitPort(raw) {
  const value = String(raw || '').trim();
  if (!value || value === '*') return false;
  if (value === '*:*') return true;
  if (isIPv4OrCidr(value) || isIPv6OrPrefix(value)) return false;
  const colon = value.lastIndexOf(':');
  if (colon <= 0) return false;
  const head = value.slice(0, colon);
  if (!head.includes(':') && bareSelectorPrefix.test(head)) return false;
  return validBusinessPorts(value.slice(colon + 1).trim());
}

export function splitACLTarget(raw) {
  const value = String(raw || '').trim();
  if (!value) return { target: '', port: '', err: 'Empty target' };
  if (value === '*' || value === '*:*') return { target: '*', port: '*', err: '' };
  if (isIPv4OrCidr(value) || isIPv6OrPrefix(value)) {
    return { target: value, port: '*', err: '' };
  }
  const colon = value.lastIndexOf(':');
  if (colon <= 0) {
    return { target: value, port: '*', err: '' };
  }
  const head = value.slice(0, colon);
  if (!head.includes(':') && bareSelectorPrefix.test(head)) {
    return { target: value, port: '*', err: '' };
  }
  const target = head.replace(/^[\[\]]+|[\[\]]+$/g, '').trim();
  const port = value.slice(colon + 1).trim();
  if (!validBusinessPorts(port)) {
    return { target, port, err: `Invalid port "${port}"` };
  }
  return { target, port, err: '' };
}

export function formatACLTarget(selector, ports = '*') {
  const cleanSel = String(selector || '*').trim().replace(/^[\[\]]+|[\[\]]+$/g, '');
  const cleanPorts = String(ports || '*').trim() || '*';
  const bracket = bareSelectorPrefix.test(cleanSel)
    || isIPv6OrPrefix(cleanSel)
    || isIPv6OrPrefix(`${cleanSel}:${cleanPorts}`);
  const head = bracket ? `[${cleanSel}]` : cleanSel;
  return `${head}:${cleanPorts}`;
}

export function parseCustomDstInput(rawInput, activePort = '*', portDisabled = false) {
  const raw = String(rawInput || '').trim();
  if (!raw) return '';
  if (portDisabled) {
    const { target, err } = splitACLTarget(raw);
    return formatACLTarget(err ? raw : target, '*');
  }
  if (hasExplicitPort(raw)) {
    const parsed = splitACLTarget(raw);
    return formatACLTarget(parsed.target, parsed.port);
  }
  return formatACLTarget(raw, activePort || '*');
}

export function splitGroupMembers(items, members = []) {
  const selectedNodes = [];
  const extra = [];
  const originalByCanonical = {};
  for (const raw of items || []) {
    const item = String(raw || '').trim();
    if (!item) continue;
    const mem = findMemberBySelector(members, item);
    const sel = mem ? memberSelector(mem) : '';
    if (sel) {
      if (!selectedNodes.includes(sel)) selectedNodes.push(sel);
      const list = (originalByCanonical[sel] ||= []);
      if (!list.includes(item)) list.push(item);
    } else if (!extra.includes(item)) {
      extra.push(item);
    }
  }
  return { selectedNodes, extra, originalByCanonical };
}

export function mergeGroupMembers(selectedNodes, extraItems = [], originalByCanonical = {}) {
  const out = [];
  const pushUnique = (val) => {
    const clean = String(val || '').trim();
    if (clean && !out.includes(clean)) out.push(clean);
  };
  for (const sel of selectedNodes || []) {
    const originals = originalByCanonical?.[sel];
    if (originals?.length) {
      for (const orig of originals) pushUnique(orig);
    } else {
      pushUnique(sel);
    }
  }
  for (const item of extraItems || []) pushUnique(item);
  return out;
}

export function describeAclPrincipal(raw, {
  members = [],
  groups = {},
  hosts = {},
  anyLabel = 'Any',
  internetLabel = 'Internet',
} = {}) {
  const clean = String(raw || '').trim();
  if (!clean || clean === '*') {
    return { kind: 'any', label: anyLabel, meta: '', raw: clean || '*' };
  }
  if (clean.toLowerCase() === 'autogroup:internet') {
    return { kind: 'internet', label: internetLabel, meta: '', raw: clean };
  }
  if (clean.toLowerCase() === overlaySelector) {
    return { kind: 'cidr', label: clean, meta: '', raw: clean };
  }
  if (clean.startsWith('group:')) {
    const count = (groups?.[clean] || []).length;
    return { kind: 'group', label: clean, meta: String(count), raw: clean };
  }
  if (clean.startsWith('tag:')) {
    return { kind: 'tag', label: clean, meta: '', raw: clean };
  }
  const mNode = clean.match(/^(?:node|id):(\d+)$/i);
  if (mNode) {
    const mem = (members || []).find((m) => Number(m.id) === Number(mNode[1]));
    return mem
      ? { kind: 'member', label: mem.name, meta: `#${mem.id}`, raw: clean }
      : { kind: 'member', label: `node:${mNode[1]}`, meta: '', raw: clean };
  }
  if (clean.toLowerCase().startsWith('nodekey:')) {
    const mem = findMemberBySelector(members, clean);
    if (mem) {
      return {
        kind: 'member',
        label: mem.name,
        meta: Number(mem.id) > 0 ? `#${mem.id}` : '',
        raw: clean,
      };
    }
    const hex = clean.slice(8);
    const short = hex.length > 12 ? `nodekey:${hex.slice(0, 6)}…${hex.slice(-4)}` : clean;
    return { kind: 'member', label: short, meta: '', raw: clean };
  }
  if (hosts && Object.hasOwn(hosts, clean)) {
    return { kind: 'host', label: clean, meta: hosts[clean], raw: clean };
  }
  return { kind: 'cidr', label: clean, meta: '', raw: clean };
}

export function describeAclTarget(raw, opts = {}) {
  const { target, port } = splitACLTarget(raw);
  const cleanPort = String(port || '*').trim() || '*';
  const base = describeAclPrincipal(target || '*', {
    ...opts,
    anyLabel: opts.anyTargetLabel || opts.anyLabel || 'Any',
  });
  return {
    ...base,
    port: cleanPort,
    wildcardPort: cleanPort === '*',
  };
}

export function formatAclToken(token, { members = [], groups = {}, internetLabel = 'Internet' } = {}) {
  const clean = String(token || '').trim();
  if (!clean || clean === '*' || clean === '*:*') return clean;

  if (/^autogroup:internet(?::(.+))?$/i.test(clean)) {
    const port = clean.split(':')[2];
    return port ? `${internetLabel}:${port}` : internetLabel;
  }

  const mNode = clean.match(/^(?:node|id):(\d+)(?::(.+))?$/i);
  if (mNode) {
    const mem = (members || []).find((m) => Number(m.id) === Number(mNode[1]));
    const name = mem ? `${mem.name} (node:${mNode[1]})` : `node:${mNode[1]}`;
    return mNode[2] ? `${name}:${mNode[2]}` : name;
  }

  const mKey = clean.match(/^(nodekey:[0-9a-zA-Z_-]+)(?::(.+))?$/i);
  if (mKey) {
    const baseSel = mKey[1];
    const port = mKey[2];
    const mem = findMemberBySelector(members, baseSel);
    let label;
    if (mem) {
      label = Number(mem.id) > 0 ? `${mem.name} (node:${mem.id})` : mem.name;
    } else {
      const hex = baseSel.slice(8);
      label = hex.length > 12 ? `nodekey:${hex.slice(0, 6)}…${hex.slice(-4)}` : baseSel;
    }
    return port ? `${label}:${port}` : label;
  }

  const mGrp = clean.match(/^(group:[^:]+)(?::(.+))?$/i);
  if (mGrp) {
    const gName = mGrp[1];
    const port = mGrp[2];
    const count = (groups?.[gName] || []).length;
    const base = `${gName} (${count})`;
    return port ? `${base}:${port}` : base;
  }

  return clean;
}

export function validatePrincipal(sel, { hosts = {}, groups = {} } = {}, isSrc = false) {
  const s = String(sel || '').trim();
  if (!s) return 'Empty selector';
  if (s === '*' || s.toLowerCase() === overlaySelector) return '';
  if (s.toLowerCase() === 'autogroup:internet') return isSrc ? 'autogroup:internet cannot be used as Src' : '';
  if (hosts && Object.hasOwn(hosts, s)) return '';
  if (s.startsWith('group:')) {
    return groups && Object.hasOwn(groups, s) ? '' : `Undefined group "${s}"`;
  }
  if (s.startsWith('tag:')) return s.length > 4 ? '' : 'Empty tag';
  if (/^(node|id):[1-9]\d*$/i.test(s)) return '';
  if (s.toLowerCase().startsWith('nodekey:')) {
    if (/^nodekey:[0-9a-f]{64}$/i.test(s) && !/^nodekey:0+$/i.test(s)) return '';
    if (s.length > 16) return '';
    return `Invalid nodekey selector "${s}"`;
  }
  if (isIPv4OrCidr(s) || isIPv6OrPrefix(s)) return '';
  return `Invalid selector "${s}" (use node:<id>, nodekey:<hex>, tag:, group:, host, or CIDR)`;
}

export function validateAclRule(rule, { hosts = {}, groups = {} } = {}) {
  const errs = [];
  const act = String(rule?.action || 'accept').trim().toLowerCase();
  if (act !== 'accept' && act !== 'drop') errs.push(`Invalid action "${rule?.action}"`);
  if (!aclProtocol(rule?.proto ?? '*')) errs.push(`Unsupported protocol "${rule?.proto}"`);
  if (!rule?.src?.length) errs.push('Src required');
  if (!rule?.dst?.length) errs.push('Dst required');
  for (const s of rule?.src || []) {
    const e = validatePrincipal(s, { hosts, groups }, true);
    if (e) errs.push(e);
  }
  for (const d of rule?.dst || []) {
    const { target, err } = splitACLTarget(d);
    if (err) errs.push(err);
    else {
      const e = validatePrincipal(target, { hosts, groups }, false);
      if (e) errs.push(e);
    }
  }
  return errs;
}

export function buildFullMeshRule() {
  return { action: 'accept', proto: '*', src: [overlaySelector], dst: [formatACLTarget(overlaySelector)] };
}

export function buildPresetRules(kind, opts = {}) {
  const source = String(opts.source ?? '*').trim() || '*';
  const target = String(opts.target ?? '').trim();
  if (kind === 'oneway') {
    if (!target) return { prepend: [], append: [] };
    const prepend = [{ action: 'drop', proto: '*', src: [target], dst: ['*:*'] }];
    const dst = [];
    if (opts.allowAccess !== false) dst.push(formatACLTarget(target, '*'));
    if (opts.allowInternet) dst.push('autogroup:internet:*');
    const append = dst.length ? [{ action: 'accept', proto: '*', src: [source], dst }] : [];
    return { prepend, append };
  }
  if (kind === 'exit') {
    return { prepend: [], append: [{ action: 'accept', proto: '*', src: [source], dst: ['autogroup:internet:*'] }] };
  }
  if (kind === 'mesh') {
    return { prepend: [], append: [buildFullMeshRule()] };
  }
  return { prepend: [], append: [] };
}

function protoNumbers(proto, family = null) {
  const raw = String(proto ?? '*').trim().toLowerCase();
  if (raw === 'icmpv6') return [58];
  const p = aclProtocol(raw);
  if (!p) return [];
  if (p === '*' || p === '0') return null;
  if (p === 'tcp' || p === '6') return [6];
  if (p === 'udp' || p === '17') return [17];
  if (p === 'icmp') {
    if (family === 'ipv4') return [1];
    if (family === 'ipv6') return [58];
    return [1, 58];
  }
  if (p === 'gre' || p === '47') return [47];
  if (/^\d+$/.test(p)) return [Number(p)];
  return [];
}

export function protoMatches(ruleProto, queryProto, family = null) {
  const rNums = protoNumbers(ruleProto);
  const qNums = protoNumbers(queryProto, family);
  if (rNums === null || qNums === null) return true;
  return rNums.some((n) => qNums.includes(n));
}

function ipv4ToBigInt(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || '').trim());
  if (!m) return null;
  let val = 0n;
  for (let i = 1; i <= 4; i++) {
    const oct = Number(m[i]);
    if (oct < 0 || oct > 255) return null;
    val = (val << 8n) | BigInt(oct);
  }
  return val;
}

function ipv6ToBigInt(rawIp) {
  const ip = String(rawIp || '').trim().split('%')[0].toLowerCase();
  if (!isIPv6Address(ip)) return null;
  const dbl = ip.indexOf('::');
  let left = [];
  let right = [];
  if (dbl >= 0) {
    const lRaw = ip.slice(0, dbl);
    const rRaw = ip.slice(dbl + 2);
    left = lRaw ? lRaw.split(':') : [];
    right = rRaw ? rRaw.split(':') : [];
  } else {
    left = ip.split(':');
  }
  const expandPart = (arr) => {
    const out = [];
    for (const seg of arr) {
      if (seg.includes('.')) {
        const v4 = ipv4ToBigInt(seg);
        if (v4 === null) return null;
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        out.push(parseInt(seg, 16));
      }
    }
    return out;
  };
  const lNums = expandPart(left);
  const rNums = expandPart(right);
  if (!lNums || !rNums) return null;
  const fill = 8 - lNums.length - rNums.length;
  if ((dbl < 0 && fill !== 0) || fill < 0) return null;
  const groups = [...lNums, ...new Array(fill).fill(0), ...rNums];
  let out = 0n;
  for (const g of groups) out = (out << 16n) | BigInt(g & 0xffff);
  return out;
}

export function ipMatchesCidr(ipStr, cidrOrIp) {
  const ip = String(ipStr || '').trim();
  const spec = String(cidrOrIp || '').trim();
  if (!ip || !spec) return false;

  const ipV4 = ipv4ToBigInt(ip);
  if (ipV4 !== null && isIPv4OrCidr(spec)) {
    const [netStr, bitsStr] = spec.split('/');
    const netV4 = ipv4ToBigInt(netStr);
    if (netV4 === null) return false;
    const bits = bitsStr === undefined ? 32 : Number(bitsStr);
    if (bits < 0 || bits > 32) return false;
    if (bits === 0) return true;
    const mask = ((1n << BigInt(bits)) - 1n) << BigInt(32 - bits);
    return (ipV4 & mask) === (netV4 & mask);
  }

  const ipV6 = ipv6ToBigInt(ip);
  if (ipV6 !== null && isIPv6OrPrefix(spec)) {
    const [netStr, bitsStr] = spec.split('/');
    const netV6 = ipv6ToBigInt(netStr);
    if (netV6 === null) return false;
    const bits = bitsStr === undefined ? 128 : Number(bitsStr);
    if (bits < 0 || bits > 128) return false;
    if (bits === 0) return true;
    const mask = ((1n << BigInt(bits)) - 1n) << BigInt(128 - bits);
    return (ipV6 & mask) === (netV6 & mask);
  }
  return false;
}

function memberHasFamily(m, family) {
  if (!family) return true;
  return family === 'ipv4' ? Boolean(String(m?.ipv4 || '').trim()) : Boolean(String(m?.ipv6 || '').trim());
}

function overlayContains(overlay, ip) {
  if (!overlay) return false;
  const ipv4 = ipv4ToBigInt(ip);
  const last = ipv4ToBigInt(overlay.ipv4LastSubnet);
  if (ipv4 !== null && last !== null) {
    const first = ipv4ToBigInt(String(overlay.ipv4Pool || '').split('/')[0]);
    return first !== null && ipv4 >= first && ipv4 <= (last | 255n);
  }
  return ipMatchesCidr(ip, overlay.ipv4Pool) || ipMatchesCidr(ip, overlay.ipv6Pool);
}

export function resolveSelectorMembers(policy, sel, family = null) {
  const s = String(sel || '').trim();
  const members = policy?.members || [];
  if (s === '*') return members.filter((m) => memberHasFamily(m, family));
  if (s.toLowerCase() === overlaySelector) {
    return members.filter((m) =>
      (family !== 'ipv6' && overlayContains(policy.overlay, m.ipv4))
      || (family !== 'ipv4' && overlayContains(policy.overlay, m.ipv6)),
    );
  }
  if (s.startsWith('group:')) {
    const seen = new Map();
    for (const item of policy?.acl?.groups?.[s] || []) {
      for (const m of resolveSelectorMembers(policy, item, family)) {
        seen.set(memberSelector(m) || m.id || m.name, m);
      }
    }
    return [...seen.values()];
  }
  if (s.startsWith('tag:')) {
    return members.filter((m) => (m.tags || []).includes(s) && memberHasFamily(m, family));
  }
  const found = findMemberBySelector(members, s);
  if (found) return memberHasFamily(found, family) ? [found] : [];

  const hosts = policy?.acl?.hosts || {};
  const cidr = Object.hasOwn(hosts, s) ? hosts[s] : s;
  if (family === 'ipv4') {
    return isIPv4OrCidr(cidr) ? members.filter((m) => m.ipv4 && ipMatchesCidr(m.ipv4, cidr)) : [];
  }
  if (family === 'ipv6') {
    return isIPv6OrPrefix(cidr) ? members.filter((m) => m.ipv6 && ipMatchesCidr(m.ipv6, cidr)) : [];
  }
  if (isIPv4OrCidr(cidr) || isIPv6OrPrefix(cidr)) {
    return members.filter(
      (m) => (m.ipv4 && ipMatchesCidr(m.ipv4, cidr)) || (m.ipv6 && ipMatchesCidr(m.ipv6, cidr)),
    );
  }
  return [];
}

export function computeRuleReach(rule, policy, { internetLabel = 'Internet', lanLabel = 'LAN' } = {}) {
  const srcSet = new Set();
  for (const s of rule?.src || []) {
    for (const m of resolveSelectorMembers(policy, s)) {
      srcSet.add(memberSelector(m) || m.id || m.name);
    }
  }
  let hasInternet = false;
  let hasHost = false;
  const dstSet = new Set();
  const hosts = policy?.acl?.hosts || {};
  for (const d of rule?.dst || []) {
    const { target } = splitACLTarget(d);
    if (target.toLowerCase() === 'autogroup:internet') hasInternet = true;
    else if (target.toLowerCase() !== overlaySelector && Object.hasOwn(hosts, target)) hasHost = true;
    else {
      for (const m of resolveSelectorMembers(policy, target)) {
        dstSet.add(memberSelector(m) || m.id || m.name);
      }
    }
  }
  const parts = [];
  if (dstSet.size) parts.push(`${dstSet.size}`);
  if (hasHost) parts.push(lanLabel);
  if (hasInternet) parts.push(internetLabel);
  return `${srcSet.size} → ${parts.join(' + ') || '0'}`;
}

function portMatches(spec, portNum, proto) {
  if (!usesBusinessPorts(proto)) return true;
  if (spec === '*') return true;
  const p = Number(portNum);
  if (!p) return false;
  for (const part of String(spec).split(',')) {
    const trimmed = part.trim();
    if (trimmed.includes('-')) {
      const [lo, hi] = trimmed.split('-').map(Number);
      if (p >= lo && p <= hi) return true;
    } else if (Number(trimmed) === p) {
      return true;
    }
  }
  return false;
}

export function evaluateRuleDecision(policy, srcSelOrId, dstTarget, proto, port, family = null) {
  if (!policy) return null;
  const members = policy.members || [];
  const srcMember = typeof srcSelOrId === 'number' || /^\d+$/.test(String(srcSelOrId))
    ? members.find((m) => Number(m.id) === Number(srcSelOrId))
    : findMemberBySelector(members, String(srcSelOrId));
  if (!srcMember) return null;
  const srcKey = memberSelector(srcMember);
  const rules = policy.acl?.acls || [];
  const pLower = String(proto || 'tcp').toLowerCase();

  const evalInFamily = (fam) => {
    if (fam && !memberHasFamily(srcMember, fam)) return { allowed: false, ruleIndex: 0 };
    for (let i = 0; i < rules.length; i++) {
      const r = rules[i];
      let f = fam;
      if (dstTarget.startsWith('host:')) {
        const hostName = dstTarget.slice(5);
        const hostVal = policy?.acl?.hosts?.[hostName];
        const hostFamily = isIPv6OrPrefix(hostVal) ? 'ipv6' : isIPv4OrCidr(hostVal) ? 'ipv4' : fam;
        if (hostFamily && !memberHasFamily(srcMember, hostFamily)) continue;
        f = hostFamily || fam;
      }
      if (!protoMatches(r.proto || '*', pLower, f)) continue;

      const srcMatch = (r.src || []).some((s) =>
        resolveSelectorMembers(policy, s, f).some((m) => memberSelector(m) === srcKey),
      );
      if (!srcMatch) continue;

      const dstMatch = (r.dst || []).some((d) => {
        const { target, port: specPort } = splitACLTarget(d);
        if (!portMatches(specPort || '*', port, pLower)) return false;
        if (dstTarget === 'autogroup:internet') {
          return target.toLowerCase() === 'autogroup:internet' || target === '*';
        }
        if (dstTarget.startsWith('host:')) {
          const hostName = dstTarget.slice(5);
          const hostVal = policy?.acl?.hosts?.[hostName];
          if (target.toLowerCase() === overlaySelector) return overlayContains(policy.overlay, hostVal?.split('/')[0]);
          if (target === hostName || target === '*') return true;
          if (hostVal && (isIPv4OrCidr(target) || isIPv6OrPrefix(target))) {
            const hostIp = String(hostVal).split('/')[0].trim();
            return ipMatchesCidr(hostIp, target);
          }
          return false;
        }
        return resolveSelectorMembers(policy, target, f).some((m) => memberMatchesSelector(m, dstTarget));
      });
      if (!dstMatch) continue;
      return { allowed: (r.action || 'accept') === 'accept', ruleIndex: i + 1 };
    }
    const dstMember = findMemberBySelector(members, dstTarget);
    const icmp = pLower === 'icmp' || (fam === 'ipv4' && pLower === '1')
      || (fam === 'ipv6' && (pLower === 'icmpv6' || pLower === '58'));
    const allowed = !!fam && icmp && !!dstMember && memberHasFamily(dstMember, fam);
    return { allowed, ruleIndex: 0 };
  };

  if (family) return evalInFamily(family);
  if (dstTarget !== 'autogroup:internet' && !dstTarget.startsWith('host:')) {
    const dstMember = findMemberBySelector(members, dstTarget);
    if (dstMember) {
      if (memberHasFamily(srcMember, 'ipv4') && memberHasFamily(dstMember, 'ipv4')) {
        return evalInFamily('ipv4');
      }
      if (memberHasFamily(srcMember, 'ipv6') && memberHasFamily(dstMember, 'ipv6')) {
        return evalInFamily('ipv6');
      }
      if (memberHasFamily(srcMember, 'ipv4') || memberHasFamily(srcMember, 'ipv6')
        || memberHasFamily(dstMember, 'ipv4') || memberHasFamily(dstMember, 'ipv6')) {
        return { allowed: false, ruleIndex: 0 };
      }
    }
  }
  return evalInFamily(null);
}

export function evaluateAccessMatrix(draftPolicy, basePolicy, { srcNodeId, dstTarget, proto, port }) {
  const members = draftPolicy?.members || [];
  const srcMember = /^\d+$/.test(String(srcNodeId))
    ? members.find((m) => Number(m.id) === Number(srcNodeId))
    : findMemberBySelector(members, String(srcNodeId));
  const srcKey = memberSelector(srcMember);

  const targets = [];
  const pushMemberTargets = (m) => {
    const sel = memberSelector(m);
    const v4 = String(m.ipv4 || '').trim();
    const v6 = String(m.ipv6 || '').trim();
    if (v4 && v6) {
      targets.push({ key: `${sel}:v4`, name: `${m.name} (IPv4)`, ip: v4, target: sel, family: 'ipv4' });
      targets.push({ key: `${sel}:v6`, name: `${m.name} (IPv6)`, ip: v6, target: sel, family: 'ipv6' });
    } else if (v4) {
      targets.push({ key: sel, name: m.name, ip: v4, target: sel, family: 'ipv4' });
    } else if (v6) {
      targets.push({ key: sel, name: m.name, ip: v6, target: sel, family: 'ipv6' });
    } else {
      targets.push({ key: sel || m.name, name: m.name, ip: sel, target: sel, family: null });
    }
  };

  if (dstTarget) {
    if (dstTarget === 'autogroup:internet') {
      targets.push({ key: 'internet', name: 'Internet (Exit)', ip: '0.0.0.0/0', target: 'autogroup:internet', family: 'ipv4' });
    } else if (dstTarget.startsWith('host:')) {
      const hname = dstTarget.slice(5);
      const cidr = draftPolicy?.acl?.hosts?.[hname] || basePolicy?.acl?.hosts?.[hname] || '';
      const fam = isIPv6OrPrefix(cidr) ? 'ipv6' : isIPv4OrCidr(cidr) ? 'ipv4' : null;
      targets.push({ key: dstTarget, name: hname, ip: cidr, target: dstTarget, family: fam });
    } else {
      const m = findMemberBySelector(members, dstTarget);
      if (m) pushMemberTargets(m);
    }
  } else {
    for (const m of members) {
      const sel = memberSelector(m);
      if (sel && sel === srcKey) continue;
      pushMemberTargets(m);
    }
    for (const [hname, cidr] of Object.entries(draftPolicy?.acl?.hosts || {})) {
      const fam = isIPv6OrPrefix(cidr) ? 'ipv6' : isIPv4OrCidr(cidr) ? 'ipv4' : null;
      targets.push({ key: `host:${hname}`, name: hname, ip: cidr, target: `host:${hname}`, family: fam });
    }
    targets.push({ key: 'internet', name: 'Internet (Exit)', ip: '0.0.0.0/0', target: 'autogroup:internet', family: 'ipv4' });
  }

  return targets.map((row) => {
    const draft = evaluateRuleDecision(draftPolicy, srcKey, row.target, proto, port, row.family || null);
    const published = basePolicy ? evaluateRuleDecision(basePolicy, srcKey, row.target, proto, port, row.family || null) : null;
    const changed = Boolean(published && draft && (published.allowed !== draft.allowed || published.ruleIndex !== draft.ruleIndex));
    return { ...row, published, draft, changed };
  });
}

function sameArr(a, b) {
  const aa = [...(a || [])].map(String).sort();
  const bb = [...(b || [])].map(String).sort();
  return aa.length === bb.length && aa.every((v, i) => v === bb[i]);
}

export function computePolicyDiff(basePolicy, nextPolicy) {
  if (!basePolicy) {
    return {
      hasActive: false,
      added: nextPolicy?.members || [],
      removed: [],
      changed: [],
      rulesBefore: 0,
      rulesAfter: nextPolicy?.acl?.acls?.length || 0,
      rulesChanged: true,
      groupsChanged: Object.keys(nextPolicy?.acl?.groups || {}).length > 0,
      hostsChanged: Object.keys(nextPolicy?.acl?.hosts || {}).length > 0,
      dnsChanged: true,
      stunChanged: Boolean(nextPolicy?.stunAddr || nextPolicy?.stunAltAddr),
    };
  }
  const baseByKey = new Map((basePolicy.members || []).map((m) => [m.nodeKey || `id:${m.id}`, m]));
  const nextByKey = new Map((nextPolicy.members || []).map((m) => [m.nodeKey || `id:${m.id}`, m]));

  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, nm] of nextByKey.entries()) {
    const bm = baseByKey.get(k);
    if (!bm) {
      added.push(nm);
    } else {
      const fields = [];
      if (bm.name !== nm.name) fields.push('name');
      if (bm.ipv4 !== nm.ipv4) fields.push('ipv4');
      if ((bm.ipv6 || '') !== (nm.ipv6 || '')) fields.push('ipv6');
      if (!sameArr(bm.tags, nm.tags)) fields.push('tags');
      if (!sameArr(bm.routes, nm.routes)) fields.push('routes');
      if (fields.length) changed.push({ member: nm, fields });
    }
  }
  for (const [k, bm] of baseByKey.entries()) {
    if (!nextByKey.has(k)) removed.push(bm);
  }

  const rulesBefore = basePolicy.acl?.acls?.length || 0;
  const rulesAfter = nextPolicy.acl?.acls?.length || 0;
  const rulesChanged = JSON.stringify(basePolicy.acl?.acls || []) !== JSON.stringify(nextPolicy.acl?.acls || []);
  const groupsChanged = JSON.stringify(basePolicy.acl?.groups || {}) !== JSON.stringify(nextPolicy.acl?.groups || {});
  const hostsChanged = JSON.stringify(basePolicy.acl?.hosts || {}) !== JSON.stringify(nextPolicy.acl?.hosts || {});
  const dnsChanged = JSON.stringify(basePolicy.dns || {}) !== JSON.stringify(nextPolicy.dns || {});
  const stunChanged = (basePolicy.stunAddr || '') !== (nextPolicy.stunAddr || '')
    || (basePolicy.stunAltAddr || '') !== (nextPolicy.stunAltAddr || '');

  return {
    hasActive: true,
    added,
    removed,
    changed,
    rulesBefore,
    rulesAfter,
    rulesChanged,
    groupsChanged,
    hostsChanged,
    dnsChanged,
    stunChanged,
  };
}
