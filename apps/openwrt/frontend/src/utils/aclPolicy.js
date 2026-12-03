// Pure policy utilities ported from AckTier Center WebUI (zero network/DOM dependencies).

export function aclProtocol(raw) {
  const name = String(raw ?? '').trim().toLowerCase();
  if (name === '' || name === '*') return '*';
  if (['any', 'tcp', 'udp', 'icmp'].includes(name)) return name === 'any' ? '*' : name;
  if (/^\d+$/.test(name) && Number(name) >= 0 && Number(name) <= 255) return String(Number(name));
  return '';
}

export function usesBusinessPorts(protocol) {
  const p = String(protocol || '*').toLowerCase();
  return ['tcp', 'udp', 'any', '*', '6', '17', '0'].includes(p);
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

export function splitACLTarget(raw) {
  const value = String(raw || '').trim();
  const colon = value.lastIndexOf(':');
  const head = colon > 0 ? value.slice(0, colon) : '';
  if (colon <= 0 || isIPv6OrPrefix(value) || bareSelectorPrefix.test(head)) {
    return { target: value, port: '', err: `Missing :port in "${value}"` };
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

// Scenario-driven ACL preset builder (ported from Center WebUI acl_values.js)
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
    return { prepend: [], append: [{ action: 'accept', proto: '*', src: ['*'], dst: ['*:*'] }] };
  }
  return { prepend: [], append: [] };
}

export function resolveSelectorMembers(policy, sel) {
  const s = String(sel || '').trim();
  const members = policy?.members || [];
  if (s === '*') return members;
  if (s.startsWith('group:')) {
    const seen = new Map();
    for (const item of policy?.acl?.groups?.[s] || []) {
      for (const m of resolveSelectorMembers(policy, item)) seen.set(m.id, m);
    }
    return [...seen.values()];
  }
  if (s.startsWith('tag:')) return members.filter((m) => (m.tags || []).includes(s));
  const nm = s.match(/^(?:node|id):(\d+)$/i);
  if (nm) {
    const found = members.find((m) => Number(m.id) === Number(nm[1]));
    return found ? [found] : [];
  }
  if (s.startsWith('nodekey:')) {
    const found = members.find((m) => m.nodeKey === s);
    return found ? [found] : [];
  }
  return [];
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

export function evaluateRuleDecision(policy, srcNodeId, dstTarget, proto, port) {
  if (!policy) return null;
  const srcId = Number(srcNodeId);
  if (!srcId || !(policy.members || []).some((m) => Number(m.id) === srcId)) return null;
  const rules = policy.acl?.acls || [];
  const pLower = String(proto || 'tcp').toLowerCase();

  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    const rProto = String(r.proto || '*').toLowerCase();
    const protoOk = !rProto || rProto === '*' || rProto === 'any' || rProto === pLower;
    if (!protoOk) continue;

    const srcMatch = (r.src || []).some((s) =>
      resolveSelectorMembers(policy, s).some((m) => Number(m.id) === srcId),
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
        return target === hostName || target === '*';
      }
      const targetId = Number(dstTarget.replace(/^node:/, ''));
      return resolveSelectorMembers(policy, target).some((m) => Number(m.id) === targetId);
    });
    if (!dstMatch) continue;
    return { allowed: (r.action || 'accept') === 'accept', ruleIndex: i + 1 };
  }
  return { allowed: false, ruleIndex: 0 };
}

export function evaluateAccessMatrix(draftPolicy, basePolicy, { srcNodeId, dstTarget, proto, port }) {
  const srcId = Number(srcNodeId);
  const targets = [];
  if (dstTarget) {
    if (dstTarget === 'autogroup:internet') {
      targets.push({ key: 'internet', name: 'Internet (Exit)', ip: '0.0.0.0/0', target: 'autogroup:internet' });
    } else if (dstTarget.startsWith('host:')) {
      const hname = dstTarget.slice(5);
      const cidr = draftPolicy?.acl?.hosts?.[hname] || basePolicy?.acl?.hosts?.[hname] || '';
      targets.push({ key: dstTarget, name: hname, ip: cidr, target: dstTarget });
    } else {
      const id = Number(dstTarget.replace(/^node:/, ''));
      const m = (draftPolicy?.members || []).find((x) => Number(x.id) === id);
      if (m) targets.push({ key: `node:${m.id}`, name: m.name, ip: m.ipv4 || `node:${m.id}`, target: `node:${m.id}` });
    }
  } else {
    for (const m of draftPolicy?.members || []) {
      if (Number(m.id) === srcId) continue;
      targets.push({ key: `node:${m.id}`, name: m.name, ip: m.ipv4 || `node:${m.id}`, target: `node:${m.id}` });
    }
    for (const [hname, cidr] of Object.entries(draftPolicy?.acl?.hosts || {})) {
      targets.push({ key: `host:${hname}`, name: hname, ip: cidr, target: `host:${hname}` });
    }
    targets.push({ key: 'internet', name: 'Internet (Exit)', ip: '0.0.0.0/0', target: 'autogroup:internet' });
  }

  return targets.map((row) => {
    const draft = evaluateRuleDecision(draftPolicy, srcId, row.target, proto, port);
    const published = basePolicy ? evaluateRuleDecision(basePolicy, srcId, row.target, proto, port) : null;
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
