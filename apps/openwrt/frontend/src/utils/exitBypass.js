// Validation, normalization, and summary helpers for Exit Direct Exceptions:
// - exitBypass: IPv4 / IPv6 / CIDR entries
// - exitBypassDomains: suffix ('baidu.com', '.cn'), exact ('full:foo.com'), keyword ('keyword:bar')
// - exitBypassCn: boolean one-click China mainland bypass
// - exitBypassDns: optional custom direct DNS servers (IPv4, IPv6, IPv4:port, [IPv6]:port)

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const KEYWORD_CHARS_RE = /^[a-z0-9.-]+$/;

export function splitBypassTokens(raw) {
  return String(raw || '')
    .split(/[\s,;，；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function isValidIpv4(ip) {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return false;
  return ip.split('.').every((octet) => {
    if (octet.length > 1 && octet.startsWith('0')) return false;
    const n = Number(octet);
    return n >= 0 && n <= 255;
  });
}

export function isValidIpv6(ip) {
  if (!ip || !ip.includes(':') || ip.includes(':::')) return false;
  const halves = ip.split('::');
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let v4Tail = false;
  if (right.length && right[right.length - 1].includes('.')) {
    if (!isValidIpv4(right[right.length - 1])) return false;
    right.pop();
    v4Tail = true;
  } else if (halves.length === 1 && left.length && left[left.length - 1].includes('.')) {
    if (!isValidIpv4(left[left.length - 1])) return false;
    left.pop();
    v4Tail = true;
  }
  const maxGroups = v4Tail ? 6 : 8;
  const validHex = (g) => /^[0-9a-fA-F]{1,4}$/.test(g);
  if (!left.every(validHex) || !right.every(validHex)) return false;
  const count = left.length + right.length;
  return halves.length === 2 ? count < maxGroups : count === maxGroups;
}

export function isValidBypassIpCidr(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  const parts = s.split('/');
  if (parts.length > 2) return false;
  const ip = parts[0];
  const v4 = isValidIpv4(ip);
  const v6 = !v4 && isValidIpv6(ip);
  if (!v4 && !v6) return false;
  if (parts.length === 1) return true;
  if (!/^\d{1,3}$/.test(parts[1])) return false;
  const bits = Number(parts[1]);
  return bits > 0 && bits <= (v6 ? 128 : 32);
}

function isValidDomainLabels(domain) {
  if (!domain || domain.length > 253) return false;
  if (isValidBypassIpCidr(domain) || normalizeBypassDnsEntry(domain) !== null) return false;
  const labels = domain.split('.');
  if (labels.some((label) => !DNS_LABEL_RE.test(label))) return false;
  return /[a-z]/.test(labels[labels.length - 1]);
}

function isValidKeywordToken(token) {
  if (!token || token.length < 2 || token.length > 253 || token.includes('..')) return false;
  if (!KEYWORD_CHARS_RE.test(token) || !/[a-z0-9]/.test(token)) return false;
  return token.split('.').every((seg) => !seg || (!seg.startsWith('-') && !seg.endsWith('-')));
}

export function normalizeBypassDomainRule(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s.includes('://') || /[\s/?#@[\]]/.test(s)) return null;

  let probe = s;
  for (const pfx of ['full:', 'keyword:', '=']) {
    if (probe.startsWith(pfx)) {
      probe = probe.slice(pfx.length);
      break;
    }
  }
  const probeTrim = probe.endsWith('.') ? probe.slice(0, -1) : probe;
  if (isValidBypassIpCidr(probeTrim) || normalizeBypassDnsEntry(probeTrim) !== null) return null;

  if (s.startsWith('full:') || s.startsWith('=')) {
    let body = s.startsWith('full:') ? s.slice(5) : s.slice(1);
    if (body.endsWith('..')) return null;
    if (body.endsWith('.')) body = body.slice(0, -1);
    if (!body || body.includes(':')) return null;
    return isValidDomainLabels(body) ? `full:${body}` : null;
  }

  if (s.startsWith('keyword:')) {
    let token = s.slice('keyword:'.length);
    if (token.endsWith('..')) return null;
    if (token.endsWith('.')) token = token.slice(0, -1);
    if (token.includes(':')) return null;
    return isValidKeywordToken(token) ? `keyword:${token}` : null;
  }

  if (s.endsWith('..')) return null;
  let body = s.endsWith('.') ? s.slice(0, -1) : s;
  if (body.startsWith('*.')) body = body.slice(2);
  else if (body.startsWith('.')) body = body.slice(1);

  if (!body || body.includes('*') || body.includes(':')) return null;
  if (!isValidDomainLabels(body)) return null;
  return body.includes('.') ? body : `.${body}`;
}

export function looksLikeDomainCandidate(raw) {
  const s = String(raw || '').trim();
  if (!s) return false;
  if (normalizeBypassDomainRule(s) !== null) return true;
  return /^(?:full:|keyword:|=|\*\.)/i.test(s);
}

function isValidPort(portStr) {
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const n = Number(portStr);
  return n >= 1 && n <= 65535;
}

export function normalizeBypassDnsEntry(raw) {
  const s = String(raw || '').trim();
  if (!s || s.includes('/') || s.includes('://') || /\s/.test(s)) return null;

  const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(s);
  if (bracketed) {
    const [, ip6, port] = bracketed;
    if (!isValidIpv6(ip6)) return null;
    if (port !== undefined) {
      return isValidPort(port) ? `[${ip6.toLowerCase()}]:${Number(port)}` : null;
    }
    return ip6.toLowerCase();
  }

  const v4Match = /^((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?$/.exec(s);
  if (v4Match) {
    const [, ip4, port] = v4Match;
    if (!isValidIpv4(ip4)) return null;
    if (port !== undefined) {
      return isValidPort(port) ? `${ip4}:${Number(port)}` : null;
    }
    return ip4;
  }

  if (isValidIpv6(s)) return s.toLowerCase();
  return null;
}

export function countExitBypassRules({ exitBypass = [], exitBypassDomains = [], exitBypassCn = false } = {}) {
  return (exitBypass?.length || 0) + (exitBypassDomains?.length || 0) + (exitBypassCn ? 1 : 0);
}

export function collectExitBypassItems({ exitBypass = [], exitBypassDomains = [], exitBypassCn = false } = {}, t) {
  const out = [];
  if (exitBypassCn) out.push(t?.exitBypassCnShort || 'CN');
  if (Array.isArray(exitBypass)) out.push(...exitBypass);
  if (Array.isArray(exitBypassDomains)) out.push(...exitBypassDomains);
  return out;
}

export function formatExitBypassPreview(state = {}, t = {}) {
  const items = collectExitBypassItems(state, t);
  const dns = Array.isArray(state.exitBypassDns) ? state.exitBypassDns : [];
  if (!items.length && !dns.length) return t.exitBypassEmpty || '';
  let summary = items.length <= 3
    ? items.join(', ')
    : `${items.slice(0, 3).join(', ')} +${items.length - 3}`;
  if (dns.length) {
    const dnsText = `DNS: ${dns.join(', ')}`;
    summary = summary ? `${summary} (${dnsText})` : dnsText;
  }
  return summary;
}

export function formatExitBypassAdvBadge({ domains = [], bypassCn = false, directDns = [] } = {}, t = {}) {
  const parts = [];
  if (bypassCn) {
    parts.push(domains.length ? (t.exitBypassAdvCnPrefix || 'CN') : (t.exitBypassCnShort || 'CN'));
  }
  if (domains.length === 1) {
    parts.push(t.exitBypassAdvDomainOne || '1 domain');
  } else if (domains.length > 1) {
    parts.push((t.exitBypassAdvDomainMany || '{0} domains').replace('{0}', String(domains.length)));
  }
  if (!parts.length && directDns.length > 0) {
    parts.push(`DNS ×${directDns.length}`);
  }
  if (parts.length > 0) {
    return { active: true, text: parts.join(' + ') };
  }
  return { active: false, text: t.exitBypassAdvExpandHint || 'Click to configure' };
}

export function validateExitBypassUpdate(bypass, bypassDomains, bypassCn, bypassDns) {
  const isObj = Boolean(bypass && !Array.isArray(bypass) && typeof bypass === 'object');
  const nextIps = isObj ? bypass.exitBypass : bypass;
  const nextDomains = isObj ? bypass.exitBypassDomains : bypassDomains;
  const nextCn = isObj ? bypass.exitBypassCn : bypassCn;
  const nextDns = isObj ? bypass.exitBypassDns : bypassDns;
  const out = {};
  if (Array.isArray(nextIps)) {
    out.exitBypass = [];
    for (const raw of nextIps) {
      const item = String(raw || '').trim();
      if (!isValidBypassIpCidr(item)) return { error: `invalid exitBypass entry: ${raw}` };
      if (!out.exitBypass.some((x) => x.toLowerCase() === item.toLowerCase())) out.exitBypass.push(item);
    }
  }
  if (Array.isArray(nextDomains)) {
    out.exitBypassDomains = [];
    for (const raw of nextDomains) {
      const norm = normalizeBypassDomainRule(raw);
      if (!norm) return { error: `invalid exitBypassDomains entry: ${raw}` };
      if (!out.exitBypassDomains.includes(norm)) out.exitBypassDomains.push(norm);
    }
  }
  if (typeof nextCn === 'boolean') out.exitBypassCn = nextCn;
  if (Array.isArray(nextDns)) {
    out.exitBypassDns = [];
    for (const raw of nextDns) {
      const norm = normalizeBypassDnsEntry(raw);
      if (!norm) return { error: `invalid exitBypassDns entry: ${raw}` };
      if (!out.exitBypassDns.some((x) => x.toLowerCase() === norm.toLowerCase())) out.exitBypassDns.push(norm);
    }
  }
  return out;
}
