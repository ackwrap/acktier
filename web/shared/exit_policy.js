const defaultRoute = '0.0.0.0/0';
const publicKey = /^(?:nodekey:|mkey:)?([0-9a-fA-F]{64})$/;

function keySelector(key) {
  const hex = publicKey.exec(key.trim())?.[1];
  return hex && !/^0+$/.test(hex) ? `nodekey:${hex.toLowerCase()}` : '';
}

export function policyWithIPv4Exit(policy, gatewayKey, selectedKeys) {
  const members = policy.members || [];
  const gateway = members.find((member) => member.nodeKey === gatewayKey);
  const ipv4 = gateway?.ipv4?.trim();
  const memberKeys = new Set(members.map((member) => member.nodeKey));
  const acl = policy.acl || {};
  const hosts = acl.hosts || {};
  const sources = [...new Set(selectedKeys.map(keySelector))];
  const gatewaySelector = keySelector(gatewayKey);
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ipv4) || Object.hasOwn(hosts, ipv4) ||
    !sources.length || selectedKeys.some((key) => !memberKeys.has(key)) ||
    sources.some((key) => !key || key === gatewaySelector || Object.hasOwn(hosts, key))) {
    return null;
  }

  const rules = acl.acls || [];
  const added = [];
  for (const [proto, dst] of [['*', 'autogroup:internet:*'], ['udp', `${ipv4}:53`]]) {
    const covered = new Set(rules
      .filter((rule) => (rule.action || 'accept') === 'accept' &&
        (rule.proto || '*') === proto && rule.dst?.includes(dst))
      .flatMap((rule) => rule.src || []));
    const src = sources.filter((key) => !covered.has(key));
    if (src.length) added.push({ action: 'accept', proto, src, dst: [dst] });
  }

  const routes = gateway.routes || [];
  if (routes.includes(defaultRoute) && !added.length) return policy;
  return {
    ...policy,
    members: routes.includes(defaultRoute) ? members : members.map((member) =>
      member === gateway ? { ...member, routes: [...routes, defaultRoute] } : member),
    // Earlier matches, including explicit denies, keep their precedence.
    acl: { ...acl, acls: [...rules, ...added] },
  };
}
