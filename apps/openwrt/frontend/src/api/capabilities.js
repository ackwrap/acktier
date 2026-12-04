export function hasMethod(bridge, capability, method = capability) {
  return bridge.capabilities?.[capability] !== false && typeof bridge[method] === 'function';
}

export function canShowPolicy(bridge, hasPolicySlot, paired) {
  const policy = bridge.capabilities?.policy;
  if (policy === false) return false;
  if (hasPolicySlot) return true;
  return policy === 'trusted-node' && paired;
}

export function configGroups(bridge) {
  if (bridge.capabilities?.configuration === false || typeof bridge.configuration?.load !== 'function') return [];
  return bridge.configuration.groups.map((group) => ({
    ...group,
    fields: group.fields.filter((field) =>
      !field.capability || bridge.capabilities?.[field.capability] === true),
  })).filter((group) => group.fields.length);
}
