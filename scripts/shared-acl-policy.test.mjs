import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildPresetRules,
  computeRuleReach,
  evaluateAccessMatrix,
  formatAclToken,
  memberSelector,
  mergeGroupMembers,
  parseCustomDstInput,
  protoMatches,
  splitACLTarget,
  splitGroupMembers,
  usesBusinessPorts,
  validateAclRule,
} from '../web/shared/acl_policy.js';

const nkA = 'a'.repeat(64);
const nkB = 'b'.repeat(64);
const unknownNk = 'f'.repeat(64);

const sampleMembers = [
  { id: 1, name: 'edge-hk', ipv4: '10.77.77.2', nodeKey: `nodekey:${nkA}`, tags: ['tag:exit'] },
  { name: 'trusted-node', ipv4: '10.77.77.3', nodeKey: `nodekey:${nkB}`, tags: ['tag:ops'] },
];

test('formatAclToken resolves node:<id>, nodekey:<hex>, autogroup:internet, and groups', () => {
  const groups = { 'group:ops': [`nodekey:${nkB}`] };
  assert.equal(formatAclToken('node:1:443', { members: sampleMembers, groups }), 'edge-hk (node:1):443');
  assert.equal(formatAclToken(`nodekey:${nkA}`, { members: sampleMembers, groups }), 'edge-hk (node:1)');
  assert.equal(formatAclToken(`nodekey:${nkB}:22`, { members: sampleMembers, groups }), 'trusted-node:22');
  assert.equal(
    formatAclToken(`nodekey:${unknownNk}`, { members: sampleMembers, groups }),
    'nodekey:ffffff…ffff',
  );
  assert.equal(
    formatAclToken('autogroup:internet:*', { members: sampleMembers, groups, internetLabel: '公网' }),
    '公网:*',
  );
  assert.equal(formatAclToken('group:ops:443', { members: sampleMembers, groups }), 'group:ops (1):443');
});

test('memberSelector prefers node:<id> when id exists and falls back to nodekey:<hex>', () => {
  assert.equal(memberSelector(sampleMembers[0]), 'node:1');
  assert.equal(memberSelector(sampleMembers[1]), `nodekey:${nkB}`);
});

test('validateAclRule enforces backend compiler rules', () => {
  const ctx = { hosts: { 'office-lan': '192.168.10.0/24' }, groups: { 'group:ops': ['node:1'] } };
  assert.deepEqual(
    validateAclRule({ action: 'accept', proto: 'tcp', src: ['group:ops'], dst: ['office-lan:443'] }, ctx),
    [],
  );
  assert.ok(
    validateAclRule({ action: 'deny', proto: 'tcp', src: ['*'], dst: ['*:*'] }, ctx).some((e) => e.includes('Invalid action')),
  );
  assert.ok(
    validateAclRule({ action: 'accept', proto: '*', src: ['autogroup:internet'], dst: ['*:*'] }, ctx).some((e) => e.includes('cannot be used as Src')),
  );
  assert.ok(
    validateAclRule({ action: 'accept', proto: '*', src: ['edge-hk'], dst: ['*:*'] }, ctx).some((e) => e.includes('Invalid selector')),
  );
  assert.ok(
    validateAclRule({ action: 'accept', proto: '*', src: ['group:missing'], dst: ['*:*'] }, ctx).some((e) => e.includes('Undefined group')),
  );
});

test('parseCustomDstInput preserves explicit ports and combines bare targets with active port', () => {
  assert.equal(parseCustomDstInput('10.77.77.2:53', '*', false), '10.77.77.2:53');
  assert.equal(parseCustomDstInput('192.168.1.0/24', '80,443', false), '192.168.1.0/24:80,443');
  assert.equal(parseCustomDstInput('2001:db8::1', '443', false), '[2001:db8::1]:443');
  assert.equal(parseCustomDstInput('10.77.77.2:53', '443', true), '10.77.77.2:*');
});

test('buildPresetRules, computeRuleReach, and evaluateAccessMatrix handle nodekey members', () => {
  const oneway = buildPresetRules('oneway', { target: `nodekey:${nkB}`, source: '*', allowAccess: true, allowInternet: true });
  assert.equal(oneway.prepend[0].action, 'drop');
  assert.deepEqual(oneway.prepend[0].src, [`nodekey:${nkB}`]);
  assert.deepEqual(oneway.append[0].dst, [`nodekey:${nkB}:*`, 'autogroup:internet:*']);

  const policy = {
    members: sampleMembers,
    acl: {
      groups: {},
      hosts: { lan: '192.168.1.0/24' },
      acls: [
        { action: 'accept', proto: 'udp', src: [`nodekey:${nkA}`], dst: [`nodekey:${nkB}:53`, 'lan:53'] },
      ],
    },
  };
  assert.equal(computeRuleReach(policy.acl.acls[0], policy), '1 → 1 + LAN');
  const rows = evaluateAccessMatrix(policy, null, {
    srcNodeId: `nodekey:${nkA}`,
    dstTarget: '',
    proto: 'udp',
    port: '53',
  });
  const peerRow = rows.find((r) => r.target === `nodekey:${nkB}`);
  assert.equal(peerRow.draft.allowed, true);
  assert.equal(peerRow.draft.ruleIndex, 1);
  const netRow = rows.find((r) => r.target === 'autogroup:internet');
  assert.equal(netRow.draft.allowed, false);
});

test('bare targets match compiler.go and invalid explicit ports fail', () => {
  const ctx = { hosts: { 'office-lan': '192.168.10.0/24' }, groups: { 'group:ops': ['node:1'] } };
  for (const dst of ['node:2', '10.77.0.5', '2001:db8::1', 'autogroup:internet', 'office-lan']) {
    assert.deepEqual(splitACLTarget(dst).err, '');
    assert.deepEqual(validateAclRule({ action: 'accept', proto: '*', src: ['*'], dst: [dst] }, ctx), [], dst);
  }
  assert.ok(validateAclRule({ action: 'accept', proto: 'tcp', src: ['*'], dst: ['node:2:443,'] }, ctx).length > 0);
  assert.ok(validateAclRule({ action: 'accept', proto: 'tcp', src: ['*'], dst: ['10.77.0.5:99999'] }, ctx).length > 0);
  assert.equal(parseCustomDstInput('node:2', '443', false), 'node:2:443');
});

test('splitGroupMembers normalizes nodekey members and preserves extras', () => {
  const res = splitGroupMembers([`nodekey:${nkA}`, `nodekey:${unknownNk}`, 'tag:admin'], sampleMembers);
  assert.deepEqual(res.selectedNodes, ['node:1']);
  assert.deepEqual(res.extra, [`nodekey:${unknownNk}`, 'tag:admin']);
});

test('evaluateAccessMatrix honors CIDR drop rules and numeric protocol 6 (TCP)', () => {
  const policy = {
    members: sampleMembers,
    acl: {
      groups: {},
      hosts: {},
      acls: [
        { action: 'drop', proto: '6', src: ['10.77.77.0/24'], dst: ['10.77.77.3:443'] },
        { action: 'accept', proto: '*', src: ['*'], dst: ['*:*'] },
      ],
    },
  };
  const rows = evaluateAccessMatrix(policy, null, {
    srcNodeId: '1',
    dstTarget: `nodekey:${nkB}`,
    proto: 'tcp',
    port: '443',
  });
  assert.equal(rows[0].draft.allowed, false);
  assert.equal(rows[0].draft.ruleIndex, 1);
});

test('padded numeric protocols normalize before port/match checks', () => {
  assert.equal(usesBusinessPorts('006'), true);
  assert.equal(usesBusinessPorts('017'), true);
  assert.equal(usesBusinessPorts('000'), true);
  assert.equal(usesBusinessPorts('001'), false);
  assert.equal(protoMatches('006', 'tcp'), true);
});

test('mergeGroupMembers preserves unchanged nodekey selectors while allowing additions', () => {
  const split = splitGroupMembers([`nodekey:${nkA}`, 'tag:admin'], sampleMembers);
  assert.deepEqual(split.selectedNodes, ['node:1']);
  const unchanged = mergeGroupMembers(split.selectedNodes, split.extra, split.originalByCanonical);
  assert.deepEqual(unchanged, [`nodekey:${nkA}`, 'tag:admin']);
  const added = mergeGroupMembers([...split.selectedNodes, `nodekey:${nkB}`], split.extra, split.originalByCanonical);
  assert.deepEqual(added, [`nodekey:${nkA}`, `nodekey:${nkB}`, 'tag:admin']);
});

test('evaluateAccessMatrix separates IPv4 and IPv6 decisions on dual-stack peers', () => {
  const dualMembers = [
    { id: 1, name: 'edge-hk', ipv4: '10.77.77.2', ipv6: 'fd4a::2', nodeKey: `nodekey:${nkA}` },
    { id: 2, name: 'peer-dual', ipv4: '10.77.77.3', ipv6: 'fd4a::3', nodeKey: `nodekey:${nkB}` },
  ];
  const policy = {
    members: dualMembers,
    acl: {
      groups: {},
      hosts: {},
      acls: [{ action: 'accept', proto: 'tcp', src: ['fd4a::/64'], dst: ['[fd4a::3]:443'] }],
    },
  };
  const rows = evaluateAccessMatrix(policy, null, {
    srcNodeId: '1',
    dstTarget: 'node:2',
    proto: 'tcp',
    port: '443',
  });
  const v4 = rows.find((r) => r.ip === '10.77.77.3');
  const v6 = rows.find((r) => r.ip === 'fd4a::3');
  assert.equal(v4.draft.allowed, false);
  assert.equal(v6.draft.allowed, true);
});

test('ICMPv6 (58) rule does not block IPv4 ICMP in dual-stack access preview', () => {
  assert.equal(protoMatches('58', 'icmp', 'ipv4'), false);
  assert.equal(protoMatches('58', 'icmp', 'ipv6'), true);
  const dualMembers = [
    { id: 1, name: 'edge-hk', ipv4: '10.77.77.2', ipv6: 'fd4a::2', nodeKey: `nodekey:${nkA}` },
    { id: 2, name: 'peer-dual', ipv4: '10.77.77.3', ipv6: 'fd4a::3', nodeKey: `nodekey:${nkB}` },
  ];
  const policy = {
    members: dualMembers,
    acl: {
      groups: {},
      hosts: {},
      acls: [
        { action: 'drop', proto: '58', src: ['*'], dst: ['*:*'] },
        { action: 'accept', proto: 'icmp', src: ['*'], dst: ['*:*'] },
      ],
    },
  };
  const rows = evaluateAccessMatrix(policy, null, {
    srcNodeId: '1',
    dstTarget: 'node:2',
    proto: 'icmp',
    port: '',
  });
  const v4 = rows.find((r) => r.ip === '10.77.77.3');
  const v6 = rows.find((r) => r.ip === 'fd4a::3');
  assert.equal(v4.draft.allowed, true);
  assert.equal(v4.draft.ruleIndex, 2);
  assert.equal(v6.draft.allowed, false);
  assert.equal(v6.draft.ruleIndex, 1);
});
