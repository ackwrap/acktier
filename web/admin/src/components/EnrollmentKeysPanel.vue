<script setup>
import { computed, onMounted, ref } from 'vue';
import SharedEnrollmentKeysPanel from '../../../shared/EnrollmentKeysPanel.vue';
import { api, confirmAction, downloadFile, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  isManaged: { type: Boolean, default: true },
});

const emit = defineEmits(['changed']);

const keys = ref([]);
const serverUrl = ref('');
const loading = ref(true);
const loadErr = ref('');
let listRequest = 0;

function deriveNodeServerUrl(center) {
  const scheme = center?.useTLS ? 'https' : 'http';
  const pub = String(center?.publicHost || '').trim();
  if (pub) {
    if (/^https?:\/\//i.test(pub)) return pub.replace(/\/+$/, '');
    const relayPort = /:(\d+)$/.exec(String(center?.relayAddr || '').trim())?.[1];
    if (relayPort && !pub.includes(':') && !((scheme === 'https' && relayPort === '443') || (scheme === 'http' && relayPort === '80'))) {
      return `${scheme}://${pub}:${relayPort}`;
    }
    return `${scheme}://${pub}`;
  }
  const relay = String(center?.relayAddr || '').trim();
  if (relay) {
    const portMatch = /:(\d+)$/.exec(relay);
    const port = portMatch ? portMatch[1] : '';
    const hostPart = portMatch ? relay.slice(0, portMatch.index) : relay;
    const isWildcard = !hostPart || hostPart === '0.0.0.0' || hostPart === '::' || hostPart === '[::]';
    const host = isWildcard ? (typeof window !== 'undefined' ? window.location.hostname : '127.0.0.1') : hostPart;
    return port ? `${scheme}://${host}:${port}` : `${scheme}://${host}`;
  }
  return typeof window !== 'undefined' ? window.location.origin : '';
}

const labels = computed(() => ({
  title: t('Enrollment keys'),
  subtitle: t('An enrollment key permits a join request. A signed authorization grants access to the data plane.'),
  quickBtn: props.isManaged ? t('Quick direct join command') : t('Quick join command'),
  quickNotePrefix: 'quick-join',
  createBtn: t('Custom key…'),
  searchPlaceholder: t('Search enrollment keys…'),
  searchAria: t('Search enrollment keys'),
  filterAria: t('Filter key status'),
  allStatuses: t('All statuses'),
  stateActive: t('Available'),
  stateUsed: t('Used'),
  stateExpired: t('Expired'),
  stateRevoked: t('Revoked'),
  loading: t('Loading enrollment keys…'),
  colNoteId: t('Note and ID'),
  colStatus: t('Status'),
  colTypeUses: t('Type and uses'),
  colExpires: t('Expires'),
  colActions: t('Actions'),
  notProvided: t('Not provided'),
  typeDirect: t('One-time invitation (direct join)'),
  typeReusable: t('Reusable'),
  typeSingle: t('Single use'),
  formatUses: (n) => t(' · {0} use(s)', n),
  revoke: t('Revoke'),
  emptyNoMatch: t('No enrollment keys match the filters.'),
  emptyDefault: t('No enrollment keys yet. Create a time-limited key to start.'),
  createTitle: t('Create enrollment key'),
  noteLabel: t('Note (required)'),
  notePlaceholder: t('For example, office NAS enrollment'),
  enrollTypeLabel: t('Enrollment type'),
  enrollTypeRequest: t('Enrollment request code (approval required)'),
  enrollTypeDirect: t('One-time invitation (direct join)'),
  directHint: t('The first device to use this invitation joins as a regular member under the current policy.'),
  ttlDirectLabel: t('Validity in hours (1–24)'),
  ttlNormalLabel: t('Validity in hours (1–720)'),
  preset1h: t('1 hour'),
  preset24h: t('24 hours'),
  preset7d: t('7 days'),
  preset30d: t('30 days'),
  reusableLabel: t('Allow reuse until expiry. Leave unchecked for a single-use key.'),
  cancel: t('Cancel'),
  generateBtn: t('Generate key'),
  revealTitle: t('Enrollment key created'),
  revealWarn: t('Copy the key now. You cannot view it again after closing this dialog.'),
  keyLabel: t('Enrollment key'),
  copyKeyLabel: t('Copy new enrollment key'),
  joinCmdLabel: t('Node join command. Replace <CENTER_NODE_URL> with the center\'s node listener URL.'),
  joinCmdReadyLabel: t('Run this command on the target node to join immediately:'),
  copyJoinCmdLabel: t('Copy node join command'),
  trustActionLabel: t('Download trust.json'),
  close: t('Close'),
  copy: t('Copy'),
  copied: t('Copied'),
  copyFailed: t('Copy failed'),
}));

async function loadKeys() {
  const request = ++listRequest;
  loading.value = true;
  loadErr.value = '';
  try {
    const [list, ov] = await Promise.all([
      api('keys'),
      api('overview').catch(() => null),
    ]);
    if (request === listRequest) {
      keys.value = list || [];
      if (ov?.center) serverUrl.value = deriveNodeServerUrl(ov.center);
    }
  } catch (err) {
    if (request === listRequest) loadErr.value = err.message;
  } finally {
    if (request === listRequest) loading.value = false;
  }
}

async function createKey({ label, ttlHours, reusable, direct }) {
  const res = await api('keys', {
    method: 'POST',
    body: { label, ttlHours, reusable, direct },
  });
  return res.key || '';
}

async function onKeyCreated() {
  await loadKeys();
  emit('changed');
}

async function revokeKey(k) {
  const ok = await confirmAction({
    title: t('Revoke enrollment key'),
    message: t('Revoke enrollment key {0} now?', k.label || k.id),
    detail: t('This key can no longer submit requests. Signed memberships stay active.'),
    confirmText: t('Confirm revocation'),
  });
  if (!ok) return;
  try {
    await api(`keys/${encodeURIComponent(k.id)}/revoke`, { method: 'POST' });
    toast(t('Enrollment key revoked'));
    await loadKeys();
    emit('changed');
  } catch (err) {
    toast(err.message, true);
  }
}

async function handleDownloadTrust() {
  try {
    await downloadFile('trust', 'trust.json');
    toast(t('Downloaded trust.json for node provisioning'));
  } catch (err) {
    toast(err.message, true);
  }
}

function onCopied(_text, label) {
  toast(label ? t('{0} copied', label) : t('Copied'));
}

function onCopyError(err) {
  toast(err?.message || t('Copy failed'), true);
}

onMounted(loadKeys);
</script>

<template>
  <SharedEnrollmentKeysPanel
    :keys="keys"
    :loading="loading"
    :error="loadErr"
    :allow-direct-invite="isManaged"
    :server-url="serverUrl"
    :show-trust-action="true"
    :create-key="createKey"
    :revoke-key="revokeKey"
    :format-expires="fmtTime"
    :labels="labels"
    @created="onKeyCreated"
    @copy="onCopied"
    @copy-error="onCopyError"
    @trust-action="handleDownloadTrust"
  />
</template>
