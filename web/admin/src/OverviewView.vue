<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import { api, fmtBytes, fmtTime } from './lib/api.js';
import { t } from './lib/i18n.js';
import { translateCenterMessage } from './i18n/center_messages.js';
import CenterMetrics from './CenterMetrics.vue';
import CenterTopology from './CenterTopology.vue';
import CopyPill from './components/CopyPill.vue';
import { useCenterOverview } from './useCenterOverview.js';

const props = defineProps({
  updateChrome: { type: Function, required: true },
  readOnly: Boolean,
});

const { data, error } = useCenterOverview(props.updateChrome);
const policy = ref(null);
const policyError = ref('');

if (props.readOnly) {
  const controller = new AbortController();
  onMounted(async () => {
    try {
      policy.value = (await api('policy/active', { signal: controller.signal })).snapshot;
    } catch (err) {
      if (!controller.signal.aborted) policyError.value = err.message;
    }
  });
  onBeforeUnmount(() => controller.abort());
}

const authorization = computed(() => data.value?.authorization);
const metrics = computed(() => {
  const counts = data.value?.counts || {};
  const relay = data.value?.relay || {};
  const auth = authorization.value;
  return [
    {
      label: t('Authorization status'),
      value: auth ? t(auth.expired ? 'Expired' : 'Active') : '—',
      detail: auth ? t('Expires {0}', fmtTime(auth.expiresAt)) : t('No signed authorization published.'),
      icon: 'shield',
      tone: !auth || auth.expired ? 'var(--status-warn)' : 'var(--status-ok)',
      href: props.readOnly ? '' : '#publish',
    },
    {
      label: t('Control stream online'),
      value: `${counts.membersOnline || 0} / ${counts.members || 0}`,
      detail: t("Based on the center's control-stream heartbeat"),
      icon: 'online',
      href: props.readOnly ? '' : '#nodes/status:member',
    },
    {
      label: t('Pending join requests'),
      value: counts.requests || 0,
      detail: props.readOnly ? '' : t('Verify the public key before granting access.'),
      icon: 'requests',
      tone: '#3b82f6',
      href: props.readOnly ? '' : '#requests',
    },
    {
      label: t('Access rules'),
      value: auth?.rules ?? 0,
      detail: t('{0} available enrollment key(s)', counts.keysActive || 0),
      icon: 'drafts',
      tone: 'var(--status-mesh)',
      href: props.readOnly ? '' : '#policy',
    },
    {
      label: t('Center relay'),
      value: t('{0} session(s)', relay.clients || 0),
      detail: t('Forwarded {0} frames ({1})', relay.frames || 0, fmtBytes(relay.bytes)),
      icon: 'relay',
      href: '#diagnostics',
    },
  ];
});

const auditRows = computed(() => (data.value?.recentAudit || []).map((row) => {
  const subject = row.action === 'authorization.publish' && /^v\d+$/.test(row.target || '')
    ? t('Authorization snapshot')
    : row.target || '';
  const note = String(row.action || '').startsWith('draft.')
    ? String(row.detail || '').replace(/^base=v\d+(?: +|$)/, '')
    : String(row.detail || '');
  return { ...row, subject, note: note ? translateCenterMessage(note) : '' };
}));
</script>

<template>
  <div class="admin-view overview-view">
    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <p v-else-if="!data" class="sheet pane-block sec-desc" role="status">{{ t('Loading overview…') }}</p>
    <template v-else>
      <CenterMetrics :items="metrics">
        <section class="sheet command-bar-sheet ov-cmd-slot num">
          <div class="command-bar ov-cmd-bar">
            <div class="ov-cmd-net">
              <strong class="ov-cmd-lbl">{{ t('Network') }}</strong>
              <CopyPill v-if="data.networkId" :text="data.networkId" :label="t('Copy network fingerprint')" truncate />
            </div>
            <div v-if="!readOnly" class="ov-cmd-acts">
              <a class="btn btn-sm" href="#requests">{{ t('Join requests ({0})', data.counts?.requests || 0) }}</a>
              <a class="btn btn-primary btn-sm" href="#publish">{{ t('Authorization') }}</a>
            </div>
          </div>
        </section>
      </CenterMetrics>

      <div v-if="authorization?.expired" class="callout-banner warn" role="status">
        {{ t('Authorization expired (node data plane suspended)') }}
      </div>

      <CenterTopology :nodes="data.topology?.nodes" :links="data.topology?.links" :center-node-key="data.topology?.centerNodeKey" :center-address="data.topology?.centerAddress" :signaling-only="data.relay?.signalingOnly === true" :read-only="readOnly" />

      <section class="sheet pane-block overview-section">
        <div class="sec-head-row">
          <h2 class="sec-heading">{{ t('Recent audit events') }}</h2>
          <a class="btn btn-sm" href="#audit">{{ t('View full audit log') }}</a>
        </div>

        <div v-if="auditRows.length" class="table-wrapper ov-audit-wrap" tabindex="0" role="region" :aria-label="t('Recent actions')">
          <table class="mesh-table num">
            <thead>
              <tr>
                <th scope="col">{{ t('Time') }}</th>
                <th scope="col">{{ t('Actor') }}</th>
                <th scope="col">{{ t('Action') }}</th>
                <th scope="col">{{ t('Destination') }}</th>
                <th scope="col">{{ t('Result and details') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(row, idx) in auditRows" :key="`${row.at}-${idx}`">
                <th scope="row" class="mono"><time :datetime="row.at">{{ fmtTime(row.at) }}</time></th>
                <td>{{ row.actor || '—' }}</td>
                <td><code class="mini-chip">{{ row.action }}</code></td>
                <td class="break-cell"><code v-if="row.subject">{{ row.subject }}</code><span v-else>—</span></td>
                <td>
                  <span class="state-pill" :class="row.result === 'success' ? 'ok' : 'err'">
                    {{ row.result === 'success' ? t('Success') : t('Failure') }}
                  </span>
                  <span v-if="row.note" class="audit-note"> {{ row.note }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="sec-desc">{{ t('No audit events yet.') }}</p>
      </section>

      <section v-if="authorization" class="sheet footer-bar-sheet">
        <footer class="meta-footer num">
          <span>{{ t('{0} member(s) · {1} filter rule(s)', authorization.members, authorization.rules) }}</span>
          <time :datetime="authorization.expiresAt">{{ t('Expires {0}', fmtTime(authorization.expiresAt)) }}</time>
          <span>{{ t('Snapshot SHA-256 digest') }}</span>
          <CopyPill v-if="authorization.digest" :text="authorization.digest" :label="t('Copy snapshot digest')" truncate />
        </footer>
      </section>

      <details v-if="readOnly" class="sheet pane-block">
        <summary class="sec-heading">{{ t('Active signed policy') }}</summary>
        <p v-if="policyError" class="callout-banner err">{{ policyError }}</p>
        <pre v-else-if="policy" class="mono snap-pre" tabindex="0">{{ JSON.stringify(policy, null, 2) }}</pre>
        <p v-else class="sec-desc">{{ t('No signed authorization has been published.') }}</p>
      </details>
    </template>
  </div>
</template>

<style scoped>
.ov-cmd-slot { grid-column: 1 / -1; }
.ov-cmd-bar { justify-content: space-between; }
.ov-cmd-net { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-width: 0; }
.ov-cmd-lbl { font-size: var(--text-sm); color: var(--text-main); white-space: nowrap; }
.ov-cmd-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
@container (min-width: 680px) and (max-width: 1119px) {
  .ov-cmd-slot { grid-column: auto; display: flex; flex-direction: column; }
  .ov-cmd-bar { flex: 1; flex-direction: column; align-items: stretch; justify-content: space-between; padding: 10px 13px; gap: 8px; }
  .ov-cmd-acts { justify-content: flex-end; }
}
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }
.ov-audit-wrap { margin-top: 4px; }
.break-cell { white-space: normal; word-break: break-all; overflow-wrap: anywhere; max-width: 240px; }
.audit-note { color: var(--text-muted); font-size: 0.78rem; }
.snap-pre { max-height: 30rem; overflow: auto; font-size: 0.78rem; margin: 12px 0 0; padding: 12px; border-radius: 10px; background: var(--bg-subtle); }
</style>
