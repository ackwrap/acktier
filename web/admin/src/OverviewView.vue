<script setup>
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue';
import { api, copyableCode, fmtBytes, fmtTime } from '/admin/assets/api.js';
import { translateMessage as t } from '/admin/assets/i18n.js';
import { buildTopologyCanvas } from '/admin/assets/views_overview.js';
import { renderAuditRow } from '/admin/assets/views_audit.js';
import { vDomNodes } from './dom-nodes.js';

const props = defineProps({ updateChrome: { type: Function, required: true } });
const data = shallowRef(null);
const error = ref('');
const controller = new AbortController();

onMounted(async () => {
  try {
    const overview = await api('overview', { signal: controller.signal });
    data.value = overview;
    props.updateChrome(overview);
  } catch (err) {
    if (!controller.signal.aborted) error.value = err.message;
  }
});
onBeforeUnmount(() => controller.abort());

const authorization = computed(() => {
  const auth = data.value?.authorization;
  if (!auth) return null;

  const hoursLeft = Math.max(0, Math.round((Date.parse(auth.expiresAt) - Date.now()) / 3600000));
  return {
    ...auth,
    tone: auth.expired ? 'err' : hoursLeft < 24 ? 'warn' : 'ok',
    status: auth.expired
      ? t('Authorization expired (node data plane suspended)')
      : t('Valid · About {0} hour(s) remaining', hoursLeft),
    expiryLabel: t('Expires {0}', fmtTime(auth.expiresAt)),
    digestNodes: [copyableCode(auth.digest, t('Copy snapshot digest'), true)],
  };
});
const metrics = computed(() => {
  const counts = data.value?.counts || {};
  const relay = data.value?.relay || {};
  return [
    {
      label: t('Control stream online'),
      value: `${counts.membersOnline || 0} / ${counts.members || 0}`,
      detail: t("Based on the center's control-stream heartbeat"),
      icon: 'kpi-icon-online',
      href: '#nodes/status:member',
    },
    {
      label: t('Pending join requests'),
      value: counts.requests || 0,
      detail: t('Review keys and add to a draft'),
      icon: 'kpi-icon-requests',
      href: '#requests',
    },
    {
      label: t('Unsigned policy drafts'),
      value: counts.drafts || 0,
      detail: t('{0} available enrollment key(s)', counts.keysActive || 0),
      icon: 'kpi-icon-drafts',
      href: '#policy',
    },
    {
      label: t('Center relay'),
      value: t('{0} session(s)', relay.clients || 0),
      detail: t('Forwarded {0} frames ({1})', relay.frames || 0, fmtBytes(relay.bytes)),
      icon: 'kpi-icon-relay',
    },
  ];
});
const topology = computed(() => [buildTopologyCanvas(data.value?.topology)]);
const auditRows = computed(() => (data.value?.recentAudit || []).map(renderAuditRow));
</script>

<template>
  <div class="admin-view overview-view">
    <header class="page-head">
      <div>
        <h1>{{ t('Overview and coordination') }}</h1>
        <p>{{ t('Monitor signed authorization, member activity, and join requests.') }}</p>
      </div>
      <div class="toolbar-row">
        <a class="btn secondary" href="#requests">
          {{ data ? t('Join requests ({0})', data.counts?.requests || 0) : t('Join requests') }}
        </a>
        <a class="btn primary btn-upload icon-start" href="#publish">{{ t('Upload signed authorization') }}</a>
      </div>
    </header>

    <div v-if="error" class="callout error icon-start" role="alert">{{ error }}</div>
    <p v-else-if="!data" class="empty-state" role="status">{{ t('Loading overview…') }}</p>
    <template v-else>
      <div class="overview-brief">
        <section class="card overview-authorization">
          <div class="toolbar-row between">
            <h2>{{ t('Authorization status') }}</h2>
            <a class="badge ok icon-start overview-trust" href="#publish">
              {{ t('Root trust') }} · {{ t('Pinned') }}
            </a>
          </div>
          <template v-if="authorization">
            <div class="authorization-state" :class="authorization.tone">
              <strong>{{ authorization.status }}</strong>
              <time :datetime="authorization.expiresAt">{{ authorization.expiryLabel }}</time>
            </div>
            <dl class="kv-grid authorization-facts">
              <div>
                <dt>{{ t('Signed members / compiled rules') }}</dt>
                <dd>{{ t('{0} member(s) · {1} filter rule(s)', authorization.members, authorization.rules) }}</dd>
              </div>
              <div>
                <dt>{{ t('Snapshot SHA-256 digest') }}</dt>
                <dd v-dom-nodes="authorization.digestNodes"></dd>
              </div>
            </dl>
          </template>
          <div v-else class="callout warn icon-start">
            <strong>{{ t('No signed authorization published.') }}</strong>
            {{ t(' The owner key is pinned. To authorize members, verify their keys in Join requests, add them to a draft, export the policy, and run ') }}
            <code>acktierd owner sign</code>
            {{ t(' on the owner computer. Then open Publish authorization and upload ') }}
            <code>authorization.json</code>.
          </div>
        </section>

        <div class="kpi-grid overview-metrics">
          <article v-for="metric in metrics" :key="metric.icon" class="kpi-card">
            <div class="kpi-top">
              <a v-if="metric.href" class="card-link kpi-label" :href="metric.href">{{ metric.label }}</a>
              <span v-else class="kpi-label">{{ metric.label }}</span>
              <span class="kpi-glyph icon" :class="metric.icon" aria-hidden="true"></span>
            </div>
            <span class="kpi-value">{{ metric.value }}</span>
            <span class="kpi-foot">{{ metric.detail }}</span>
          </article>
        </div>
      </div>

      <section class="card form-stack overview-section">
        <div class="toolbar-row between">
          <h2>{{ t('Member and link topology') }}</h2>
          <a class="btn ghost sm" href="#nodes">{{ t('View all nodes') }}</a>
        </div>
        <div v-dom-nodes="topology"></div>
      </section>

      <section class="card form-stack overview-section">
        <div class="toolbar-row between">
          <h2>{{ t('Recent audit events') }}</h2>
          <a class="btn ghost sm" href="#audit">{{ t('View full audit log') }}</a>
        </div>
        <div v-if="auditRows.length" class="table-wrapper" tabindex="0" role="region" :aria-label="t('Recent actions')">
          <table class="tbl-audit">
            <thead>
              <tr>
                <th scope="col">{{ t('Time') }}</th>
                <th scope="col">{{ t('Actor') }}</th>
                <th scope="col">{{ t('Action') }}</th>
                <th scope="col">{{ t('Destination') }}</th>
                <th scope="col">{{ t('Result and details') }}</th>
              </tr>
            </thead>
            <tbody v-dom-nodes="auditRows"></tbody>
          </table>
        </div>
        <div v-else class="empty-state">{{ t('No audit events yet.') }}</div>
      </section>
    </template>
  </div>
</template>
