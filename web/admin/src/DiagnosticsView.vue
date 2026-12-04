<script setup>
import { computed, ref, watch } from 'vue';
import { natLabels } from '../../shared/nat.js';
import { policyVersionText } from '../../shared/policy_version.js';
import { formatPathDelivery } from '../../shared/topology_edges.js';
import CopyPill from './components/CopyPill.vue';
import CenterMetrics from './CenterMetrics.vue';
import { fmtBytes, fmtTime } from './lib/api.js';
import { t } from './lib/i18n.js';
import { useCenterOverview } from './useCenterOverview.js';

const props = defineProps({ updateChrome: { type: Function, required: true } });
const { data, error, reload } = useCenterOverview(props.updateChrome);
const authorizationVersion = computed(() => {
  const auth = data.value?.authorization;
  return policyVersionText(auth?.versionText ?? auth?.version);
});

const refreshing = ref(false);
const nodeQuery = ref('');
const linkQuery = ref('');
const linkProto = ref('all');
const pageSize = 25;
const page = ref(1);
const tableRegion = ref(null);

watch([linkQuery, linkProto], () => {
  page.value = 1;
});

async function handleRefresh() {
  if (refreshing.value) return;
  refreshing.value = true;
  try {
    await reload();
  } finally {
    refreshing.value = false;
  }
}

const links = computed(() => {
  const topology = data.value?.topology;
  const nodes = new Map((topology?.nodes || []).map((node) => [node.key, node.name]));
  return (topology?.links || [])
    .map((link) => ({
      ...link,
      from: nodes.get(link.a) || '',
      to: nodes.get(link.b) || '',
      forwardDeliveryText: formatPathDelivery(link.pathDelivery),
      reverseDeliveryText: formatPathDelivery(link.reversePathDelivery),
    }))
    .sort((a, b) => a.costMs - b.costMs);
});

const avgRttMs = computed(() => {
  const measured = links.value.filter((l) => Number(l.rttMs) > 0);
  if (!measured.length) return 0;
  return measured.reduce((acc, l) => acc + Number(l.rttMs), 0) / measured.length;
});

const topoNodes = computed(() => {
  const list = data.value?.topology?.nodes || [];
  return [...list].sort((a, b) => {
    if (Boolean(a.online) !== Boolean(b.online)) return a.online ? -1 : 1;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
});

const filteredNodes = computed(() => {
  const q = nodeQuery.value.trim().toLowerCase();
  if (!q) return topoNodes.value;
  return topoNodes.value.filter((n) => {
    const nat = natLabels(n.nat?.type ? n.nat : null, t);
    const hay = `${n.name || ''} ${n.ip || ''} ${nat.type} ${nat.mapping} ${nat.filtering}`.toLowerCase();
    return hay.includes(q);
  });
});

const filteredLinks = computed(() => {
  const q = linkQuery.value.trim().toLowerCase();
  return links.value.filter((link) => {
    if (linkProto.value !== 'all' && String(link.proto || '').toLowerCase() !== linkProto.value) return false;
    if (!q) return true;
    const hay = `${link.from} ${link.to} ${link.proto || ''}`.toLowerCase();
    return hay.includes(q);
  });
});

const pageCount = computed(() => Math.max(1, Math.ceil(filteredLinks.value.length / pageSize)));
watch(pageCount, (count) => {
  page.value = Math.min(page.value, count);
});
const visibleLinks = computed(() => filteredLinks.value.slice((page.value - 1) * pageSize, page.value * pageSize));

function turnPage(delta) {
  page.value = Math.max(1, Math.min(pageCount.value, page.value + delta));
  tableRegion.value?.scrollTo({ top: 0 });
}

const healthWarnings = computed(() => {
  const out = [];
  const auth = data.value?.authorization;
  const center = data.value?.center || {};
  if (auth?.expired) {
    out.push({ tone: 'err', text: t('Signed authorization is expired. Publish or renew authorization so nodes can communicate.') });
  }
  if (!center.stunAddr) {
    out.push({ tone: 'warn', text: t('STUN is disabled on this center; nodes cannot run STUN NAT type probes against this server.') });
  } else if (!center.stunAltAddr) {
    out.push({ tone: 'warn', text: t('Only primary STUN is enabled; enable secondary STUN (-stun-alt) for full NAT mapping and filtering detection.') });
  }
  return out;
});

const metrics = computed(() => {
  const relay = data.value?.relay || {};
  const counts = data.value?.counts || {};
  const auth = data.value?.authorization;
  return [
    {
      label: t('Control stream online'),
      value: `${counts.membersOnline || 0} / ${counts.members || 0}`,
      detail: counts.requests ? t('{0} pending join request(s)', counts.requests) : (auth ? t(auth.expired ? 'Expired' : 'Active') : t('No signed authorization published.')),
      icon: 'online',
    },
    {
      label: t('Reported links'),
      value: links.value.length,
      detail: avgRttMs.value > 0 ? t('Avg RTT {0} ms', avgRttMs.value.toFixed(1)) : undefined,
      icon: 'online',
      tone: '#3b82f6',
    },
    {
      label: t('Center relay'),
      value: t('{0} session(s)', relay.clients || 0),
      detail: relay.signalingOnly ? t('Signaling only') : t('Data relay active'),
      icon: 'relay',
      tone: 'var(--status-mesh)',
    },
    {
      label: t('Relayed traffic'),
      value: fmtBytes(relay.bytes || 0),
      detail: t('{0} forwarded frames', relay.frames || 0),
      icon: 'relay',
    },
  ];
});

function nodeNat(node) {
  return natLabels(node?.nat?.type ? node.nat : null, t);
}
</script>

<template>
  <div class="admin-view diagnostics-view">
    <div v-if="error" class="callout-banner err" role="alert">{{ error }}</div>
    <p v-else-if="!data" class="sheet pane-block sec-desc" role="status">{{ t('Loading diagnostics…') }}</p>
    <template v-else>
      <CenterMetrics :items="metrics" />

      <!-- Control Center + STUN/Relay Health Diagnostics -->
      <div class="diag-top-grid">
        <section class="sheet pane-block diag-card">
          <h2 class="sec-heading">{{ t('Control center') }}</h2>
          <dl class="kv-list num">
            <div class="kv-row">
              <dt class="kv-key">{{ t('Network ID') }}</dt>
              <dd class="kv-val"><CopyPill v-if="data.networkId" :text="data.networkId" truncate /></dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t('Signing mode') }}</dt>
              <dd class="kv-val">
                <span class="state-pill ok">
                  {{ data.ownerMode === 'managed' ? t('Managed signing') : data.ownerMode === 'trusted-node' ? t('Trusted node · Read-only') : data.ownerMode }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t('Authorization status') }}</dt>
              <dd class="kv-val">
                <span v-if="data.authorization" class="state-pill" :class="data.authorization.expired ? 'err' : 'ok'">
                  {{ t(data.authorization.expired ? 'Expired' : 'Active') }}<template v-if="authorizationVersion"> · #{{ authorizationVersion }}</template>
                </span>
                <span v-else class="sec-desc">{{ t('No signed authorization published.') }}</span>
              </dd>
            </div>
            <div class="kv-row"><dt class="kv-key">{{ t('NetMap revision') }}</dt><dd class="kv-val">#{{ data.revision }}</dd></div>
            <div class="kv-row"><dt class="kv-key">{{ t('Server time') }}</dt><dd class="kv-val">{{ fmtTime(data.serverTime) }}</dd></div>
          </dl>
        </section>

        <section class="sheet pane-block diag-card">
          <div class="card-head-row">
            <h2 class="sec-heading">{{ t('Connectivity & STUN diagnostics') }}</h2>
            <button type="button" class="btn btn-sm" :disabled="refreshing" @click="handleRefresh">
              {{ t('Refresh diagnostics') }}
            </button>
          </div>
          <dl class="kv-list num">
            <div class="kv-row">
              <dt class="kv-key">{{ t('Node relay endpoint') }}</dt>
              <dd class="kv-val endpoint-val">
                <code class="mono">{{ data.center?.relayAddr || '—' }}</code>
                <span class="state-pill" :class="data.center?.useTLS ? 'ok' : 'warn'">
                  {{ data.center?.useTLS ? t('TLS enabled') : t('Plaintext HTTP') }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t('Center data relay') }}</dt>
              <dd class="kv-val">
                <span class="state-pill" :class="data.center?.disableRelayData ? 'warn' : 'ok'">
                  {{ data.center?.disableRelayData ? t('Signaling only') : t('Data relay active') }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t('Primary STUN') }}</dt>
              <dd class="kv-val">
                <code v-if="data.center?.stunAddr" class="mono">{{ data.center.stunAddr }}</code>
                <span v-else class="state-pill warn">{{ t('Not enabled') }}</span>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t('Secondary STUN') }}</dt>
              <dd class="kv-val">
                <code v-if="data.center?.stunAltAddr" class="mono">{{ data.center.stunAltAddr }}</code>
                <span v-else class="state-pill off">{{ t('Not enabled') }}</span>
              </dd>
            </div>
          </dl>

          <div v-if="healthWarnings.length" class="health-notes">
            <div v-for="(w, i) in healthWarnings" :key="i" class="callout-banner" :class="w.tone">{{ w.text }}</div>
          </div>
          <div v-else class="callout-banner ok">{{ t('All center diagnostics checks look healthy.') }}</div>
        </section>
      </div>

      <!-- Node NAT & Relay Capabilities Matrix -->
      <section class="sheet pane-block">
        <header class="card-head-row diag-head">
          <div>
            <h2 class="sec-heading">{{ t('Node NAT & relay diagnostics') }}</h2>
            <p class="sec-desc">{{ t('Reported NAT mapping, inbound filtering behavior, and relay eligibility per node.') }}</p>
          </div>
          <input
            v-model="nodeQuery"
            type="search"
            class="field-input diag-search"
            :placeholder="t('Search nodes or NAT type…')"
            :aria-label="t('Search nodes or NAT type…')"
          />
        </header>

        <div v-if="filteredNodes.length" class="table-wrapper diag-tbl" tabindex="0" role="region" :aria-label="t('Node NAT & relay diagnostics')">
          <table class="mesh-table num">
            <thead>
              <tr>
                <th scope="col">{{ t('Node') }}</th>
                <th scope="col">{{ t('Overlay IPv4') }}</th>
                <th scope="col">{{ t('Role') }}</th>
                <th scope="col">{{ t('Reported IPv4 NAT') }}</th>
                <th scope="col">{{ t('UDP mapping') }}</th>
                <th scope="col">{{ t('UDP inbound filtering') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="n in filteredNodes" :key="n.key">
                <th scope="row">
                  <span class="node-name-cell">
                    <span class="dot" :class="n.online ? 'ok' : 'off'"></span>
                    <span>{{ n.name }}</span>
                  </span>
                </th>
                <td><code class="mono">{{ n.ip || '—' }}</code></td>
                <td>
                  <span class="state-pill" :class="n.canRelay ? 'ok' : 'off'">
                    {{ n.canRelay ? t('Relay capable') : t('Standard') }}
                  </span>
                </td>
                <td>{{ n.nat?.type ? nodeNat(n).type : t('No current NAT report') }}</td>
                <td class="sec-desc">{{ n.nat?.type ? nodeNat(n).mapping : '—' }}</td>
                <td class="sec-desc">{{ n.nat?.type ? nodeNat(n).filtering : '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="sec-desc">
          {{ topoNodes.length ? t('No matching nodes') : t('No nodes have joined this network yet.') }}
        </p>
      </section>

      <!-- Reported Links Matrix -->
      <section class="sheet pane-block">
        <header class="card-head-row diag-head">
          <div>
            <h2 class="sec-heading">{{ t('Reported links') }}</h2>
            <p class="sec-desc">{{ t('Links and measurements reported by devices to the center.') }}</p>
          </div>
          <div class="link-filters">
            <div class="seg-control" role="radiogroup" :aria-label="t('Protocol')">
              <button
                v-for="pr in ['all', 'udp', 'hy2', 'anytls', 'tcp']"
                :key="pr"
                type="button"
                class="seg-option"
                :class="{ active: linkProto === pr }"
                @click="linkProto = pr"
              >
                {{ pr === 'all' ? t('All protocols') : pr.toUpperCase() }}
              </button>
            </div>
            <input
              v-model="linkQuery"
              type="search"
              class="field-input diag-search"
              :placeholder="t('Search links by node or protocol…')"
              :aria-label="t('Search links by node or protocol…')"
            />
          </div>
        </header>

        <div v-if="visibleLinks.length" ref="tableRegion" class="table-wrapper diag-tbl" tabindex="0" role="region" :aria-label="t('Reported links')">
          <table class="mesh-table num">
            <thead>
              <tr>
                <th scope="col">{{ t('Source') }}</th>
                <th scope="col">{{ t('Destination') }}</th>
                <th scope="col">{{ t('Protocol') }}</th>
                <th scope="col">RTT</th>
                <th scope="col">{{ t('Packet loss') }}</th>
                <th scope="col">{{ t('Path cost') }}</th>
                <th scope="col">{{ t('Sent / delivered') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="link in visibleLinks" :key="`${link.a}/${link.b}`">
                <th scope="row">{{ link.from || '—' }}</th>
                <td>{{ link.to || '—' }}</td>
                <td><code class="mini-chip">{{ link.proto?.toUpperCase() || '—' }}</code></td>
                <td>{{ link.rttMs > 0 ? `${link.rttMs.toFixed(1)} ms` : '—' }}</td>
                <td>{{ Number.isFinite(link.loss) ? `${(link.loss * 100).toFixed(1)}%` : '—' }}</td>
                <td>{{ link.costMs > 0 ? `${link.costMs.toFixed(1)} ms` : '—' }}</td>
                <td class="sec-desc">
                  <div>
                    <div v-if="link.forwardDeliveryText">→ {{ link.forwardDeliveryText }}</div>
                    <div v-if="link.reverseDeliveryText">← {{ link.reverseDeliveryText }}</div>
                    <span v-if="!link.forwardDeliveryText && !link.reverseDeliveryText">—</span>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="sec-desc">
          {{ links.length ? t('No matching links') : t('No device links have been reported yet.') }}
        </p>

        <div v-if="pageCount > 1" class="pager-row">
          <span class="sec-desc" role="status">{{ t('Page {0} of {1}', page, pageCount) }}</span>
          <div class="pager-btns">
            <button type="button" class="btn btn-sm" :disabled="page === 1" @click="turnPage(-1)">{{ t('Previous') }}</button>
            <button type="button" class="btn btn-sm" :disabled="page === pageCount" @click="turnPage(1)">{{ t('Next') }}</button>
          </div>
        </div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.diag-top-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-items: stretch;
}
@container (min-width: 960px) {
  .diag-top-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.diag-card { display: flex; flex-direction: column; gap: 12px; }
.card-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.endpoint-val { display: inline-flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px; }
.health-notes { display: flex; flex-direction: column; gap: 8px; margin-top: auto; }
.diag-head { margin-bottom: 12px; }
.diag-search { width: min(260px, 100%); height: 32px; font-size: 0.8rem; }
.link-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.node-name-cell { display: inline-flex; align-items: center; gap: 6px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.pager-btns { display: flex; gap: 8px; }
</style>
