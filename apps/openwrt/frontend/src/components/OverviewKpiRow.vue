<script setup>
import { computed, useId } from 'vue';
import DashboardMetric from '../../../../../web/shared/DashboardMetric.vue';
import { natLabels } from '../../../../../web/shared/nat.js';
import { formatBytes } from '../utils/formatBytes.js';

const props = defineProps({
  t: { type: Object, required: true },
  status: { type: Object, default: null },
  peerMetrics: { type: Object, required: true },
  rxSeries: { type: Array, default: () => [] },
  rttSeries: { type: Array, default: () => [] },
});

const uid = useId();

function buildAreaPath(values, w, h) {
  if (values.length < 2) return null;
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = Math.max(max - min, 1);
  const pts = values.map((v, i) => [
    Number(((i / (values.length - 1)) * w).toFixed(1)),
    Number((h - 4 - ((v - min) / span) * (h - 9)).toFixed(1)),
  ]);
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
  const area = `${line} L${w},${h} L0,${h} Z`;
  return { line, area };
}

const rxGeom = computed(() => buildAreaPath(props.rxSeries, 96, 36));
const rttGeom = computed(() => buildAreaPath(props.rttSeries, 96, 34));
const nat = computed(() => natLabels(props.status?.nat, (label) => props.t.nat?.[label] ?? label));
const relayRtt = computed(() => props.status?.relayConnected ? props.status.centerRelayRttMs : 0);
const isDecentralized = computed(() =>
  props.status?.networkMode === 'decentralized' || Boolean(props.status?.decentralized?.enabled),
);
const p2pInfo = computed(() => props.status?.decentralized || {});

const peerListKnown = computed(() => Array.isArray(props.status?.peers));
const onlineRate = computed(() => peerListKnown.value && props.peerMetrics.total
  ? Math.round(props.peerMetrics.online / props.peerMetrics.total * 100) : null);

const ringCirc = 2 * Math.PI * 19;
const ringOffset = computed(() => ringCirc * (1 - onlineRate.value / 100));
</script>

<template>
  <section class="sheet metric-deck overview-metrics">
    <h2>{{ t.networkOverview }}</h2>
    <!-- 1. Total Traffic (Live) -->
    <DashboardMetric :label="t.kpiTraffic">
      <template #icon>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M7 20V4m0 0-3 3m3-3 3 3M17 4v16m0 0-3-3m3 3 3-3" />
            </svg>
      </template>
      <div class="kpi-val">{{ peerListKnown ? formatBytes(peerMetrics.totalBytes) : '—' }}</div>
      <div v-if="rxSeries.length" class="kpi-sub ok">↓ {{ rxSeries.at(-1).toFixed(2) }} Mbps</div>
      <template v-if="rxGeom" #visual>
      <svg class="kpi-spark" viewBox="0 0 96 36" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient :id="`rx-${uid}`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.32" />
            <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path :d="rxGeom.area" :fill="`url(#rx-${uid})`" />
        <path :d="rxGeom.line" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      </template>
    </DashboardMetric>

    <!-- 2. Online Peers -->
    <DashboardMetric :label="t.kpiDirect" tone="var(--accent)">
      <template #icon>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" />
              <path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5" />
            </svg>
      </template>
        <div class="kpi-val">{{ peerListKnown ? `${peerMetrics.online} / ${peerMetrics.total}` : '—' }}</div>
        <div v-if="peerListKnown" class="kpi-sub">{{ peerMetrics.direct }} {{ t.radarLegendDirect }} · {{ peerMetrics.mesh }} {{ t.filterMesh }} · {{ peerMetrics.relay }} {{ t.filterRelay }}</div>
    </DashboardMetric>

    <DashboardMetric :label="isDecentralized ? t.p2pModeLabel : t.labRelayRtt" tone="#3b82f6">
      <template #icon>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M13 2 3 14h8l-1 8 10-12h-8l1-8Z" />
            </svg>
      </template>
      <template v-if="isDecentralized">
        <div class="kpi-val-row">
          <span class="kpi-val">v{{ p2pInfo.policyVersion ?? 0 }}</span>
          <span v-if="p2pInfo.pendingApproval" class="kpi-pill pill-warn">{{ t.p2pPendingApproval }}</span>
          <span v-else class="kpi-pill pill-mint">{{ p2pInfo.isAdmin ? t.p2pRoleAdmin : t.p2pRoleMember }}</span>
        </div>
        <div class="kpi-sub">{{ status?.nat ? `${t.labNatLocal}: ${nat.type}` : t.p2pNoCenterNeeded }}</div>
      </template>
      <template v-else>
        <div class="kpi-val-row">
          <span class="kpi-val">{{ relayRtt > 0 ? `${relayRtt.toFixed(1)} ms` : '—' }}</span>
          <span v-if="status?.controlMapPath === 'relay' && status.controlViaRelay" class="kpi-pill pill-warn">{{ t.controlViaRelay.replace('{0}', status.controlViaRelay) }}</span>
          <span v-else-if="relayRtt > 0 && relayRtt < 80" class="kpi-pill pill-mint">{{ t.badgeLowRtt }}</span>
        </div>
        <div v-if="status?.controlMapPath === 'relay' && status.controlViaRelay" class="kpi-sub kpi-warn">{{ t.controlPlaneVia.replace('{0}', status.controlViaRelay) }}</div>
        <div v-else-if="status?.controlMapPath === 'direct'" class="kpi-sub">{{ t.netMapDirect }}</div>
        <div v-else-if="status?.controlMapPath === 'disconnected'" class="kpi-sub">{{ t.netMapDisconnected }}</div>
        <div v-else-if="status?.nat" class="kpi-sub kpi-nat">{{ t.labNatLocal }}: {{ nat.type }}</div>
      </template>
      <template v-if="rttGeom" #visual>
      <svg class="kpi-spark" viewBox="0 0 96 34" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient :id="`rtt-${uid}`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.28" />
            <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path :d="rttGeom.area" :fill="`url(#rtt-${uid})`" />
        <path :d="rttGeom.line" fill="none" stroke="#3b82f6" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" />
      </svg>
      </template>
    </DashboardMetric>

    <!-- 4. Gateway Forwarding -->
    <DashboardMetric :label="t.kpiGateway" tone="var(--status-mesh)">
      <template #icon>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 8h15m0 0-3-3m3 3-3 3M20 16H5m0 0 3-3m-3 3 3 3" />
            </svg>
      </template>
        <div class="kpi-val">{{ status?.gatewayProxiedPkts?.toLocaleString() ?? '—' }}</div>
        <div v-if="status?.aclActiveRules != null" class="kpi-sub">
          ACL {{ status.aclActiveRules }} · Drop {{ status.aclDroppedIn != null && status.aclDroppedOut != null
            ? status.aclDroppedIn + status.aclDroppedOut : '—' }}
        </div>
    </DashboardMetric>

    <!-- 5. Share of peers online -->
    <DashboardMetric :label="t.kpiHealth" class="kpi-health">
      <template #icon>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
      </template>
        <div class="kpi-val">{{ onlineRate === null ? '—' : `${onlineRate}%` }}</div>
      <template v-if="onlineRate !== null" #visual>
      <div class="health-ring" aria-hidden="true">
        <svg width="46" height="46" viewBox="0 0 46 46">
          <circle cx="23" cy="23" r="19" fill="none" stroke="var(--border-hairline)" stroke-width="4" />
          <circle
            cx="23"
            cy="23"
            r="19"
            fill="none"
            stroke="var(--status-ok)"
            stroke-width="4"
            stroke-linecap="round"
            :stroke-dasharray="ringCirc"
            :stroke-dashoffset="ringOffset"
            transform="rotate(-90 23 23)"
          />
        </svg>
      </div>
      </template>
    </DashboardMetric>

    <slot />
  </section>
</template>

<style scoped>
.overview-metrics { gap: 0; }
.overview-metrics > h2 {
  grid-column: 1 / -1;
  margin: 0;
  padding: 13px var(--panel-inset) 4px;
  font-size: 1.35rem;
  font-weight: 800;
}
.overview-metrics > :deep(.cockpit-metric) {
  border: 0;
  border-block-end: 1px solid var(--border-hairline);
  border-radius: 0;
  box-shadow: none;
}
@container (min-width: 680px) and (max-width: 1119px) {
  .kpi-health { grid-column: span 2; }
}
@container (min-width: 1120px) {
  .overview-metrics > :deep(.cockpit-metric + .cockpit-metric) {
    border-inline-start: 1px solid var(--border-hairline);
  }
}
.kpi-val-row {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 6px;
}
.kpi-val {
  font-size: 1.16rem;
  font-weight: 800;
  letter-spacing: -0.025em;
  line-height: 1.2;
  color: var(--text-main);
  white-space: nowrap;
}
.kpi-pill {
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.68rem;
  font-weight: 600;
  white-space: nowrap;
}
.pill-mint { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.pill-warn { background: color-mix(in srgb, var(--status-warn, #f59e0b) 16%, transparent); color: var(--status-warn, #f59e0b); }
.kpi-sub.kpi-warn { color: var(--status-warn, #f59e0b); font-weight: 600; }
.kpi-sub {
  font-size: 0.71rem;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.kpi-nat {
  white-space: normal;
  overflow-wrap: anywhere;
}
.kpi-sub.ok {
  color: var(--status-ok);
  font-weight: 600;
}
.kpi-spark {
  width: 66px;
  height: 34px;
  flex-shrink: 0;
}
.health-ring {
  position: relative;
  width: 46px;
  height: 46px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
@container (width < 680px) {
  .kpi-spark { display: none; }
  .kpi-health { grid-column: span 2; }
}
</style>
