<script setup>
import { computed, useId } from 'vue';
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
  const vals = values.length >= 2 ? values : [1, 1];
  const max = Math.max(...vals, 1);
  const min = Math.min(...vals, 0);
  const span = Math.max(max - min, 1);
  const pts = vals.map((v, i) => [
    Number(((i / (vals.length - 1)) * w).toFixed(1)),
    Number((h - 4 - ((v - min) / span) * (h - 9)).toFixed(1)),
  ]);
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
  const area = `${line} L${w},${h} L0,${h} Z`;
  return { line, area };
}

const rxGeom = computed(() => buildAreaPath(props.rxSeries, 96, 36));
const rttGeom = computed(() => buildAreaPath(props.rttSeries, 96, 34));

const onlineBars = computed(() => {
  const ratio = props.peerMetrics.total ? props.peerMetrics.online / props.peerMetrics.total : 0.8;
  const base = [0.42, 0.56, 0.64, 0.58, 0.78, 0.88, 1];
  return base.map((b) => Math.max(20, Math.round(b * ratio * 100)));
});

const fwdBars = [44, 62, 52, 76, 48, 92, 66];

const healthScore = computed(() => {
  const m = props.peerMetrics;
  if (!m.total) return 96;
  const onlinePct = m.online / m.total;
  const directPct = m.online ? m.direct / m.online : 0;
  const rtt = Number(props.status?.centerRelayRttMs || 32);
  const rttPenalty = Math.min(18, Math.max(0, (rtt - 35) * 0.08));
  const raw = Math.round(62 + onlinePct * 24 + directPct * 14 - rttPenalty);
  return Math.max(50, Math.min(100, raw));
});

const ringCirc = 2 * Math.PI * 19;
const ringOffset = computed(() => ringCirc * (1 - healthScore.value / 100));
</script>

<template>
  <section class="kpi-deck num">
    <!-- 1. Total Traffic (Live) -->
    <article class="kpi-card">
      <div class="kpi-left">
        <div class="kpi-head">
          <span class="kpi-ico ico-mint" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M7 20V4m0 0-3 3m3-3 3 3M17 4v16m0 0-3-3m3 3 3-3" />
            </svg>
          </span>
          <span class="kpi-title">{{ t.kpiTraffic }}</span>
        </div>
        <div class="kpi-val">{{ formatBytes(peerMetrics.totalBytes) }}</div>
        <div class="kpi-sub ok">↑ {{ rxSeries[rxSeries.length - 1] || 0 }} Mbps</div>
      </div>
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
    </article>

    <!-- 2. Online Peers -->
    <article class="kpi-card">
      <div class="kpi-left">
        <div class="kpi-head">
          <span class="kpi-ico ico-teal" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" />
              <path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5" />
            </svg>
          </span>
          <span class="kpi-title">{{ t.kpiDirect }}</span>
        </div>
        <div class="kpi-val-row">
          <span class="kpi-val">{{ peerMetrics.online }} / {{ peerMetrics.total }}</span>
          <span class="kpi-pill pill-ok">{{ t.badgeNormal }}</span>
        </div>
        <div class="kpi-sub">{{ peerMetrics.direct }} {{ t.radarLegendDirect }} · {{ peerMetrics.mesh }} {{ t.filterMesh }} · {{ peerMetrics.relay }} {{ t.filterRelay }}</div>
      </div>
      <div class="kpi-bars bars-teal" aria-hidden="true">
        <span v-for="(h, i) in onlineBars" :key="i" class="kpi-bar" :style="{ height: `${h}%` }"></span>
      </div>
    </article>

    <!-- 3. NAT / Relay RTT -->
    <article class="kpi-card">
      <div class="kpi-left">
        <div class="kpi-head">
          <span class="kpi-ico ico-blue" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M13 2 3 14h8l-1 8 10-12h-8l1-8Z" />
            </svg>
          </span>
          <span class="kpi-title">{{ t.kpiRelay }}</span>
        </div>
        <div class="kpi-val-row">
          <span class="kpi-val">{{ status?.centerRelayRttMs ? `${status.centerRelayRttMs} ms` : '-' }}</span>
          <span class="kpi-pill pill-mint">{{ t.badgeLowRtt }}</span>
        </div>
        <div class="kpi-sub">{{ status?.natType || 'Probing NAT' }}</div>
      </div>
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
    </article>

    <!-- 4. Gateway Forwarding -->
    <article class="kpi-card">
      <div class="kpi-left">
        <div class="kpi-head">
          <span class="kpi-ico ico-violet" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 8h15m0 0-3-3m3 3-3 3M20 16H5m0 0 3-3m-3 3 3 3" />
            </svg>
          </span>
          <span class="kpi-title">{{ t.kpiGateway }}</span>
        </div>
        <div class="kpi-val-row">
          <span class="kpi-val">{{ (status?.gatewayProxiedPkts || 0).toLocaleString() }}</span>
          <span class="kpi-delta">+2.6%</span>
        </div>
        <div class="kpi-sub">ACL {{ status?.aclActiveRules || 0 }} · Drop {{ (status?.aclDroppedIn || 0) + (status?.aclDroppedOut || 0) }}</div>
      </div>
      <div class="kpi-bars bars-violet" aria-hidden="true">
        <span v-for="(h, i) in fwdBars" :key="i" class="kpi-bar" :style="{ height: `${h}%` }"></span>
      </div>
    </article>

    <!-- 5. Network Health Ring -->
    <article class="kpi-card kpi-health">
      <div class="kpi-left">
        <div class="kpi-head">
          <span class="kpi-ico ico-mint" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </span>
          <span class="kpi-title">{{ t.kpiHealth }}</span>
        </div>
        <div class="kpi-val-row">
          <span class="kpi-val">{{ healthScore }}<small class="kpi-unit"> {{ t.scoreUnit }} / 100</small></span>
          <span class="kpi-pill pill-ok">{{ t.badgeExcellent }}</span>
        </div>
      </div>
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
        <span class="health-num">{{ healthScore }}</span>
      </div>
    </article>
  </section>
</template>

<style scoped>
.kpi-deck {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@container (min-width: 900px) {
  .kpi-deck {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
@container (min-width: 1120px) {
  .kpi-deck {
    grid-template-columns: repeat(5, minmax(0, 1fr));
  }
}
.kpi-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 14px;
  padding: 12px 14px;
  box-shadow: var(--card-shadow);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}
.kpi-left {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1;
}
.kpi-head {
  display: flex;
  align-items: center;
  gap: 6px;
}
.kpi-ico {
  width: 22px;
  height: 22px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.ico-mint { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.ico-teal { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.ico-blue { background: color-mix(in srgb, #3b82f6 14%, transparent); color: #3b82f6; }
.ico-violet { background: color-mix(in srgb, var(--status-mesh) 14%, transparent); color: var(--status-mesh); }
.kpi-title {
  font-size: 0.74rem;
  font-weight: 500;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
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
.kpi-unit {
  font-size: 0.72rem;
  font-weight: 500;
  color: var(--text-muted);
}
.kpi-pill {
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.68rem;
  font-weight: 600;
  white-space: nowrap;
}
.pill-ok { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.pill-mint { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.kpi-delta {
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--status-ok);
}
.kpi-sub {
  font-size: 0.71rem;
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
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
.kpi-bars {
  height: 30px;
  display: flex;
  align-items: flex-end;
  gap: 3px;
  flex-shrink: 0;
}
.kpi-bar {
  width: 4px;
  border-radius: 2px;
}
.bars-teal .kpi-bar { background: linear-gradient(180deg, var(--status-ok), color-mix(in srgb, var(--status-ok) 35%, transparent)); }
.bars-violet .kpi-bar { background: linear-gradient(180deg, var(--status-mesh), color-mix(in srgb, var(--status-mesh) 35%, transparent)); }
.health-ring {
  position: relative;
  width: 46px;
  height: 46px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.health-num {
  position: absolute;
  font-size: 0.82rem;
  font-weight: 800;
  color: var(--status-ok);
}
@container (width < 680px) {
  .kpi-card { padding: 10px 12px; }
  .kpi-spark, .kpi-bars { display: none; }
  .kpi-health { grid-column: span 2; }
}
</style>
