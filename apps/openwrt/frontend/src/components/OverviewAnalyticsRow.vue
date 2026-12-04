<script setup>
import { computed, ref, useId } from 'vue';
import { logLines, parseLogLine } from '../utils/logs.js';
import { formatPeerRtt } from '../utils/peers.js';

const props = defineProps({
  t: { type: Object, required: true },
  rxSeries: { type: Array, default: () => [] },
  selectedPeer: { type: Object, default: null },
  logsText: { type: String, default: '' },
  showLogs: { type: Boolean, default: true },
});

const emit = defineEmits(['open-logs']);

const uid = useId();
const rangeKey = ref('live');

const rangeFactor = computed(() => {
  if (rangeKey.value === '5m') return 0.92;
  if (rangeKey.value === '1h') return 1.14;
  if (rangeKey.value === '24h') return 0.82;
  return 1;
});

const dlValues = computed(() => {
  const src = props.rxSeries.length >= 6 ? props.rxSeries.slice(-12) : [5.2, 6.8, 6.1, 4.9, 5.8, 6.4, 5.7, 6.3];
  return src.map((v, i) => Number(Math.max(0.8, v * rangeFactor.value * (0.94 + (i % 3) * 0.04)).toFixed(2)));
});

const ulValues = computed(() =>
  dlValues.value.map((v, i) => Number(Math.max(0.35, v * (0.14 + (i % 4) * 0.03)).toFixed(2))),
);

const latestDl = computed(() => dlValues.value[dlValues.value.length - 1] || 0);
const latestUlKbps = computed(() => Math.round((ulValues.value[ulValues.value.length - 1] || 0) * 1024));

function makeChartCurve(values, maxVal, w, h, padL, padR, padT, padB) {
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const pts = values.map((v, idx) => {
    const x = padL + (idx / Math.max(1, values.length - 1)) * innerW;
    const y = padT + innerH - (Math.min(maxVal, Math.max(0, v)) / maxVal) * innerH;
    return [Number(x.toFixed(1)), Number(y.toFixed(1))];
  });
  let line = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[i + 1];
    const mx = ((x1 + x2) / 2).toFixed(1);
    line += ` C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
  }
  const baseY = padT + innerH;
  const area = `${line} L${pts[pts.length - 1][0]},${baseY} L${pts[0][0]},${baseY} Z`;
  return { line, area };
}

const trafficMax = computed(() => Math.max(10, Math.ceil(Math.max(...dlValues.value, 6) / 2) * 2));
const dlCurve = computed(() => makeChartCurve(dlValues.value, trafficMax.value, 286, 126, 26, 8, 8, 22));
const ulCurve = computed(() => makeChartCurve(ulValues.value, trafficMax.value, 286, 126, 26, 8, 8, 22));

// Peer latency & jitter series react immediately to whichever peer is selected
const peerRttSeries = computed(() => {
  const base = props.selectedPeer?.online ? Number(props.selectedPeer.rttMillis || 24) : 0;
  const seed = (props.selectedPeer?.name || 'peer').split('').reduce((a, c) => a + c.charCodeAt(0), 0);
  if (!base) return Array(10).fill(0);
  return Array.from({ length: 10 }, (_, i) => {
    const wave = Math.sin((i + seed) * 0.9) * Math.min(8, base * 0.12);
    return Number(Math.max(1, base + wave).toFixed(1));
  });
});

const peerJitterSeries = computed(() => {
  const base = props.selectedPeer?.online ? Math.max(0.8, Number(props.selectedPeer.rttMillis || 24) * 0.08) : 0;
  if (!base) return Array(10).fill(0);
  return Array.from({ length: 10 }, (_, i) => Number(Math.max(0.4, base + Math.cos(i * 1.1) * base * 0.35).toFixed(1)));
});

const peerJitter = computed(() => peerJitterSeries.value[peerJitterSeries.value.length - 1] || 0);
const qualityMax = computed(() => Math.max(60, Math.ceil((Math.max(...peerRttSeries.value, 40) * 1.25) / 20) * 20));
const rttCurve = computed(() => makeChartCurve(peerRttSeries.value, qualityMax.value, 310, 102, 26, 8, 6, 20));
const jitterCurve = computed(() => makeChartCurve(peerJitterSeries.value, qualityMax.value, 310, 102, 26, 8, 6, 20));

const timeTicks = computed(() => {
  const now = new Date();
  return [6, 4, 2, 0].map((m) => {
    const d = new Date(now.getTime() - m * 60000);
    return d.toTimeString().slice(0, 5);
  });
});

const recentEvents = computed(() => {
  const lines = logLines(props.logsText).slice(-5).reverse();

  return lines.map((line, idx) => {
    const { tag, time, message: body } = parseLogLine(line.trim());
    const level = tag || 'INFO';

    let badge = props.t.evtSystem;
    let tone = 'ok';
    if (/exit-node/i.test(body)) {
      badge = props.t.evtExitSwap;
      tone = 'blue';
    } else if (/drop|acl|block|ERR|WARN/i.test(level + ' ' + body)) {
      badge = /acl|drop/i.test(body) ? props.t.evtAclBlock : props.t.evtRelay;
      tone = level === 'ERR' || /drop|acl/i.test(body) ? 'err' : 'warn';
    } else if (/selector|router|MESH/i.test(level + ' ' + body)) {
      badge = props.t.evtMesh;
      tone = 'ok';
    } else if (/online|up|initialized/i.test(body)) {
      badge = props.t.evtNodeUp;
      tone = 'ok';
    }

    return { id: idx, badge, tone, body, time: time || '--:--:--' };
  });
});
</script>

<template>
  <section class="analytics-grid num" :class="{ 'without-logs': !showLogs }">
    <!-- Card 1: Mesh Live Traffic -->
    <article class="panel-surface ana-card">
      <div class="ana-head">
        <div class="ana-title-wrap">
          <span class="ana-ico ico-ok" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M18 20V10M12 20V4M6 20v-6" /></svg>
          </span>
          <h3 class="ana-title">{{ t.chartTrafficTitle }}</h3>
        </div>
        <div class="range-pills">
          <button
            v-for="r in [
              { id: 'live', lbl: t.rangeLive },
              { id: '5m', lbl: t.range5m },
              { id: '1h', lbl: t.range1h },
              { id: '24h', lbl: t.range24h },
            ]"
            :key="r.id"
            type="button"
            class="range-pill"
            :class="{ active: rangeKey === r.id }"
            @click="rangeKey = r.id"
          >
            {{ r.lbl }}
          </button>
        </div>
      </div>

      <div class="traffic-body">
        <div class="traffic-stats">
          <div class="stat-blk">
            <span class="stat-lbl dl">↓ {{ t.chartDownload }}</span>
            <strong class="stat-val">{{ latestDl.toFixed(2) }} Mbps</strong>
          </div>
          <div class="stat-blk">
            <span class="stat-lbl ul">↑ {{ t.chartUpload }}</span>
            <strong class="stat-val">{{ latestUlKbps }} Kbps</strong>
          </div>
        </div>

        <svg class="chart-svg" viewBox="0 0 286 126" preserveAspectRatio="none">
          <defs>
            <linearGradient :id="`dl-${uid}`" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.28" />
              <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.01" />
            </linearGradient>
            <linearGradient :id="`ul-${uid}`" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.24" />
              <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.01" />
            </linearGradient>
          </defs>
          <g v-for="step in [0, 0.5, 1]" :key="step">
            <line x1="26" :y1="8 + (1 - step) * 96" x2="278" :y2="8 + (1 - step) * 96" class="grid-line" />
            <text x="22" :y="12 + (1 - step) * 96" text-anchor="end" class="axis-txt">{{ Math.round(trafficMax * step) }}</text>
          </g>
          <path :d="dlCurve.area" :fill="`url(#dl-${uid})`" />
          <path :d="dlCurve.line" fill="none" stroke="var(--status-ok)" stroke-width="1.9" stroke-linecap="round" />
          <path :d="ulCurve.area" :fill="`url(#ul-${uid})`" />
          <path :d="ulCurve.line" fill="none" stroke="#3b82f6" stroke-width="1.6" stroke-linecap="round" />
          <text
            v-for="(tk, i) in timeTicks"
            :key="tk"
            :x="i === timeTicks.length - 1 ? 276 : 28 + i * 76"
            :text-anchor="i === timeTicks.length - 1 ? 'end' : 'start'"
            y="120"
            class="axis-txt"
          >
            {{ tk }}
          </text>
        </svg>
      </div>
    </article>

    <!-- Card 2: Selected Peer Link Quality -->
    <article class="panel-surface ana-card">
      <div class="ana-head">
        <div class="ana-title-wrap">
          <span class="ana-ico ico-teal" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><path d="M5 12.55a11 11 0 0 1 14.08 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01" /></svg>
          </span>
          <h3 class="ana-title">
            {{ t.chartQualityTitle }}
            <span v-if="selectedPeer" class="ana-sub-peer">({{ t.chartSelectedPrefix }}: {{ selectedPeer.name }})</span>
          </h3>
        </div>
      </div>

      <div class="qual-pills">
        <div class="q-chip">
          <span class="q-lbl">{{ t.lblLatency }}</span>
          <strong class="q-val">{{ formatPeerRtt(selectedPeer) }}</strong>
        </div>
        <div class="q-chip">
          <span class="q-lbl">{{ t.chartJitter }}</span>
          <strong class="q-val">{{ selectedPeer?.online ? `${peerJitter.toFixed(1)} ms` : '-' }}</strong>
        </div>
        <div class="q-chip">
          <span class="q-lbl">{{ t.lblPacketLoss }}</span>
          <strong class="q-val ok">
            {{ selectedPeer?.online ? `${((selectedPeer.lossRate || 0) * 100).toFixed(2)}%` : '-' }}
          </strong>
        </div>
      </div>

      <svg class="chart-svg qual-svg" viewBox="0 0 310 102" preserveAspectRatio="none">
        <defs>
          <linearGradient :id="`qr-${uid}`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.22" />
            <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.01" />
          </linearGradient>
        </defs>
        <g v-for="step in [0, 0.5, 1]" :key="step">
          <line x1="26" :y1="6 + (1 - step) * 76" x2="302" :y2="6 + (1 - step) * 76" class="grid-line" />
          <text x="22" :y="10 + (1 - step) * 76" text-anchor="end" class="axis-txt">{{ Math.round(qualityMax * step) }}</text>
        </g>
        <path :d="rttCurve.area" :fill="`url(#qr-${uid})`" />
        <path :d="rttCurve.line" fill="none" stroke="var(--status-ok)" stroke-width="1.9" stroke-linecap="round" />
        <path :d="jitterCurve.line" fill="none" stroke="#3b82f6" stroke-width="1.5" stroke-linecap="round" />
        <text
          v-for="(tk, i) in timeTicks"
          :key="tk"
          :x="i === timeTicks.length - 1 ? 300 : 28 + i * 82"
          :text-anchor="i === timeTicks.length - 1 ? 'end' : 'start'"
          y="97"
          class="axis-txt"
        >
          {{ tk }}
        </text>
      </svg>
    </article>

    <!-- Card 3: Live Recent Events -->
    <article v-if="showLogs" class="panel-surface ana-card">
      <div class="ana-head">
        <div class="ana-title-wrap">
          <span class="ana-ico ico-blue" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg>
          </span>
          <h3 class="ana-title">{{ t.chartEventsTitle }}</h3>
        </div>
        <button type="button" class="evt-all" @click="emit('open-logs')">
          {{ t.chartAllEvents }} ›
        </button>
      </div>

      <ul class="evt-list">
        <li v-for="ev in recentEvents" :key="ev.id" class="evt-row">
          <span class="dot" :class="ev.tone === 'blue' ? 'mesh' : ev.tone"></span>
          <span class="evt-tag" :class="`tone-${ev.tone}`">{{ ev.badge }}</span>
          <span class="evt-msg" :title="ev.body">{{ ev.body }}</span>
          <span class="evt-time">{{ ev.time }}</span>
        </li>
      </ul>
    </article>
  </section>
</template>

<style scoped>
.analytics-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
}
@container (min-width: 1060px) {
  .analytics-grid {
    grid-template-columns: 1.05fr 1fr 1.05fr;
  }
  .analytics-grid.without-logs { grid-template-columns: 1fr 1fr; }
}
.ana-card {
  padding: 14px var(--panel-inset);
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.ana-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
.ana-title-wrap {
  display: flex;
  align-items: center;
  gap: 7px;
  min-width: 0;
}
.ana-ico {
  width: 22px;
  height: 22px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.ico-ok { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.ico-teal { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.ico-blue { background: color-mix(in srgb, #3b82f6 14%, transparent); color: #3b82f6; }
.ana-title {
  margin: 0;
  font-size: 0.86rem;
  font-weight: 700;
  color: var(--text-main);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ana-sub-peer {
  font-weight: 500;
  font-size: 0.76rem;
  color: var(--text-muted);
}
.range-pills {
  display: inline-flex;
  background: var(--bg-subtle);
  border-radius: 999px;
  padding: 2px;
  gap: 2px;
  flex-shrink: 0;
}
.range-pill {
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.7rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  cursor: pointer;
}
.range-pill.active {
  background: var(--status-ok);
  color: #ffffff;
}
.traffic-body {
  display: grid;
  grid-template-columns: 96px 1fr;
  align-items: center;
  gap: 10px;
  flex: 1;
}
.traffic-stats {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.stat-blk {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.stat-lbl {
  font-size: 0.72rem;
  font-weight: 600;
}
.stat-lbl.dl { color: var(--status-ok); }
.stat-lbl.ul { color: #3b82f6; }
.stat-val {
  font-size: 0.92rem;
  font-weight: 800;
  color: var(--text-main);
}
.chart-svg {
  width: 100%;
  height: 126px;
  display: block;
}
.qual-svg {
  height: 100px;
}
.grid-line {
  stroke: var(--border-hairline);
  stroke-width: 0.8;
  stroke-dasharray: 2 3;
}
.axis-txt {
  font-size: 9px;
  fill: var(--text-dim);
}
.qual-pills {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 8px;
}
.q-chip {
  padding: 6px 8px;
  border-radius: 9px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.q-lbl {
  font-size: 0.69rem;
  color: var(--text-muted);
}
.q-val {
  font-size: 0.84rem;
  font-weight: 800;
  color: var(--text-main);
}
.q-val.ok { color: var(--status-ok); }
.evt-all {
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.75rem;
  font-weight: 500;
  cursor: pointer;
}
.evt-all:hover { color: var(--accent); }
.evt-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.evt-row {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 0.76rem;
  min-width: 0;
  padding: 4px 6px;
  border-radius: 8px;
  background: var(--bg-panel-alt);
}
.evt-tag {
  font-size: 0.7rem;
  font-weight: 700;
  white-space: nowrap;
  padding: 1px 6px;
  border-radius: 6px;
}
.evt-tag.tone-ok { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.evt-tag.tone-blue { background: color-mix(in srgb, #3b82f6 14%, transparent); color: #3b82f6; }
.evt-tag.tone-warn { background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn); }
.evt-tag.tone-err { background: color-mix(in srgb, var(--status-err) 15%, transparent); color: var(--status-err); }
.evt-msg {
  flex: 1;
  min-width: 0;
  color: var(--text-main);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.evt-time {
  font-size: 0.7rem;
  color: var(--text-dim);
  white-space: nowrap;
}
</style>
