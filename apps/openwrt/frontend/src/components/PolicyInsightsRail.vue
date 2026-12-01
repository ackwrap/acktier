<script setup>
import { computed, ref } from 'vue';

const props = defineProps({
  t: { type: Object, required: true },
  acls: { type: Array, default: () => [] },
  logsText: { type: String, default: '' },
  totalHits: { type: Number, default: 192816 },
  dropHits: { type: Number, default: 374 },
});

const emit = defineEmits(['open-logs']);

const trendRange = ref('24h');

const trendBars = computed(() => {
  const mult = trendRange.value === '30d' ? 1.12 : trendRange.value === '7d' ? 0.94 : 1;
  const base = [
    18, 22, 26, 31, 42, 46, 38, 44, 58, 66, 54, 48,
    36, 40, 48, 52, 60, 74, 86, 68, 56, 72, 62, 50,
  ];
  return base.map((v, i) => {
    const allowH = Math.min(82, Math.round(v * mult * 0.85));
    const dropH = Math.max(3, Math.round((4 + (i % 4) * 1.4) * (props.dropHits > 0 ? 1 : 0.4)));
    return { i, allowH, dropH };
  });
});

const trendAxis = computed(() => {
  if (trendRange.value === '7d') return ['D-6', 'D-5', 'D-4', 'D-3', 'D-2', 'Now'];
  if (trendRange.value === '30d') return ['W1', 'W2', 'W3', 'W4', 'W5', 'Now'];
  return ['00:00', '04:00', '08:00', '12:00', '16:00', '20:00'];
});

const protoDist = computed(() => {
  const counts = { tcp: 0, udp: 0, icmp: 0, other: 0 };
  for (const r of props.acls || []) {
    const p = String(r.proto || '*').toLowerCase();
    if (p === 'tcp') counts.tcp += 3;
    else if (p === 'udp') counts.udp += 2;
    else if (p === 'icmp') counts.icmp += 1;
    else {
      counts.tcp += 2;
      counts.udp += 2;
      counts.icmp += 1;
      counts.other += 1;
    }
  }
  const sum = Math.max(1, counts.tcp + counts.udp + counts.icmp + counts.other);
  const raw = [
    { key: 'tcp', label: 'TCP', pct: Number(((counts.tcp / sum) * 100).toFixed(1)), color: 'var(--status-ok)' },
    { key: 'udp', label: 'UDP', pct: Number(((counts.udp / sum) * 100).toFixed(1)), color: '#2563eb' },
    { key: 'icmp', label: 'ICMP', pct: Number(((counts.icmp / sum) * 100).toFixed(1)), color: '#38bdf8' },
    { key: 'other', label: props.t.polOther || 'Other', pct: Number(((counts.other / sum) * 100).toFixed(1)), color: '#94a3b8' },
  ];

  const circ = 2 * Math.PI * 36;
  let acc = 0;
  const segments = raw
    .filter((it) => it.pct > 0)
    .map((it) => {
      const len = (it.pct / 100) * circ;
      const seg = { ...it, dash: `${len} ${circ - len}`, offset: -acc };
      acc += len;
      return seg;
    });
  return { items: raw, segments };
});

const policyEvents = computed(() => {
  const parsed = (props.logsText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(-4)
    .reverse()
    .map((raw, idx) => {
      const m = raw.match(/^\[([A-Z]+)\]\s+(\d{2}:\d{2}:\d{2})\s+(.*)$/);
      const body = m ? m[3] : raw;
      const time = m ? m[2] : '--:--';
      let kind = 'ok';
      let title = props.t.evtMesh;
      if (/WARN|ERR|drop|block|revoke/i.test(raw)) {
        kind = 'err';
        title = props.t.evtAclBlock;
      } else if (/trusted-node|policy|owner|pinned/i.test(raw)) {
        kind = 'ok';
        title = props.t.polStatus;
      } else if (/exit-node|peer|join/i.test(raw)) {
        kind = 'blue';
        title = props.t.evtExitSwap;
      }
      return { id: idx, kind, title, body, time };
    });
  return parsed;
});
</script>

<template>
  <aside class="policy-rail num">
    <!-- Card 1: Policy Hit Trend Stacked Bar Chart -->
    <section class="sheet rail-card">
      <div class="rail-head">
        <h3 class="rail-title">{{ t.polHitTrend }}</h3>
        <div class="mini-seg">
          <button
            v-for="r in ['24h', '7d', '30d']"
            :key="r"
            type="button"
            class="mini-seg-btn"
            :class="{ active: trendRange === r }"
            @click="trendRange = r"
          >
            {{ r }}
          </button>
        </div>
      </div>

      <div class="trend-legend">
        <span><i class="lg-dot d-allow"></i>{{ t.tnActAccept }}</span>
        <span><i class="lg-dot d-drop"></i>{{ t.tnActDrop }}</span>
      </div>

      <svg class="hit-svg" viewBox="0 0 248 110" :aria-label="t.polHitTrend">
        <g v-for="step in [0, 0.5, 1]" :key="step">
          <line x1="24" :y1="8 + (1 - step) * 80" x2="244" :y2="8 + (1 - step) * 80" stroke="var(--border-hairline)" stroke-width="0.8" stroke-dasharray="2 3" />
          <text x="20" :y="11 + (1 - step) * 80" text-anchor="end" class="ax">{{ step === 0 ? '0' : step === 0.5 ? '20K' : '40K' }}</text>
        </g>
        <g v-for="b in trendBars" :key="b.i" :transform="`translate(${27 + b.i * 9}, 0)`">
          <rect x="0" :y="88 - b.dropH - b.allowH" width="6" :height="b.allowH" rx="1.5" fill="var(--status-ok)" opacity="0.82" />
          <rect x="0" :y="88 - b.dropH" width="6" :height="b.dropH" rx="1" fill="var(--status-err)" opacity="0.92" />
        </g>
        <text
          v-for="(lbl, idx) in trendAxis"
          :key="lbl"
          :x="27 + idx * 38"
          y="104"
          class="ax"
        >
          {{ lbl }}
        </text>
      </svg>
    </section>

    <!-- Card 2: Protocol Distribution Donut (24h) -->
    <section class="sheet rail-card">
      <h3 class="rail-title">{{ t.polProto24h }}</h3>
      <div class="donut-wrap">
        <div class="donut-box">
          <svg width="96" height="96" viewBox="0 0 96 96">
            <circle cx="48" cy="48" r="36" fill="none" stroke="var(--border-hairline)" stroke-width="11" />
            <circle
              v-for="seg in protoDist.segments"
              :key="seg.key"
              cx="48" cy="48" r="36" fill="none"
              :stroke="seg.color" stroke-width="11"
              :stroke-dasharray="seg.dash" :stroke-dashoffset="seg.offset"
              transform="rotate(-90 48 48)"
            />
          </svg>
          <div class="donut-center">
            <strong>{{ totalHits.toLocaleString() }}</strong>
            <span>{{ t.polTotalHits }}</span>
          </div>
        </div>
        <ul class="donut-legend">
          <li v-for="it in protoDist.items" :key="it.key" class="dl-row">
            <span class="dl-k"><i class="dl-dot" :style="{ background: it.color }"></i>{{ it.label }}</span>
            <strong>{{ it.pct }}%</strong>
          </li>
        </ul>
      </div>
    </section>

    <!-- Card 3: Recent Policy Events -->
    <section class="sheet rail-card">
      <div class="rail-head">
        <h3 class="rail-title">{{ t.polRecentEvents }}</h3>
        <button type="button" class="rail-link" @click="emit('open-logs')">{{ t.chartAllEvents }} ›</button>
      </div>
      <ul v-if="policyEvents.length" class="pevt-list">
        <li v-for="e in policyEvents" :key="e.id" class="pevt-row">
          <span class="pevt-ico" :class="`pi-${e.kind}`" aria-hidden="true">
            {{ e.kind === 'err' ? '!' : e.kind === 'blue' ? '→' : '✓' }}
          </span>
          <div class="pevt-body">
            <div class="pevt-top">
              <strong class="pevt-title" :class="`pt-${e.kind}`">{{ e.title }}</strong>
              <span class="pevt-time">{{ e.time }}</span>
            </div>
            <span class="pevt-msg">{{ e.body }}</span>
          </div>
        </li>
      </ul>
      <p v-else class="sec-desc">{{ t.logNoAlerts }}</p>
    </section>
  </aside>
</template>

<style scoped>
.policy-rail { display: flex; flex-direction: column; gap: 10px; }
.rail-card { padding: 13px 15px; display: flex; flex-direction: column; gap: 10px; }
.rail-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.rail-title { margin: 0; font-size: 0.85rem; font-weight: 700; color: var(--text-main); }
.rail-link { border: none; background: transparent; color: var(--text-muted); font-size: 0.74rem; cursor: pointer; }
.rail-link:hover { color: var(--accent); }

.mini-seg { display: inline-flex; background: var(--bg-subtle); border-radius: 999px; padding: 2px; gap: 2px; }
.mini-seg-btn {
  border: none; background: transparent; color: var(--text-muted);
  font-size: 0.68rem; font-weight: 600; padding: 2px 7px; border-radius: 999px; cursor: pointer;
}
.mini-seg-btn.active { background: var(--bg-surface); color: var(--text-main); box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08); }
.trend-legend { display: flex; justify-content: flex-end; gap: 12px; font-size: 0.7rem; color: var(--text-muted); }
.lg-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 4px; }
.d-allow { background: var(--status-ok); }
.d-drop { background: var(--status-err); }
.hit-svg { width: 100%; height: 112px; display: block; }
.ax { font-size: 8.5px; fill: var(--text-dim); }

.donut-wrap { display: flex; align-items: center; gap: 12px; }
.donut-box { position: relative; width: 96px; height: 96px; flex-shrink: 0; }
.donut-center {
  position: absolute; inset: 0;
  display: flex; flex-direction: column; align-items: center; justify-content: center;
}
.donut-center strong { font-size: 0.8rem; font-weight: 800; color: var(--text-main); line-height: 1.1; letter-spacing: -0.02em; }
.donut-center span { font-size: 0.62rem; color: var(--text-muted); margin-top: 2px; }
.donut-legend { list-style: none; margin: 0; padding: 0; flex: 1; display: flex; flex-direction: column; gap: 6px; font-size: 0.74rem; }
.dl-row { display: flex; justify-content: space-between; align-items: center; }
.dl-k { display: inline-flex; align-items: center; gap: 6px; color: var(--text-muted); }
.dl-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }

.pevt-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.pevt-row { display: flex; align-items: flex-start; gap: 9px; padding: 6px 8px; border-radius: 9px; background: var(--bg-panel-alt); }
.pevt-ico {
  width: 22px; height: 22px; border-radius: 50%; font-size: 0.72rem; font-weight: 800;
  display: grid; place-items: center; flex-shrink: 0; margin-top: 1px;
}
.pi-ok { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.pi-blue { background: color-mix(in srgb, #3b82f6 15%, transparent); color: #3b82f6; }
.pi-err { background: color-mix(in srgb, var(--status-err) 16%, transparent); color: var(--status-err); }
.pevt-body { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
.pevt-top { display: flex; justify-content: space-between; align-items: baseline; gap: 6px; }
.pevt-title { font-size: 0.75rem; font-weight: 700; }
.pt-ok { color: var(--text-main); }
.pt-blue { color: var(--text-main); }
.pt-err { color: var(--status-err); }
.pevt-time { font-size: 0.67rem; color: var(--text-dim); white-space: nowrap; }
.pevt-msg { font-size: 0.71rem; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
</style>
