<script setup>
import { computed, ref } from 'vue';
import { downloadText } from '../utils/download.js';
import { logLines, parseLogLine } from '../utils/logs.js';

const props = defineProps({
  logsText: { type: String, default: '' },
  t: { type: Object, required: true },
  paused: { type: Boolean, default: false },
});

const emit = defineEmits(['refresh', 'toggle-pause', 'copy']);

const keyword = ref('');
const levelFilter = ref('all');
const catFilter = ref('all');

function classifyLine(raw, msg, level) {
  const txt = `${raw} ${msg}`.toLowerCase();
  if (level === 'warn' || level === 'err') return 'alert';
  if (/acl|policy|trusted-node|key/.test(txt)) return 'policy';
  if (/nat|stun|upnp/.test(txt)) return 'nat';
  if (/router|selector|exit-node|peer|ping|mesh/.test(txt)) return 'route';
  if (/gateway|nftables|transport|tun|mtu|forward/.test(txt)) return 'net';
  return 'daemon';
}

const allParsed = computed(() => {
  return logLines(props.logsText)
    .map((raw, idx) => {
      const { tag, time, message: msg } = parseLogLine(raw);

      let level = 'info';
      if (tag === 'ERR' || tag === 'ERROR' || /\[ERR|ERROR|FATAL|failed/i.test(raw)) level = 'err';
      else if (tag === 'WARN' || tag === 'WARNING' || /\[WARN|WARNING/i.test(raw)) level = 'warn';
      else if (tag === 'MESH' || /\[MESH|selector|exit-node|ping/i.test(raw)) level = 'mesh';

      return {
        id: idx + 1,
        level,
        badge: level.toUpperCase(),
        time,
        msg,
        raw,
        cat: classifyLine(raw, msg, level),
      };
    });
});

const stats = computed(() => {
  const total = allParsed.value.length;
  let info = 0;
  let mesh = 0;
  let warn = 0;
  let err = 0;
  const cats = { all: total, daemon: 0, net: 0, policy: 0, nat: 0, route: 0, alert: 0 };

  for (const l of allParsed.value) {
    if (l.level === 'mesh') mesh++;
    else if (l.level === 'warn') warn++;
    else if (l.level === 'err') err++;
    else info++;

    if (cats[l.cat] !== undefined) cats[l.cat]++;
  }

  return {
    total,
    info,
    infoPct: total ? Math.round((info / total) * 100) : 0,
    mesh,
    meshPct: total ? Math.round((mesh / total) * 100) : 0,
    warn,
    err,
    warnErr: warn + err,
    cats,
  };
});

const categories = computed(() => [
  { id: 'all', label: props.t.logCatAll, count: stats.value.cats.all },
  { id: 'daemon', label: props.t.logCatDaemon, count: stats.value.cats.daemon },
  { id: 'net', label: props.t.logCatNet, count: stats.value.cats.net },
  { id: 'route', label: props.t.logCatRoute, count: stats.value.cats.route },
  { id: 'policy', label: props.t.logCatPolicy, count: stats.value.cats.policy },
  { id: 'nat', label: props.t.logCatNat, count: stats.value.cats.nat },
  { id: 'alert', label: props.t.logCatAlert, count: stats.value.cats.alert },
]);

const filteredLines = computed(() => {
  const q = keyword.value.trim().toLowerCase();
  return allParsed.value.filter((l) => {
    if (catFilter.value !== 'all' && l.cat !== catFilter.value) return false;
    if (levelFilter.value === 'warnerr' && l.level !== 'warn' && l.level !== 'err') return false;
    if (levelFilter.value !== 'all' && levelFilter.value !== 'warnerr' && l.level !== levelFilter.value) return false;
    if (!q) return true;
    return l.raw.toLowerCase().includes(q);
  });
});

function exportLogsFile() {
  const text = filteredLines.value.map((l) => l.raw).join('\n') || props.logsText || '';
  downloadText(text, `acktierd-${new Date().toISOString().slice(0, 10)}.log`, 'text/plain;charset=utf-8');
}
</script>

<template>
  <div class="logs-page">
    <!-- Top 4 Clickable Log-Level KPI Cards -->
    <section class="log-kpis num">
      <button type="button" class="panel-surface lk-card" :class="{ active: levelFilter === 'all' && catFilter === 'all' }" @click="levelFilter = 'all'; catFilter = 'all'">
        <div class="lk-left">
          <span class="lk-head"><span class="lk-ico ico-mint">≡</span><span class="lk-lbl">{{ t.logsTotal }}</span></span>
          <strong class="lk-val">{{ stats.total }}</strong>
        </div>
        <div class="lk-bars bars-mint" aria-hidden="true">
          <span v-for="(h, i) in [45, 70, 58, 92, 66, 80]" :key="i" :style="{ height: `${h}%` }"></span>
        </div>
      </button>

      <button type="button" class="panel-surface lk-card" :class="{ active: levelFilter === 'info' }" @click="levelFilter = 'info'; catFilter = 'all'">
        <div class="lk-left">
          <span class="lk-head"><span class="lk-ico ico-blue">i</span><span class="lk-lbl">{{ t.logsInfo }}</span></span>
          <strong class="lk-val info">{{ stats.info }} <small>{{ stats.infoPct }}%</small></strong>
        </div>
        <div class="lk-bars bars-blue" aria-hidden="true">
          <span v-for="(h, i) in [55, 68, 84, 62, 74, 50]" :key="i" :style="{ height: `${h}%` }"></span>
        </div>
      </button>

      <button type="button" class="panel-surface lk-card" :class="{ active: levelFilter === 'mesh' }" @click="levelFilter = 'mesh'; catFilter = 'all'">
        <div class="lk-left">
          <span class="lk-head"><span class="lk-ico ico-mint">◈</span><span class="lk-lbl">{{ t.logsMesh }}</span></span>
          <strong class="lk-val mesh">{{ stats.mesh }} <small>{{ stats.meshPct }}%</small></strong>
        </div>
        <div class="lk-bars bars-mint" aria-hidden="true">
          <span v-for="(h, i) in [35, 52, 74, 88, 60, 72]" :key="i" :style="{ height: `${h}%` }"></span>
        </div>
      </button>

      <button type="button" class="panel-surface lk-card" :class="{ active: levelFilter === 'warnerr' }" @click="levelFilter = 'warnerr'; catFilter = 'all'">
        <div class="lk-left">
          <span class="lk-head"><span class="lk-ico ico-warn">!</span><span class="lk-lbl">{{ t.logsWarnErr }}</span></span>
          <strong class="lk-val warn">{{ stats.warnErr }} <small>W:{{ stats.warn }} E:{{ stats.err }}</small></strong>
        </div>
        <div class="lk-bars bars-warn" aria-hidden="true">
          <span v-for="(h, i) in [24, 38, 60, 44, 72, 36]" :key="i" :style="{ height: `${h}%` }"></span>
        </div>
      </button>
    </section>

    <div class="log-studio">
      <aside class="sheet log-cat-card">
        <div class="side-head">
          <h3 class="side-title">{{ t.logCatTitle }}</h3>
        </div>
        <nav class="cat-list num" :aria-label="t.logCatTitle">
          <button
            v-for="c in categories"
            :key="c.id"
            type="button"
            class="cat-btn"
            :class="{ active: catFilter === c.id }"
            @click="catFilter = c.id"
          >
            <span>{{ c.label }}</span>
            <span class="cat-cnt">{{ c.count }}</span>
          </button>
        </nav>
      </aside>

      <section class="sheet log-main-card">
        <div class="pane-block">
          <div class="log-head">
            <div class="log-title-wrap">
              <h2 class="sec-heading">{{ t.logsTitle }}</h2>
              <span class="stream-pill" :class="{ paused }">
                <span class="dot" :class="paused ? '' : 'ok'"></span>
                {{ paused ? t.logsPause : t.logsLiveDot }}
              </span>
            </div>

            <div class="log-tools">
              <input
                v-model="keyword"
                type="search"
                class="field-input log-filter"
                :placeholder="t.logsSearch"
                :aria-label="t.logsSearch"
              />
              <button type="button" class="btn btn-sm" @click="emit('toggle-pause')">
                {{ paused ? t.logsResume : t.logsPause }}
              </button>
              <button type="button" class="btn btn-sm" @click="emit('refresh')">{{ t.logsRefresh }}</button>
              <button type="button" class="btn btn-sm" @click="exportLogsFile">{{ t.logExport }}</button>
              <button type="button" class="btn btn-primary btn-sm" @click="emit('copy', logsText)">{{ t.logsCopy }}</button>
            </div>
          </div>
        </div>

        <div class="log-viewport mono" tabindex="0" role="region" :aria-label="t.logsTitle">
          <div
            v-for="line in filteredLines"
            :key="line.id"
            class="slog-row"
            :class="`row-${line.level}`"
          >
            <span class="slog-num">{{ String(line.id).padStart(3, '0') }}</span>
            <span v-if="line.time" class="slog-time">{{ line.time }}</span>
            <span class="slog-badge" :class="`b-${line.level}`">{{ line.badge }}</span>
            <span class="slog-msg">{{ line.msg }}</span>
          </div>
        </div>
      </section>

    </div>
  </div>
</template>

<style scoped>
.logs-page { display: flex; flex-direction: column; gap: var(--panel-gap); }
.log-kpis {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--panel-gap);
}
@container (min-width: 920px) {
  .log-kpis { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
.lk-card {
  padding: 12px 15px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  text-align: left;
  cursor: pointer;
  transition: border-color 0.16s ease, transform 0.14s ease;
}
.lk-card:hover { border-color: var(--border-strong); transform: translateY(-1px); }
.lk-card.active { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent), var(--card-shadow); }
.lk-left { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.lk-head { display: inline-flex; align-items: center; gap: 6px; }
.lk-ico {
  width: 20px; height: 20px; border-radius: 6px; font-size: 0.72rem; font-weight: 800;
  display: grid; place-items: center; flex-shrink: 0;
}
.ico-mint { background: color-mix(in srgb, var(--status-ok) 15%, transparent); color: var(--status-ok); }
.ico-blue { background: color-mix(in srgb, #3b82f6 15%, transparent); color: #3b82f6; }
.ico-warn { background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn); }
.lk-lbl { font-size: 0.74rem; color: var(--text-muted); font-weight: 500; }
.lk-val { font-size: 1.18rem; font-weight: 800; color: var(--text-main); line-height: 1.2; }
.lk-val.info { color: #3b82f6; }
.lk-val.mesh { color: var(--status-ok); }
.lk-val.warn { color: var(--status-warn); }
.lk-val small { font-size: 0.7rem; font-weight: 600; color: var(--text-muted); }
.lk-bars { height: 26px; display: flex; align-items: flex-end; gap: 3px; }
.lk-bars span { width: 4px; border-radius: 2px; }
.bars-mint span { background: linear-gradient(180deg, var(--status-ok), color-mix(in srgb, var(--status-ok) 30%, transparent)); }
.bars-blue span { background: linear-gradient(180deg, #3b82f6, rgba(59, 130, 246, 0.28)); }
.bars-warn span { background: linear-gradient(180deg, var(--status-warn), color-mix(in srgb, var(--status-warn) 30%, transparent)); }

.log-studio {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-items: start;
}
@container (min-width: 1120px) {
  .log-studio { grid-template-columns: 196px minmax(0, 1fr); }
}
.log-cat-card { padding: 14px 12px; }
.side-head { margin-bottom: 8px; padding: 0 6px; }
.side-title { margin: 0; font-size: 0.84rem; font-weight: 700; color: var(--text-main); }
.cat-list { display: flex; flex-direction: column; gap: 3px; }
.cat-btn {
  width: 100%;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  padding: 7px 10px;
  border-radius: 9px;
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.78rem;
  font-weight: 500;
  text-align: start;
  cursor: pointer;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.cat-btn:hover { background: var(--bg-subtle); color: var(--text-main); }
.cat-btn.active {
  background: color-mix(in srgb, var(--status-ok) 13%, transparent);
  color: var(--status-ok);
  font-weight: 700;
}
.cat-cnt { font-size: 0.72rem; opacity: 0.85; }

.log-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.log-title-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.stream-pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px;
  background: color-mix(in srgb, var(--status-ok) 12%, transparent);
  color: var(--status-ok); font-size: 0.7rem; font-weight: 600;
}
.stream-pill.paused { background: var(--bg-subtle); color: var(--text-muted); }
.log-tools { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.log-filter { width: 175px; }

.log-viewport {
  --log-row-inset: 8px;
  block-size: min(460px, 55dvh);
  overscroll-behavior-y: contain;
  scrollbar-gutter: stable;
  padding-inline: calc(var(--panel-inset) - var(--log-row-inset));
  container: log-stream / inline-size;
}
.slog-row {
  display: grid;
  grid-template-columns: 24px 8ch 42px minmax(0, 1fr);
  align-items: baseline;
  gap: 3px 9px;
  padding: 3px var(--log-row-inset);
  border-radius: 5px;
  margin-block-end: 2px;
}
.slog-row:hover { background: var(--log-hover); }
.slog-row.row-mesh { background: color-mix(in srgb, var(--status-ok) 7%, transparent); }
.slog-row.row-warn { background: color-mix(in srgb, var(--status-warn) 10%, transparent); }
.slog-row.row-err { background: color-mix(in srgb, var(--status-err) 11%, transparent); }
.slog-num { color: var(--text-dim); opacity: 0.7; user-select: none; }
.slog-time { grid-column: 2; color: var(--text-muted); white-space: nowrap; }
.slog-badge {
  grid-column: 3;
  padding: 0 6px; border-radius: 4px; font-size: 0.67rem; font-weight: 700;
  text-align: center; white-space: nowrap;
}
.slog-badge.b-info { background: color-mix(in srgb, #3b82f6 15%, transparent); color: #3b82f6; }
.slog-badge.b-mesh { background: color-mix(in srgb, var(--status-ok) 16%, transparent); color: var(--status-ok); }
.slog-badge.b-warn { background: color-mix(in srgb, var(--status-warn) 18%, transparent); color: var(--status-warn); }
.slog-badge.b-err { background: color-mix(in srgb, var(--status-err) 18%, transparent); color: var(--status-err); }
.slog-msg { grid-column: 4; min-inline-size: 0; color: var(--log-text); overflow-wrap: anywhere; }
@container log-stream (width < 440px) {
  .slog-msg { grid-column: 1 / -1; }
}

@container (width < 760px) {
  .cat-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@container (width < 640px) { .lk-bars { display: none; } }
</style>
