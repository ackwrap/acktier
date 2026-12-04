<script setup>
import { computed, ref } from 'vue';
import TopologyBackdrop from '../../../../../web/shared/TopologyBackdrop.vue';
import { topologyCable } from '../../../../../web/shared/topology_edges.js';
import { pathKind, unavailableTransport } from '../utils/peers.js';

const props = defineProps({
  selfNode: { type: Object, required: true },
  peers: { type: Array, default: () => [] },
  selectedName: { type: String, default: '' },
  exitNode: { type: String, default: '' },
  pingTarget: { type: String, default: '' },
  relayRttMs: { type: Number, default: 0 },
  relayConnected: { type: Boolean, default: true },
  signalingOnly: Boolean,
  centerUrl: { type: String, default: '' },
  transportCount: { type: Number, default: 0 },
  t: { type: Object, required: true },
});

const emit = defineEmits(['select', 'open-picker']);

const hoveredName = ref('');
const MAX_VISIBLE = 7;

function pathToneColor(kind) {
  if (kind === 'direct') return 'var(--status-ok)';
  if (kind === 'mesh') return 'var(--status-mesh)';
  if (kind === 'relay') return 'var(--status-warn)';
  return 'var(--status-off)';
}

function pathDashArray(kind) {
  if (kind === 'mesh') return '8 5';
  if (kind === 'relay') return '4 4';
  if (kind === 'offline') return '1.5 5.5';
  return undefined;
}

function deviceKind(p) {
  const n = String(p.name || '').toLowerCase();
  if (/macbook|laptop|book|air|pro/.test(n) || p.os === 'darwin') return 'laptop';
  if (/nas|home|truenas|storage/.test(n)) return 'home';
  if (/studio|desktop|pc|workstation/.test(n) || p.os === 'windows') return 'monitor';
  if (/exit|tokyo|hk|edge/.test(n)) return 'server';
  return 'server';
}

function peerTransportTag(p) {
  if (!p.online) return props.t.radarLegendOffline;
  const unavailable = unavailableTransport(p, props.t);
  if (unavailable) return unavailable;
  const kind = pathKind(p);
  if (kind === 'idle' || (kind === 'relay' && props.signalingOnly)) return props.t.radarLegendIdle;
  const rtt = Number(p.rttMillis) > 0 ? ` · ${Number(p.rttMillis).toFixed(0)} ms` : '';
  if (p.activePath?.startsWith('direct-')) {
    return `${p.activePath.slice(7).toUpperCase()}${rtt}`;
  }
  if (kind === 'mesh') return `${props.t.filterMesh}${rtt}`;
  return `${props.t.filterRelay}${rtt}`;
}

function extractViaPeer(p) {
  if (p.activePath !== 'peer-relay' || !p.meshHops) return '';
  const hops = p.meshHops.split('->').map((s) => s.trim()).filter(Boolean);
  return hops.length >= 3 ? hops[1] : '';
}

const displayState = computed(() => {
  const all = props.peers || [];
  if (all.length <= MAX_VISIBLE) return { visible: all, hiddenCount: 0 };

  const slots = MAX_VISIBLE - 1;
  const chosen = [];
  const seen = new Set();
  const pushPeer = (p) => {
    if (!p || seen.has(p.name) || chosen.length >= slots) return;
    seen.add(p.name);
    chosen.push(p);
  };

  pushPeer(all.find((p) => p.name === props.selectedName));
  pushPeer(all.find((p) => p.name === props.exitNode));

  const directList = all.filter((p) => pathKind(p) === 'direct');
  const meshList = all.filter((p) => pathKind(p) === 'mesh');
  const relayList = all.filter((p) => pathKind(p) === 'relay');
  const rest = all.filter((p) => pathKind(p) === 'idle' || !p.online);

  pushPeer(directList[0]);
  pushPeer(meshList[0]);
  pushPeer(relayList[0]);
  for (const p of [...directList, ...meshList, ...relayList, ...rest]) {
    if (chosen.length >= slots) break;
    pushPeer(p);
  }
  return { visible: chosen, hiddenCount: Math.max(0, all.length - chosen.length) };
});

const orderedPeers = computed(() => {
  const order = { direct: 0, mesh: 1, relay: 2, idle: 3, offline: 4 };
  return [...displayState.value.visible].sort((a, b) => {
    return order[pathKind(a)] - order[pathKind(b)] || a.name.localeCompare(b.name);
  });
});

const VIEW_W = 768;
const ROW_H = 48;
const ROW_GAP = 10;
const TOP_PAD = 18;
const BOT_PAD = 18;

const totalRows = computed(() => Math.max(1, orderedPeers.value.length + (displayState.value.hiddenCount > 0 ? 1 : 0)));
const viewH = computed(() => Math.max(150, TOP_PAD + totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP + BOT_PAD));

const selfBox = computed(() => ({
  x: 18,
  y: viewH.value / 2 - 44,
  w: 188,
  h: 88,
  outX: 206,
  outY: viewH.value / 2,
}));

const peerBoxes = computed(() => {
  const startY = (viewH.value - (totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP)) / 2;
  return orderedPeers.value.map((p, idx) => {
    const y = startY + idx * (ROW_H + ROW_GAP);
    const kind = pathKind(p);
    return {
      peer: p,
      kind,
      dev: deviceKind(p),
      viaName: extractViaPeer(p),
      x: 528,
      y,
      w: 222,
      h: ROW_H,
      inX: 528,
      inY: y + ROW_H / 2,
    };
  });
});

const moreBox = computed(() => {
  if (displayState.value.hiddenCount <= 0) return null;
  const startY = (viewH.value - (totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP)) / 2;
  const idx = orderedPeers.value.length;
  const y = startY + idx * (ROW_H + ROW_GAP);
  return {
    x: 528,
    y,
    w: 222,
    h: ROW_H,
    count: displayState.value.hiddenCount,
  };
});

const centerAuthority = computed(() => {
  try { return new URL(props.centerUrl).host; } catch { return ''; }
});

const centerBox = computed(() => {
  if (!centerAuthority.value && !props.relayConnected) return null;
  return { x: VIEW_W / 2 - 88, y: viewH.value / 2 - 37, w: 176, h: 74 };
});

const centerState = computed(() => {
  if (!props.relayConnected) return props.t.radarCenterDisconnected;
  const label = props.signalingOnly ? props.t.radarCenterSignalOnly : props.t.radarCenterConnection;
  return props.relayRttMs > 0 ? `${label} · ${props.relayRttMs.toFixed(1)} ms` : label;
});

function hasReportedRoute(kind) {
  if (kind === 'relay') return props.relayConnected && !props.signalingOnly;
  return kind === 'direct' || kind === 'mesh';
}

const focusName = computed(() => hoveredName.value || props.selectedName || '');

const edges = computed(() => {
  const list = [];
  const s = selfBox.value;
  const center = centerBox.value;
  const f = focusName.value;
  const hasFocus = Boolean(f);

  if (center && props.relayConnected) {
    list.push({
      id: 'center-control',
      d: topologyCable(s.outX, s.outY - 14, center.x, s.outY - 14),
      color: 'var(--accent)',
      dash: '4 5',
      focused: false,
    });
    for (const row of peerBoxes.value) {
      if (!row.peer.online) continue;
      list.push({
        id: `center-control:${row.peer.name}`,
        d: topologyCable(center.x + center.w, s.outY - 14, row.inX, row.inY - 12),
        color: 'var(--accent)',
        dash: '4 5',
        focused: false,
      });
    }
  }

  for (const row of peerBoxes.value) {
    if (!hasReportedRoute(row.kind)) continue;
    const focused = row.peer.name === f;
    const dimmed = hasFocus && !focused;
    const d = row.kind === 'relay' && center
      ? `${topologyCable(s.outX, s.outY + 14, center.x, s.outY + 14)}
         ${topologyCable(center.x + center.w, s.outY + 14, row.inX, row.inY)}`
      : topologyCable(s.outX, s.outY, row.inX, row.inY, center);

    list.push({
      id: `peer:${row.peer.name}`,
      peer: row.peer,
      d,
      color: pathToneColor(row.kind),
      dash: pathDashArray(row.kind),
      focused,
      dimmed,
      pinging: props.pingTarget === row.peer.name,
    });
  }

  return list.sort((a, b) => Number(a.focused) - Number(b.focused));
});

</script>

<template>
  <div class="topo-stage">
    <svg
      class="topo-svg"
      :viewBox="`0 0 ${VIEW_W} ${viewH}`"
      role="group"
      :aria-label="t.radarTitle"
    >
      <TopologyBackdrop :width="VIEW_W" :height="viewH" />

      <g class="edge-layer">
        <path
          v-for="edge in edges"
          :key="edge.id"
          :data-link="edge.id"
          :d="edge.d"
          fill="none"
          :stroke="edge.color"
          :stroke-width="edge.focused ? 2.8 : 1.6"
          :stroke-dasharray="edge.dash"
          stroke-linecap="round"
          :class="[
            'topo-edge',
            { focused: edge.focused, dimmed: edge.dimmed },
          ]"
        />
        <path
          v-for="edge in edges.filter(edge => edge.peer)"
          :key="`hit-${edge.id}`"
          :d="edge.d"
          fill="none"
          stroke="transparent"
          stroke-width="14"
          class="edge-hit"
          @click="emit('select', edge.peer.name)"
        />
        <template v-for="edge in edges" :key="`dot-${edge.id}`">
          <circle
            v-if="edge.pinging"
            r="4"
            :fill="edge.color"
            class="edge-pulse-dot"
          >
            <animateMotion dur="0.68s" repeatCount="2" :path="edge.d" />
          </circle>
        </template>
      </g>

      <!-- Layer 2: OpenWrt Core Router Hub Card with Isometric Router Graphic -->
      <g class="node-self" :transform="`translate(${selfBox.x}, ${selfBox.y})`">
        <rect :width="selfBox.w" :height="selfBox.h" rx="14" class="self-card" />
        <!-- Isometric Dual-Antenna Router Icon -->
        <g transform="translate(14, 22)">
          <line x1="12" y1="6" x2="12" y2="26" stroke="var(--text-dim)" stroke-width="2.2" stroke-linecap="round" />
          <line x1="36" y1="4" x2="36" y2="26" stroke="var(--text-dim)" stroke-width="2.2" stroke-linecap="round" />
          <path d="M 6 30 L 22 22 L 42 30 L 26 38 Z" fill="var(--bg-subtle)" stroke="var(--border-strong)" stroke-width="1.2" />
          <path d="M 6 30 L 26 38 L 26 44 L 6 36 Z" fill="var(--border-hairline)" />
          <path d="M 42 30 L 26 38 L 26 44 L 42 36 Z" fill="var(--border-strong)" opacity="0.65" />
          <circle cx="14" cy="36" r="1.6" fill="var(--status-ok)" />
          <circle cx="19" cy="38" r="1.6" fill="var(--status-ok)" />
        </g>

        <text x="66" y="29" class="self-kicker">{{ t.routerCoreLabel }}</text>
        <circle cx="70" cy="46" r="3.6" fill="var(--status-ok)" />
        <title>{{ selfNode.name }}</title>
        <text x="80" y="50" class="self-title">{{ selfNode.name?.length > 13 ? selfNode.name.slice(0, 12) + '…' : selfNode.name }}</text>
        <text x="66" y="67" class="self-sub num">{{ selfNode.ipv4 || '—' }}</text>
        <text x="66" y="82" class="self-meta num">● {{ transportCount }} {{ t.transportsTitle }}</text>
        <circle :cx="selfBox.w" :cy="selfBox.h / 2" r="4.5" class="self-port" />
      </g>

      <g v-if="centerBox" class="control-center" :transform="`translate(${centerBox.x}, ${centerBox.y})`">
        <title>{{ centerAuthority }} · {{ centerState }}</title>
        <rect :width="centerBox.w" :height="centerBox.h" rx="12" class="hub-card" />
        <text x="88" y="22" text-anchor="middle" class="hub-title">{{ t.radarCenter }}</text>
        <text x="88" y="40" text-anchor="middle" class="hub-sub num">{{ centerAuthority.length > 24 ? centerAuthority.slice(0, 23) + '…' : centerAuthority }}</text>
        <text x="88" y="57" text-anchor="middle" class="hub-sub num">{{ centerState }}</text>
      </g>

      <!-- Layer 4: Peer Node Cards with Device Icons -->
      <g
        v-for="row in peerBoxes"
        :key="row.peer.name"
        class="node-peer"
        :class="{
          selected: selectedName === row.peer.name,
          hovered: hoveredName === row.peer.name,
          dimmed: Boolean(focusName) && focusName !== row.peer.name,
        }"
        :transform="`translate(${row.x}, ${row.y})`"
        role="button"
        tabindex="0"
        :aria-label="row.peer.name"
        @click="emit('select', row.peer.name)"
        @keydown.enter.prevent="emit('select', row.peer.name)"
        @keydown.space.prevent="emit('select', row.peer.name)"
        @mouseenter="hoveredName = row.peer.name"
        @mouseleave="hoveredName = ''"
      >
        <rect :width="row.w" :height="row.h" rx="11" class="peer-card" />
        <circle v-if="hasReportedRoute(row.kind)" cx="0" :cy="row.h / 2" r="3.2" :fill="pathToneColor(row.kind)" />

        <!-- Device icon -->
        <g transform="translate(12, 14)" stroke="var(--text-muted)" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round">
          <template v-if="row.dev === 'laptop'">
            <rect x="2" y="2" width="12" height="8" rx="1.5" />
            <path d="M 0.5 13 L 15.5 13" />
          </template>
          <template v-else-if="row.dev === 'home'">
            <path d="M 2 7.5 L 8 2.5 L 14 7.5" />
            <path d="M 3.5 6.8 V 13.5 H 12.5 V 6.8" />
          </template>
          <template v-else-if="row.dev === 'monitor'">
            <rect x="1.5" y="2" width="13" height="9" rx="1.5" />
            <path d="M 5.5 14 H 10.5 M 8 11 V 14" />
          </template>
          <template v-else>
            <rect x="2" y="2" width="12" height="5" rx="1.2" />
            <rect x="2" y="9" width="12" height="5" rx="1.2" />
            <circle cx="5" cy="4.5" r="0.7" fill="var(--text-muted)" />
            <circle cx="5" cy="11.5" r="0.7" fill="var(--text-muted)" />
          </template>
        </g>

        <circle cx="36" :cy="row.h / 2" r="3.6" :fill="pathToneColor(row.kind)" />
        <text x="46" y="20" class="peer-name">
          {{ row.peer.name.length > 19 ? row.peer.name.slice(0, 18) + '…' : row.peer.name }}
        </text>
        <text x="46" y="34" class="peer-ip num">
          {{ row.peer.ipv4 }}<tspan v-if="exitNode === row.peer.name" class="exit-tag"> · EXIT</tspan>
        </text>
        <text :x="row.w - 12" y="35" text-anchor="end" class="peer-rtt num">
          {{ peerTransportTag(row.peer) }}
        </text>
      </g>

      <!-- Layer 5: Overflow "+N more peers" Cluster Slot -->
      <g
        v-if="moreBox"
        class="node-more"
        :transform="`translate(${moreBox.x}, ${moreBox.y})`"
        role="button"
        tabindex="0"
        @click="emit('open-picker')"
        @keydown.enter.prevent="emit('open-picker')"
      >
        <rect :width="moreBox.w" :height="moreBox.h" rx="11" class="more-card" />
        <text :x="moreBox.w / 2" y="26" text-anchor="middle" class="more-label num">
          +{{ moreBox.count }} {{ t.topoMorePeers }} · {{ t.topoSearchBtn }}
        </text>
      </g>
    </svg>

    <!-- Native Touch-Friendly Vertical Topology Flow on Mobile (< 600px) -->
    <div class="topo-mobile num">
      <div v-if="centerBox" class="m-center-card" :class="{ connected: relayConnected }">
        <strong>{{ t.radarCenter }}</strong>
        <span v-if="centerAuthority">{{ centerAuthority }}</span>
        <span>{{ centerState }}</span>
      </div>
      <div class="m-self-card">
        <span class="m-self-bar"></span>
        <div class="m-self-main">
          <strong>{{ selfNode.name }}</strong>
          <span class="m-self-sub">{{ selfNode.ipv4 || '—' }} · {{ transportCount }} {{ t.transportsTitle }}</span>
        </div>
      </div>

      <div class="m-peer-list">
        <button
          v-for="row in peerBoxes"
          :key="`m-${row.peer.name}`"
          type="button"
          class="m-peer-item"
          :class="{ active: selectedName === row.peer.name, [`kind-${row.kind}`]: true }"
          @click="emit('select', row.peer.name)"
        >
          <span v-if="hasReportedRoute(row.kind)" class="m-branch" :class="`kind-${row.kind}`" aria-hidden="true"></span>
          <span class="m-peer-body">
            <span class="m-peer-top">
              <span class="m-peer-name">
                <span class="m-dot" :style="{ background: pathToneColor(row.kind) }"></span>
                <strong>{{ row.peer.name }}</strong>
                <span v-if="exitNode === row.peer.name" class="m-exit">EXIT</span>
              </span>
              <span class="m-peer-rtt">{{ peerTransportTag(row.peer) }}</span>
            </span>
            <span class="m-peer-sub">
              <span>{{ row.peer.ipv4 }}</span>
              <span v-if="centerBox && relayConnected && row.peer.online" class="m-control">{{ t.radarCenterConnection }}</span>
              <span v-if="row.kind === 'mesh' && row.viaName" class="m-via">via {{ row.viaName }}</span>
              <span v-else-if="row.kind === 'relay' && hasReportedRoute(row.kind)" class="m-via">{{ t.radarLegendRelay }}</span>
            </span>
          </span>
        </button>

        <button v-if="moreBox" type="button" class="m-more-btn" @click="emit('open-picker')">
          +{{ moreBox.count }} {{ t.topoMorePeers }} · {{ t.topoSearchBtn }}
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.topo-svg {
  width: 100%;
  height: auto;
  display: block;
}
.topo-mobile {
  display: none;
}
.edge-hit { pointer-events: stroke; cursor: pointer; }
.m-control {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--text-muted);
}
.m-control::before {
  content: '';
  inline-size: 12px;
  border-block-start: 2px dashed var(--accent);
}
.topo-edge {
  opacity: 0.78;
  transition: opacity 0.18s ease, stroke-width 0.18s ease;
}
.topo-edge.focused { opacity: 1; }
.topo-edge.dimmed { opacity: 0.24; }
@media (prefers-reduced-motion: reduce) {
  .edge-pulse-dot { display: none; }
}
.self-card {
  fill: var(--bg-surface);
  stroke: var(--status-ok);
  stroke-width: 1.6;
  filter: drop-shadow(0 6px 16px color-mix(in srgb, var(--status-ok) 18%, transparent));
}
.self-kicker {
  font-size: 11px;
  font-weight: 700;
  fill: var(--text-main);
}
.self-title {
  font-size: 12px;
  font-weight: 700;
  fill: var(--text-main);
}
.self-sub {
  font-size: 11px;
  fill: var(--accent);
  font-weight: 600;
}
.self-meta {
  font-size: 10px;
  fill: var(--text-muted);
}
.self-port {
  fill: var(--status-ok);
}
.hub-card {
  fill: var(--bg-surface);
  stroke: var(--accent);
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 6px rgba(15, 23, 42, 0.05));
}
.hub-title { font-size: 11.5px; font-weight: 700; fill: var(--text-main); }
.hub-sub { font-size: 10px; fill: var(--text-muted); }
.node-peer { cursor: pointer; outline: none; transition: opacity 0.18s ease; }
.node-peer.dimmed { opacity: 0.56; }
.peer-card {
  fill: var(--bg-surface);
  stroke: var(--border-hairline);
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 5px rgba(15, 23, 42, 0.04));
  transition: stroke 0.15s ease, filter 0.15s ease;
}
.node-peer:hover .peer-card,
.node-peer:focus-visible .peer-card {
  stroke: var(--border-strong);
}
.node-peer.selected .peer-card {
  stroke: var(--status-ok);
  stroke-width: 1.8;
  filter: drop-shadow(0 4px 12px color-mix(in srgb, var(--status-ok) 20%, transparent));
}
.peer-name { font-size: 11.8px; font-weight: 700; fill: var(--text-main); }
.peer-ip { font-size: 10.2px; fill: var(--text-muted); }
.exit-tag { fill: var(--status-ok); font-weight: 700; }
.peer-rtt { font-size: 10.8px; fill: var(--text-muted); font-weight: 600; }
.node-peer.selected .peer-rtt { fill: var(--status-ok); font-weight: 700; }
.node-more { cursor: pointer; outline: none; }
.more-card {
  fill: var(--bg-surface);
  stroke: var(--border-strong);
  stroke-width: 1.1;
  stroke-dasharray: 5 4;
  transition: stroke 0.15s ease;
}
.node-more:hover .more-card,
.node-more:focus-visible .more-card {
  stroke: var(--accent);
}
.more-label { font-size: 11.5px; font-weight: 600; fill: var(--accent); }

/* Mobile vertical topology styles */
.m-center-card {
  position: relative;
  align-self: center;
  display: grid;
  gap: 3px;
  max-width: 100%;
  padding: 8px 14px;
  text-align: center;
  overflow-wrap: anywhere;
  color: var(--text-main);
  border: 1px solid var(--accent);
  border-radius: 10px;
  background: var(--bg-surface);
}
.m-center-card span { font-size: var(--text-sm); color: var(--text-muted); }
.m-center-card.connected::after {
  content: '';
  position: absolute;
  height: 9px;
  inset-block-end: -10px;
  inset-inline-start: 50%;
  border-inline-start: 2px dashed var(--accent);
}
.m-self-card {
  position: relative;
  display: flex;
  align-items: center;
  padding: 10px 12px 10px 16px;
  border-radius: 10px;
  border: 1.5px solid var(--status-ok);
  background: var(--bg-surface);
}
.m-self-bar {
  position: absolute;
  left: 0;
  top: 8px;
  bottom: 8px;
  width: 4px;
  border-radius: 2px;
  background: var(--status-ok);
}
.m-self-main { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.m-self-main strong { font-size: 0.85rem; color: var(--text-main); }
.m-self-sub { font-size: 0.74rem; color: var(--accent); font-weight: 500; }
.m-peer-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-left: 14px;
  margin-left: 10px;
}
.m-peer-item {
  position: relative;
  width: 100%;
  display: flex;
  align-items: center;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  color: var(--text-main);
  text-align: left;
  cursor: pointer;
}
.m-peer-item.active { border-color: var(--status-ok); box-shadow: 0 0 0 1px var(--status-ok); }
.m-branch {
  position: absolute;
  left: -15px;
  top: 50%;
  width: 14px;
  height: 0;
  border-top: 2px solid var(--status-ok);
}
.m-branch.kind-mesh { border-top-style: dashed; border-top-color: var(--status-mesh); }
.m-branch.kind-relay { border-top-style: dashed; border-top-color: var(--status-warn); }
.m-branch.kind-offline { border-top-style: dotted; border-top-color: var(--status-off); }
.m-peer-body { width: 100%; display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.m-peer-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.m-peer-name { display: inline-flex; align-items: center; gap: 6px; min-width: 0; font-size: 0.82rem; }
.m-peer-name strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.m-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.m-exit { font-size: 0.68rem; font-weight: 700; color: var(--status-ok); }
.m-peer-rtt { font-size: 0.74rem; color: var(--text-muted); white-space: nowrap; }
.m-peer-item.active .m-peer-rtt { color: var(--status-ok); font-weight: 600; }
.m-peer-sub { display: flex; justify-content: space-between; gap: 8px; font-size: 0.72rem; color: var(--text-muted); padding-left: 13px; }
.m-via { color: var(--status-mesh); font-weight: 500; }
.m-peer-item.kind-relay .m-via { color: var(--status-warn); }
.m-more-btn {
  width: 100%;
  padding: 9px 12px;
  border-radius: 9px;
  border: 1px dashed var(--border-strong);
  background: var(--bg-surface);
  color: var(--accent);
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}
@container (width < 660px) {
  .topo-stage { padding: 10px; overflow-x: visible; }
  .topo-svg { display: none; }
  .topo-mobile { display: flex; flex-direction: column; gap: 8px; }
}
</style>
