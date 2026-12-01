<script setup>
import { computed, ref, useId } from 'vue';
import { buildWorldMapPath } from '../data/worldMapPath.js';
import { pathKind, peerBytes } from '../utils/peers.js';

const props = defineProps({
  selfNode: { type: Object, required: true },
  peers: { type: Array, default: () => [] },
  selectedName: { type: String, default: '' },
  exitNode: { type: String, default: '' },
  pingTarget: { type: String, default: '' },
  relayRttMs: { type: Number, default: 0 },
  relayConnected: { type: Boolean, default: true },
  transportCount: { type: Number, default: 0 },
  t: { type: Object, required: true },
});

const emit = defineEmits(['select', 'open-picker']);

const uid = useId();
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
  if (pathKind(p) === 'idle') return props.t.filterIdle;
  const rtt = `${Number(p.rttMillis || 0).toFixed(0)} ms`;
  if (p.activePath?.startsWith('direct-')) {
    return `${p.activePath.slice(7).toUpperCase()} · ${rtt}`;
  }
  if (p.activePath === 'peer-relay') return `${props.t.filterMesh} · ${rtt}`;
  return `${props.t.filterRelay} · ${rtt}`;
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

  const byQuality = (list) =>
    list.sort((a, b) => peerBytes(b) - peerBytes(a) || (a.rttMillis || 999) - (b.rttMillis || 999));

  const directList = byQuality(all.filter((p) => pathKind(p) === 'direct'));
  const meshList = byQuality(all.filter((p) => pathKind(p) === 'mesh'));
  const relayList = byQuality(all.filter((p) => pathKind(p) === 'relay'));
  const idleList = all.filter((p) => pathKind(p) === 'idle');
  const offlineList = all.filter((p) => !p.online);

  pushPeer(directList[0]);
  pushPeer(meshList[0]);
  pushPeer(relayList[0]);
  for (const p of [...directList, ...meshList, ...relayList, ...idleList, ...offlineList]) {
    if (chosen.length >= slots) break;
    pushPeer(p);
  }
  return { visible: chosen, hiddenCount: Math.max(0, all.length - chosen.length) };
});

const orderedPeers = computed(() => {
  const order = { direct: 0, mesh: 1, relay: 2, idle: 3, offline: 4 };
  return [...displayState.value.visible].sort((a, b) => {
    const diff = order[pathKind(a)] - order[pathKind(b)];
    if (diff !== 0) return diff;
    return (a.rttMillis || 9999) - (b.rttMillis || 9999);
  });
});

const VIEW_W = 920;
const ROW_H = 44;
const ROW_GAP = 10;
const TOP_PAD = 18;
const BOT_PAD = 18;

const totalRows = computed(() => Math.max(1, orderedPeers.value.length + (displayState.value.hiddenCount > 0 ? 1 : 0)));
const viewH = computed(() => Math.max(300, TOP_PAD + totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP + BOT_PAD));
const worldMapD = computed(() => buildWorldMapPath(VIEW_W, viewH.value, 14, 14));

const selfBox = computed(() => ({
  x: 18,
  y: viewH.value / 2 - 48,
  w: 222,
  h: 96,
  outX: 240,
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
      x: 634,
      y,
      w: 268,
      h: ROW_H,
      inX: 634,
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
    x: 634,
    y,
    w: 268,
    h: ROW_H,
    inX: 634,
    inY: y + ROW_H / 2,
    count: displayState.value.hiddenCount,
  };
});

const transitHubs = computed(() => {
  const hubs = [];
  const meshRows = peerBoxes.value.filter((b) => b.kind === 'mesh');
  const relayRows = peerBoxes.value.filter((b) => b.kind === 'relay');

  const viaMap = new Map();
  for (const row of meshRows) {
    const label = row.viaName || 'mesh-relay';
    if (!viaMap.has(label)) viaMap.set(label, []);
    viaMap.get(label).push(row.inY);
  }
  for (const [viaName, ys] of viaMap.entries()) {
    const avgY = ys.reduce((a, b) => a + b, 0) / ys.length;
    hubs.push({
      id: `via:${viaName}`,
      kind: 'mesh',
      title: viaName,
      sub: props.t.filterMesh,
      x: 376,
      y: avgY - 22,
      w: 152,
      h: 44,
      inX: 376,
      outX: 528,
      midY: avgY,
      targetNames: meshRows.filter((r) => (r.viaName || 'mesh-relay') === viaName).map((r) => r.peer.name),
    });
  }

  if (relayRows.length > 0) {
    const avgY = relayRows.reduce((a, b) => a + b.inY, 0) / relayRows.length;
    let yCenter = avgY;
    const prev = hubs[hubs.length - 1];
    if (prev && Math.abs(yCenter - prev.midY) < 56) yCenter = prev.midY + 56;
    hubs.push({
      id: 'center-relay',
      kind: 'relay',
      title: props.t.radarLegendRelay,
      sub: props.relayRttMs ? `${props.relayRttMs} ms` : (props.relayConnected ? props.t.stateRunning : props.t.stateStopped),
      x: 376,
      y: yCenter - 22,
      w: 152,
      h: 44,
      inX: 376,
      outX: 528,
      midY: yCenter,
      targetNames: relayRows.map((r) => r.peer.name),
    });
  }
  return hubs;
});

const hubById = computed(() => {
  const m = new Map();
  for (const h of transitHubs.value) m.set(h.id, h);
  return m;
});

function cubicPath(x1, y1, x2, y2) {
  const dx = Math.max(46, (x2 - x1) * 0.46);
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

const focusName = computed(() => hoveredName.value || props.selectedName || '');

const edges = computed(() => {
  const list = [];
  const s = selfBox.value;
  const f = focusName.value;
  const hasFocus = Boolean(f);

  for (const hub of transitHubs.value) {
    const focused = hasFocus && hub.targetNames.includes(f);
    list.push({
      id: `trunk:${hub.id}`,
      d: cubicPath(s.outX, s.outY, hub.inX, hub.midY),
      color: pathToneColor(hub.kind),
      dash: pathDashArray(hub.kind),
      focused,
      dimmed: hasFocus && !focused,
      animated: focused || !hasFocus,
    });
  }

  for (const row of peerBoxes.value) {
    if (row.kind === 'idle') continue;
    const focused = row.peer.name === f;
    const dimmed = hasFocus && !focused;
    let d;
    if (row.kind === 'mesh') {
      const hub = hubById.value.get(`via:${row.viaName || 'mesh-relay'}`);
      d = hub ? cubicPath(hub.outX, hub.midY, row.inX, row.inY) : cubicPath(s.outX, s.outY, row.inX, row.inY);
    } else if (row.kind === 'relay') {
      const hub = hubById.value.get('center-relay');
      d = hub ? cubicPath(hub.outX, hub.midY, row.inX, row.inY) : cubicPath(s.outX, s.outY, row.inX, row.inY);
    } else {
      d = cubicPath(s.outX, s.outY, row.inX, row.inY);
    }

    list.push({
      id: `peer:${row.peer.name}`,
      d,
      color: pathToneColor(row.kind),
      dash: pathDashArray(row.kind),
      offline: row.kind === 'offline',
      focused,
      dimmed,
      pinging: props.pingTarget === row.peer.name,
      animated: row.peer.online && (focused || !hasFocus),
    });
  }

  if (moreBox.value) {
    list.push({
      id: 'more-bundle',
      d: cubicPath(s.outX, s.outY, moreBox.value.inX, moreBox.value.inY),
      color: 'var(--border-strong)',
      dash: '2 5',
      focused: false,
      dimmed: hasFocus,
      animated: false,
    });
  }

  return list.sort((a, b) => Number(a.focused) - Number(b.focused));
});

function isHubFocused(hub) {
  return Boolean(focusName.value) && hub.targetNames.includes(focusName.value);
}

function isHubDimmed(hub) {
  return Boolean(focusName.value) && !hub.targetNames.includes(focusName.value);
}
</script>

<template>
  <div class="topo-stage">
    <svg
      class="topo-svg"
      :viewBox="`0 0 ${VIEW_W} ${viewH}`"
      role="img"
      :aria-label="t.radarTitle"
    >
      <defs>
        <pattern :id="`world-dots-${uid}`" width="7.5" height="7.5" patternUnits="userSpaceOnUse">
          <circle cx="3.75" cy="3.75" r="1.25" fill="var(--topo-dot)" />
        </pattern>
        <radialGradient :id="`hub-glow-${uid}`" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.2" />
          <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0" />
        </radialGradient>
        <filter :id="`edge-glow-${uid}`" x="-15%" y="-30%" width="130%" height="160%">
          <feGaussianBlur stdDeviation="2.6" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      <!-- Subtle Dotted World Map Watermark Backdrop -->
      <path :d="worldMapD" :fill="`url(#world-dots-${uid})`" class="world-dots-layer" />

      <!-- Soft ambient emerald glow behind OpenWrt Core Router -->
      <ellipse
        :cx="selfBox.x + selfBox.w * 0.55"
        :cy="selfBox.outY"
        rx="150"
        ry="92"
        :fill="`url(#hub-glow-${uid})`"
      />

      <!-- Layer 1: Smooth luminous route curves -->
      <g class="edge-layer">
        <path
          v-for="edge in edges"
          :key="edge.id"
          :d="edge.d"
          fill="none"
          :stroke="edge.color"
          :stroke-width="edge.focused ? 2.8 : 1.6"
          :stroke-dasharray="edge.dash"
          stroke-linecap="round"
          :filter="edge.focused && !edge.offline ? `url(#edge-glow-${uid})` : undefined"
          :class="[
            'topo-edge',
            { focused: edge.focused, dimmed: edge.dimmed, offline: edge.offline, flow: edge.animated && Boolean(edge.dash) },
          ]"
        />
        <template v-for="edge in edges" :key="`dot-${edge.id}`">
          <circle
            v-if="edge.focused && !edge.offline"
            :r="edge.pinging ? 4.4 : 3.4"
            :fill="edge.color"
            class="edge-pulse-dot"
          >
            <animateMotion :dur="edge.pinging ? '0.68s' : '2.0s'" repeatCount="indefinite" :path="edge.d" />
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
        <text x="80" y="50" class="self-title">{{ selfNode.name || 'openwrt-core-gw' }}</text>
        <text x="66" y="67" class="self-sub num">{{ selfNode.ipv4 || '10.77.0.1' }}</text>
        <text x="66" y="82" class="self-meta num">● {{ transportCount }} {{ t.transportsTitle }}</text>
        <circle :cx="selfBox.w" :cy="selfBox.h / 2" r="4.5" class="self-port" />
      </g>

      <!-- Layer 3: Intermediate Transit Hubs -->
      <g
        v-for="hub in transitHubs"
        :key="hub.id"
        class="node-hub"
        :class="{ focused: isHubFocused(hub), dimmed: isHubDimmed(hub) }"
        :transform="`translate(${hub.x}, ${hub.y})`"
      >
        <rect :width="hub.w" :height="hub.h" rx="11" class="hub-card" />
        <circle cx="16" :cy="hub.h / 2" r="3.6" :fill="pathToneColor(hub.kind)" />
        <text x="28" y="20" class="hub-title">{{ hub.title }}</text>
        <text x="28" y="34" class="hub-sub num">{{ hub.sub }}</text>
        <circle cx="0" :cy="hub.h / 2" r="3.2" :fill="pathToneColor(hub.kind)" />
        <circle :cx="hub.w" :cy="hub.h / 2" r="3.2" :fill="pathToneColor(hub.kind)" />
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
        @click="emit('select', row.peer.name)"
        @keydown.enter.prevent="emit('select', row.peer.name)"
        @mouseenter="hoveredName = row.peer.name"
        @mouseleave="hoveredName = ''"
      >
        <rect :width="row.w" :height="row.h" rx="11" class="peer-card" />
        <circle cx="0" :cy="row.h / 2" r="3.2" :fill="pathToneColor(row.kind)" />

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
        <text :x="row.w - 12" y="26" text-anchor="end" class="peer-rtt num">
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
      <div class="m-self-card">
        <span class="m-self-bar"></span>
        <div class="m-self-main">
          <strong>{{ selfNode.name || 'openwrt-core-gw' }}</strong>
          <span class="m-self-sub">{{ selfNode.ipv4 || '10.77.0.1' }} · {{ transportCount }} {{ t.transportsTitle }}</span>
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
          <span class="m-branch" :class="`kind-${row.kind}`" aria-hidden="true"></span>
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
              <span v-if="row.kind === 'mesh' && row.viaName" class="m-via">via {{ row.viaName }}</span>
              <span v-else-if="row.kind === 'relay'" class="m-via">{{ t.radarLegendRelay }}</span>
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
.topo-stage {
  width: 100%;
  container-type: inline-size;
  border-radius: 12px;
  border: 1px solid var(--border-hairline);
  background: var(--topo-canvas);
  padding: 12px 10px 8px;
  overflow-x: auto;
}
.world-dots-layer {
  pointer-events: none;
}
.topo-svg {
  width: 100%;
  min-width: 640px;
  height: auto;
  display: block;
}
.topo-mobile {
  display: none;
}
.topo-edge {
  opacity: 0.78;
  transition: opacity 0.18s ease, stroke-width 0.18s ease;
}
.topo-edge.focused { opacity: 1; }
.topo-edge.dimmed { opacity: 0.24; }
.topo-edge.offline { opacity: 0.28; }
.topo-edge.flow { animation: topoDash 2.6s linear infinite; }
@keyframes topoDash {
  to { stroke-dashoffset: -18; }
}
@media (prefers-reduced-motion: reduce) {
  .topo-edge.flow { animation: none; }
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
.node-hub { transition: opacity 0.18s ease; }
.node-hub.dimmed { opacity: 0.35; }
.hub-card {
  fill: var(--bg-surface);
  stroke: var(--border-strong);
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 6px rgba(15, 23, 42, 0.05));
}
.node-hub.focused .hub-card {
  stroke: var(--status-mesh);
  stroke-width: 1.6;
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
  border-left: 1.5px solid var(--border-strong);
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
@container (width < 600px) {
  .topo-stage { padding: 10px; overflow-x: visible; }
  .topo-svg { display: none; }
  .topo-mobile { display: flex; flex-direction: column; gap: 8px; }
}
</style>
