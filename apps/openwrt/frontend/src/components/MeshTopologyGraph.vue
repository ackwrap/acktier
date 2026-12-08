<script setup>
import { computed, ref } from 'vue';
import TopologyBackdrop from '../../../../../web/shared/TopologyBackdrop.vue';
import { cableMidpoint, controlSpinePaths, topologyCable, verticalCable } from '../../../../../web/shared/topology_edges.js';
import { matchesPeerTarget, pathKind, peerPathChain, unavailableTransport } from '../utils/peers.js';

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
  centerNodeKey: { type: String, default: '' },
  transportCount: { type: Number, default: 0 },
  t: { type: Object, required: true },
});

const emit = defineEmits(['select', 'open-picker']);

const hoveredName = ref('');
const MAX_VISIBLE = 4;
const zoom = ref(1);
const pan = ref({ x: 0, y: 0 });
const dragging = ref(false);
let dragOrigin = null;

function zoomBy(delta) {
  zoom.value = Math.min(2.2, Math.max(0.6, Number((zoom.value + delta).toFixed(2))));
}

function resetView() {
  zoom.value = 1;
  pan.value = { x: 0, y: 0 };
}

function onWheel(e) {
  if (!e.ctrlKey && !e.metaKey) return;
  e.preventDefault();
  zoomBy(e.deltaY < 0 ? 0.15 : -0.15);
}

function onPointerDown(e) {
  if (e.button !== 0 || e.target?.closest?.('.node-peer, .node-more, .edge-hit, .edge-pill, .topo-zoom-bar')) {
    return;
  }
  dragging.value = true;
  dragOrigin = { x: e.clientX - pan.value.x, y: e.clientY - pan.value.y };
  e.currentTarget?.setPointerCapture?.(e.pointerId);
}

function onPointerMove(e) {
  if (!dragging.value || !dragOrigin) return;
  pan.value = { x: e.clientX - dragOrigin.x, y: e.clientY - dragOrigin.y };
}

function onPointerUp() {
  dragging.value = false;
  dragOrigin = null;
}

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
  if (p.activePath !== 'peer-relay') return '';
  const hops = peerPathChain(p, props.selfNode.name, props.t.radarLegendRelay);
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

  pushPeer(all.find(isCenterNode));
  pushPeer(all.find((p) => p.name === props.selectedName));
  pushPeer(all.find((p) => matchesPeerTarget(p, props.exitNode)));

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
const ROW_H = 54;
const ROW_GAP = 10;
const CENTER_Y = 14;
const CENTER_H = 44;
const BODY_TOP = 84;
const BOT_PAD = 18;

const totalRows = computed(() => Math.max(1, orderedPeers.value.length + (displayState.value.hiddenCount > 0 ? 1 : 0)));
const viewH = computed(() => {
  const rows = totalRows.value;
  const branchHeight = rows * ROW_H + (rows - 1) * ROW_GAP;
  return Math.max(220, BODY_TOP + Math.max(88, branchHeight) + BOT_PAD + 8);
});
const axis = computed(() => BODY_TOP + (viewH.value - BODY_TOP - BOT_PAD) / 2);

const selfBox = computed(() => ({
  x: 20,
  y: axis.value - 44,
  w: 204,
  h: 88,
  outX: 224,
  outY: axis.value,
}));

const peerBoxes = computed(() => {
  const startY = axis.value - (totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP) / 2;
  return orderedPeers.value.map((p, idx) => {
    const y = startY + idx * (ROW_H + ROW_GAP);
    const kind = pathKind(p);
    return {
      peer: p,
      kind,
      dev: deviceKind(p),
      viaName: extractViaPeer(p),
      x: 516,
      y,
      w: 222,
      h: ROW_H,
      inX: 516,
      inY: y + ROW_H / 2,
    };
  });
});

const moreBox = computed(() => {
  if (displayState.value.hiddenCount <= 0) return null;
  const startY = axis.value - (totalRows.value * ROW_H + Math.max(0, totalRows.value - 1) * ROW_GAP) / 2;
  const idx = orderedPeers.value.length;
  const y = startY + idx * (ROW_H + ROW_GAP);
  return {
    x: 516,
    y,
    w: 222,
    h: ROW_H,
    count: displayState.value.hiddenCount,
  };
});

const centerAuthority = computed(() => {
  try { return new URL(props.centerUrl).host; } catch { return ''; }
});

function isCenterNode(node) {
  return Boolean(props.centerNodeKey && node.nodePublicKey === props.centerNodeKey);
}

const centerRow = computed(() => peerBoxes.value.find((row) => isCenterNode(row.peer)));
const selfIsCenter = computed(() => isCenterNode(props.selfNode));
const centerBox = computed(() => {
  if (centerRow.value || selfIsCenter.value) return null;
  if (!centerAuthority.value && !props.relayConnected) return null;
  return { x: VIEW_W / 2 - 190, y: CENTER_Y, w: 380, h: CENTER_H };
});

const centerConnection = computed(() => {
  if (!props.relayConnected) return props.t.radarCenterDisconnected;
  return props.signalingOnly ? props.t.radarCenterSignalOnly : props.t.radarCenterConnection;
});
const centerState = computed(() => props.relayConnected && props.relayRttMs > 0
  ? `${centerConnection.value} · ${props.relayRttMs.toFixed(1)} ms`
  : centerConnection.value);

const mergedState = computed(() => centerRow.value && hasReportedRoute(centerRow.value.kind)
  ? peerTransportTag(centerRow.value.peer)
  : centerState.value);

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
      d: verticalCable(center.x + center.w * 0.28, center.y + center.h, s.x + s.w / 2, s.y),
      color: 'var(--accent)',
      dash: '4 5',
      focused: false,
      isControl: true,
    });
    const onlineRows = peerBoxes.value.filter((row) => row.peer.online);
    if (onlineRows.length === 1) {
      list.push({
        id: `center-control:${onlineRows[0].peer.name}`,
        d: verticalCable(center.x + center.w * 0.72, center.y + center.h, onlineRows[0].x + onlineRows[0].w / 2, onlineRows[0].y),
        color: 'var(--accent)',
        dash: '4 5',
        focused: false,
        isControl: true,
      });
    } else if (onlineRows.length > 1) {
      const spinePaths = controlSpinePaths(
        center.x + center.w * 0.78,
        center.y + center.h,
        VIEW_W - 12,
        onlineRows[0].x + onlineRows[0].w,
        onlineRows.map((row) => row.y + row.h / 2),
      );
      spinePaths.forEach((d, idx) => {
        list.push({
          id: `center-spine:${idx}`,
          d,
          color: 'var(--accent)',
          dash: '4 5',
          focused: false,
          isControl: true,
        });
      });
    }
  }
  if (props.relayConnected && (centerRow.value || selfIsCenter.value)) {
    const row = centerRow.value;
    const hub = row || s;
    const targets = [
      ...(row && !hasReportedRoute(row.kind) ? [s] : []),
      ...peerBoxes.value.filter((peer) => peer.peer.online && peer !== row &&
        (row || !hasReportedRoute(peer.kind))),
    ];
    for (const target of targets) {
      const sameColumn = hub.x === target.x;
      const x = hub.x + hub.w;
      const y1 = hub.y + hub.h / 2;
      const y2 = target.y + target.h / 2;
      list.push({
        id: `center-control:${target.peer?.name || 'self'}`,
        d: sameColumn
          ? `M ${x} ${y1} C ${VIEW_W} ${y1} ${VIEW_W} ${y2} ${x} ${y2}`
          : verticalCable(hub.x + hub.w / 2, hub.y, target.x + target.w / 2, target.y),
        color: 'var(--accent)',
        dash: '4 5',
        isControl: true,
      });
    }
  }

  for (const row of peerBoxes.value) {
    if (!hasReportedRoute(row.kind)) continue;
    const focused = row.peer.name === f;
    const dimmed = hasFocus && !focused;
    const isRelay = row.kind === 'relay' && center;
    const d = isRelay
      ? `${verticalCable(s.x + s.w * 0.75, s.y, center.x + center.w * 0.36, center.y + center.h)}
         ${verticalCable(center.x + center.w * 0.64, center.y + center.h, row.x + row.w * 0.25, row.y)}`
      : topologyCable(s.outX, s.outY, row.inX, row.inY);
    const mid = isRelay ? null : cableMidpoint(s.outX, s.outY, row.inX, row.inY);
    const label = peerTransportTag(row.peer);
    const pillW = label ? Math.max(70, label.length * 6.8 + 20) : 0;
    const showPill = Boolean(row !== centerRow.value && mid && label && !dimmed && (focused || orderedPeers.value.length <= 3));

    list.push({
      id: `peer:${row.peer.name}`,
      peer: row.peer,
      d,
      mid,
      label,
      pillW,
      showPill,
      color: pathToneColor(row.kind),
      dash: pathDashArray(row.kind),
      focused,
      dimmed,
      isControl: false,
      pinging: props.pingTarget === row.peer.name,
    });
  }

  return list.sort((a, b) => (a.isControl !== b.isControl ? (a.isControl ? -1 : 1) : Number(a.focused) - Number(b.focused)));
});

</script>

<template>
  <div class="topo-stage">
    <div
      class="topo-viewport"
      :class="{ dragging }"
      :style="{ height: `${viewH}px` }"
      @wheel="onWheel"
      @pointerdown="onPointerDown"
      @pointermove="onPointerMove"
      @pointerup="onPointerUp"
      @pointercancel="onPointerUp"
    >
      <div
        class="topo-svg-pan"
        :style="{ transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})` }"
      >
        <svg
          class="topo-svg"
          :viewBox="`0 0 ${VIEW_W} ${viewH}`"
          preserveAspectRatio="xMidYMid meet"
          role="group"
          :aria-label="t.radarTitle"
        >
      <TopologyBackdrop :width="VIEW_W" :height="viewH" />

      <g class="edge-layer">
        <path
          v-for="edge in edges.filter(edge => edge.focused && !edge.isControl)"
          :key="`halo-${edge.id}`"
          :d="edge.d"
          fill="none"
          :stroke="edge.color"
          stroke-width="7"
          stroke-linecap="round"
          opacity="0.14"
        />
        <path
          v-for="edge in edges"
          :key="edge.id"
          :data-link="edge.id"
          :d="edge.d"
          fill="none"
          :stroke="edge.color"
          :stroke-width="edge.isControl ? 1.35 : (edge.focused ? 2.6 : 1.7)"
          :stroke-dasharray="edge.dash"
          stroke-linecap="round"
          :class="[
            'topo-edge',
            { focused: edge.focused, dimmed: edge.dimmed, control: edge.isControl },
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
        <g
          v-for="edge in edges.filter(edge => edge.showPill)"
          :key="`pill-${edge.id}`"
          :transform="`translate(${edge.mid.x}, ${edge.mid.y})`"
          class="edge-pill"
          @click="emit('select', edge.peer.name)"
        >
          <rect
            :x="-edge.pillW / 2"
            y="-11"
            :width="edge.pillW"
            height="22"
            rx="11"
            :stroke="edge.color"
          />
          <text y="3.5" text-anchor="middle" :fill="edge.color">{{ edge.label }}</text>
        </g>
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

        <text x="66" y="29" class="self-kicker">{{ selfIsCenter ? t.radarCenter : t.routerCoreLabel }}</text>
        <circle cx="70" cy="46" r="3.6" fill="var(--status-ok)" />
        <title>{{ selfIsCenter ? `${selfNode.name} · ${centerAuthority}` : selfNode.name }}</title>
        <text x="80" y="50" class="self-title">{{ selfNode.name?.length > 13 ? selfNode.name.slice(0, 12) + '…' : selfNode.name }}</text>
        <text x="66" y="67" class="self-sub num">{{ selfNode.ipv4 || '—' }}</text>
        <text x="66" y="82" class="self-meta num">{{ selfIsCenter ? centerAuthority : `● ${transportCount} ${t.transportsTitle}` }}</text>
        <circle :cx="selfBox.w" :cy="selfBox.h / 2" r="4.5" class="self-port" />
      </g>

      <g v-if="centerBox" class="control-center" :transform="`translate(${centerBox.x}, ${centerBox.y})`">
        <title>{{ centerAuthority }} · {{ centerState }}</title>
        <rect :width="centerBox.w" :height="centerBox.h" rx="14" class="hub-card" />
        <g transform="translate(14, 16)" stroke="var(--accent)" stroke-width="1.5" fill="none" stroke-linecap="round" stroke-linejoin="round">
          <rect x="2" y="2" width="12" height="5" rx="1.2" />
          <rect x="2" y="9" width="12" height="5" rx="1.2" />
        </g>
        <text x="38" y="21" class="hub-title">{{ t.radarCenter }}</text>
        <text x="38" y="37" class="hub-sub num">{{ centerAuthority.length > 26 ? centerAuthority.slice(0, 25) + '…' : centerAuthority }}</text>
        <text :x="centerBox.w - 14" y="28" text-anchor="end" class="hub-state num" :class="{ connected: relayConnected }">{{ centerState }}</text>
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
          'combined-center': row === centerRow,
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
        <title v-if="row === centerRow">{{ row.peer.name }} · {{ centerAuthority }} · {{ mergedState }}</title>
        <rect :width="row.w" :height="row.h" rx="12" class="peer-card" />
        <circle v-if="hasReportedRoute(row.kind)" cx="0" :cy="row.h / 2" r="3.2" :fill="pathToneColor(row.kind)" />

        <!-- Device icon -->
        <g transform="translate(12, 16)" stroke="var(--text-muted)" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round">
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
        <text x="46" :y="row === centerRow ? 15 : 20" class="peer-name">
          {{ row.peer.name.length > 19 ? row.peer.name.slice(0, 18) + '…' : row.peer.name }}
        </text>
        <text x="46" :y="row === centerRow ? 29 : 35" class="peer-ip num">
          {{ row.peer.ipv4 }}<tspan v-if="matchesPeerTarget(row.peer, exitNode)" class="exit-tag"> · EXIT</tspan>
        </text>
        <text v-if="row !== centerRow" :x="row.w - 12" y="35" text-anchor="end" class="peer-rtt num">
          {{ peerTransportTag(row.peer) }}
        </text>
        <text v-if="row === centerRow" x="46" y="42" class="hub-sub num">
          {{ centerAuthority.length > 26 ? centerAuthority.slice(0, 25) + '…' : centerAuthority }}
        </text>
        <text v-if="row === centerRow" :x="row.w - 12" y="50" text-anchor="end" class="hub-state num" :class="{ connected: relayConnected }">{{ mergedState }}</text>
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
        <text :x="moreBox.w / 2" y="28" text-anchor="middle" class="more-label num">
          +{{ moreBox.count }} {{ t.topoMorePeers }} · {{ t.topoSearchBtn }}
        </text>
      </g>
        </svg>
      </div>
      <div class="topo-zoom-bar" role="group" :aria-label="t.topoZoomReset">
        <button type="button" class="zoom-btn" :title="t.topoZoomOut" :aria-label="t.topoZoomOut" @click="zoomBy(-0.2)">−</button>
        <button type="button" class="zoom-btn zoom-pct num" :title="t.topoZoomReset" @click="resetView">{{ Math.round(zoom * 100) }}%</button>
        <button type="button" class="zoom-btn" :title="t.topoZoomIn" :aria-label="t.topoZoomIn" @click="zoomBy(0.2)">+</button>
      </div>
    </div>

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
          <span class="m-self-sub">{{ selfNode.ipv4 || '—' }} · {{ selfIsCenter ? centerAuthority : `${transportCount} ${t.transportsTitle}` }}</span>
          <span v-if="selfIsCenter" class="m-control">{{ t.radarCenter }}</span>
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
          <span
            v-if="hasReportedRoute(row.kind) || (relayConnected && (row === centerRow || (selfIsCenter && row.peer.online)))"
            class="m-branch"
            :class="hasReportedRoute(row.kind) ? `kind-${row.kind}` : 'kind-control'"
            aria-hidden="true"
          ></span>
          <span class="m-peer-body">
            <span class="m-peer-top">
              <span class="m-peer-name">
                <span class="m-dot" :style="{ background: pathToneColor(row.kind) }"></span>
                <strong>{{ row.peer.name }}</strong>
                <span v-if="matchesPeerTarget(row.peer, exitNode)" class="m-exit">EXIT</span>
              </span>
              <span class="m-peer-rtt">{{ row === centerRow ? mergedState : peerTransportTag(row.peer) }}</span>
            </span>
            <span class="m-peer-sub">
              <span>{{ row.peer.ipv4 }}</span>
              <span v-if="row === centerRow">{{ centerAuthority }}</span>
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
.topo-viewport {
  position: relative;
  overflow: hidden;
  cursor: grab;
  user-select: none;
}
.topo-viewport.dragging {
  cursor: grabbing;
}
.topo-svg-pan {
  width: 100%;
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  transform-origin: center center;
}
.topo-svg {
  width: 100%;
  height: 100%;
  display: block;
}
.topo-zoom-bar {
  position: absolute;
  inset-inline-end: 10px;
  inset-block-end: 10px;
  z-index: 4;
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: color-mix(in srgb, var(--bg-surface) 88%, transparent);
  backdrop-filter: blur(8px);
  box-shadow: 0 4px 12px rgba(15, 23, 42, 0.14);
}
.zoom-btn {
  height: 24px;
  min-width: 24px;
  padding: 0 7px;
  border: none;
  border-radius: 999px;
  background: transparent;
  color: var(--text-main);
  font-size: 13px;
  font-weight: 700;
  line-height: 1;
  cursor: pointer;
  display: inline-grid;
  place-items: center;
  transition: background 0.15s ease, color 0.15s ease;
}
.zoom-btn:hover {
  background: color-mix(in srgb, var(--accent) 14%, transparent);
  color: var(--accent);
}
.zoom-pct {
  font-size: 11px;
  font-weight: 600;
  min-width: 44px;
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
.topo-edge.control { opacity: 0.52; }
.topo-edge.focused { opacity: 1; }
.topo-edge.dimmed { opacity: 0.24; }
.edge-pill { cursor: pointer; }
.edge-pill rect {
  fill: var(--bg-surface);
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 6px rgba(15, 23, 42, 0.08));
}
.edge-pill text { font-size: 10px; font-weight: 700; font-variant-numeric: tabular-nums; }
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
  fill: color-mix(in srgb, var(--accent) 7%, var(--bg-surface));
  stroke: color-mix(in srgb, var(--accent) 45%, var(--border-strong));
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 6px rgba(15, 23, 42, 0.04));
}
.hub-title { font-size: 11.5px; font-weight: 700; fill: var(--text-main); }
.hub-sub { font-size: 10px; fill: var(--text-muted); }
.hub-state { font-size: 10.5px; font-weight: 600; fill: var(--text-muted); }
.hub-state.connected { fill: var(--accent); }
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
.m-branch.kind-control { border-top-style: dashed; border-top-color: var(--accent); }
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
  .topo-viewport { display: none; }
  .topo-mobile { display: flex; flex-direction: column; gap: 8px; }
}
</style>
