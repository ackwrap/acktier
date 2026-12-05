<script setup>
import { computed, nextTick, ref } from 'vue';
import TopologyBackdrop from '../../shared/TopologyBackdrop.vue';
import TopologyPanel from '../../shared/TopologyPanel.vue';
import { cableMidpoint, controlSpinePaths, formatPathDelivery, formatPathLoad, topologyCable, verticalCable } from '../../shared/topology_edges.js';
import NodeNatRows from './components/NodeNatRows.vue';
import { t } from './lib/i18n.js';

const props = defineProps({
  nodes: { type: Array, default: () => [] },
  links: { type: Array, default: () => [] },
  centerNodeKey: { type: String, default: '' },
  centerAddress: { type: String, default: '' },
  readOnly: Boolean,
  signalingOnly: Boolean,
});

const nodePicker = ref(null);
const searchInput = ref(null);
const selectedKey = ref('');
const filter = ref('all');
const query = ref('');
const width = 768;
const maxNeighbors = 4;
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
  if (e.button !== 0 || e.target?.closest?.('.map-peer, .map-more, .map-edge-pill.clickable, .topo-zoom-bar')) {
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

function focusSearch() {
  nextTick(() => searchInput.value?.focus());
}

const filters = computed(() => {
  const online = props.nodes.filter(node => node.online).length;
  return [
    { id: 'all', label: t('All nodes'), count: props.nodes.length },
    { id: 'online', label: t('Online'), count: online, dot: 'ok' },
    { id: 'offline', label: t('Offline'), count: props.nodes.length - online, dot: 'off' },
  ];
});
const searchTerm = computed(() => query.value.trim().toLowerCase());
function matchesSearch(node) {
  const address = isCenterNode(node) ? props.centerAddress : '';
  return `${node.name || ''} ${node.ip || ''} ${address}`.toLowerCase().includes(searchTerm.value);
}
const filteredNodes = computed(() => props.nodes.filter(node =>
  (filter.value === 'all' || node.online === (filter.value === 'online')) && matchesSearch(node),
));
const selected = computed(() => filteredNodes.value.find(node => node.key === selectedKey.value) ||
  filteredNodes.value.find(node => node.online) || filteredNodes.value[0]);
const nodesByKey = computed(() => new Map(props.nodes.map(node => [node.key, node])));
const neighbors = computed(() => {
  if (!selected.value) return [];
  const key = selected.value.key;
  const items = [];
  for (const link of props.links) {
    const remoteKey = link.a === key ? link.b : link.b === key ? link.a : '';
    const node = nodesByKey.value.get(remoteKey);
    if (node && remoteKey !== key) items.push({ ...link, node });
  }
  return items.sort((a, b) => a.costMs - b.costMs);
});

function isCenterNode(node) {
  return Boolean(props.centerNodeKey && props.centerNodeKey === node?.key);
}

const chart = computed(() => {
  if (!selected.value) return null;
  const matches = filter.value === 'all' ? neighbors.value : neighbors.value.filter(item => item.node.online === (filter.value === 'online'));
  const linkedKeys = new Set(matches.map(item => item.node.key));
  const otherNodes = filteredNodes.value.filter(node => node.key !== selected.value.key && !linkedKeys.has(node.key));
  const allPeers = [...matches, ...otherNodes.map(node => ({ node }))];
  const centerIndex = allPeers.findIndex(item => isCenterNode(item.node));
  if (centerIndex > 0) allPeers.unshift(...allPeers.splice(centerIndex, 1));
  const hiddenCount = allPeers.length > maxNeighbors ? allPeers.length - (maxNeighbors - 1) : 0;
  const peers = hiddenCount > 0 ? allPeers.slice(0, maxNeighbors - 1) : allPeers;
  const rowH = 48;
  const rowGap = 10;
  const bodyTop = 82;
  const bottomPad = 18;
  const totalSlots = peers.length + (hiddenCount > 0 ? 1 : 0);
  const branchHeight = totalSlots ? totalSlots * rowH + (totalSlots - 1) * rowGap : 72;
  const height = 336;
  const axis = bodyTop + (height - bodyTop - bottomPad) / 2;
  const origin = { x: 20, y: axis - 38, w: 208, h: 76, node: selected.value };
  const peerX = 516;
  const peerW = 224;
  const startY = axis - branchHeight / 2;
  const rows = peers.map((peer, i) => ({
    ...peer,
    x: peerX,
    y: startY + i * (rowH + rowGap),
    w: peerW,
    h: rowH,
  }));
  const moreBox = hiddenCount > 0
    ? { x: peerX, y: startY + peers.length * (rowH + rowGap), w: peerW, h: rowH, count: hiddenCount }
    : null;
  const anchors = new Map([[origin.node.key, { x: origin.x + origin.w, y: axis }]]);
  for (const row of rows) anchors.set(row.node.key, { x: row.x, y: row.y + row.h / 2 });
  const merged = [origin, ...rows].find(box => isCenterNode(box.node));
  const center = { x: width / 2 - 160, y: 14, w: 320, h: 42 };
  const centerLinks = [];
  if (!merged && origin.node.online) {
    centerLinks.push({
      key: origin.node.key,
      d: verticalCable(center.x + center.w * 0.28, center.y + center.h, origin.x + origin.w / 2, origin.y),
    });
  }
  const onlineRows = merged ? [] : rows.filter(row => row.node.online);
  if (onlineRows.length === 1) {
    centerLinks.push({
      key: onlineRows[0].node.key,
      d: verticalCable(center.x + center.w * 0.72, center.y + center.h, onlineRows[0].x + onlineRows[0].w / 2, onlineRows[0].y),
    });
  } else if (onlineRows.length > 1) {
    controlSpinePaths(
      center.x + center.w * 0.78,
      center.y + center.h,
      width - 12,
      peerX + peerW,
      onlineRows.map(row => row.y + row.h / 2),
    ).forEach((d, idx) => centerLinks.push({ key: `spine-${idx}`, d }));
  }
  if (merged) {
    for (const box of [origin, ...rows]) {
      if (box === merged || !box.node.online || props.links.some(link =>
        (link.a === merged.node.key && link.b === box.node.key) ||
        (link.b === merged.node.key && link.a === box.node.key),
      )) continue;
      const y1 = merged.y + merged.h / 2;
      const y2 = box.y + box.h / 2;
      const x = merged.x + merged.w;
      centerLinks.push({
        key: box.node.key,
        d: box.x === merged.x
          ? `M ${x} ${y1} C ${width} ${y1} ${width} ${y2} ${x} ${y2}`
          : verticalCable(merged.x + merged.w / 2, merged.y, box.x + box.w / 2, box.y),
      });
    }
  }
  const primaryPeerKey = rows[0]?.node.key;
  const edges = props.links.flatMap(link => {
    const a = anchors.get(link.a);
    const b = anchors.get(link.b);
    if (!a || !b || a === b) return [];
    const focused = link.a === origin.node.key || link.b === origin.node.key;
    const otherKey = link.a === origin.node.key ? link.b : link.a;
    const otherNode = nodesByKey.value.get(otherKey);
    const [left, right] = a.x <= b.x ? [a, b] : [b, a];
    const sameColumn = left.x === right.x;
    const d = sameColumn
      ? `M ${left.x} ${left.y} C ${left.x - 42} ${left.y} ${right.x - 42} ${right.y} ${right.x} ${right.y}`
      : topologyCable(left.x, left.y, right.x, right.y);
    const mid = sameColumn ? { x: left.x - 42, y: (left.y + right.y) / 2 } : cableMidpoint(left.x, left.y, right.x, right.y);
    const proto = link.proto ? link.proto.toUpperCase() : '';
    const lat = rtt(link) !== '—' ? rtt(link) : '';
    const label = [proto, lat].filter(Boolean).join(' · ');
    const pillW = label ? Math.max(72, label.length * 7.2 + 22) : 0;
    const showPill = Boolean(focused && label && !isCenterNode(otherNode) &&
      (rows.length <= 4 || otherKey === primaryPeerKey));
    return [{ key: `${link.a}/${link.b}`, d, focused, left, right, mid, label, pillW, showPill, otherNode }];
  });
  const controlTargets = merged
    ? new Set(centerLinks.map(link => link.key))
    : new Set([origin, ...rows].filter(box => box.node.online).map(box => box.node.key));
  return { height, origin, center: merged ? null : center, rows, moreBox, edges, centerLinks, controlTargets };
});

function shortName(node) {
  const characters = Array.from(node.name);
  const limit = /[^\u0000-\u007f]/.test(node.name) ? 11 : 20;
  return characters.length > limit ? `${characters.slice(0, limit - 1).join('')}…` : node.name;
}

function rtt(link) {
  return Number.isFinite(link.rttMs) && link.rttMs > 0 ? `${link.rttMs.toFixed(1)} ms` : '—';
}

function selectPeer(node, keyboard) {
  if (filter.value !== 'all' && node.online !== (filter.value === 'online')) filter.value = 'all';
  if (!matchesSearch(node)) query.value = '';
  selectedKey.value = node.key;
  if (keyboard) nextTick(() => nodePicker.value?.focus({ preventScroll: true }));
}
</script>

<template>
  <TopologyPanel class="center-topology">
    <div class="toolbar-row between">
      <div>
        <h2 class="sec-heading topology-heading">
          <span class="topology-icon" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" /><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5" />
            </svg>
          </span>
          {{ t('Member and link topology') }}
        </h2>
        <p class="sec-desc">{{ t('Select a device to inspect its reported links.') }}</p>
      </div>
      <a v-if="!readOnly" class="btn btn-sm" href="#nodes">{{ t('View all nodes') }}</a>
    </div>
    <div v-if="nodes.length" class="toolbar-row between topology-controls">
      <div class="seg-control" role="group" :aria-label="t('Connection status')">
        <button
          v-for="item in filters"
          :key="item.id"
          class="seg-option"
          type="button"
          :aria-pressed="filter === item.id"
          @click="filter = item.id"
        ><span v-if="item.dot" class="dot" :class="item.dot" aria-hidden="true"></span>{{ item.label }} {{ item.count }}</button>
      </div>
      <div class="topology-actions">
        <input
          ref="searchInput"
          v-model.trim="query"
          type="search"
          class="topology-search"
          :placeholder="t('Search by name or address')"
          :aria-label="t('Search by name or address')"
        />
        <select
          v-if="selected"
          ref="nodePicker"
          class="field-select topology-select"
          :aria-label="t('Select topology device')"
          :value="selected.key"
          @change="selectedKey = $event.target.value"
        >
          <option v-for="node in filteredNodes" :key="node.key" :value="node.key">{{ node.name }}</option>
        </select>
      </div>
    </div>
    <p v-if="chart?.centerLinks.length" class="sec-desc center-link-legend">{{ t('Center connection') }}</p>
    <div v-if="chart" class="topo-stage center-map">
      <div
        class="topo-viewport"
        :class="{ dragging }"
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
          <svg class="center-map-svg" :viewBox="`0 0 ${width} ${chart.height}`" preserveAspectRatio="xMidYMid meet" role="group" :aria-label="t('Network members and observed link topology')">
        <TopologyBackdrop :width="width" :height="chart.height" />
        <path v-for="edge in chart.centerLinks" :key="edge.key" :d="edge.d" class="map-control-edge" />
        <template v-for="edge in chart.edges" :key="edge.key">
          <path v-if="edge.focused" :d="edge.d" class="map-edge-halo" />
          <path :d="edge.d" class="map-edge" :class="{ focused: edge.focused }" />
          <circle v-if="edge.focused" :cx="edge.left.x" :cy="edge.left.y" r="4" class="map-port" />
          <circle v-if="edge.focused" :cx="edge.right.x" :cy="edge.right.y" r="4" class="map-port" />
        </template>
        <g
          v-for="edge in chart.edges.filter(item => item.showPill)"
          :key="`pill-${edge.key}`"
          :transform="`translate(${edge.mid.x} ${edge.mid.y})`"
          class="map-edge-pill"
          :class="{ clickable: Boolean(edge.otherNode) }"
          @click="edge.otherNode && selectPeer(edge.otherNode, $event.detail === 0)"
        >
          <rect :x="-edge.pillW / 2" y="-11" :width="edge.pillW" height="22" rx="11" />
          <text y="3.5" text-anchor="middle">{{ edge.label }}</text>
        </g>
        <g v-if="chart.center" :transform="`translate(${chart.center.x} ${chart.center.y})`" class="map-node control-center">
          <rect :width="chart.center.w" :height="chart.center.h" rx="14" />
          <g transform="translate(15 14)" stroke="var(--accent)" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round">
            <rect x="2" y="2" width="12" height="5" rx="1.2" />
            <rect x="2" y="9" width="12" height="5" rx="1.2" />
          </g>
          <text x="38" y="27">{{ t('Center') }}</text>
          <text :x="chart.center.w - 16" y="26" text-anchor="end" class="map-center-state">{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</text>
        </g>
        <g :transform="`translate(${chart.origin.x} ${chart.origin.y})`" class="map-node focused" :class="{ 'combined-center': isCenterNode(selected) }">
          <title>{{ selected.name }}{{ isCenterNode(selected) ? ` · ${centerAddress}` : '' }}</title>
          <rect :width="chart.origin.w" :height="chart.origin.h" rx="12" />
          <text x="16" y="21" class="map-ip">{{ isCenterNode(selected) ? t('Center') : t('Selected node') }}</text>
          <circle cx="20" cy="40" r="4" :class="{ online: selected.online }" />
          <text x="32" y="44">{{ shortName(selected) }}</text>
          <text x="32" :y="isCenterNode(selected) ? 57 : 61" class="map-ip">{{ selected.ip || '—' }}</text>
          <text v-if="isCenterNode(selected)" x="32" y="70" class="map-ip">{{ centerAddress }}</text>
        </g>
        <g
          v-for="row in chart.rows"
          :key="row.node.key"
          class="map-node map-peer"
          :class="{ 'combined-center': isCenterNode(row.node) }"
          :transform="`translate(${row.x} ${row.y})`"
          role="button"
          tabindex="0"
          :aria-label="row.node.name"
          @click="selectPeer(row.node, $event.detail === 0)"
          @keydown.enter.prevent="selectPeer(row.node, true)"
          @keydown.space.prevent="selectPeer(row.node, true)"
        >
          <title>{{ row.node.name }}{{ isCenterNode(row.node) ? ` · ${centerAddress}` : '' }}</title>
          <rect :width="row.w" :height="row.h" rx="12" />
          <circle cx="16" cy="19" r="3.5" :class="{ online: row.node.online }" />
          <text x="28" :y="isCenterNode(row.node) ? 15 : 23">{{ shortName(row.node) }}</text>
          <text x="28" :y="isCenterNode(row.node) ? 27 : 40" class="map-ip">{{ row.node.ip || '—' }}</text>
          <text v-if="isCenterNode(row.node)" x="28" y="40" class="map-ip">{{ centerAddress.length > 21 ? `${centerAddress.slice(0, 20)}…` : centerAddress }}</text>
          <text v-if="row.rttMs > 0" :x="row.w - 14" :y="isCenterNode(row.node) ? 27 : 40" text-anchor="end" class="map-rtt">{{ rtt(row) }}</text>
        </g>
        <g
          v-if="chart.moreBox"
          class="map-more"
          :transform="`translate(${chart.moreBox.x} ${chart.moreBox.y})`"
          role="button"
          tabindex="0"
          @click="focusSearch()"
          @keydown.enter.prevent="focusSearch()"
        >
          <rect :width="chart.moreBox.w" :height="chart.moreBox.h" rx="12" />
          <text :x="chart.moreBox.w / 2" y="28" text-anchor="middle">{{ t('+{0} more · Search', chart.moreBox.count) }}</text>
        </g>
      </svg>
        </div>
        <div class="topo-zoom-bar" role="group" :aria-label="t('Reset zoom')">
          <button type="button" class="zoom-btn" :title="t('Zoom out')" :aria-label="t('Zoom out')" @click="zoomBy(-0.2)">−</button>
          <button type="button" class="zoom-btn zoom-pct" :title="t('Reset zoom')" @click="resetView">{{ Math.round(zoom * 100) }}%</button>
          <button type="button" class="zoom-btn" :title="t('Zoom in')" :aria-label="t('Zoom in')" @click="zoomBy(0.2)">+</button>
        </div>
      </div>
      <div class="center-map-list">
        <div v-if="chart.center" class="map-list-card control-center">
          <strong>{{ t('Center') }}</strong>
          <span>{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</span>
        </div>
        <div class="map-list-card is-selected" :class="{ 'control-linked': chart.controlTargets.has(selected.key), 'combined-center': isCenterNode(selected) }">
          <strong><span class="dot" :class="{ ok: selected.online }" aria-hidden="true"></span>{{ selected.name }}</strong>
          <span>{{ selected.ip || '—' }}</span>
          <span v-if="isCenterNode(selected)">{{ centerAddress }}</span>
        </div>
        <button v-for="row in chart.rows" :key="row.node.key" class="map-list-card" :class="{ 'control-linked': chart.controlTargets.has(row.node.key), 'combined-center': isCenterNode(row.node) }" type="button" @click="selectPeer(row.node, $event.detail === 0)">
          <strong><span class="dot" :class="{ ok: row.node.online }" aria-hidden="true"></span>{{ row.node.name }}</strong>
          <span>{{ row.node.ip || '—' }}<template v-if="row.rttMs > 0"> · {{ rtt(row) }}</template></span>
          <span v-if="isCenterNode(row.node)">{{ centerAddress }}</span>
        </button>
      </div>
    </div>
    <div v-else class="topo-stage center-map-empty">
      <svg class="empty-backdrop" viewBox="0 0 768 300" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
        <TopologyBackdrop :width="768" :height="300" />
      </svg>
      <div class="empty-overlay">
        <div class="empty-hub-pill">
          <span class="dot ok" aria-hidden="true"></span>
          <strong>{{ t('Center') }}</strong>
          <span class="empty-hub-sub">{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</span>
        </div>
        <p class="sec-desc empty-msg">{{ t(nodes.length ? 'No nodes match this filter.' : 'No signed devices yet.') }}</p>
        <div v-if="!readOnly && !nodes.length" class="empty-acts">
          <a class="btn btn-primary btn-sm" href="#security">{{ t('Create enrollment key') }}</a>
          <a class="btn btn-sm" href="#requests">{{ t('Pending join requests') }}</a>
        </div>
      </div>
    </div>
    <p v-if="chart && filteredNodes.length > chart.rows.length + 1" class="sec-desc">
      {{ t('Showing {0} of {1} nodes. Use the node selector to see the rest.', chart.rows.length + 1, filteredNodes.length) }}
    </p>

    <template #detail>
      <div class="pane-block center-node-heading"><h2 class="sec-heading">{{ t('Device details') }}</h2></div>
      <div v-if="selected" class="pane-block center-node-detail">
        <div class="toolbar-row between">
          <strong class="center-node-name">{{ selected.name }}</strong>
          <span class="badge" :class="selected.online ? 'ok' : 'neutral'">{{ t(selected.online ? 'Online' : 'Offline') }}</span>
        </div>
        <dl class="kv-list">
          <div v-if="selected.hostname && selected.hostname !== selected.name" class="kv-row"><dt class="kv-key">{{ t('Display name') }}</dt><dd class="kv-val">{{ selected.hostname }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Overlay IPv4') }}</dt><dd class="kv-val">{{ selected.ip || '—' }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Peer relay capable (CanRelay)') }}</dt><dd class="kv-val">{{ t(selected.canRelay ? 'Yes' : 'No') }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Reported links') }}</dt><dd class="kv-val">{{ neighbors.length }}</dd></div>
          <NodeNatRows :report="selected.online ? selected.nat : null" />
        </dl>
        <ul v-if="neighbors.length" class="center-node-links">
          <li v-for="item in neighbors" :key="item.node.key">
            <button type="button" class="btn-link" @click="selectPeer(item.node, $event.detail === 0)">{{ item.node.name }}</button>
            <span>{{ item.proto?.toUpperCase() || '—' }} · {{ rtt(item) }}</span>
            <template v-for="[from, to, delivery, load] in [
              [item.a, item.b, item.pathDelivery, item.pathLoad],
              [item.b, item.a, item.reversePathDelivery, item.reversePathLoad],
            ]" :key="from">
              <small v-if="formatPathDelivery(delivery)" class="link-delivery">
                {{ nodesByKey.get(from)?.name }} → {{ nodesByKey.get(to)?.name }} ·
                {{ t('Sent / delivered') }} {{ formatPathDelivery(delivery) }}
              </small>
              <small v-if="formatPathLoad(load)" class="link-delivery">
                {{ nodesByKey.get(from)?.name }} → {{ nodesByKey.get(to)?.name }} ·
                {{ t('Load probe') }} {{ formatPathLoad(load) }}
              </small>
            </template>
          </li>
        </ul>
        <p v-else class="sec-desc">{{ t('No reported links for this device.') }}</p>
        <a v-if="!readOnly" class="btn btn-sm" :href="`#nodes/${encodeURIComponent(selected.key)}`">{{ t('View device details') }}</a>
      </div>
      <p v-else class="pane-block sec-desc">{{ t('Select a device to inspect its reported links.') }}</p>
    </template>
  </TopologyPanel>
</template>

<style scoped>
.topology-heading,
.topology-controls .seg-option,
.map-list-card strong {
  display: flex;
  align-items: center;
  gap: 6px;
}
.topology-icon {
  display: grid;
  place-items: center;
  inline-size: 24px;
  block-size: 24px;
  border-radius: 7px;
  color: var(--status-ok);
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
}
.topology-actions {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.topology-search {
  height: 32px;
  inline-size: 184px;
  padding: 0 12px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--bg-subtle);
  color: var(--text-main);
  font-size: 0.78rem;
  outline: none;
}
.topology-search:focus { border-color: var(--accent); }
.topology-actions > .topology-select {
  inline-size: auto;
  min-inline-size: 148px;
  max-inline-size: min(100%, 16rem);
  height: 32px;
  line-height: 30px;
  padding-block: 0;
  padding-inline: 12px 28px;
  border-radius: 999px;
  font-size: 0.78rem;
  background-color: var(--bg-subtle);
  border-color: var(--border-strong);
  color: var(--text-main);
}
.center-map { container-name: center-map; }
.topo-viewport {
  position: relative;
  height: 340px;
  overflow: hidden;
  cursor: grab;
  user-select: none;
}
.topo-viewport.dragging { cursor: grabbing; }
.topo-svg-pan {
  width: 100%;
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  transform-origin: center center;
}
.center-map-svg { display: block; inline-size: 100%; block-size: 100%; }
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
}
.zoom-btn:hover { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.zoom-pct { font-size: 11px; font-weight: 600; min-width: 44px; font-variant-numeric: tabular-nums; }
.map-more { cursor: pointer; }
.map-more rect { fill: var(--bg-surface); stroke: var(--border-strong); stroke-dasharray: 5 4; }
.map-more:hover rect { stroke: var(--accent); }
.map-more text { fill: var(--accent); font-size: 11.5px; font-weight: 600; font-variant-numeric: tabular-nums; }
.map-control-edge { fill: none; stroke: var(--accent); stroke-width: 1.4; stroke-dasharray: 4 5; stroke-linecap: round; opacity: 0.55; }
.center-link-legend { display: inline-flex; align-items: center; gap: 6px; }
.center-link-legend::before { content: ''; inline-size: 16px; border-block-start: 2px dashed var(--accent); }
.map-edge-halo { fill: none; stroke: var(--status-ok); stroke-width: 7; stroke-linecap: round; opacity: 0.14; }
.map-edge { fill: none; stroke: var(--status-mesh); stroke-width: 1.6; stroke-linecap: round; opacity: 0.4; }
.map-edge.focused { stroke: var(--status-ok); stroke-width: 2.4; opacity: 0.92; }
.map-port { fill: var(--bg-surface); stroke: var(--status-ok); stroke-width: 2; }
.map-edge-pill.clickable { cursor: pointer; }
.map-edge-pill rect {
  fill: var(--bg-surface);
  stroke: var(--status-ok);
  stroke-width: 1.1;
  filter: drop-shadow(0 2px 6px rgba(15, 23, 42, 0.08));
}
.map-edge-pill text { fill: var(--status-ok); font-size: 10.5px; font-weight: 700; font-variant-numeric: tabular-nums; }
.map-node rect { fill: var(--bg-surface); stroke: var(--border-strong); }
.map-node.control-center rect {
  fill: color-mix(in srgb, var(--accent) 7%, var(--bg-surface));
  stroke: color-mix(in srgb, var(--accent) 45%, var(--border-strong));
}
.map-center-state { fill: var(--accent); font-size: 11px; font-weight: 600; }
.map-list-card.control-center { justify-self: center; justify-content: center; border-color: var(--accent); }
.center-map-empty {
  position: relative;
  overflow: hidden;
  min-block-size: 280px;
  display: grid;
  place-items: center;
}
.empty-backdrop {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  pointer-events: none;
}
.empty-overlay {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
  padding: 24px;
  text-align: center;
}
.empty-hub-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 16px;
  border-radius: 999px;
  border: 1px solid color-mix(in srgb, var(--accent) 45%, var(--border-strong));
  background: color-mix(in srgb, var(--accent) 7%, var(--bg-surface));
  box-shadow: 0 4px 16px rgba(15, 23, 42, 0.07);
  font-size: 0.84rem;
}
.empty-hub-sub {
  color: var(--accent);
  font-size: 0.76rem;
  font-weight: 600;
}
.empty-msg {
  margin: 0;
}
.empty-acts {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 8px;
}
.map-node.focused rect,
.map-peer:is(:hover, :focus-visible) rect { stroke: var(--status-ok); stroke-width: 1.6; }
.map-node.focused rect { filter: drop-shadow(0 5px 14px color-mix(in srgb, var(--status-ok) 16%, transparent)); }
.map-peer { cursor: pointer; }
.map-node circle { fill: var(--status-off); }
.map-node circle.online { fill: var(--status-ok); }
.map-node text { fill: var(--text-main); font-size: 13px; font-weight: 700; }
.map-node .map-ip { fill: var(--text-muted); font-size: 11px; font-weight: 500; }
.map-node .map-rtt { fill: var(--status-ok); font-size: 11px; }
.center-map-list { display: none; }
.map-list-card {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 4px 12px;
  padding: 9px 11px;
  text-align: start;
  border-radius: 8px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  overflow-wrap: anywhere;
}
button.map-list-card { cursor: pointer; }
.map-list-card.is-selected { border-color: var(--status-ok); }
.map-list-card.control-linked { border-inline-start: 2px dashed var(--accent); }
.map-list-card span { color: var(--text-muted); font-size: var(--text-sm); }
.center-node-heading { padding-block: 20px 11px; }
.center-node-detail { display: grid; gap: 12px; }
.center-node-detail .kv-list { margin: 0; }
.center-node-detail .kv-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  align-items: start;
  gap: 12px;
}
.center-node-detail :is(.kv-key, .kv-val) {
  min-inline-size: 0;
  white-space: normal;
  overflow-wrap: anywhere;
}
.center-node-name { overflow-wrap: anywhere; }
.center-node-links { list-style: none; margin: 0; padding: 0; }
.center-node-links li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  padding: 4px 0;
  border-block-start: 1px solid var(--border-faint);
  font-size: var(--text-sm);
}
.center-node-links button { overflow-wrap: anywhere; text-align: start; }
.center-node-links span { white-space: nowrap; color: var(--text-muted); }
.center-node-links .link-delivery { flex-basis: 100%; color: var(--text-muted); overflow-wrap: anywhere; }
.center-node-detail > a { justify-self: start; }
@container center-map (width < 640px) {
  .topo-viewport { display: none; }
  .center-map-list { display: grid; gap: 6px; }
}
</style>
