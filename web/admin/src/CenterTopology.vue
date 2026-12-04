<script setup>
import { computed, nextTick, ref } from 'vue';
import TopologyBackdrop from '../../shared/TopologyBackdrop.vue';
import TopologyPanel from '../../shared/TopologyPanel.vue';
import { formatPathDelivery, formatPathLoad, topologyCable } from '../../shared/topology_edges.js';
import NodeNatRows from './components/NodeNatRows.vue';
import { t } from './lib/i18n.js';

const props = defineProps({
  nodes: { type: Array, default: () => [] },
  links: { type: Array, default: () => [] },
  readOnly: Boolean,
  signalingOnly: Boolean,
});

const nodePicker = ref(null);
const selectedKey = ref('');
const filter = ref('all');
const width = 768;
const maxNeighbors = 6;
const filters = computed(() => {
  const online = props.nodes.filter(node => node.online).length;
  return [
    { id: 'all', label: t('All nodes'), count: props.nodes.length },
    { id: 'online', label: t('Online'), count: online, dot: 'ok' },
    { id: 'offline', label: t('Offline'), count: props.nodes.length - online, dot: 'off' },
  ];
});
const filteredNodes = computed(() => props.nodes.filter(node => filter.value === 'all' || node.online === (filter.value === 'online')));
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

const chart = computed(() => {
  if (!selected.value) return null;
  const matches = filter.value === 'all' ? neighbors.value : neighbors.value.filter(item => item.node.online === (filter.value === 'online'));
  const linkedKeys = new Set(matches.map(item => item.node.key));
  const otherNodes = filteredNodes.value.filter(node => node.key !== selected.value.key && !linkedKeys.has(node.key));
  const peers = [...matches, ...otherNodes.map(node => ({ node }))].slice(0, maxNeighbors);
  const rowGap = 58;
  const height = Math.max(142, 32 + peers.length * rowGap);
  const axis = height / 2;
  const origin = { x: 18, y: axis - 33, node: selected.value };
  const center = { x: width / 2 - 88, y: axis - 33, w: 176, h: 66 };
  const endY = (height - (peers.length - 1) * rowGap) / 2;
  const rows = peers.map((peer, i) => ({ ...peer, x: width - 236, y: endY + rowGap * i - 24 }));
  const anchors = new Map([[origin.node.key, { x: origin.x + 188, y: axis }]]);
  for (const row of rows) anchors.set(row.node.key, { x: row.x, y: row.y + 24 });
  const centerLinks = [];
  if (origin.node.online) {
    centerLinks.push({ key: origin.node.key, d: topologyCable(origin.x + 188, axis - 12, center.x, axis - 12) });
  }
  for (const row of rows) {
    if (!row.node.online) continue;
    centerLinks.push({ key: row.node.key, d: topologyCable(center.x + center.w, axis - 12, row.x, row.y + 12) });
  }
  const edges = props.links.flatMap(link => {
    const a = anchors.get(link.a);
    const b = anchors.get(link.b);
    if (!a || !b || a === b) return [];
    const focused = link.a === origin.node.key || link.b === origin.node.key;
    const [left, right] = a.x <= b.x ? [a, b] : [b, a];
    const d = left.x === right.x
      ? `M ${left.x} ${left.y} C ${left.x - 28} ${left.y} ${right.x - 28} ${right.y} ${right.x} ${right.y}`
      : topologyCable(left.x, left.y, right.x, right.y, center);
    return [{ key: `${link.a}/${link.b}`, d, focused }];
  });
  return { height, origin, center, rows, edges, centerLinks };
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
      <select
        v-if="selected"
        ref="nodePicker"
        class="topology-select"
        :aria-label="t('Select topology device')"
        :value="selected.key"
        @change="selectedKey = $event.target.value"
      >
        <option v-for="node in filteredNodes" :key="node.key" :value="node.key">{{ node.name }}</option>
      </select>
    </div>
    <p v-if="chart?.centerLinks.length" class="sec-desc center-link-legend">{{ t('Center connection') }}</p>
    <div v-if="chart" class="topo-stage center-map">
      <svg class="center-map-svg" :viewBox="`0 0 ${width} ${chart.height}`" role="group" :aria-label="t('Network members and observed link topology')">
        <TopologyBackdrop :width="width" :height="chart.height" />
        <path v-for="edge in chart.centerLinks" :key="edge.key" :d="edge.d" class="map-control-edge" />
        <path v-for="edge in chart.edges" :key="edge.key" :d="edge.d" class="map-edge" :class="{ focused: edge.focused }" />
        <g :transform="`translate(${chart.center.x} ${chart.center.y})`" class="map-node control-center">
          <rect :width="chart.center.w" :height="chart.center.h" rx="12" />
          <text x="88" y="29" text-anchor="middle">{{ t('Center') }}</text>
          <text x="88" y="48" text-anchor="middle" class="map-ip">{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</text>
        </g>
        <g :transform="`translate(${chart.origin.x} ${chart.origin.y})`" class="map-node focused">
          <title>{{ selected.name }}</title>
          <rect width="188" height="66" rx="12" />
          <text x="16" y="19" class="map-ip">{{ t('Selected node') }}</text>
          <circle cx="20" cy="36" r="4" :class="{ online: selected.online }" />
          <text x="32" y="40">{{ shortName(selected) }}</text>
          <text x="32" y="56" class="map-ip">{{ selected.ip || '—' }}</text>
        </g>
        <g
          v-for="row in chart.rows"
          :key="row.node.key"
          class="map-node map-peer"
          :transform="`translate(${row.x} ${row.y})`"
          role="button"
          tabindex="0"
          :aria-label="row.node.name"
          @click="selectPeer(row.node, $event.detail === 0)"
          @keydown.enter.prevent="selectPeer(row.node, true)"
          @keydown.space.prevent="selectPeer(row.node, true)"
        >
          <title>{{ row.node.name }}</title>
          <rect width="218" height="48" rx="11" />
          <circle cx="16" cy="17" r="3.5" :class="{ online: row.node.online }" />
          <text x="28" y="21">{{ shortName(row.node) }}</text>
          <text x="28" y="37" class="map-ip">{{ row.node.ip || '—' }}</text>
          <text v-if="row.rttMs > 0" x="204" y="37" text-anchor="end" class="map-rtt">{{ rtt(row) }}</text>
        </g>
      </svg>
      <div class="center-map-list">
        <div class="map-list-card control-center">
          <strong>{{ t('Center') }}</strong>
          <span>{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</span>
        </div>
        <div class="map-list-card is-selected" :class="{ 'control-linked': selected.online }">
          <strong><span class="dot" :class="{ ok: selected.online }" aria-hidden="true"></span>{{ selected.name }}</strong>
          <span>{{ selected.ip || '—' }}</span>
        </div>
        <button v-for="row in chart.rows" :key="row.node.key" class="map-list-card" :class="{ 'control-linked': row.node.online }" type="button" @click="selectPeer(row.node, $event.detail === 0)">
          <strong><span class="dot" :class="{ ok: row.node.online }" aria-hidden="true"></span>{{ row.node.name }}</strong>
          <span>{{ row.node.ip || '—' }}<template v-if="row.rttMs > 0"> · {{ rtt(row) }}</template></span>
        </button>
      </div>
    </div>
    <div v-else class="topo-stage center-map-empty">
      <div class="map-list-card control-center">
        <strong>{{ t('Center') }}</strong>
        <span>{{ t(signalingOnly ? 'Signaling only' : 'Control plane') }}</span>
      </div>
      <p class="sec-desc">{{ t(nodes.length ? 'No nodes match this filter.' : 'No signed devices yet.') }}</p>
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
.topology-controls > .topology-select { inline-size: auto; max-inline-size: min(100%, 18rem); height: 32px; line-height: 30px; }
.center-map { container-name: center-map; }
.center-map-svg { display: block; inline-size: 100%; }
.map-control-edge { fill: none; stroke: var(--accent); stroke-width: 1.5; stroke-dasharray: 4 5; stroke-linecap: round; }
.center-link-legend { display: inline-flex; align-items: center; gap: 6px; }
.center-link-legend::before { content: ''; inline-size: 16px; border-block-start: 2px dashed var(--accent); }
.map-edge { fill: none; stroke: var(--status-mesh); stroke-width: 1.6; stroke-linecap: round; opacity: 0.4; }
.map-edge.focused { stroke: var(--status-ok); stroke-width: 2.4; opacity: 0.88; }
.map-node rect { fill: var(--bg-surface); stroke: var(--border-strong); }
.map-node.control-center rect { stroke: var(--accent); }
.map-list-card.control-center { justify-self: center; justify-content: center; border-color: var(--accent); }
.center-map-empty { display: grid; gap: 8px; justify-items: center; padding: 14px; }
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
  .center-map-svg { display: none; }
  .center-map-list { display: grid; gap: 6px; }
}
</style>
