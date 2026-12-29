<script setup>
import { computed, ref, useId, watch } from 'vue';
import { formatBytes } from '../utils/formatBytes.js';
import { directBlockBadge, formatPeerLoss, formatPeerRtt, matchesPeerQuery, matchesPeerTarget, pathKind, pathTone, peerPathChain, peerPathFilters, unavailableTransport } from '../utils/peers.js';
import IcmpSimulation from './IcmpSimulation.vue';
import PeerPathDialog from './PeerPathDialog.vue';

const props = defineProps({
  canPing: { type: Boolean, default: true },
  canSetExit: { type: Boolean, default: true },
  status: { type: Object, default: null },
  peerMetrics: { type: Object, required: true },
  mesh: { type: Object, default: null },
  t: { type: Object, required: true },
  pingBusy: { type: String, default: '' },
  pingMap: { type: Object, default: () => ({}) },
  transports: { type: Array, default: () => [] },
  canSetIcmp: Boolean,
  canSetPeerTransport: Boolean,
  canSetPeerRelay: Boolean,
  transportBusy: Boolean,
});

const emit = defineEmits(['set-icmp', 'ping', 'set-exit', 'set-peer-transport', 'set-peer-relay']);

function canLockDirectLink(peer) {
  return props.canSetPeerTransport && props.status?.networkAuthorized &&
    peer.nodePublicKey && peer.peerTransport && (!peer.peerRelay || peer.peerRelay === 'auto');
}

const showTransportLockCol = computed(() =>
  Boolean(props.canSetPeerTransport && props.status?.networkAuthorized),
);

function isTransportLocked(peer) {
  return peer.peerTransport === 'direct' || props.transports.some((tr) => tr.key === peer.peerTransport);
}

const tableLabels = computed(() => (showTransportLockCol.value
  ? {
      '--label-2': JSON.stringify(props.t.colTags),
      '--label-3': JSON.stringify(props.t.colOverlay),
      '--label-4': JSON.stringify(props.t.colPath),
      '--label-5': JSON.stringify(props.t.peerTransport),
      '--label-6': JSON.stringify(props.t.colRtt),
      '--label-7': JSON.stringify(props.t.colTraffic),
      '--label-8': JSON.stringify(props.t.colActions),
    }
  : {
      '--label-2': JSON.stringify(props.t.colTags),
      '--label-3': JSON.stringify(props.t.colOverlay),
      '--label-4': JSON.stringify(props.t.colPath),
      '--label-5': JSON.stringify(props.t.colRtt),
      '--label-6': JSON.stringify(props.t.colTraffic),
      '--label-7': JSON.stringify(props.t.colActions),
    }));

function isCurrentExit(peer) {
  return matchesPeerTarget(peer, props.status?.exitNode);
}

const exitReachable = computed(() => props.status?.exitNodeState === 'reachable');

const udpPunchTags = new Map([
  ['probing', ['tagUdpPunchProbing', 'info']],
  ['verified', ['tagUdpPunchVerified', 'ok']],
  ['unconfirmed', ['tagUdpPunchUnconfirmed', 'neutral']],
]);

function udpPunchTag(peer) {
  const entry = peer?.online && udpPunchTags.get(peer.udpPunch);
  if (!entry) return null;
  const [label, tone] = entry;
  return { key: 'udp-punch', label: props.t[label], tone };
}

function peerRoleTags(peer) {
  const routes = Array.isArray(peer.approvedRoutes) ? peer.approvedRoutes.map(String) : [];
  const canExit = routes.includes('0.0.0.0/0') || routes.includes('::/0');
  const subnets = routes.filter((r) => r !== '0.0.0.0/0' && r !== '::/0');
  const tags = [];
  if (isCurrentExit(peer)) {
    tags.push({
      key: 'selected-exit',
      label: exitReachable.value ? props.t.tagActiveExit : props.t.tagSelectedExit,
      tone: exitReachable.value ? 'exit' : 'info',
      title: exitReachable.value ? props.t.tagActiveExitHint : props.t.tagSelectedExitHint,
    });
  } else if (canExit) {
    tags.push({ key: 'exit', label: props.t.tagExitCapable, tone: 'info', title: props.t.tagExitCapableHint });
  }
  if (peer.canRelay) {
    tags.push({ key: 'relay', label: props.t.tagCanRelay, tone: 'ok', title: props.t.tagCanRelayHint });
  }
  if (subnets.length) {
    tags.push({ key: 'subnet', label: props.t.tagSubnet, tone: 'neutral', title: subnets.join(', ') });
  }
  const punch = peer.online && udpPunchTags.get(peer.udpPunch);
  if (punch) {
    const [label, tone] = punch;
    tags.push({ key: 'udp-punch', label: props.t[label], tone });
  }
  return tags;
}

function changePeerTransport(peer, event) {
  const protocol = event.target.value;
  event.target.value = peer.peerTransport;
  if (protocol !== peer.peerTransport) emit('set-peer-transport', peer.nodePublicKey, protocol);
}

const uid = useId();
const query = ref('');
const pathFilter = ref('all');
const visibleLimit = ref(30);
const relayDialog = ref(null);
const relayTargetKey = ref('');

watch([query, pathFilter], () => {
  visibleLimit.value = 30;
});

const allPeers = computed(() => props.status?.peers || []);
const relayTarget = computed(() =>
  allPeers.value.find((peer) => peer.nodePublicKey === relayTargetKey.value),
);

function openRelayDialog(peer) {
  relayTargetKey.value = peer.nodePublicKey;
  relayDialog.value?.open();
}

const peerStats = computed(() => {
  const { online, direct, mesh } = props.peerMetrics;
  return {
    ...props.peerMetrics,
    directPct: online ? Math.round((direct / online) * 100) : 0,
    meshPct: online ? Math.round((mesh / online) * 100) : 0,
  };
});

const onlineBars = computed(() => {
  const ratio = peerStats.value.total ? peerStats.value.online / peerStats.value.total : 0.8;
  return [42, 54, 62, 68, 76, 86, 98].map((v) => Math.max(22, Math.round(v * ratio)));
});

const relayBars = [38, 52, 46, 74, 48, 66, 92, 62];

const filteredPeers = computed(() => {
  const q = query.value.trim().toLowerCase();
  return allPeers.value.filter((p) =>
    (pathFilter.value === 'all' || pathKind(p) === pathFilter.value) &&
    (!q || matchesPeerQuery(p, q)),
  );
});

const visiblePeers = computed(() => filteredPeers.value.slice(0, visibleLimit.value));

const displayRoutes = computed(() => {
  const selfName = props.status?.selfName || props.t.routerCoreLabel;
  return filteredPeers.value
    .filter((peer) => ['direct', 'mesh', 'relay'].includes(pathKind(peer)))
    .sort((a, b) => a.name.localeCompare(b.name) ||
      (a.nodePublicKey || a.ipv4 || '').localeCompare(b.nodePublicKey || b.ipv4 || ''))
    .map((peer) => ({
      peer,
      hopChain: peerPathChain(peer, selfName, props.t.radarLegendRelay),
    }));
});

function deviceKind(p) {
  const n = String(p.name || '').toLowerCase();
  if (/macbook|laptop|book|air/.test(n) || p.os === 'darwin') return 'laptop';
  if (/nas|home|truenas/.test(n)) return 'home';
  return 'server';
}

function rttToneClass(rtt) {
  if (!Number.isFinite(rtt) || rtt <= 0) return '';
  if (rtt < 100) return 'rtt-ok';
  if (rtt < 500) return 'rtt-warn';
  return 'rtt-err';
}

</script>

<template>
  <div class="peers-page">
    <!-- Top 4 Floating Peer Summary Cards -->
    <section class="peer-kpis num">
      <article class="panel-surface pk-card">
        <div class="pk-left">
          <div class="pk-head">
            <span class="pk-ico ico-mint" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" />
                <path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5" />
              </svg>
            </span>
            <span class="pk-title">{{ t.kpiDirect }}</span>
          </div>
          <div class="pk-val-row">
            <strong class="pk-val">{{ peerStats.online }} / {{ peerStats.total }}</strong>
            <span class="pk-pill">{{ t.badgeOnline }}</span>
          </div>
          <span class="pk-sub">{{ peerStats.offline }} {{ t.radarLegendOffline }}</span>
        </div>
        <div class="pk-bars bars-mint" aria-hidden="true">
          <span v-for="(h, i) in onlineBars" :key="i" class="pk-bar" :style="{ height: `${h}%` }"></span>
        </div>
      </article>

      <article class="panel-surface pk-card">
        <div class="pk-left">
          <div class="pk-head">
            <span class="pk-ico ico-blue" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
                <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
              </svg>
            </span>
            <span class="pk-title">{{ t.kpiDirectNodes }}</span>
          </div>
          <strong class="pk-val">{{ peerStats.direct }}</strong>
          <span class="pk-sub">{{ t.lblOfOnline }} {{ peerStats.directPct }}%</span>
        </div>
        <svg class="pk-spark" viewBox="0 0 92 34" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient :id="`pd-${uid}`" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.3" />
              <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.02" />
            </linearGradient>
          </defs>
          <path d="M0,28 C16,24 24,14 40,16 C56,18 66,8 78,12 C84,14 88,10 92,8 L92,34 L0,34 Z" :fill="`url(#pd-${uid})`" />
          <path d="M0,28 C16,24 24,14 40,16 C56,18 66,8 78,12 C84,14 88,10 92,8" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" />
        </svg>
      </article>

      <article class="panel-surface pk-card">
        <div class="pk-left">
          <div class="pk-head">
            <span class="pk-ico ico-indigo" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="6" cy="18" r="2.5" /><circle cx="18" cy="6" r="2.5" /><circle cx="18" cy="18" r="2.5" />
                <path d="M8.5 18H15.5M8 16.2 16 7.8" />
              </svg>
            </span>
            <span class="pk-title">{{ t.kpiMeshNodes }}</span>
          </div>
          <strong class="pk-val">{{ peerStats.mesh }}</strong>
          <span class="pk-sub">{{ t.lblOfOnline }} {{ peerStats.meshPct }}%</span>
        </div>
        <svg class="pk-spark" viewBox="0 0 92 34" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient :id="`pm-${uid}`" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.28" />
              <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.02" />
            </linearGradient>
          </defs>
          <path d="M0,26 C18,22 28,24 44,18 C58,13 70,20 92,12 L92,34 L0,34 Z" :fill="`url(#pm-${uid})`" />
          <path d="M0,26 C18,22 28,24 44,18 C58,13 70,20 92,12" fill="none" stroke="#3b82f6" stroke-width="1.8" stroke-linecap="round" />
        </svg>
      </article>

      <article class="panel-surface pk-card">
        <div class="pk-left">
          <div class="pk-head">
            <span class="pk-ico ico-violet" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M13 2 3 14h8l-1 8 10-12h-8l1-8Z" />
              </svg>
            </span>
            <span class="pk-title">{{ t.kpiRelayVolume }}</span>
          </div>
          <strong class="pk-val">{{ formatBytes(mesh?.peerRelayedBytes) }}</strong>
          <span class="pk-sub">{{ t.lblAvgRtt }} {{ peerStats.avgRtt === null ? '—' : `${peerStats.avgRtt.toFixed(1)} ms` }}</span>
        </div>
        <div class="pk-bars bars-violet" aria-hidden="true">
          <span v-for="(h, i) in relayBars" :key="i" class="pk-bar" :style="{ height: `${h}%` }"></span>
        </div>
      </article>
    </section>

    <!-- Main Peers & Link Status Table Card -->
    <section class="sheet">
      <div class="pane-block peers-table-head">
        <div class="toolbar">
          <div class="title-lockup">
            <span class="head-ico ico-mint" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 2 3 7v10l9 5 9-5V7l-9-5Z" /><path d="m3 7 9 5 9-5M12 22V12" />
              </svg>
            </span>
            <h2 class="sec-heading">{{ t.peersTitle }}</h2>
          </div>

          <div class="toolbar-right">
            <div class="seg-control" role="radiogroup" :aria-label="t.peersTitle">
              <button
                v-for="{ id, label } in peerPathFilters"
                :key="id"
                type="button"
                class="seg-option"
                :class="{ active: pathFilter === id }"
                @click="pathFilter = id"
              >
                {{ t[label] }}
              </button>
            </div>
            <div class="search-wrap">
              <svg class="search-ico" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" aria-hidden="true">
                <circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" />
              </svg>
              <input
                v-model="query"
                type="search"
                class="field-input search-box"
                :placeholder="t.peersSearchPlaceholder"
                :aria-label="t.peersSearchPlaceholder"
              />
            </div>
          </div>
        </div>
        <IcmpSimulation
          v-if="canSetIcmp && status?.icmpSimulation"
          :settings="status.icmpSimulation"
          :busy="transportBusy"
          :t="t"
          @apply="emit('set-icmp', $event)"
        />
      </div>

      <div tabindex="0" role="region" aria-labelledby="acktier-peers-caption" class="table-wrapper peers-table">
        <table
          class="mesh-table num"
          :style="tableLabels"
        >
          <caption id="acktier-peers-caption">{{ t.peersTitle }} ({{ filteredPeers.length }})</caption>
          <thead>
            <tr>
              <th scope="col">{{ t.colNode }}</th>
              <th scope="col">{{ t.colTags }}</th>
              <th scope="col">{{ t.colOverlay }}</th>
              <th scope="col">{{ t.colPath }}</th>
              <th v-if="showTransportLockCol" scope="col" :title="t.peerTransportHint">{{ t.peerTransport }}</th>
              <th scope="col">{{ t.colRtt }}</th>
              <th scope="col">{{ t.colTraffic }}</th>
              <th scope="col">{{ t.colActions }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="p in visiblePeers"
              :key="p.name"
              :class="{
                'is-exit-row': isCurrentExit(p) && exitReachable,
                'is-offline-row': !p.online,
              }"
            >
              <th scope="row">
                <span class="node-cell">
                  <span class="dev-ico" :class="{ active: isCurrentExit(p) && exitReachable }" aria-hidden="true">
                    <svg v-if="deviceKind(p) === 'laptop'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="4" width="18" height="12" rx="2" /><path d="M2 20h20" /></svg>
                    <svg v-else-if="deviceKind(p) === 'home'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V10Z" /></svg>
                    <svg v-else width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="4" width="18" height="7" rx="1.5" /><rect x="3" y="13" width="18" height="7" rx="1.5" /></svg>
                  </span>
                  <span class="node-name">{{ p.name }}</span>
                  <span v-if="p.hostname && p.hostname !== p.name" class="host-alias">({{ p.hostname }})</span>
                </span>
              </th>
              <td class="tags-cell">
                <div v-if="peerRoleTags(p).length" class="role-tags">
                  <span
                    v-for="tag in peerRoleTags(p)"
                    :key="tag.key"
                    class="role-pill"
                    :class="`role-${tag.tone}`"
                    :title="tag.title"
                  >{{ tag.label }}</span>
                </div>
                <span v-else class="sub-line" aria-hidden="true">—</span>
              </td>
              <td>{{ p.ipv4 }}</td>
              <td>
                <div class="path-stack">
                  <span class="path-cell">
                    <span class="dot" :class="pathTone(pathKind(p))"></span>
                    <span class="path-pill" :class="`tone-${pathTone(pathKind(p))}`">
                      {{ p.online ? (unavailableTransport(p, t) || p.activePath) : t.filterOffline }}
                    </span>
                    <span
                      v-if="directBlockBadge(p, t)"
                      class="path-warn-pill"
                      :title="directBlockBadge(p, t).hint"
                    >{{ directBlockBadge(p, t).label }}</span>
                  </span>
                  <span v-if="p.directAddr" class="sub-line path-meta" :title="p.directAddr">{{ p.directAddr }}</span>
                  <span
                    v-else-if="p.meshHops"
                    class="sub-line path-meta"
                    :title="p.meshHops.replace(/->/g, ' → ')"
                   >{{ p.meshHops.replace(/->/g, ' → ') }}</span>
                </div>
              </td>
              <td v-if="showTransportLockCol" class="lock-cell">
                <select
                  v-if="canLockDirectLink(p)"
                  :value="p.peerTransport"
                  class="field-select lock-select"
                  :class="{ 'is-locked': isTransportLocked(p) }"
                  :aria-label="`${t.peerTransport}: ${p.name}`"
                  :disabled="transportBusy"
                  :title="t.peerTransportHint"
                  @change="changePeerTransport(p, $event)"
                >
                  <option value="auto">{{ t.peerTransportAuto }}</option>
                  <option value="direct">{{ t.peerTransportDirect }}</option>
                  <option v-if="p.peerTransport === 'first'" value="first" disabled>{{ t.peerTransportFirst }}</option>
                  <option v-for="tr in transports" :key="tr.key" :value="tr.key" :disabled="!tr.addr">{{ tr.label }}</option>
                </select>
                <span v-else-if="p.activePath === 'peer-relay'" class="lock-badge" :title="t.peerTransportHops">
                  {{ t.peerTransportPerHop }}
                </span>
                <span v-else class="lock-na" aria-hidden="true">—</span>
              </td>
              <td>
                <span v-if="p.online">{{ formatPeerRtt(p, 1) }} / {{ formatPeerLoss(p) }}</span>
                <span v-else class="sub-line">-</span>
                <div v-if="pingMap[p.name]" class="ping-ok">
                  Ping {{ pingMap[p.name].rttMillis }} ms ({{ pingMap[p.name].via }})
                </div>
              </td>
              <td>{{ formatBytes(p.rxBytes) }} / {{ formatBytes(p.txBytes) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    v-if="canPing"
                    type="button"
                    class="act-pill act-ping"
                    :disabled="!p.online || pingBusy === p.name"
                    @click="emit('ping', p.name)"
                  >
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true">
                      <path d="M5 12.55a11 11 0 0 1 14.08 0M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01" />
                    </svg>
                    <span>{{ pingBusy === p.name ? '...' : 'Ping' }}</span>
                  </button>
                  <button
                    v-if="canSetPeerRelay && status?.networkAuthorized && p.nodePublicKey && p.peerRelay"
                    type="button"
                    class="act-pill"
                    @click="openRelayDialog(p)"
                  >{{ t.peerPathSettings }}</button>
                  <button
                    v-if="canSetExit && (!isCurrentExit(p) || status?.exitSystemRoutes === false)"
                    type="button"
                    class="act-pill"
                    :disabled="!p.online"
                    @click="emit('set-exit', isCurrentExit(p) ? undefined : p.name)"
                  >
                    {{ isCurrentExit(p) ? t.retryExit : t.radarSetExit }}
                  </button>
                  <button
                    v-if="canSetExit && isCurrentExit(p)"
                    type="button"
                    class="act-pill act-danger"
                    @click="emit('set-exit', '')"
                  >
                    {{ t.radarClearExit }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="filteredPeers.length > visiblePeers.length" class="pane-block load-more-bar num">
        <span class="sec-desc">{{ t.topoShowingCount }} {{ visiblePeers.length }} / {{ filteredPeers.length }}</span>
        <button type="button" class="btn btn-sm" @click="visibleLimit += 50">{{ t.topoShowMore }}</button>
      </div>
    </section>

    <!-- Dedicated Floating Smart Multi-Hop Route Table Card -->
    <section class="sheet">
      <div class="pane-block">
        <div class="mesh-head">
          <div class="title-lockup">
            <span class="head-ico ico-mint" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="6" cy="18" r="2.5" /><circle cx="18" cy="6" r="2.5" /><circle cx="18" cy="18" r="2.5" />
                <path d="M8.5 18H15.5M8 16.2 16 7.8" />
              </svg>
            </span>
            <h2 class="sec-heading">{{ t.meshTableTitle }}</h2>
          </div>

          <div class="mesh-meta num">
            <span class="mesh-stat">
              <span class="dot ok"></span>
              {{ t.relayedFrames }}: <strong>{{ (mesh?.peerRelayedFrames || 0).toLocaleString() }}</strong>
            </span>
            <span class="mesh-stat">
              <span class="dot mesh"></span>
              {{ t.relayedBytes }}: <strong>{{ formatBytes(mesh?.peerRelayedBytes || 0) }}</strong>
            </span>
          </div>
        </div>

        <div v-if="displayRoutes.length" class="route-rows num">
          <div v-for="{ peer, hopChain } in displayRoutes" :key="peer.nodePublicKey || peer.name" class="route-row">
            <div class="route-target">
              <span class="dev-ico active" aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="4" width="18" height="7" rx="1.5" /><rect x="3" y="13" width="18" height="7" rx="1.5" /></svg>
              </span>
              <div class="route-target-txt">
                <div class="route-target-head">
                  <strong>{{ peer.name }}</strong>
                  <span v-if="udpPunchTag(peer)" class="badge" :class="udpPunchTag(peer).tone">{{ udpPunchTag(peer).label }}</span>
                </div>
                <span class="sub-line">{{ peer.ipv4 || '—' }} · {{ peer.activePath }}</span>
              </div>
            </div>

            <div class="route-chain">
              <span v-if="!hopChain.length" class="sub-line">—</span>
              <template v-for="(hop, idx) in hopChain" :key="idx">
                <span
                  class="hop-chip"
                  :class="idx === 0 ? 'hop-origin' : idx === hopChain.length - 1 ? 'hop-dest' : 'hop-mid'"
                >
                  <span class="hop-dot"></span>
                  <span>{{ hop }}</span>
                </span>
                <span v-if="idx < hopChain.length - 1" class="hop-arrow" aria-hidden="true">→</span>
              </template>
            </div>

            <div class="route-rtt" :class="rttToneClass(peer.rttMillis)">
              {{ formatPeerRtt(peer, 1) }}
            </div>
          </div>
        </div>
        <p v-else class="sec-desc">{{ t.meshEmpty }}</p>
      </div>
    </section>
  </div>
  <PeerPathDialog
    ref="relayDialog"
    :peer="relayTarget"
    :peers="allPeers"
    :self-name="status?.selfName || ''"
    :transports="transports"
    :can-set-peer-transport="canSetPeerTransport"
    :transport-busy="transportBusy"
    :t="t"
    @set-peer-relay="(peerKey, relayKey, hops) => emit('set-peer-relay', peerKey, relayKey, hops)"
    @set-peer-transport="(peerKey, protocol) => emit('set-peer-transport', peerKey, protocol)"
  />
</template>

<style scoped>
.peers-table tbody th,
.peers-table tbody td {
  vertical-align: middle;
  padding-block: 10px;
}
.path-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  min-width: 0;
}
.path-meta {
  margin-top: 0;
  max-inline-size: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.lock-cell {
  white-space: nowrap;
}
.lock-select {
  inline-size: auto;
  min-inline-size: 96px;
  max-inline-size: 136px;
  block-size: 28px;
  line-height: 26px;
  padding-block: 0;
  padding-inline: 10px 26px;
  border-radius: 999px;
  font-size: 0.74rem;
  background-color: var(--bg-subtle);
  color: var(--text-muted);
  border-color: var(--border-hairline);
}
@supports (appearance: base-select) {
  .lock-select {
    padding-inline: 10px 8px;
  }
}
.lock-select:hover:not(:disabled) {
  border-color: var(--border-strong);
  color: var(--text-main);
}
.lock-select.is-locked {
  border-color: color-mix(in srgb, var(--status-ok) 38%, transparent);
  background-color: color-mix(in srgb, var(--status-ok) 10%, var(--bg-surface));
  color: var(--status-ok);
  font-weight: 600;
}
.lock-badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--status-mesh) 10%, transparent);
  color: var(--status-mesh);
  font-size: 0.72rem;
  font-weight: 600;
  cursor: help;
}
.lock-na {
  color: var(--text-dim);
  font-size: 0.8rem;
}
.peers-page {
  --peers-row-inset: 12px;
  --peers-row-radius: 10px;
  display: flex;
  flex-direction: column;
  gap: var(--panel-gap);
}
.peers-table-head { padding-block-end: 10px; border-bottom: 0; }
.peers-table {
  margin: 0 var(--panel-inset) 15px;
  border: 1px solid var(--border-hairline);
  border-radius: var(--peers-row-radius);
}
.peers-table th,
.peers-table td { padding-inline: var(--peers-row-inset); }
.peer-kpis {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@container (min-width: 960px) {
  .peer-kpis {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}
.pk-card {
  padding: 13px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
}
.pk-left { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.pk-head { display: flex; align-items: center; gap: 7px; }
.pk-ico, .head-ico {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.ico-mint { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.ico-blue { background: color-mix(in srgb, #3b82f6 14%, transparent); color: #3b82f6; }
.ico-indigo { background: color-mix(in srgb, var(--status-mesh) 14%, transparent); color: var(--status-mesh); }
.ico-violet { background: color-mix(in srgb, #8b5cf6 14%, transparent); color: #8b5cf6; }
.pk-title { font-size: 0.76rem; color: var(--text-muted); font-weight: 500; }
.pk-val-row { display: flex; align-items: center; gap: 7px; }
.pk-val { font-size: 1.24rem; font-weight: 800; letter-spacing: -0.025em; color: var(--text-main); line-height: 1.2; }
.pk-pill {
  padding: 1px 8px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--status-ok) 15%, transparent);
  color: var(--status-ok);
  font-size: 0.68rem;
  font-weight: 700;
}
.pk-sub { font-size: 0.73rem; color: var(--text-muted); }
.pk-spark { width: 78px; height: 34px; flex-shrink: 0; }
.pk-bars { height: 32px; display: flex; align-items: flex-end; gap: 3px; flex-shrink: 0; }
.pk-bar { width: 5px; border-radius: 2.5px; }
.bars-mint .pk-bar { background: linear-gradient(180deg, var(--status-ok), color-mix(in srgb, var(--status-ok) 35%, transparent)); }
.bars-violet .pk-bar { background: linear-gradient(180deg, var(--status-mesh), color-mix(in srgb, var(--status-mesh) 32%, transparent)); }

.toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px 14px;
}
.title-lockup { display: flex; align-items: center; gap: 8px; }
.toolbar-right { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.search-wrap { position: relative; display: flex; align-items: center; }
.search-ico { position: absolute; left: 10px; color: var(--text-dim); pointer-events: none; }
.search-box { width: 210px; padding-left: 30px; }

.is-exit-row th, .is-exit-row td { background: color-mix(in srgb, var(--status-ok) 7%, var(--bg-surface)); }
.is-offline-row { opacity: 0.58; }
.node-cell,
.route-target { align-items: center; gap: 7px; }
.node-cell { display: inline-flex; }
.dev-ico {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  background: var(--bg-subtle);
  color: var(--text-muted);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.dev-ico.active { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.node-name { font-weight: 700; color: var(--text-main); }
.host-alias { font-size: 0.74rem; color: var(--text-muted); font-weight: 500; }
.tags-cell { min-width: 84px; }
.role-tags { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.role-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  line-height: 1.35;
  white-space: nowrap;
  border: 1px solid transparent;
}
.role-pill.role-ok {
  background: color-mix(in srgb, var(--status-ok) 13%, transparent);
  border-color: color-mix(in srgb, var(--status-ok) 26%, transparent);
  color: var(--status-ok);
}
.role-pill.role-exit {
  background: var(--status-ok);
  color: #ffffff;
  font-weight: 700;
}
.role-pill.role-info {
  background: color-mix(in srgb, var(--status-mesh) 13%, transparent);
  border-color: color-mix(in srgb, var(--status-mesh) 25%, transparent);
  color: var(--status-mesh);
}
.role-pill.role-neutral {
  background: var(--bg-subtle);
  border-color: var(--border-hairline);
  color: var(--text-muted);
}
.path-cell { display: inline-flex; align-items: center; gap: 6px; }
.path-pill {
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.74rem;
  font-weight: 600;
}
.path-pill.tone-ok { background: color-mix(in srgb, var(--status-ok) 12%, transparent); color: var(--status-ok); }
.path-pill.tone-mesh { background: color-mix(in srgb, var(--status-mesh) 13%, transparent); color: var(--status-mesh); }
.path-pill.tone-warn { background: color-mix(in srgb, var(--status-warn) 14%, transparent); color: var(--status-warn); }
.path-pill.tone-off { background: var(--bg-subtle); color: var(--text-muted); }
.path-warn-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 6px;
  background: color-mix(in srgb, var(--status-warn) 16%, transparent);
  border: 1px solid color-mix(in srgb, var(--status-warn) 34%, transparent);
  color: var(--status-warn);
  font-size: 0.7rem;
  font-weight: 700;
  cursor: help;
  white-space: nowrap;
}
.sub-line { font-size: 0.72rem; color: var(--text-muted); margin-top: 2px; }
.ping-ok { font-size: 0.72rem; color: var(--status-ok); margin-top: 2px; font-weight: 600; }
.row-actions { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.act-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 11px;
  border-radius: 999px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  color: var(--text-main);
  font-size: 0.74rem;
  font-weight: 600;
  cursor: pointer;
  transition: border-color 0.15s ease, background-color 0.15s ease;
}
.act-pill:hover:not(:disabled) { border-color: var(--border-strong); background: var(--bg-subtle); }
.act-pill:disabled { opacity: 0.42; cursor: not-allowed; }
.act-pill.act-ping {
  border-color: color-mix(in srgb, var(--status-ok) 32%, transparent);
  background: color-mix(in srgb, var(--status-ok) 10%, transparent);
  color: var(--status-ok);
}
.act-pill.act-ping:hover:not(:disabled) { background: color-mix(in srgb, var(--status-ok) 18%, transparent); }
.act-pill.act-danger {
  border-color: color-mix(in srgb, var(--status-err) 35%, transparent);
  background: color-mix(in srgb, var(--status-err) 10%, transparent);
  color: var(--status-err);
}
.load-more-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-top: 10px;
  padding-bottom: 10px;
}

.mesh-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
}
.mesh-meta { display: flex; flex-wrap: wrap; gap: 16px; font-size: 0.78rem; color: var(--text-muted); }
.mesh-stat { display: inline-flex; align-items: center; gap: 6px; }
.mesh-stat strong { color: var(--text-main); }
.route-rows { display: flex; flex-direction: column; gap: 8px; }
.route-row {
  display: grid;
  grid-template-columns: minmax(190px, 1fr) 2.2fr auto;
  align-items: center;
  gap: 14px;
  padding: 10px var(--peers-row-inset);
  border-radius: var(--peers-row-radius);
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
}
.route-target { display: flex; min-width: 0; }
.route-target-txt { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.route-target-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.route-target-txt strong { font-size: 0.84rem; color: var(--text-main); }
.route-chain { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.hop-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 11px;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 600;
  border: 1px solid transparent;
}
.hop-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
.hop-origin {
  background: color-mix(in srgb, var(--status-ok) 12%, var(--bg-surface));
  border-color: color-mix(in srgb, var(--status-ok) 25%, transparent);
  color: var(--status-ok);
}
.hop-mid {
  background: color-mix(in srgb, var(--accent) 12%, var(--bg-surface));
  border-color: color-mix(in srgb, var(--accent) 26%, transparent);
  color: var(--accent);
}
.hop-dest {
  background: color-mix(in srgb, var(--status-mesh) 12%, var(--bg-surface));
  border-color: color-mix(in srgb, var(--status-mesh) 26%, transparent);
  color: var(--status-mesh);
}
.hop-arrow { color: var(--text-dim); font-weight: 700; }
.route-rtt { font-size: 0.88rem; font-weight: 800; white-space: nowrap; }
.route-rtt.rtt-ok { color: var(--status-ok); }
.route-rtt.rtt-warn { color: var(--status-warn); }
.route-rtt.rtt-err { color: var(--status-err); }

@container (width < 760px) {
  .peers-table { margin-block-end: 14px; }
}

@container (width < 720px) {
  .pk-spark, .pk-bars { display: none; }
  .search-box { width: 100%; }
  .route-row { grid-template-columns: 1fr; gap: 8px; }
}

@container (width < 680px) {
  .mesh-table td:nth-child(7)::before {
    content: var(--label-7) ": ";
    color: var(--text-muted);
    font-weight: 500;
  }
  .mesh-table td:nth-child(8)::before {
    content: var(--label-8) ": ";
    color: var(--text-muted);
    font-weight: 500;
  }
  .role-tags {
    justify-content: flex-end;
  }
  .path-stack {
    align-items: flex-end;
    text-align: right;
  }
}
</style>
