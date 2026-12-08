<script setup>
import { computed, ref, watch } from 'vue';
import MeshTopologyGraph from './MeshTopologyGraph.vue';
import TopologyPanel from '../../../../../web/shared/TopologyPanel.vue';
import { formatPathDelivery, formatPathLoad } from '../../../../../web/shared/topology_edges.js';
import { formatBytes } from '../utils/formatBytes.js';
import { formatPeerLoss, formatPeerRtt, matchesPeerQuery, matchesPeerTarget, pathTone, peerLossRate, peerPathChain, peerPathFilters, pathKind, unavailableTransport } from '../utils/peers.js';
import { useDialogClose } from '../utils/useDialog.js';

const props = defineProps({
  canPing: { type: Boolean, default: true },
  canSetExit: { type: Boolean, default: true },
  canOpenLab: { type: Boolean, default: true },
  status: { type: Object, default: null },
  peerMetrics: { type: Object, required: true },
  t: { type: Object, required: true },
  pingBusy: { type: String, default: '' },
  lastPing: { type: Object, default: null },
  transports: { type: Array, default: () => [] },
});

const emit = defineEmits(['ping', 'set-exit', 'open-lab', 'copy', 'select-peer']);

const selectedName = ref('');
const pulseTarget = ref('');
const topoFilter = ref('all');
const topoQuery = ref('');

const pickerDlg = ref(null);
const closePicker = useDialogClose(pickerDlg);
const pickerQuery = ref('');
const pickerFilter = ref('all');
const pickerLimit = ref(40);

const peers = computed(() => props.status?.peers || []);
const selectedIsExit = computed(() => selectedPeer.value && matchesPeerTarget(selectedPeer.value, props.status?.exitNode));

function protocolLabel(p) {
  if (!p?.online) return '-';
  const map = {
    'direct-hy2': 'Hysteria 2',
    'direct-udp': 'UDP Direct',
    'direct-tcp': 'TCP Direct',
    'direct-anytls': 'AnyTLS',
    'peer-relay': props.t.radarLegendMesh,
    relay: props.t.radarLegendRelay,
  };
  const port = p.directAddr && p.directAddr.includes(':') ? ` / ${p.directAddr.split(':').pop()}` : '';
  return `${map[p.activePath] || p.activePath || '-'}${port}`;
}

function routeSummary(p) {
  const unavailable = unavailableTransport(p, props.t);
  if (unavailable) return unavailable;
  const selfName = props.status?.selfName || props.t.routerCoreLabel;
  return peerPathChain(p, selfName, props.t.radarLegendRelay).join(' → ') || '—';
}

const topoSearchTerm = computed(() => topoQuery.value.trim().toLowerCase());
const filteredTopoPeers = computed(() => {
  const q = topoSearchTerm.value;
  return peers.value.filter((p) => {
    if (topoFilter.value !== 'all' && pathKind(p) !== topoFilter.value) return false;
    if (!q) return true;
    return matchesPeerQuery(p, q);
  });
});

const filterCounts = computed(() => {
  const { total, direct, mesh, relay, offline } = props.peerMetrics;
  return { all: total, direct, mesh, relay, offline };
});

const selectedPeer = computed(() => {
  const visible = filteredTopoPeers.value;
  return visible.find((p) => p.name === selectedName.value)
    || visible.find((p) => p.online)
    || visible[0]
    || null;
});

watch(
  selectedPeer,
  (peer) => {
    emit('select-peer', peer || null);
  },
  { immediate: true },
);

const pathTelemetry = computed(() => {
  const peer = selectedPeer.value;
  if (!peer?.online) return [];
  return [
    [props.t.radarPathDelivery, formatPathDelivery(peer.pathDelivery)],
    [props.t.radarReverseDelivery, formatPathDelivery(peer.reversePathDelivery)],
    [props.t.radarPathLoad, formatPathLoad(peer.pathLoad)],
    [props.t.radarReverseLoad, formatPathLoad(peer.reversePathLoad)],
  ].filter(([, value]) => value);
});
const activeTransportCount = computed(() => (props.transports || []).filter((tr) => Boolean(tr.addr)).length);

const pickerMatches = computed(() => {
  const q = pickerQuery.value.trim().toLowerCase();
  return peers.value.filter((p) => {
    if (pickerFilter.value !== 'all' && pathKind(p) !== pickerFilter.value) return false;
    if (!q) return true;
    return matchesPeerQuery(p, q) || (p.os || '').toLowerCase().includes(q);
  });
});

const pickerVisible = computed(() => pickerMatches.value.slice(0, pickerLimit.value));

watch([pickerQuery, pickerFilter], () => {
  pickerLimit.value = 40;
});

function rttToneClass(p) {
  const rtt = p?.rttMillis;
  if (!p?.online || !Number.isFinite(rtt) || rtt <= 0) return 'val-off';
  if (rtt < 100) return 'val-ok';
  if (rtt < 500) return 'val-warn';
  return 'val-err';
}

function lossToneClass(p) {
  const loss = peerLossRate(p);
  if (loss === null) return 'val-off';
  const lossPct = loss * 100;
  if (lossPct < 0.5) return 'val-ok';
  if (lossPct < 3) return 'val-warn';
  return 'val-err';
}

function selectPeer(name) {
  const target = peers.value.find((p) => p.name === name);
  if (!target) return;
  if (topoFilter.value !== 'all' && pathKind(target) !== topoFilter.value) {
    topoFilter.value = 'all';
  }
  if (topoSearchTerm.value && !matchesPeerQuery(target, topoSearchTerm.value)) {
    topoQuery.value = '';
  }
  selectedName.value = name;
}

function stepPeer(delta) {
  const list = filteredTopoPeers.value;
  if (!list.length) return;
  const idx = list.findIndex((p) => p.name === selectedPeer.value?.name);
  const nextIdx = ((idx < 0 ? 0 : idx) + delta + list.length) % list.length;
  selectPeer(list[nextIdx].name);
}

function openPicker(initialFilter) {
  pickerQuery.value = '';
  pickerFilter.value = typeof initialFilter === 'string' ? initialFilter : topoFilter.value;
  pickerLimit.value = 40;
  pickerDlg.value?.showModal();
}

function pickFromModal(name) {
  selectPeer(name);
  closePicker();
}

function firePing(peer) {
  selectedName.value = peer.name;
  pulseTarget.value = peer.name;
  emit('ping', peer.name);
  setTimeout(() => {
    if (pulseTarget.value === peer.name) pulseTarget.value = '';
  }, 1600);
}

</script>

<template>
  <!-- Unified seamless 4:1 Sheet: Mesh Topology (Left 4fr) | Node Detail (Right 1fr) -->
  <TopologyPanel>
          <div class="topo-header">
            <div class="topo-title-block">
              <div class="topo-title-row">
                <span class="topo-ico" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 2 3 7v10l9 5 9-5V7l-9-5Z" />
                    <path d="m3 7 9 5 9-5M12 22V12" />
                  </svg>
                </span>
                <h2 class="sec-heading">{{ t.radarTitle }}</h2>
              </div>
              <p class="sec-desc">{{ t.radarHint }}</p>
            </div>

            <!-- Distinct 4 line-style legend swatches -->
            <div class="line-legend num" aria-hidden="true">
              <span v-if="status?.relayConnected" class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--accent)" stroke-width="2.4" stroke-dasharray="4 5" />
                </svg>
                <span>{{ t.radarCenterConnection }}</span>
              </span>
              <span class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--status-ok)" stroke-width="2.4" stroke-linecap="round" />
                </svg>
                <span>{{ t.radarLegendDirect }}</span>
              </span>
              <span class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--status-mesh)" stroke-width="2.4" stroke-dasharray="6 4" stroke-linecap="round" />
                </svg>
                <span>{{ t.radarLegendMesh }}</span>
              </span>
              <span v-if="!status?.centerRelaySignalingOnly" class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--status-warn)" stroke-width="2.4" stroke-dasharray="3.5 3.5" stroke-linecap="round" />
                </svg>
                <span>{{ t.radarLegendRelay }}</span>
              </span>
            </div>
          </div>

          <div class="topo-subbar">
            <div class="seg-control num" role="radiogroup" :aria-label="t.radarTitle">
              <button
                v-for="{ id, label } in peerPathFilters"
                :key="id"
                type="button"
                class="seg-option"
                :class="{ active: topoFilter === id }"
                @click="topoFilter = id"
              >
                <span v-if="id !== 'all'" class="dot" :class="pathTone(id)"></span>
                {{ t[label] }} {{ filterCounts[id] }}
              </button>
            </div>

            <div class="topo-nav-group">
              <input
                v-model.trim="topoQuery"
                type="search"
                class="topo-search"
                :placeholder="t.topoSearchPlaceholder"
                :aria-label="t.topoSearchPlaceholder"
              />
              <button v-if="filteredTopoPeers.length > 2" type="button" class="step-btn" :title="t.topoPrevPeer" :aria-label="t.topoPrevPeer" @click="stepPeer(-1)">‹</button>
              <button v-if="filteredTopoPeers.length > 2" type="button" class="step-btn" :title="t.topoNextPeer" :aria-label="t.topoNextPeer" @click="stepPeer(1)">›</button>
              <button type="button" class="btn btn-sm num" @click="openPicker()">
                {{ t.topoSearchBtn }} ({{ peers.length }})
              </button>
            </div>
          </div>

          <MeshTopologyGraph
            :self-node="{ name: status?.selfName || t.routerCoreLabel, ipv4: status?.ipv4 || '', nodePublicKey: status?.selfNodePublicKey }"
            :peers="filteredTopoPeers"
            :selected-name="selectedPeer?.name || ''"
            :exit-node="status?.exitNode || ''"
            :ping-target="pulseTarget"
            :relay-rtt-ms="Number(status?.centerRelayRttMs || 0)"
            :relay-connected="Boolean(status?.relayConnected)"
            :center-url="status?.serverUrl || ''"
            :center-node-key="status?.centerNodeKey || ''"
            :signaling-only="Boolean(status?.centerRelaySignalingOnly)"
            :transport-count="activeTransportCount"
            :t="t"
            @select="selectPeer"
            @open-picker="openPicker()"
          />
    <template #detail>
        <div class="detail-head">
          <span class="detail-head-ico" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><rect x="3" y="4" width="18" height="6" rx="1.5" /><rect x="3" y="14" width="18" height="6" rx="1.5" /></svg>
          </span>
          <h2 class="detail-heading">{{ t.nodeDetailTitle }}</h2>
        </div>

        <div v-if="selectedPeer" class="detail-body">
          <div class="detail-title-row">
            <strong class="detail-peer-name">{{ selectedPeer.name }}</strong>
            <span class="detail-badge" :class="selectedPeer.online ? 'tone-online' : 'tone-offline'">
              {{ selectedPeer.online ? t.badgeOnline : t.radarLegendOffline }}
            </span>
          </div>

          <!-- Measured path telemetry -->
          <div class="detail-kpi-trio num">
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.lblLatency }}</span>
              <strong class="detail-kpi-val" :class="rttToneClass(selectedPeer)">
                {{ formatPeerRtt(selectedPeer) }}
              </strong>
            </div>
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.radarProbeLoss }}</span>
              <strong class="detail-kpi-val" :class="lossToneClass(selectedPeer)">
                {{ formatPeerLoss(selectedPeer) }}
              </strong>
            </div>
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.radarPathCost }}</span>
              <strong class="detail-kpi-val">
                {{ selectedPeer.online && selectedPeer.effectiveCostMs > 0 ? `${selectedPeer.effectiveCostMs.toFixed(1)} ms` : '—' }}
              </strong>
            </div>
          </div>

          <!-- Detailed telemetry rows -->
          <dl class="kv-list compact num">
            <div class="kv-row">
              <dt class="kv-key">{{ t.lblOverlayIp }}</dt>
              <dd class="kv-val">
                <button type="button" class="meta-copy" @click="emit('copy', selectedPeer.ipv4)">
                  {{ selectedPeer.ipv4 }}
                </button>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t.lblLinkProto }}</dt>
              <dd class="kv-val">{{ protocolLabel(selectedPeer) }}</dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t.lblCurrentRoute }}</dt>
              <dd class="kv-val route-val" :title="routeSummary(selectedPeer)">
                <span class="dot" :class="pathTone(pathKind(selectedPeer))"></span>
                <span>{{ routeSummary(selectedPeer) }}</span>
              </dd>
            </div>
            <div class="kv-row">
              <dt class="kv-key">{{ t.lblTrafficPair }}</dt>
              <dd class="kv-val">
                <span class="tx-up">↑ {{ formatBytes(selectedPeer.txBytes, 0) }}</span>
                <span class="rx-dn">↓ {{ formatBytes(selectedPeer.rxBytes, 0) }}</span>
              </dd>
            </div>
            <div v-for="[label, value] in pathTelemetry" :key="label" class="kv-row">
              <dt class="kv-key">{{ label }}</dt>
              <dd class="kv-val">{{ value }}</dd>
            </div>
          </dl>

          <p v-if="lastPing && lastPing.targetName === selectedPeer.name" class="ping-result num">
            Ping {{ lastPing.targetIP }}: <strong>{{ lastPing.rttMillis }} ms</strong> via {{ lastPing.via }}
          </p>

          <!-- Bottom 3-action bar: Ping / Set Exit / Diagnose -->
          <div v-if="canPing || canSetExit || canOpenLab" class="detail-actions">
            <button
              v-if="canPing"
              type="button"
              class="btn btn-primary"
              :disabled="!selectedPeer.online || pingBusy === selectedPeer.name"
              @click="firePing(selectedPeer)"
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" aria-hidden="true">
                <circle cx="12" cy="12" r="9" />
                <path d="M12 12 16.5 7.5" />
              </svg>
              <span>{{ pingBusy === selectedPeer.name ? '...' : t.radarPingNow }}</span>
            </button>
            <button
              v-if="canSetExit && (!selectedIsExit || status?.exitSystemRoutes === false)"
              type="button"
              class="btn"
              :disabled="!selectedPeer.online"
              @click="emit('set-exit', selectedIsExit ? undefined : selectedPeer.name)"
            >
              {{ selectedIsExit ? t.retryExit : t.radarSetExit }}
            </button>
            <button
              v-if="canSetExit && selectedIsExit"
              type="button"
              class="btn btn-danger"
              @click="emit('set-exit', '')"
            >
              {{ t.radarClearExit }}
            </button>
            <button v-if="canOpenLab" type="button" class="btn btn-diag" @click="emit('open-lab')">
              {{ t.btnDiagnose }}
            </button>
          </div>
        </div>
        <p v-else-if="peers.length" class="picker-empty">{{ t.topoNoMatch }}</p>
    </template>
  </TopologyPanel>

  <!-- Native <dialog> Searchable Peer Picker -->
  <dialog ref="pickerDlg" class="cockpit-dialog picker-dialog" closedby="any" :aria-label="t.topoPickerTitle">
    <div class="dialog-inner picker-body">
      <div class="picker-head">
        <h3 class="dialog-title">{{ t.topoPickerTitle }} ({{ pickerMatches.length }})</h3>
        <button type="button" class="btn-link" @click="closePicker">{{ t.dlgCancel }}</button>
      </div>
      <p class="sec-desc">{{ t.topoPickerDesc }}</p>

      <div class="picker-toolbar">
        <input
          v-model="pickerQuery"
          type="search"
          class="field-input"
          :placeholder="t.peersSearchPlaceholder"
          :aria-label="t.peersSearchPlaceholder"
        />
        <div class="seg-control num" role="radiogroup">
          <button
            v-for="{ id, label } in peerPathFilters"
            :key="id"
            type="button"
            class="seg-option"
            :class="{ active: pickerFilter === id }"
            @click="pickerFilter = id"
          >
            {{ t[label] }} {{ filterCounts[id] }}
          </button>
        </div>
      </div>

      <div class="picker-list num">
        <button
          v-for="p in pickerVisible"
          :key="p.name"
          type="button"
          class="picker-row"
          :class="{ active: selectedPeer?.name === p.name }"
          @click="pickFromModal(p.name)"
        >
          <span class="picker-main">
            <span class="dot" :class="pathTone(pathKind(p))"></span>
            <strong class="picker-name">{{ p.name }}</strong>
            <span v-if="matchesPeerTarget(p, status?.exitNode)" class="picker-badge">EXIT</span>
            <span class="picker-ip">{{ p.ipv4 }}</span>
          </span>
          <span class="picker-meta">
            <span>{{ p.online ? p.activePath : t.filterOffline }}</span>
            <strong>{{ formatPeerRtt(p) }}</strong>
          </span>
        </button>

        <p v-if="!pickerVisible.length" class="picker-empty">{{ t.topoNoMatch }}</p>

        <div v-if="pickerMatches.length > pickerVisible.length" class="picker-more">
          <span class="sec-desc">{{ t.topoShowingCount }} {{ pickerVisible.length }} / {{ pickerMatches.length }}</span>
          <button type="button" class="btn btn-sm" @click="pickerLimit += 60">{{ t.topoShowMore }}</button>
        </div>
      </div>
    </div>
  </dialog>
</template>

<style scoped>
.topo-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 14px;
}
.topo-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.topo-ico {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--status-ok);
  display: grid;
  place-items: center;
}
.line-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  font-size: 0.76rem;
  color: var(--text-muted);
}
.line-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.topo-subbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
.topo-subbar .seg-option {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.topo-nav-group {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.topo-search {
  height: 32px;
  width: 172px;
  padding: 0 12px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--bg-subtle);
  color: var(--text-main);
  font-size: 0.78rem;
  outline: none;
  transition: border-color 0.15s ease;
}
.topo-search:focus {
  border-color: var(--accent);
}
.step-btn {
  width: 28px;
  height: 28px;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--btn-sec-bg);
  color: var(--text-main);
  font-size: 15px;
  line-height: 1;
  display: grid;
  place-items: center;
  cursor: pointer;
  box-shadow: var(--btn-sec-shadow);
  transition: border-color 0.15s ease, transform 0.14s ease;
}
.step-btn:hover {
  border-color: var(--accent);
  color: var(--accent);
  transform: translateY(-1px);
}
.detail-head {
  padding: 13px var(--panel-inset) 11px;
  border-bottom: 1px solid var(--border-hairline);
  display: flex;
  align-items: center;
  gap: 7px;
}
.detail-head-ico {
  color: var(--accent);
  display: grid;
  place-items: center;
}
.detail-heading {
  margin: 0;
  font-size: 0.92rem;
  font-weight: 700;
  color: var(--text-main);
}
@container (min-width: 1020px) {
  .detail-head { padding-block-start: 20px; }
  .detail-heading { font-size: var(--text-heading); }
}
.detail-body {
  padding: 14px var(--panel-inset) 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  flex: 1;
}
.detail-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.detail-peer-name {
  font-size: 1.08rem;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--text-main);
  overflow-wrap: anywhere;
}
.detail-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 9px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 700;
  white-space: nowrap;
}
.detail-badge.tone-online {
  background: var(--status-ok);
  color: #ffffff;
}
.detail-badge.tone-offline {
  background: color-mix(in srgb, var(--status-off) 18%, transparent);
  color: var(--status-off);
}
.detail-kpi-trio {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 7px;
}
.detail-kpi-box {
  padding: 9px 6px 8px;
  border-radius: 10px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  gap: 3px;
  min-width: 0;
}
.detail-kpi-label {
  font-size: 0.69rem;
  color: var(--text-muted);
  overflow-wrap: anywhere;
}
.detail-kpi-val {
  font-size: 0.95rem;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--text-main);
  overflow-wrap: anywhere;
}
.detail-kpi-val.val-ok { color: var(--status-ok); }
.detail-kpi-val.val-warn { color: var(--status-warn); }
.detail-kpi-val.val-err { color: var(--status-err); }
.detail-kpi-val.val-off { color: var(--status-off); }
.kv-list.compact {
  margin-top: 0;
}
.kv-list.compact .kv-row {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
  align-items: start;
  gap: 8px;
  padding: 6px 0;
  font-size: 0.78rem;
}
.kv-list.compact :is(.kv-key, .kv-val) {
  min-inline-size: 0;
  white-space: normal;
  overflow-wrap: anywhere;
}
.route-val {
  display: inline-flex;
  align-items: baseline;
  justify-content: flex-end;
  gap: 5px;
}
.route-val .dot { flex: none; }
.route-val span { min-inline-size: 0; }
.tx-up {
  color: var(--status-ok);
  margin-right: 8px;
  font-weight: 600;
}
.rx-dn {
  color: #3b82f6;
  font-weight: 600;
}
.ping-result {
  margin: 0;
  padding: 7px 10px;
  border-left: 3px solid var(--accent);
  background: var(--accent-tint);
  font-size: 0.76rem;
  color: var(--text-main);
}
.detail-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
  margin-top: auto;
  padding-top: 6px;
}
.detail-actions .btn {
  flex: 1 1 auto;
  min-inline-size: 0;
  padding: 7px 8px;
  font-size: 0.76rem;
  white-space: normal;
}
@container (width < 480px) {
  .topo-subbar .seg-option { padding-inline: 6px; }
}
.picker-dialog { width: min(620px, calc(100vw - 32px)); }
.picker-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.picker-body { display: flex; flex-direction: column; gap: 12px; }
.picker-toolbar { display: flex; flex-direction: column; gap: 10px; }
.picker-list {
  max-height: 360px;
  overflow-y: auto;
  border: 1px solid var(--border-hairline);
  border-radius: 12px;
  background: var(--bg-subtle);
  padding: 6px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.picker-row {
  width: 100%;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 6px 10px;
  border-radius: 9px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--text-main);
  font-size: 0.785rem;
  cursor: pointer;
  text-align: left;
  transition: background-color 0.14s ease, border-color 0.14s ease;
}
.picker-row:hover { background: var(--bg-surface); border-color: var(--border-hairline); }
.picker-row.active { background: var(--bg-surface); border-color: var(--accent); }
.picker-main { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
.picker-name { font-weight: 600; color: var(--text-main); }
.picker-badge { font-size: 10.5px; font-weight: 700; color: var(--accent); }
.picker-ip { color: var(--text-muted); font-size: 0.75rem; }
.picker-meta { display: inline-flex; align-items: center; gap: 10px; color: var(--text-muted); font-size: 0.75rem; white-space: nowrap; }
.picker-meta strong { color: var(--text-main); min-width: 44px; text-align: right; }
.picker-empty { margin: 0; padding: 24px 12px; text-align: center; font-size: var(--text-sm); color: var(--text-muted); }
.picker-more { display: flex; justify-content: space-between; align-items: center; padding: 8px 10px 4px; }
</style>
