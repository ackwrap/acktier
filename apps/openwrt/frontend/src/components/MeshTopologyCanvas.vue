<script setup>
import { computed, ref, watch } from 'vue';
import MeshTopologyGraph from './MeshTopologyGraph.vue';
import { formatBytes } from '../utils/formatBytes.js';
import { matchesPeerQuery, pathKind, pathTone, peerPathFilters } from '../utils/peers.js';
import { useDialogClose } from '../utils/useDialog.js';

const props = defineProps({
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

const pickerDlg = ref(null);
const closePicker = useDialogClose(pickerDlg);
const pickerQuery = ref('');
const pickerFilter = ref('all');
const pickerLimit = ref(40);

const peers = computed(() => props.status?.peers || []);

function protocolLabel(p) {
  if (!p?.online) return '-';
  if (pathKind(p) === 'idle') return props.t.filterIdle;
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

function peerQualityScore(p) {
  const kind = pathKind(p);
  if (kind === 'idle' || kind === 'offline') return 0;
  const rtt = Number(p.rttMillis || 0);
  const lossPct = Number(p.lossRate || 0) * 100;
  const pathBonus = kind === 'direct' ? 4 : kind === 'mesh' ? 0 : -4;
  const score = Math.round(98 - Math.min(35, rtt * 0.08) - Math.min(30, lossPct * 8) + pathBonus);
  return Math.max(20, Math.min(100, score));
}

function routeSummary(p) {
  const kind = pathKind(p);
  if (kind === 'idle' || kind === 'offline') return '-';
  if (p.meshHops) return p.meshHops.replace(/->/g, '→');
  const selfName = props.status?.selfName || 'openwrt-core-gw';
  if (kind === 'relay') return `${selfName} → ${props.t.radarLegendRelay} → ${p.name}`;
  return `${selfName} → ${p.name}`;
}

const filteredTopoPeers = computed(() => {
  if (topoFilter.value === 'all') return peers.value;
  return peers.value.filter((p) => pathKind(p) === topoFilter.value);
});

const selectedPeer = computed(() => {
  if (selectedName.value) {
    const found = peers.value.find((p) => p.name === selectedName.value);
    if (found) return found;
  }
  return filteredTopoPeers.value.find((p) => p.online) || filteredTopoPeers.value[0] || peers.value[0] || null;
});

watch(
  selectedPeer,
  (peer) => {
    emit('select-peer', peer || null);
  },
  { immediate: true },
);

const selectedScore = computed(() => peerQualityScore(selectedPeer.value));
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
  if (!p?.online) return 'val-off';
  const rtt = Number(p.rttMillis || 0);
  if (rtt < 100) return 'val-ok';
  if (rtt < 500) return 'val-warn';
  return 'val-err';
}

function lossToneClass(p) {
  if (!p?.online) return 'val-off';
  const lossPct = Number(p.lossRate || 0) * 100;
  if (lossPct < 0.5) return 'val-ok';
  if (lossPct < 3) return 'val-warn';
  return 'val-err';
}

function selectPeer(name) {
  selectedName.value = name;
  const target = peers.value.find((p) => p.name === name);
  if (target && topoFilter.value !== 'all' && pathKind(target) !== topoFilter.value) {
    topoFilter.value = 'all';
  }
}

function stepPeer(delta) {
  const list = filteredTopoPeers.value.length ? filteredTopoPeers.value : peers.value;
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
  <section class="sheet">
    <div class="topo-split">
      <!-- Left 4fr: Luminous Engineering Topology Pane -->
      <div class="topo-card">
        <div class="globe-panel">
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
                <span class="live-chip">{{ t.rangeLive }}</span>
              </div>
              <p class="sec-desc">{{ t.radarHint }}</p>
            </div>

            <!-- Distinct 4 line-style legend swatches -->
            <div class="line-legend num" aria-hidden="true">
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
              <span class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--status-warn)" stroke-width="2.4" stroke-dasharray="3.5 3.5" stroke-linecap="round" />
                </svg>
                <span>{{ t.radarLegendRelay }}</span>
              </span>
              <span class="line-legend-item">
                <svg width="24" height="8" viewBox="0 0 24 8">
                  <line x1="2" y1="4" x2="22" y2="4" stroke="var(--status-off)" stroke-width="2.4" stroke-dasharray="1 5" stroke-linecap="round" />
                </svg>
                <span>{{ t.radarLegendOffline }}</span>
              </span>
            </div>
          </div>

          <div class="topo-subbar">
            <div class="seg-control num" role="radiogroup" :aria-label="t.radarTitle">
              <button
                v-for="{ id, label } in peerPathFilters"
                v-show="id !== 'idle' || peerMetrics.idle || topoFilter === id"
                :key="id"
                type="button"
                class="seg-option"
                :class="{ active: topoFilter === id }"
                @click="topoFilter = id"
              >
                <span v-if="id !== 'all'" class="dot" :class="pathTone(id)"></span>
                {{ t[label] }} {{ id === 'all' ? peerMetrics.total : peerMetrics[id] }}
              </button>
            </div>

            <div class="topo-nav-group">
              <button type="button" class="step-btn" :title="t.topoPrevPeer" :aria-label="t.topoPrevPeer" @click="stepPeer(-1)">‹</button>
              <button type="button" class="step-btn" :title="t.topoNextPeer" :aria-label="t.topoNextPeer" @click="stepPeer(1)">›</button>
              <button type="button" class="btn btn-sm num" @click="openPicker()">
                {{ t.topoSearchBtn }} ({{ peers.length }})
              </button>
            </div>
          </div>

          <MeshTopologyGraph
            :self-node="{ name: status?.selfName || 'openwrt-core-gw', ipv4: status?.ipv4 || '10.77.0.1' }"
            :peers="filteredTopoPeers"
            :selected-name="selectedPeer?.name || ''"
            :exit-node="status?.exitNode || ''"
            :ping-target="pulseTarget"
            :relay-rtt-ms="Number(status?.centerRelayRttMs || 0)"
            :relay-connected="Boolean(status?.relayConnected)"
            :transport-count="activeTransportCount"
            :t="t"
            @select="selectPeer"
            @open-picker="openPicker()"
          />
        </div>
      </div>

      <!-- Right 1fr: Rich Node Detail Panel -->
      <aside class="detail-card">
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

          <!-- 3-column mini KPI boxes: Latency / Loss / Link Quality -->
          <div class="detail-kpi-trio num">
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.lblLatency }}</span>
              <strong class="detail-kpi-val" :class="rttToneClass(selectedPeer)">
                {{ selectedPeer.online ? `${selectedPeer.rttMillis.toFixed(0)} ms` : '-' }}
              </strong>
              <svg class="mini-wave" viewBox="0 0 48 10" aria-hidden="true">
                <path d="M 1 8 Q 12 6 22 7 T 47 3" fill="none" stroke="var(--status-ok)" stroke-width="1.6" stroke-linecap="round" />
              </svg>
            </div>
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.lblPacketLoss }}</span>
              <strong class="detail-kpi-val" :class="lossToneClass(selectedPeer)">
                {{ selectedPeer.online ? `${((selectedPeer.lossRate || 0) * 100).toFixed(2)}%` : '-' }}
              </strong>
              <svg class="mini-wave" viewBox="0 0 48 10" aria-hidden="true">
                <path d="M 1 6 L 47 6" fill="none" stroke="var(--status-ok)" stroke-width="1.4" stroke-linecap="round" opacity="0.55" />
              </svg>
            </div>
            <div class="detail-kpi-box">
              <span class="detail-kpi-label">{{ t.lblLinkQuality }}</span>
              <strong class="detail-kpi-val" :class="selectedScore >= 85 ? 'val-ok' : selectedScore >= 60 ? 'val-warn' : 'val-off'">
                {{ selectedPeer.online ? `${selectedScore} ${t.scoreUnit}` : '-' }}
              </strong>
              <span class="mini-bar"><span class="mini-bar-fill" :style="{ width: `${selectedScore}%` }"></span></span>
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
            <div class="kv-row qos-row">
              <dt class="kv-key">{{ t.lblQosScore }}</dt>
              <dd class="kv-val qos-val">
                <strong>{{ selectedPeer.online ? `${selectedScore} / 100` : '-' }}</strong>
                <span class="qos-track"><span class="qos-fill" :style="{ width: `${selectedScore}%` }"></span></span>
              </dd>
            </div>
          </dl>

          <p v-if="lastPing && lastPing.targetName === selectedPeer.name" class="ping-result num">
            Ping {{ lastPing.targetIP }}: <strong>{{ lastPing.rttMillis }} ms</strong> via {{ lastPing.via }}
          </p>

          <!-- Bottom 3-action bar: Ping / Set Exit / Diagnose -->
          <div class="detail-actions">
            <button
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
              v-if="status?.exitNode !== selectedPeer.name"
              type="button"
              class="btn"
              :disabled="!selectedPeer.online"
              @click="emit('set-exit', selectedPeer.name)"
            >
              {{ t.radarSetExit }}
            </button>
            <button
              v-else
              type="button"
              class="btn btn-danger"
              @click="emit('set-exit', '')"
            >
              {{ t.radarClearExit }}
            </button>
            <button type="button" class="btn btn-diag" @click="emit('open-lab')">
              {{ t.btnDiagnose }}
            </button>
          </div>
        </div>
      </aside>
    </div>
  </section>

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
            v-show="id !== 'idle' || peerMetrics.idle || pickerFilter === id"
            :key="id"
            type="button"
            class="seg-option"
            :class="{ active: pickerFilter === id }"
            @click="pickerFilter = id"
          >
            {{ t[label] }} {{ id === 'all' ? peerMetrics.total : peerMetrics[id] }}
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
            <span v-if="status?.exitNode === p.name" class="picker-badge">EXIT</span>
            <span class="picker-ip">{{ p.ipv4 }}</span>
          </span>
          <span class="picker-meta">
            <span>{{ pathKind(p) === 'idle' ? t.filterIdle : p.online ? p.activePath : t.filterOffline }}</span>
            <strong>{{ p.online ? `${p.rttMillis.toFixed(0)} ms` : '-' }}</strong>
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
.live-chip {
  padding: 1px 8px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--status-ok);
  font-size: 0.7rem;
  font-weight: 700;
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
  align-items: center;
  gap: 6px;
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
.topo-card {
  display: flex;
  flex-direction: column;
  min-width: 0;
  border-bottom: 1px solid var(--border-hairline);
}
.detail-card {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
@container (min-width: 1020px) {
  .topo-card {
    border-bottom: none;
    border-right: 1px solid var(--border-hairline);
  }
}
.detail-head {
  padding: 13px 18px 11px;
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
.detail-body {
  padding: 14px 18px 16px;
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
  word-break: break-all;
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
  white-space: nowrap;
}
.detail-kpi-val {
  font-size: 0.95rem;
  font-weight: 800;
  letter-spacing: -0.02em;
  color: var(--text-main);
  white-space: nowrap;
}
.detail-kpi-val.val-ok { color: var(--status-ok); }
.detail-kpi-val.val-warn { color: var(--status-warn); }
.detail-kpi-val.val-err { color: var(--status-err); }
.detail-kpi-val.val-off { color: var(--status-off); }
.mini-wave {
  width: 44px;
  height: 9px;
}
.mini-bar {
  width: 78%;
  height: 4px;
  border-radius: 999px;
  background: var(--border-hairline);
  overflow: hidden;
}
.mini-bar-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: var(--status-ok);
}
.kv-list.compact {
  margin-top: 0;
}
.kv-list.compact .kv-row {
  padding: 6px 0;
  font-size: 0.78rem;
}
.route-val {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 5px;
  max-width: 190px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tx-up {
  color: var(--status-ok);
  margin-right: 8px;
  font-weight: 600;
}
.rx-dn {
  color: #3b82f6;
  font-weight: 600;
}
.qos-val {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.qos-track {
  width: 68px;
  height: 5px;
  border-radius: 999px;
  background: var(--border-hairline);
  overflow: hidden;
}
.qos-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, var(--status-ok), #2dd4bf);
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
  display: grid;
  grid-template-columns: 1.1fr 1fr 0.72fr;
  gap: 7px;
  margin-top: auto;
  padding-top: 6px;
}
.detail-actions .btn {
  width: 100%;
  padding: 7px 8px;
  font-size: 0.76rem;
}
dd { margin: 0; }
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
