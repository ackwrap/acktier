<script setup>
import { computed, onBeforeUnmount, onMounted, ref, useId } from 'vue';
import { formatPeerRtt, pathKind, pathTone, unavailableTransport } from '../utils/peers.js';

const props = defineProps({
  peer: { type: Object, default: null },
  peers: { type: Array, default: () => [] },
  selfName: { type: String, default: '' },
  transports: { type: Array, default: () => [] },
  canSetPeerTransport: Boolean,
  transportBusy: Boolean,
  t: { type: Object, required: true },
});

const emit = defineEmits(['set-peer-transport', 'set-peer-relay']);
const uid = useId();
const dialogRef = ref(null);
let pressedOutside = false;

function isOutsideDialog(event, dialog) {
  const rect = dialog.getBoundingClientRect();
  return (
    event.clientX < rect.left ||
    event.clientX > rect.right ||
    event.clientY < rect.top ||
    event.clientY > rect.bottom
  );
}

function handlePointerDown(event) {
  const dialog = dialogRef.value;
  if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;
  pressedOutside = isOutsideDialog(event, dialog);
}

function handlePointerUp(event) {
  const dialog = dialogRef.value;
  if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;
  if (pressedOutside && isOutsideDialog(event, dialog)) {
    dialog.close();
  }
  pressedOutside = false;
}

onMounted(() => {
  const dialog = dialogRef.value;
  if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;
  dialog.addEventListener('pointerdown', handlePointerDown);
  dialog.addEventListener('pointerup', handlePointerUp);
});

onBeforeUnmount(() => {
  const dialog = dialogRef.value;
  if (!dialog) return;
  dialog.removeEventListener('pointerdown', handlePointerDown);
  dialog.removeEventListener('pointerup', handlePointerUp);
});

function open() {
  dialogRef.value?.showModal();
}

function close() {
  dialogRef.value?.close();
}

defineExpose({ open, close });

const isDirectLocked = computed(() =>
  Boolean(props.peer && (props.peer.peerTransport === 'direct' ||
    props.transports.some((tr) => tr.key === props.peer.peerTransport))),
);

const lockedProtocolLabel = computed(() => {
  if (!props.peer) return '';
  if (props.peer.peerTransport === 'direct') return props.t.peerTransportDirect;
  const match = props.transports.find((tr) => tr.key === props.peer.peerTransport);
  return match?.label || String(props.peer.peerTransport || '').toUpperCase();
});

function relayAvailable(candidate) {
  return candidate.online && candidate.canRelay;
}

const candidates = computed(() => {
  const target = props.peer;
  if (!target) return [];
  const list = props.peers.filter((candidate) =>
    candidate.nodePublicKey &&
    candidate.nodePublicKey !== target.nodePublicKey &&
    (candidate.nodePublicKey === target.peerRelay || relayAvailable(candidate)),
  );
  return [...list].sort((a, b) => {
    const aSel = a.nodePublicKey === target.peerRelay ? 0 : 1;
    const bSel = b.nodePublicKey === target.peerRelay ? 0 : 1;
    if (aSel !== bSel) return aSel - bSel;
    const aOnline = a.online ? 0 : 1;
    const bOnline = b.online ? 0 : 1;
    if (aOnline !== bOnline) return aOnline - bOnline;
    const aRtt = Number.isFinite(Number(a.rttMillis)) && Number(a.rttMillis) > 0 ? Number(a.rttMillis) : 99999;
    const bRtt = Number.isFinite(Number(b.rttMillis)) && Number(b.rttMillis) > 0 ? Number(b.rttMillis) : 99999;
    if (aRtt !== bRtt) return aRtt - bRtt;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
});

const missingSelectedRelay = computed(() => {
  const target = props.peer;
  if (!target || !target.peerRelay || target.peerRelay === 'auto') return false;
  return !props.peers.some((p) => p.nodePublicKey === target.peerRelay);
});

const firstHop = computed(() => {
  const target = props.peer;
  if (!target) return undefined;
  const key = target.peerRelay && target.peerRelay !== 'auto'
    ? target.peerRelay
    : target.pathHops?.[0]?.toKey;
  return key ? props.peers.find((p) => p.nodePublicKey === key) : undefined;
});

const firstHopEditable = computed(() => Boolean(
  props.canSetPeerTransport &&
  firstHop.value?.peerTransport &&
  firstHop.value.nodePublicKey === props.peer?.pathHops?.[0]?.toKey,
));

const originLabel = computed(() =>
  props.peer?.pathHops?.[0]?.from || props.selfName || props.t.routerCoreLabel || 'Local',
);

const firstHopScopeText = computed(() => {
  if (!firstHop.value) return '';
  return (props.t.peerRelayLinkScope || '{0} → {1}')
    .replace('{0}', hopName(originLabel.value))
    .replace('{1}', firstHop.value.name || firstHop.value.ipv4 || firstHop.value.nodePublicKey);
});

const pathStatusText = computed(() => {
  const target = props.peer;
  if (!target) return '';
  const unavailable = unavailableTransport(target, props.t);
  if (unavailable) return unavailable;
  const kind = pathKind(target);
  if (kind === 'direct') return props.t.filterDirect || 'Direct';
  if (kind === 'mesh') return props.t.filterMesh || 'Peer relay';
  if (kind === 'relay') return props.t.peerRelayCenter || 'Center relay';
  return props.t.peerRelayNoPath || 'No path';
});

const pathStatusTone = computed(() => {
  if (unavailableTransport(props.peer, props.t)) return 'warn';
  const tone = pathTone(pathKind(props.peer));
  return tone === 'mesh' ? 'info' : tone;
});

function hopName(name) {
  return name === 'Center relay' ? props.t.peerRelayCenter : name;
}

function protocolLabel(protocol) {
  if (!protocol) return '—';
  return { hy2: 'Hysteria2', anytls: 'AnyTLS' }[protocol] || String(protocol).toUpperCase();
}

function candidateLinkBadge(candidate) {
  const active = String(candidate.activePath || '');
  if (active.startsWith('direct-')) {
    return protocolLabel(active.slice('direct-'.length));
  }
  if (active === 'peer-relay') return props.t.filterMesh;
  if (active === 'relay') return props.t.peerRelayCenter || 'Relay';
  return '';
}

function rttClass(rtt) {
  const n = Number(rtt);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n < 100) return 'rtt-ok';
  if (n < 300) return 'rtt-warn';
  return 'rtt-err';
}

function selectRelay(relayKey) {
  if (!props.peer || props.transportBusy || relayKey === props.peer.peerRelay) return;
  emit('set-peer-relay', props.peer.nodePublicKey, relayKey);
}

function selectProtocol(protocol) {
  if (!firstHop.value || props.transportBusy || protocol === firstHop.value.peerTransport) return;
  emit('set-peer-transport', firstHop.value.nodePublicKey, protocol);
}

function unlockDirectLink() {
  if (!props.peer || props.transportBusy || !props.canSetPeerTransport) return;
  emit('set-peer-transport', props.peer.nodePublicKey, 'auto');
}
</script>

<template>
  <dialog
    ref="dialogRef"
    closedby="any"
    class="cockpit-dialog relay-path-dialog"
    :aria-labelledby="`${uid}-relay-title`"
  >
    <form method="dialog" class="relay-path-form">
      <header class="relay-path-header">
        <span class="relay-path-icon-wrap" aria-hidden="true">
          <svg class="relay-path-icon" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M6 16V9a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v6a2 2 0 0 0 2 2h2" />
            <circle cx="6" cy="18" r="2" />
            <circle cx="20" cy="17" r="2" />
          </svg>
        </span>
        <div class="relay-path-heading">
          <div class="relay-path-title-row">
            <h1 :id="`${uid}-relay-title`">{{ t.peerPathSettings }}</h1>
            <span v-if="peer" class="relay-status-pill" :class="`tone-${pathStatusTone}`">{{ pathStatusText }}</span>
          </div>
          <p v-if="peer" class="relay-path-sub num">
            <strong>{{ peer.name }}</strong>
            <span v-if="peer.ipv4" class="relay-sub-meta">{{ peer.ipv4 }}</span>
            <span v-if="peer.rttMillis > 0" class="relay-sub-rtt" :class="rttClass(peer.rttMillis)">
              {{ formatPeerRtt(peer) }}
            </span>
          </p>
        </div>
        <button type="submit" class="act-pill relay-path-close" :aria-label="t.keyCloseBtn" :title="t.keyCloseBtn">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true">
            <path d="m6 6 12 12M18 6 6 18" />
          </svg>
        </button>
      </header>

      <div v-if="peer" class="relay-path-content">
        <section class="relay-route-col">
          <div class="relay-sec-head">
            <h2>{{ t.colPath }}</h2>
            <span v-if="peer.pathHops?.length" class="relay-hop-count num">
              {{ peer.pathHops.length === 1 ? t.peerRelayOneHop : t.peerRelayHopCount.replace('{0}', peer.pathHops.length) }}
            </span>
          </div>
          <p v-if="!peer.pathHops?.length" class="relay-path-surface relay-empty-path">
            {{ unavailableTransport(peer, t) || t.peerRelayNoPath }}
          </p>
          <ol v-else class="relay-path-surface relay-path-list">
            <li class="relay-path-node is-origin">
              <span class="relay-node-name">{{ hopName(peer.pathHops[0].from) }}</span>
              <span class="relay-node-role">{{ t.peerRelayRoleOrigin }}</span>
            </li>
            <li
              v-for="(hop, index) in peer.pathHops"
              :key="index"
              class="relay-hop-item"
              :class="{ 'is-first-hop': index === 0, 'is-downstream': index > 0 }"
            >
              <div class="relay-path-link">
                <span class="relay-proto-tag">{{ protocolLabel(hop.protocol) }}</span>
                <span v-if="index > 0 || firstHopEditable" class="relay-hop-hint">
                  {{ index === 0 ? t.peerRelayHopEditable : t.peerRelayHopAuto }}
                </span>
              </div>
              <div class="relay-path-node" :class="{ 'is-dest': index === peer.pathHops.length - 1 }">
                <span class="relay-node-name">{{ hopName(hop.to) }}</span>
                <span v-if="index === 0 && peer.pathHops.length > 1 && hop.to !== 'Center relay'" class="relay-node-role is-accent">
                  {{ t.peerRelayRoleFirstHop }}
                </span>
                <span v-else-if="index === 0 && peer.pathHops.length === 1 && hop.to !== 'Center relay'" class="relay-node-role">
                  {{ t.peerRelayRoleDirect }}
                </span>
              </div>
            </li>
          </ol>
          <p class="relay-footnote">{{ t.peerRelayLaterAuto }}</p>
        </section>

        <section class="relay-path-settings">
          <div class="relay-control-block">
            <div class="relay-sec-head">
              <h2 class="relay-step-title">
                <span class="relay-step-num" aria-hidden="true">1</span>
                {{ t.peerRelaySelection }}
              </h2>
              <span v-if="transportBusy" class="relay-saving-tag">{{ t.configSaving }}</span>
            </div>

            <div v-if="isDirectLocked" class="relay-lock-banner">
              <p>{{ t.peerRelayDirectLock }} ({{ lockedProtocolLabel }})</p>
              <button
                v-if="canSetPeerTransport"
                type="button"
                class="btn btn-sm relay-unlock-btn"
                :disabled="transportBusy"
                @click="unlockDirectLink"
              >
                {{ t.peerRelayUnlockDirect }}
              </button>
            </div>

            <div
              v-else
              class="relay-option-list"
              role="radiogroup"
              :aria-label="t.peerRelaySelection"
            >
              <button
                type="button"
                role="radio"
                class="relay-option-card"
                :class="{ active: peer.peerRelay === 'auto' }"
                :aria-checked="peer.peerRelay === 'auto'"
                :disabled="transportBusy"
                autofocus
                @click="selectRelay('auto')"
              >
                <span class="relay-radio-dot" aria-hidden="true"></span>
                <span class="relay-option-main">
                  <strong>{{ t.peerTransportAuto }}</strong>
                  <small>{{ t.peerRelayAutoHint }}</small>
                </span>
              </button>

              <button
                v-if="missingSelectedRelay"
                type="button"
                role="radio"
                class="relay-option-card active is-warn"
                aria-checked="true"
                disabled
              >
                <span class="relay-radio-dot" aria-hidden="true"></span>
                <span class="relay-option-main">
                  <strong>{{ t.peerRelayUnavailable }}</strong>
                  <small class="num">{{ peer.peerRelay.slice(0, 22) }}…</small>
                </span>
              </button>

              <button
                v-for="candidate in candidates"
                :key="candidate.nodePublicKey"
                type="button"
                role="radio"
                class="relay-option-card"
                :class="{
                  active: peer.peerRelay === candidate.nodePublicKey,
                  'is-warn': !relayAvailable(candidate),
                }"
                :aria-checked="peer.peerRelay === candidate.nodePublicKey"
                :disabled="transportBusy || !relayAvailable(candidate)"
                @click="selectRelay(candidate.nodePublicKey)"
              >
                <span class="relay-radio-dot" aria-hidden="true"></span>
                <span class="relay-option-main">
                  <strong>{{ candidate.name || candidate.ipv4 }}</strong>
                  <small v-if="candidate.ipv4 || !relayAvailable(candidate)" class="num">
                    {{ relayAvailable(candidate) ? candidate.ipv4 : t.peerRelayUnavailable }}
                  </small>
                </span>
                <span class="relay-option-meta num">
                  <span v-if="candidateLinkBadge(candidate)" class="relay-mini-pill">
                    {{ candidateLinkBadge(candidate) }}
                  </span>
                  <span v-if="candidate.online && candidate.rttMillis > 0" class="relay-opt-rtt" :class="rttClass(candidate.rttMillis)">
                    {{ formatPeerRtt(candidate) }}
                  </span>
                </span>
              </button>

              <p v-if="!candidates.length && !missingSelectedRelay" class="relay-empty-hint">
                {{ t.peerRelayNoCandidates }}
              </p>
            </div>
          </div>

          <div v-if="canSetPeerTransport && firstHop?.peerTransport" class="relay-control-block">
            <div class="relay-sec-head">
              <h2 class="relay-step-title">
                <span class="relay-step-num" aria-hidden="true">2</span>
                {{ t.peerRelayFirstProtocol }}
              </h2>
              <span v-if="firstHopScopeText" class="relay-scope-text">{{ firstHopScopeText }}</span>
            </div>
            <div
              class="relay-proto-grid"
              role="radiogroup"
              :aria-label="t.peerRelayFirstProtocol"
            >
              <button
                type="button"
                role="radio"
                class="relay-proto-btn"
                :class="{ active: firstHop.peerTransport === 'auto' }"
                :aria-checked="firstHop.peerTransport === 'auto'"
                :disabled="transportBusy"
                @click="selectProtocol('auto')"
              >
                {{ t.peerTransportAuto }}
              </button>
              <button
                type="button"
                role="radio"
                class="relay-proto-btn"
                :class="{ active: firstHop.peerTransport === 'direct' }"
                :aria-checked="firstHop.peerTransport === 'direct'"
                :disabled="transportBusy"
                @click="selectProtocol('direct')"
              >
                {{ t.peerTransportDirect }}
              </button>
              <button
                v-if="firstHop.peerTransport === 'first'"
                type="button"
                role="radio"
                class="relay-proto-btn active"
                aria-checked="true"
                disabled
              >
                {{ t.peerTransportFirst }}
              </button>
              <button
                v-for="tr in transports"
                :key="tr.key"
                type="button"
                role="radio"
                class="relay-proto-btn"
                :class="{ active: firstHop.peerTransport === tr.key }"
                :aria-checked="firstHop.peerTransport === tr.key"
                :disabled="transportBusy || !tr.addr"
                :title="!tr.addr ? t.peerTransportUnavailable.replace('{0}', tr.label) : tr.addr"
                @click="selectProtocol(tr.key)"
              >
                {{ tr.label }}
              </button>
            </div>
          </div>
        </section>
      </div>

      <footer class="relay-path-footer">
        <button type="submit" class="btn btn-sm">{{ t.peerRelayDone || t.keyCloseBtn }}</button>
      </footer>
    </form>
  </dialog>
</template>

<style scoped src="./peer-path-dialog.css"></style>
