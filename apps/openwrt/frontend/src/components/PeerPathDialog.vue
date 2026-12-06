<script setup>
import { computed, onBeforeUnmount, onMounted, ref, useId } from 'vue';
import { directBlockBadge, formatPeerRtt, pathKind, pathTone, unavailableTransport } from '../utils/peers.js';

const ALL_HOP_PROTOCOLS = [
  { key: 'udp', label: 'UDP' },
  { key: 'tcp', label: 'TCP' },
  { key: 'hy2', label: 'Hysteria2' },
  { key: 'anytls', label: 'AnyTLS' },
];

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

const isPinnedRelay = computed(() =>
  Boolean(props.peer?.peerRelay && props.peer.peerRelay !== 'auto'),
);

function relayAvailable(candidate) {
  return candidate.online && candidate.canRelay;
}

function peerNameByKey(key) {
  if (!key) return '';
  if (props.peer?.nodePublicKey === key) {
    return props.peer.name || props.peer.ipv4 || key.slice(0, 12);
  }
  const found = props.peers.find((p) => p.nodePublicKey === key);
  return found?.name || found?.ipv4 || key.slice(0, 12);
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

const originLabel = computed(() =>
  props.peer?.pathHops?.[0]?.from || props.selfName || props.t.routerCoreLabel || 'Local',
);

const configuredHops = computed(() => {
  const target = props.peer;
  if (!target || !target.peerRelay || target.peerRelay === 'auto') return [];
  const raw = Array.isArray(target.peerRelayHops) ? target.peerRelayHops : [];
  if (raw.length >= 2) {
    return raw.map((h) => ({
      peer: h.peer,
      name: h.name || peerNameByKey(h.peer),
      protocol: h.protocol || 'auto',
    }));
  }
  return [
    { peer: target.peerRelay, name: peerNameByKey(target.peerRelay), protocol: 'auto' },
    { peer: target.nodePublicKey, name: target.name || target.ipv4 || target.nodePublicKey, protocol: 'auto' },
  ];
});

const editableHopRows = computed(() => {
  const hops = configuredHops.value;
  if (!hops.length) return [];
  let fromLabel = hopName(originLabel.value);
  return hops.map((hop, index) => {
    const toLabel = peerNameByKey(hop.peer) || hop.name || hop.peer;
    const scope = (props.t.peerRelayLinkScope || '{0} → {1}')
      .replace('{0}', fromLabel)
      .replace('{1}', toLabel);
    const stepText = (props.t.peerRelayHopIndex || 'Hop {0}').replace('{0}', String(index + 1));
    const row = {
      index,
      peer: hop.peer,
      fromLabel,
      toLabel,
      stepText,
      scopeText: `${fromLabel} → ${toLabel}`,
      fullLabel: `${stepText} · ${scope}`,
      protocol: hop.protocol || 'auto',
      removable: index >= 1 && index < hops.length - 1,
    };
    fromLabel = toLabel;
    return row;
  });
});

const transitHopSlots = computed(() => {
  const target = props.peer;
  const hops = configuredHops.value;
  if (!target || hops.length < 2) return [];
  const transit = hops.slice(0, -1);
  return [0, 1, 2].map((idx) => {
    const cur = idx < transit.length ? transit[idx].peer : '';
    const used = new Set([target.nodePublicKey]);
    transit.forEach((h, i) => {
      if (i !== idx && h.peer) used.add(h.peer);
    });
    const options = candidates.value.filter((c) => !used.has(c.nodePublicKey) && (relayAvailable(c) || c.nodePublicKey === cur));
    const hasCur = Boolean(cur && options.some((c) => c.nodePublicKey === cur));
    return {
      idx,
      value: cur,
      isFirst: idx === 0,
      enabled: idx === 0 || idx <= transit.length,
      label: (props.t.peerRelayRoleTransitHop || 'Hop {0} relay').replace('{0}', String(idx + 1)),
      noneLabel: idx > transit.length
        ? (props.t.peerRelayNeedPrevHop || 'Select Hop {0} first').replace('{0}', String(idx))
        : (props.t.peerRelayDirectDest || 'Direct to destination'),
      options,
      hasCur,
    };
  });
});

function candidateOptionLabel(candidate) {
  const parts = [candidate.name || candidate.ipv4 || candidate.nodePublicKey];
  if (candidate.ipv4 && candidate.name) parts.push(candidate.ipv4);
  if (candidate.online && Number(candidate.rttMillis) > 0) {
    parts.push(formatPeerRtt(candidate));
  } else if (!relayAvailable(candidate)) {
    parts.push(props.t.peerRelayUnavailable || 'Unavailable');
  }
  return parts.join(' · ');
}

const firstHop = computed(() => {
  const target = props.peer;
  if (!target) return undefined;
  const key = target.peerRelay && target.peerRelay !== 'auto'
    ? target.peerRelay
    : target.pathHops?.[0]?.toKey;
  return key ? props.peers.find((p) => p.nodePublicKey === key) : undefined;
});

const firstHopEditable = computed(() => Boolean(
  !isPinnedRelay.value &&
  props.canSetPeerTransport &&
  firstHop.value?.peerTransport &&
  firstHop.value.nodePublicKey === props.peer?.pathHops?.[0]?.toKey,
));

const firstHopScopeText = computed(() => {
  if (!firstHop.value) return '';
  return (props.t.peerRelayLinkScope || '{0} → {1}')
    .replace('{0}', hopName(originLabel.value))
    .replace('{1}', firstHop.value.name || firstHop.value.ipv4 || firstHop.value.nodePublicKey);
});

const displayPathHops = computed(() => {
  const hops = props.peer?.pathHops;
  return Array.isArray(hops) ? hops : [];
});

const directBlock = computed(() => directBlockBadge(props.peer, props.t));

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
  if (!protocol || protocol === 'auto') return '—';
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

function hopOptionProtocols(hopIndex) {
  if (hopIndex === 0 && props.transports.length) {
    return props.transports;
  }
  return ALL_HOP_PROTOCOLS.map((item) => ({ ...item, addr: 'peer-hop' }));
}

function isHopControlled(index) {
  const hop = displayPathHops.value[index];
  if (isPinnedRelay.value) {
    if (hop?.configuredProtocol) return true;
    const cfg = configuredHops.value;
    return index < cfg.length && (!hop?.toKey || hop.toKey === cfg[index].peer);
  }
  return index === 0 && firstHopEditable.value;
}

function hopHintText(index) {
  if (isPinnedRelay.value) {
    return isHopControlled(index)
      ? (props.t.peerRelayHopPinned || props.t.peerRelayHopEditable)
      : props.t.peerRelayHopAuto;
  }
  if (index === 0 && firstHopEditable.value) return props.t.peerRelayHopEditable;
  if (index > 0) return props.t.peerRelayHopAuto;
  return '';
}

function nodeRoleText(hop, index, total) {
  if (hop.to === 'Center relay') return '';
  if (index === 0 && total === 1) return props.t.peerRelayRoleDirect;
  if (index === 0 && total > 1) return props.t.peerRelayRoleFirstHop;
  if (index > 0 && index < total - 1) {
    return (props.t.peerRelayRoleTransitHop || 'Hop {0} relay').replace('{0}', String(index + 1));
  }
  return '';
}

function emitRelayChain(nextHops) {
  if (!props.peer || props.transportBusy || !nextHops.length) return;
  const firstKey = nextHops[0].peer;
  const isSimpleDefault = nextHops.length === 2 &&
    nextHops[1].peer === props.peer.nodePublicKey &&
    (!nextHops[0].protocol || nextHops[0].protocol === 'auto') &&
    (!nextHops[1].protocol || nextHops[1].protocol === 'auto');
  if (isSimpleDefault) {
    emit('set-peer-relay', props.peer.nodePublicKey, firstKey);
  } else {
    emit(
      'set-peer-relay',
      props.peer.nodePublicKey,
      firstKey,
      nextHops.map((h) => ({ peer: h.peer, protocol: h.protocol || 'auto' })),
    );
  }
}

function selectRelay(relayKey) {
  if (!props.peer || props.transportBusy) return;
  if (relayKey === 'auto') {
    if (props.peer.peerRelay === 'auto') return;
    emit('set-peer-relay', props.peer.nodePublicKey, 'auto');
    return;
  }
  const existing = configuredHops.value;
  if (existing.length >= 2) {
    if (existing[0].peer === relayKey && existing.length === 2) return;
    const middle = existing.slice(1, -1).filter((h) => h.peer !== relayKey);
    const nextHops = [
      { peer: relayKey, protocol: existing[0].protocol || 'auto' },
      ...middle,
      { peer: props.peer.nodePublicKey, protocol: existing[existing.length - 1].protocol || 'auto' },
    ];
    emitRelayChain(nextHops);
    return;
  }
  emit('set-peer-relay', props.peer.nodePublicKey, relayKey);
}

function selectHopProtocol(hopIndex, protocol) {
  const hops = configuredHops.value;
  if (!props.peer || props.transportBusy || hopIndex < 0 || hopIndex >= hops.length) return;
  if ((hops[hopIndex].protocol || 'auto') === protocol) return;
  const next = hops.map((h, idx) => (idx === hopIndex ? { ...h, protocol } : { ...h }));
  emitRelayChain(next);
}

function setTransitHopSlot(slotIndex, hopKey) {
  const hops = configuredHops.value;
  if (!props.peer || props.transportBusy || slotIndex < 0 || slotIndex > 2) return;
  if (slotIndex === 0) {
    selectRelay(hopKey || 'auto');
    return;
  }
  if (hops.length < 2) return;
  const transit = hops.slice(0, -1).map((h) => ({ ...h }));
  const dest = { ...hops[hops.length - 1], peer: props.peer.nodePublicKey };
  if (!hopKey) {
    emitRelayChain([...transit.slice(0, slotIndex), dest]);
    return;
  }
  if (slotIndex < transit.length) {
    transit[slotIndex] = { peer: hopKey, protocol: transit[slotIndex].protocol || 'auto' };
    for (let i = transit.length - 1; i > slotIndex; i--) {
      if (transit[i].peer === hopKey) transit.splice(i, 1);
    }
  } else if (slotIndex === transit.length) {
    transit.push({ peer: hopKey, protocol: 'auto' });
  } else {
    return;
  }
  emitRelayChain([...transit, dest]);
}

function removeTransitHop(hopIndex) {
  const hops = configuredHops.value;
  if (!props.peer || props.transportBusy || hopIndex < 1 || hopIndex >= hops.length - 1) return;
  const next = hops.filter((_, idx) => idx !== hopIndex);
  emitRelayChain(next);
}

function selectFirstHopDirectProtocol(protocol) {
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
            <span v-if="displayPathHops.length" class="relay-hop-count num">
              {{ displayPathHops.length === 1 ? t.peerRelayOneHop : t.peerRelayHopCount.replace('{0}', displayPathHops.length) }}
            </span>
          </div>
          <p v-if="!displayPathHops.length" class="relay-path-surface relay-empty-path">
            {{ unavailableTransport(peer, t) || t.peerRelayNoPath }}
          </p>
          <ol v-else class="relay-path-surface relay-path-list" role="list">
            <li class="relay-path-node is-origin">
              <span class="relay-node-name">{{ hopName(displayPathHops[0].from) }}</span>
              <span class="relay-node-role">{{ t.peerRelayRoleOrigin }}</span>
            </li>
            <li
              v-for="(hop, index) in displayPathHops"
              :key="index"
              class="relay-hop-item"
              :class="{
                'is-controlled': isHopControlled(index),
                'is-downstream': !isHopControlled(index) && index > 0,
              }"
            >
              <div class="relay-path-link">
                <span class="relay-proto-tag">{{ protocolLabel(hop.protocol) }}</span>
                <span v-if="hopHintText(index)" class="relay-hop-hint">
                  {{ hopHintText(index) }}
                </span>
              </div>
              <div class="relay-path-node" :class="{ 'is-dest': index === displayPathHops.length - 1 }">
                <span class="relay-node-name">{{ hopName(hop.to) }}</span>
                <span
                  v-if="nodeRoleText(hop, index, displayPathHops.length)"
                  class="relay-node-role"
                  :class="{ 'is-accent': isHopControlled(index) && displayPathHops.length > 1 }"
                >
                  {{ nodeRoleText(hop, index, displayPathHops.length) }}
                </span>
              </div>
            </li>
          </ol>
          <div v-if="directBlock" class="relay-lock-banner" :title="directBlock.hint">
            <p><strong>{{ directBlock.label }}</strong> — {{ directBlock.hint }}</p>
          </div>
          <p class="relay-footnote">
            {{ isPinnedRelay ? (t.peerRelaySourceRoutedNote || t.peerRelayLaterAuto) : t.peerRelayLaterAuto }}
          </p>
        </section>

        <section class="relay-path-settings">
          <div class="relay-control-block">
            <div class="relay-sec-head">
              <h2 :id="`${uid}-step1-heading`" class="relay-step-title">
                <span class="relay-step-num" aria-hidden="true">1</span>
                {{ isPinnedRelay ? (t.peerRelayRouteHops || t.peerRelaySelection) : t.peerRelaySelection }}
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

            <template v-else-if="isPinnedRelay">
              <div class="relay-hop-slot-list">
                <button
                  type="button"
                  role="radio"
                  class="relay-option-card"
                  aria-checked="false"
                  :disabled="transportBusy"
                  @click="selectRelay('auto')"
                >
                  <span class="relay-radio-dot" aria-hidden="true"></span>
                  <span class="relay-option-main">
                    <strong>{{ t.peerTransportAuto }}</strong>
                    <small>{{ t.peerRelayAutoHint }}</small>
                  </span>
                </button>

                <div
                  v-for="slot in transitHopSlots"
                  :key="slot.idx"
                  class="relay-hop-slot-card"
                  :class="{ active: Boolean(slot.value) }"
                >
                  <label :for="`${uid}-hop-slot-${slot.idx}`" class="relay-hop-step-pill">{{ slot.label }}</label>
                  <select
                    :id="`${uid}-hop-slot-${slot.idx}`"
                    :value="slot.value"
                    class="relay-hop-slot-select"
                    :disabled="transportBusy || !slot.enabled"
                    @change="(ev) => setTransitHopSlot(slot.idx, ev.target.value)"
                  >
                    <option v-if="!slot.isFirst" value="">{{ slot.noneLabel }}</option>
                    <option v-if="slot.value && !slot.hasCur" :value="slot.value">
                      {{ t.peerRelayUnavailable }} ({{ slot.value.slice(0, 12) }})
                    </option>
                    <option
                      v-for="cand in slot.options"
                      :key="cand.nodePublicKey"
                      :value="cand.nodePublicKey"
                    >
                      {{ candidateOptionLabel(cand) }}
                    </option>
                  </select>
                </div>
              </div>
            </template>

            <template v-else>
              <div
                class="relay-option-list"
                role="radiogroup"
                :aria-labelledby="`${uid}-step1-heading`"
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
            </template>
          </div>

          <div v-if="isPinnedRelay && editableHopRows.length" class="relay-control-block">
            <div class="relay-sec-head">
              <h2 class="relay-step-title">
                <span class="relay-step-num" aria-hidden="true">2</span>
                {{ t.peerRelayHopProtocols || t.peerRelayFirstProtocol }}
              </h2>
            </div>

            <div class="relay-hop-proto-list">
              <div
                v-for="row in editableHopRows"
                :key="`${row.index}-${row.peer}`"
                class="relay-hop-proto-card"
              >
                <div class="relay-hop-proto-head">
                  <h3 :id="`${uid}-hop-proto-${row.index}`" class="relay-hop-proto-title">
                    <span class="relay-hop-step-pill">{{ row.stepText }}</span>
                    <span>{{ row.scopeText }}</span>
                  </h3>
                  <button
                    v-if="row.removable"
                    type="button"
                    class="relay-hop-remove-btn"
                    :disabled="transportBusy"
                    :aria-label="`${t.peerRelayRemoveHop} ${row.toLabel}`"
                    @click="removeTransitHop(row.index)"
                  >
                    {{ t.peerRelayRemoveHop }}
                  </button>
                </div>

                <div
                  class="relay-proto-grid"
                  role="radiogroup"
                  :aria-labelledby="`${uid}-hop-proto-${row.index}`"
                >
                  <button
                    type="button"
                    role="radio"
                    class="relay-proto-btn"
                    :class="{ active: row.protocol === 'auto' }"
                    :aria-checked="row.protocol === 'auto'"
                    :disabled="transportBusy"
                    @click="selectHopProtocol(row.index, 'auto')"
                  >
                    {{ t.peerTransportAuto }}
                  </button>
                  <button
                    v-for="tr in hopOptionProtocols(row.index)"
                    :key="tr.key"
                    type="button"
                    role="radio"
                    class="relay-proto-btn"
                    :class="{ active: row.protocol === tr.key }"
                    :aria-checked="row.protocol === tr.key"
                    :disabled="transportBusy || (row.index === 0 && !tr.addr)"
                    :title="row.index === 0 && !tr.addr ? t.peerTransportUnavailable.replace('{0}', tr.label) : undefined"
                    @click="selectHopProtocol(row.index, tr.key)"
                  >
                    {{ tr.label }}
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div v-else-if="canSetPeerTransport && firstHop?.peerTransport" class="relay-control-block">
            <div class="relay-sec-head">
              <h2 :id="`${uid}-first-proto-heading`" class="relay-step-title">
                <span class="relay-step-num" aria-hidden="true">2</span>
                {{ t.peerRelayFirstProtocol }}
              </h2>
              <span v-if="firstHopScopeText" class="relay-scope-text">{{ firstHopScopeText }}</span>
            </div>
            <div
              class="relay-proto-grid"
              role="radiogroup"
              :aria-labelledby="`${uid}-first-proto-heading`"
            >
              <button
                type="button"
                role="radio"
                class="relay-proto-btn"
                :class="{ active: firstHop.peerTransport === 'auto' }"
                :aria-checked="firstHop.peerTransport === 'auto'"
                :disabled="transportBusy"
                @click="selectFirstHopDirectProtocol('auto')"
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
                @click="selectFirstHopDirectProtocol('direct')"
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
                @click="selectFirstHopDirectProtocol(tr.key)"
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
