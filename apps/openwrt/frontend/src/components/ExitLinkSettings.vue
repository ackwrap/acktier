<script setup>
import { computed } from 'vue';
import { matchesPeerTarget } from '../utils/peers.js';

const props = defineProps({
  status: { type: Object, required: true },
  exit: { type: String, required: true },
  transports: { type: Array, required: true },
  canSetPeerTransport: Boolean,
  transportBusy: Boolean,
  t: { type: Object, required: true },
});

const emit = defineEmits(['set-peer-transport']);

function findPeer(target) {
  return props.status.peers?.find(peer => matchesPeerTarget(peer, target));
}

const exitPeer = computed(() => findPeer(props.exit));
const hops = computed(() => {
  const self = props.status.selfName || props.t.routerCoreLabel;
  const target = exitPeer.value;
  if (!target || target.activePath === 'relay') return [];
  const relayed = target.activePath === 'peer-relay';
  const chain = relayed
    ? (target.meshHops || '').split('->').map(hop => hop.trim()).filter(Boolean)
    : [target.name];
  if (chain[0] !== self) chain.unshift(self);
  if (chain.length < (relayed ? 3 : 2) || chain.at(-1) !== target.name) return [];
  return chain.slice(1).map((to, i) => ({
    from: chain[i], to, localPeer: i === 0 ? findPeer(to) : undefined,
  }));
});

const exitWarningText = computed(() => {
  const raw = String(props.status?.exitNodeWarning || '').trim();
  if (!raw) return '';
  if (raw.includes('blocks Internet and DNS')) return props.t.exitWarnAclBoth || raw;
  if (raw.includes('blocks Internet access')) return props.t.exitWarnAclInternet || raw;
  if (raw.includes('blocks exit DNS')) return props.t.exitWarnAclDns || raw;
  if (raw.includes('not approved to advertise')) return props.t.exitWarnNotApproved || raw;
  if (raw.includes('Selected exit is unavailable')) return props.t.exitWarnUnavailable || raw;
  if (raw.includes('No confirmed path')) return props.t.exitWarnConnecting || raw;
  return raw;
});

function changePeerTransport(peer, event) {
  const protocol = event.target.value;
  event.target.value = peer.peerTransport;
  if (protocol !== peer.peerTransport) emit('set-peer-transport', peer.nodePublicKey, protocol);
}
</script>

<template>
  <section class="sheet exit-link-settings">
    <div class="pane-block">
      <h2 class="sec-heading">{{ t.exitLinkSettings }}</h2>
      <p v-if="exitWarningText" class="exit-warn-banner" role="alert">{{ exitWarningText }}</p>
      <p class="sec-desc">{{ t.exitLinkHint }}</p>
      <p v-if="!hops.length" class="sec-desc">
        {{ exitPeer?.activePath === 'relay' ? t.exitLinkCenter : t.exitLinkWaiting }}
      </p>
      <ul v-else class="exit-link-list">
        <li v-for="{ from, to, localPeer } in hops" :key="from + '→' + to">
          <strong>{{ from }} → {{ to }}</strong>
          <label v-if="canSetPeerTransport && localPeer?.nodePublicKey && localPeer.peerTransport" class="exit-link-lock">
            {{ t.peerTransport }}
            <select
              :value="localPeer.peerTransport"
              class="field-select"
              :aria-label="`${t.peerTransport}: ${from} → ${to}`"
              :disabled="transportBusy"
              @change="changePeerTransport(localPeer, $event)"
            >
              <option value="auto">{{ t.peerTransportAuto }}</option>
              <option value="direct">{{ t.peerTransportDirect }}</option>
              <option v-if="localPeer.peerTransport === 'first'" value="first" disabled>{{ t.peerTransportFirst }}</option>
              <option v-for="item in transports" :key="item.key" :value="item.key" :disabled="!item.addr">{{ item.label }}</option>
            </select>
          </label>
          <span v-else class="sec-desc">{{ t.exitLinkRemote.replace('{0}', from).replace('{1}', to) }}</span>
        </li>
      </ul>
    </div>
  </section>
</template>

<style scoped>
.exit-link-list {
  list-style: none;
  margin: 10px 0 0;
  padding: 0;
}
.exit-warn-banner {
  margin: 8px 0 6px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid color-mix(in srgb, var(--warn, #d97706) 40%, transparent);
  background: color-mix(in srgb, var(--warn, #d97706) 12%, transparent);
  color: var(--warn, #d97706);
  font-size: var(--text-sm);
}
.exit-link-list li {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px 16px;
  padding-block: 8px;
  border-block-start: 1px solid var(--border-hairline);
  overflow-wrap: anywhere;
}
.exit-link-list li:last-child { padding-block-end: 0; }
.exit-link-lock {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 10px;
  font-size: var(--text-sm);
}
.exit-link-lock .field-select {
  inline-size: auto;
  max-inline-size: 100%;
  block-size: 32px;
  line-height: 30px;
}
</style>
