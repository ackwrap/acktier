<script setup>
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue';
import AckTierLogo from '../../../shared/AckTierLogo.vue';
import CopyPill from './CopyPill.vue';
import { api, fmtTime, toast } from '../lib/api.js';
import { languageRef, setLanguage, t } from '../lib/i18n.js';

const props = defineProps({
  session: { type: Object, required: true },
  theme: { type: String, default: 'light' },
  embedded: { type: Boolean, default: false },
  tenant: { type: Object, default: null },
});

const emit = defineEmits(['session-updated', 'logout', 'toggle-theme']);

const tenantLabel = computed(() => {
  const item = props.tenant;
  if (!item) return '';
  return item.name && item.slug && item.name !== item.slug
    ? `${item.name} (${item.slug})`
    : (item.name || item.slug || item.id || '');
});

const waiting = computed(() => props.session?.ownerMode === 'trusted-node-waiting');
const nodeControlUrl = computed(() => props.session?.nodeControlUrl || '');
const pairingCommand = computed(() => {
  const address = nodeControlUrl.value;
  return address ? `acktierd trusted-node pair --server '${address.replaceAll("'", "'\\''")}'` : '';
});
const mode = ref(waiting.value ? 'trusted' : 'managed');
const managedChoice = ref(null);
const ipv4Pool = ref('10.77.77.0/24');
const ipv4LastSubnet = ref('10.77.253.0');
const confirmManaged = ref(false);
const busy = ref(false);
const errMsg = ref('');

const pairCode = ref('');
const pairExpiry = ref('');
const canceled = ref(false);
const setupStatus = computed(() => {
  if (waiting.value) return t('Waiting for the trusted node to complete pairing. This page updates automatically.');
  if (canceled.value) return t('Pairing canceled. Choose a signing mode.');
  return t('Awaiting owner binding. Node enrollment and relaying are paused.');
});
let pollTimer = null;
let pollRequest = null;

watch(waiting, (isWaiting) => {
  mode.value = isWaiting ? 'trusted' : 'managed';
  if (!isWaiting) {
    pairCode.value = '';
    pairExpiry.value = '';
  }
  schedulePoll();
}, { immediate: true });

function stopPoll() {
  clearTimeout(pollTimer);
  pollRequest?.abort();
  pollRequest = null;
}

function schedulePoll() {
  stopPoll();
  if (!waiting.value || busy.value) return;
  pollTimer = setTimeout(async () => {
    const request = new AbortController();
    pollRequest = request;
    try {
      const next = await api('session', { signal: request.signal });
      emit('session-updated', next);
      if (next?.authenticated && next?.setupPending && next?.ownerMode === 'trusted-node-waiting') {
        schedulePoll();
      }
    } catch {
      if (!request.signal.aborted) schedulePoll();
    }
  }, 2000);
}

onBeforeUnmount(stopPoll);

async function runSetup(action) {
  if (busy.value) return;
  errMsg.value = '';
  canceled.value = false;
  busy.value = true;
  stopPoll();
  try {
    await action();
  } catch (err) {
    errMsg.value = err.message;
  } finally {
    busy.value = false;
    schedulePoll();
  }
}

function submitManaged() {
  if (!confirmManaged.value) {
    errMsg.value = t('Confirm that the center will hold the signing key locally before continuing.');
    return;
  }
  return runSetup(async () => {
    await api('setup/managed', {
      method: 'POST',
      body: { confirm: true, ipv4Pool: ipv4Pool.value.trim(), ipv4LastSubnet: ipv4LastSubnet.value.trim() },
    });
    toast(t('Center-managed network initialized. Download trust.json to provision nodes.'));
    emit('session-updated', await api('session'));
  });
}

function generatePairCode() {
  return runSetup(async () => {
    pairCode.value = '';
    pairExpiry.value = '';
    const res = await api('setup/trusted-node', { method: 'POST' });
    pairCode.value = res.code || '';
    pairExpiry.value = res.expiresAt || '';
    emit('session-updated', { ...props.session, ownerMode: 'trusted-node-waiting' });
  });
}

async function cancelPairing() {
  await runSetup(async () => {
    const next = await api('setup/trusted-node/cancel', { method: 'POST' });
    pairCode.value = '';
    pairExpiry.value = '';
    canceled.value = next.ownerMode === 'unbound';
    emit('session-updated', next);
  });
  if (canceled.value) {
    await nextTick();
    managedChoice.value?.focus();
  }
}
</script>

<template>
  <div :class="embedded ? 'setup-embedded' : 'setup-page'">
    <header v-if="!embedded" class="topbar">
      <div class="topbar-inner">
        <div class="brand-lockup">
          <AckTierLogo :size="30" />
          <h1 class="brand-wordmark">AckTier</h1>
          <span class="brand-badge">{{ t('AckTier center setup') }}</span>
        </div>

        <div class="topbar-right">
          <div class="seg-control" role="group" :aria-label="t('Language')">
            <button type="button" class="seg-option" :class="{ active: languageRef === 'zh-CN' }" @click="setLanguage('zh-CN')">简体中文</button>
            <button type="button" class="seg-option" :class="{ active: languageRef === 'en' }" @click="setLanguage('en')">English</button>
          </div>
          <button type="button" class="theme-toggle-btn" @click="emit('toggle-theme')">
            <span>{{ theme === 'dark' ? t('Light theme') : t('Dark theme') }}</span>
          </button>
          <button type="button" class="btn btn-sm" @click="emit('logout')">{{ t('Sign out') }}</button>
        </div>
      </div>
    </header>

    <main :class="embedded ? 'setup-main setup-main-embedded' : 'workspace setup-main'">
      <section class="sheet pane-block setup-card">
        <div class="setup-head">
          <div>
            <div class="setup-title-row">
              <h2 class="sec-heading">{{ t('AckTier center setup') }}</h2>
              <span v-if="tenantLabel" class="mini-chip">{{ t('Tenant: {0}', tenantLabel) }}</span>
            </div>
            <p class="sec-desc" role="status">{{ setupStatus }}</p>
          </div>
          <span class="pill-warn">{{ t('Signing mode locks after binding') }}</span>
        </div>

        <div v-if="errMsg" class="callout-box err" role="alert">{{ errMsg }}</div>

        <div v-if="!waiting" class="mode-grid">
          <label class="mode-card" :class="{ active: mode === 'managed' }">
            <input ref="managedChoice" v-model="mode" type="radio" name="setupMode" value="managed" :disabled="busy" />
            <div>
              <strong>{{ t('Managed signing') }}</strong>
              <p class="sec-desc">{{ t('The center holds the Ed25519 signing key locally and publishes policy drafts directly.') }}</p>
            </div>
          </label>

          <label class="mode-card" :class="{ active: mode === 'trusted' }">
            <input v-model="mode" type="radio" name="setupMode" value="trusted" :disabled="busy" />
            <div>
              <strong>{{ t('Trusted node · Read-only') }}</strong>
              <p class="sec-desc">{{ t('Pin one trusted node Ed25519 key (such as an OpenWrt gateway). This center console becomes read-only for policy.') }}</p>
            </div>
          </label>
        </div>

        <!-- Mode A: Managed Signing -->
        <form v-if="!waiting && mode === 'managed'" class="setup-form" @submit.prevent="submitManaged">
          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="setup-v4">Overlay IPv4 Pool</label>
              <input id="setup-v4" v-model="ipv4Pool" type="text" class="field-input num" placeholder="10.77.77.0/24" />
            </div>
            <div class="field-group">
              <label class="field-label" for="setup-last">IPv4 Last Subnet</label>
              <input id="setup-last" v-model="ipv4LastSubnet" type="text" class="field-input num" placeholder="10.77.253.0" />
            </div>
          </div>

          <label class="confirm-box">
            <input v-model="confirmManaged" type="checkbox" required />
            <span>{{ t('Confirm that the center will hold the signing key locally before continuing.') }}</span>
          </label>

          <div class="form-foot">
            <button type="submit" class="btn btn-primary" :disabled="busy || !confirmManaged">
              {{ t('Initialize managed signing') }}
            </button>
          </div>
        </form>

        <!-- Mode B: Trusted Node Pairing -->
        <form v-else class="setup-form" @submit.prevent="generatePairCode">
          <div v-if="waiting" class="pair-result">
            <h3 class="field-label">{{ t('Pair the trusted node') }}</h3>
            <p class="sec-desc">{{ t('Pair the signing device first. It does not need to join the network before pairing.') }}</p>
            <p class="sec-desc">{{ t('On AckTier desktop, open Config → Trusted node ACL signing → Pair this node. Use the node control URL and pairing code below.') }}</p>
            <template v-if="nodeControlUrl">
              <span class="field-label">{{ t('Node control URL') }}</span>
              <CopyPill :text="nodeControlUrl" :label="t('Node control URL')" />
            </template>
            <p v-if="!pairCode" class="sec-desc">{{ t('Generate a new pairing code if you no longer have the previous one.') }}</p>
            <template v-if="pairCode">
              <span class="field-label">{{ t('Pairing code') }}</span>
              <CopyPill :text="pairCode" :label="t('Pairing code')" />
              <span v-if="pairExpiry" class="sec-desc">{{ t('Expires at {0}', fmtTime(pairExpiry)) }}</span>
            </template>
            <template v-if="pairingCommand">
              <p class="sec-desc">{{ t('Run this on the signing device and enter the pairing code at the prompt.') }}</p>
              <CopyPill :text="pairingCommand" :label="t('Copy terminal command')" terminal />
            </template>
            <p v-else class="sec-desc">{{ t('On the selected node, run the command with your center control URL, then paste the code at the prompt.') }} <code>acktierd trusted-node pair --server &lt;CENTER_NODE_URL&gt;</code></p>
            <p class="sec-desc">{{ t('If acktierd is not on PATH, use the full path to the executable in the AckTier installation.') }}</p>
          </div>

          <p v-if="waiting" id="cancel-pairing-note" class="sec-desc">
            {{ t('Canceling invalidates the code and lets you choose a signing mode again.') }}
          </p>
          <div class="form-foot">
            <button
              v-if="waiting"
              type="button"
              class="btn"
              :disabled="busy"
              aria-describedby="cancel-pairing-note"
              @click="cancelPairing"
            >
              {{ t('Cancel pairing and choose again') }}
            </button>
            <button type="submit" class="btn btn-primary" :disabled="busy">
              {{ waiting ? t('Generate a new pairing code') : t('Generate pairing code') }}
            </button>
          </div>
        </form>
      </section>
    </main>
  </div>
</template>

<style scoped>
.setup-page { min-height: 100vh; display: flex; flex-direction: column; }
.setup-embedded { width: 100%; display: flex; justify-content: center; }
.setup-main { max-width: 780px; width: 100%; }
.setup-main-embedded { margin-inline: auto; padding-block: 6px; }
.setup-card { display: flex; flex-direction: column; gap: 16px; padding: 22px 24px; }
.setup-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 10px; }
.setup-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.pill-warn {
  padding: 3px 10px; border-radius: 999px; font-size: 0.74rem; font-weight: 700;
  background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn);
}
.mode-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }
.mode-card {
  display: flex; align-items: flex-start; gap: 10px; padding: 14px; border-radius: 12px;
  border: 1px solid var(--border-hairline); background: var(--bg-panel-alt); cursor: pointer;
}
.mode-card.active { border-color: var(--status-ok); background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-surface)); }
.mode-card input { margin-top: 3px; accent-color: var(--status-ok); }
.setup-form { display: flex; flex-direction: column; gap: 14px; padding-top: 6px; border-top: 1px solid var(--border-hairline); }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.confirm-box {
  display: flex; align-items: center; gap: 9px; padding: 10px 12px; border-radius: 9px;
  background: var(--bg-subtle); font-size: 0.82rem; font-weight: 600; cursor: pointer;
}
.confirm-box input { accent-color: var(--status-ok); }
.pair-result { display: flex; flex-direction: column; gap: 8px; padding: 12px 14px; border-radius: 10px; background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); }
.callout-box { padding: 10px 12px; border-radius: 9px; font-size: 0.82rem; font-weight: 600; }
.callout-box.err { background: color-mix(in srgb, var(--status-err) 12%, transparent); color: var(--status-err); }
.form-foot { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
</style>
