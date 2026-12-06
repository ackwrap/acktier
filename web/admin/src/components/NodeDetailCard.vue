<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, useId } from 'vue';
import { attachDialogLightDismiss, closeDialogSmooth } from '../../../shared/dialog.js';
import { policyVersionText } from '../../../shared/policy_version.js';
import CopyPill from './CopyPill.vue';
import NodeNatRows from './NodeNatRows.vue';
import { api, confirmAction, fmtPortsMap, fmtRelative, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  detail: { type: Object, required: true },
  canRename: Boolean,
});

const emit = defineEmits(['refresh', 'enroll', 'quick-approve', 'edit-member', 'setup-exit', 'edit-routes', 'import-inventory']);

const uid = useId();
const renameTitleId = `${uid}-ren-title`;
const renameInputId = `${uid}-ren-input`;
const renameDlg = ref(null);
const renameForm = reactive({ name: '', busy: false, err: '' });
let detachRename = null;

const signed = computed(() => props.detail.signed);
const rep = computed(() => props.detail.reported);
const inv = computed(() => props.detail.inventory);
const flags = computed(() => props.detail.flags || {});

const advertisedRoutes = computed(() => new Set(rep.value?.advertisedRoutes || []));
const publishedRoutes = computed(() => new Set(signed.value?.routes || []));
const allRoutes = computed(() => [...new Set([...publishedRoutes.value, ...advertisedRoutes.value])]);
const repPorts = computed(() => fmtPortsMap(rep.value?.transportPorts));

function openRename() {
  if (!props.canRename || renameForm.busy) return;
  renameForm.name = signed.value?.name || '';
  renameForm.err = '';
  renameDlg.value?.showModal();
}

async function closeRename() {
  await closeDialogSmooth(renameDlg.value);
}

async function submitRename() {
  if (!props.canRename || renameForm.busy) return;
  const name = renameForm.name.trim().toLowerCase();
  if (name === 'localhost' || name.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(name)) {
    renameForm.err = t('Use 1–63 lowercase letters, digits, or hyphens. Start and end with a letter or digit; localhost is reserved.');
    return;
  }
  renameForm.busy = true;
  renameForm.err = '';
  try {
    const res = await api(`nodes/${encodeURIComponent(props.detail.nodeKey)}/rename`, {
      method: 'POST',
      body: { name },
    });
    await closeRename();
    const version = policyVersionText(res.versionText) || policyVersionText(res.version);
    toast(t('Node renamed to {0} and broadcast (v{1})', res.name || name, version));
    emit('refresh');
  } catch (err) {
    renameForm.err = err.message;
  } finally {
    renameForm.busy = false;
  }
}

onMounted(() => {
  if (renameDlg.value) detachRename = attachDialogLightDismiss(renameDlg.value);
});
onBeforeUnmount(() => {
  if (detachRename) detachRename();
});

async function handleRevoke() {
  const name = signed.value?.name || rep.value?.hostname || props.detail.nodeKey;
  const isMember = Boolean(signed.value);
  const ok = await confirmAction({
    title: props.canRename && isMember ? t('Revoke & remove') : !isMember ? t('Reject join request') : t('Revoke coordination key'),
    message: props.canRename && isMember
      ? t('Revoke and remove {0} now?', name)
      : !isMember
        ? t('Reject and block {0}?', name)
        : t('Revoke node {0} on the center now?', name),
    detail: props.canRename && isMember
      ? t('This immediately disconnects the node, revokes its public key, and removes it from the signed policy across the network.')
      : t('The center immediately rejects future registrations for this public key.'),
    confirmText: props.canRename && isMember ? t('Revoke & remove') : !isMember ? t('Reject') : t('Confirm revocation'),
  });
  if (!ok) return;
  try {
    const res = await api(`nodes/${encodeURIComponent(props.detail.nodeKey)}/revoke`, { method: 'POST' });
    toast(
      res?.removedFromPolicy
        ? t('Node revoked and removed from policy (v{0})', res.versionText || res.version)
        : !isMember
          ? t('Join request rejected')
          : t('Node coordination key revoked'),
    );
    emit('refresh');
  } catch (err) {
    toast(err.message, true);
  }
}
</script>

<template>
  <section class="sheet pane-block detail-card num">
    <header class="detail-head">
      <div class="detail-title">
        <div class="detail-badges">
          <h2 class="sec-heading">{{ signed?.name || rep?.hostname || t('Unnamed node') }}</h2>
          <span v-if="signed && rep?.hostname && rep.hostname !== signed.name" class="mini-chip">{{ rep.hostname }}</span>
          <span v-if="signed" class="state-pill ok">{{ t('Signed member #{0}', signed.id) }}</span>
          <span v-else class="state-pill warn">{{ t('Not in the active member list') }}</span>
          <span v-if="flags.revoked" class="state-pill err">{{ t('Coordination key revoked') }}</span>
          <span v-else-if="rep?.online" class="state-pill ok">{{ t('Online') }}</span>
          <span v-else class="state-pill off">{{ t('Offline') }}</span>
          <span v-if="!flags.revoked && rep?.online && rep.controlMapPath === 'relay' && rep.controlViaRelay" class="state-pill warn">{{ t('Control via {0}', rep.controlViaRelay) }}</span>
        </div>
        <CopyPill :text="detail.nodeKey" :label="t('Copy node public key')" truncate />
      </div>

      <div class="detail-ops">
        <button
          v-if="canRename && !signed && rep && !flags.revoked"
          type="button"
          class="btn btn-primary btn-sm"
          @click="emit('quick-approve', { ...rep, nodeKey: detail.nodeKey })"
        >
          {{ t('Quick approve') }}
        </button>
        <button
          v-if="!signed && rep && !flags.revoked"
          type="button"
          class="btn btn-sm"
          :class="{ 'btn-primary': !canRename }"
          @click="emit('enroll', { ...rep, nodeKey: detail.nodeKey })"
        >
          {{ canRename ? t('Customize…') : t('Review enrollment') }}
        </button>
        <button
          v-if="canRename && signed && !flags.revoked"
          type="button"
          class="btn btn-primary btn-sm"
          @click="emit('edit-member', { ...signed, nodeKey: detail.nodeKey })"
        >
          {{ t('Edit member') }}
        </button>
        <button
          v-if="canRename && signed && !flags.revoked"
          type="button"
          class="btn btn-sm"
          @click="emit('setup-exit', { ...signed, nodeKey: detail.nodeKey })"
        >
          {{ t('Set up IPv4 exit') }}
        </button>
        <button v-if="canRename && signed && !flags.revoked" type="button" class="btn btn-sm" :disabled="renameForm.busy" @click="openRename">
          {{ t('Rename & broadcast') }}
        </button>
        <button v-if="signed && !flags.revoked" type="button" class="btn btn-sm" @click="emit('edit-routes', detail)">
          {{ t('Edit route settings') }}
        </button>
        <button type="button" class="btn btn-sm" @click="emit('import-inventory', detail.nodeKey, inv)">
          {{ t('Import node capability inventory') }}
        </button>
        <button v-if="!flags.revoked" type="button" class="btn btn-danger btn-sm" @click="handleRevoke">
          {{ canRename && signed ? t('Revoke & remove') : !signed ? t('Reject') : t('Revoke') }}
        </button>
      </div>
    </header>

    <div class="source-grid">
      <!-- 1. Signed Identity -->
      <article class="src-box">
        <h3 class="src-title">{{ t('1. Owner-signed identity') }}</h3>
        <dl v-if="signed" class="kv-list">
          <div class="kv-row"><dt class="kv-key">{{ t('Unique name / ID') }}</dt><dd class="kv-val">{{ signed.name }} (#{{ signed.id }})</dd></div>
          <div class="kv-row"><dt class="kv-key">IPv4</dt><dd class="kv-val"><code class="mono">{{ signed.ipv4 }}</code></dd></div>
          <div v-if="signed.ipv6" class="kv-row"><dt class="kv-key">IPv6</dt><dd class="kv-val"><code class="mono">{{ signed.ipv6 }}</code></dd></div>
          <div class="kv-row">
            <dt class="kv-key">{{ t('Authorized ACL tags') }}</dt>
            <dd class="kv-val">
              <div v-if="signed.tags?.length" class="chip-wrap"><code v-for="tg in signed.tags" :key="tg" class="mini-chip">{{ tg }}</code></div>
              <span v-else class="sec-desc">{{ t('No tags') }}</span>
            </dd>
          </div>
        </dl>
        <p v-else class="sec-desc">{{ t('This public key needs an active signed authorization before it can carry data-plane traffic.') }}</p>
      </article>

      <!-- 2. Node Reported -->
      <article class="src-box">
        <div class="src-head">
          <h3 class="src-title">{{ t('2. Node-reported connection hints') }}</h3>
          <span v-if="rep" class="sec-desc">{{ t('Heartbeat {0}', fmtRelative(rep.lastSeen)) }}</span>
        </div>
        <dl v-if="rep" class="kv-list">
          <div class="kv-row"><dt class="kv-key">{{ t('Reported hostname / OS') }}</dt><dd class="kv-val">{{ rep.hostname || '—' }} ({{ rep.os || '—' }})</dd></div>
          <div v-if="rep.online" class="kv-row">
            <dt class="kv-key">{{ t('NetMap connection') }}</dt>
            <dd class="kv-val">
              <span v-if="rep.controlMapPath === 'relay' && rep.controlViaRelay" class="state-pill warn">{{ t('Via relay peer {0}', rep.controlViaRelay) }}</span>
              <span v-else-if="rep.controlMapPath === 'direct'">{{ t('Direct') }}</span>
              <span v-else-if="rep.controlMapPath === 'disconnected'">{{ t('No active NetMap connection') }}</span>
              <span v-else>—</span>
            </dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">{{ t('Local transport listeners') }}</dt>
            <dd class="kv-val">
              <div v-if="repPorts.length" class="chip-wrap"><code v-for="p in repPorts" :key="p" class="mini-chip">{{ p }}</code></div>
              <span v-else class="sec-desc">{{ t('No direct listeners reported') }}</span>
            </dd>
          </div>
          <NodeNatRows :report="rep.online ? rep.nat : null" />
        </dl>
        <p v-else class="sec-desc">{{ t('Never reported') }}</p>
      </article>

      <!-- 3. Manual Inventory -->
      <article class="src-box">
        <h3 class="src-title">{{ t('3. Imported inventory') }}</h3>
        <dl v-if="inv" class="kv-list">
          <div class="kv-row"><dt class="kv-key">{{ t('Transport listeners') }}</dt><dd class="kv-val">{{ (inv.transports || []).map((x) => `${x.proto.toUpperCase()}:${x.port}`).join(', ') || '—' }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Advertised subnets') }}</dt><dd class="kv-val">{{ (inv.routes || []).join(', ') || '—' }}</dd></div>
          <div class="kv-row"><dt class="kv-key">{{ t('Note') }}</dt><dd class="kv-val">{{ inv.note || '—' }}</dd></div>
          <div v-if="inv.updatedAt" class="kv-row"><dt class="kv-key">{{ t('Updated') }}</dt><dd class="kv-val">{{ fmtTime(inv.updatedAt) }}</dd></div>
        </dl>
        <p v-else class="sec-desc">{{ t('No imported inventory for this node.') }}</p>
      </article>
    </div>

    <!-- Subnet & Exit Routes -->
    <div v-if="allRoutes.length" class="routes-strip">
      <h3 class="src-title">{{ t('Subnet and exit routes') }}</h3>
      <div class="chip-wrap">
        <span v-for="r in allRoutes" :key="r" class="route-pill">
          <code class="mono">{{ r }}</code>
          <span v-if="publishedRoutes.has(r)" class="state-pill ok">{{ t('Approved in published policy') }}</span>
          <span v-else class="state-pill warn">{{ t('Not approved') }}</span>
        </span>
      </div>
    </div>

    <!-- Observed Peer Links -->
    <details v-if="rep?.peerLinks?.length" class="links-details">
      <summary class="src-title">{{ t('Observed peer links ({0})', rep.peerLinks.length) }}</summary>
      <div class="table-wrapper links-tbl" tabindex="0">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Peer') }}</th>
              <th scope="col">{{ t('Transport') }}</th>
              <th scope="col">RTT</th>
              <th scope="col">{{ t('Jitter') }}</th>
              <th scope="col">{{ t('Loss') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="lk in rep.peerLinks" :key="lk.target">
              <th scope="row">
                <a class="node-link" :href="`#nodes/${encodeURIComponent(lk.target)}`">{{ lk.targetName || `${lk.target.slice(0, 18)}…` }}</a>
              </th>
              <td>{{ lk.proto ? lk.proto.toUpperCase() : '—' }}</td>
              <td>{{ Number(lk.rttMs).toFixed(1) }} ms</td>
              <td>{{ Number(lk.jitterMs).toFixed(1) }} ms</td>
              <td>{{ (Number(lk.loss) * 100).toFixed(1) }}%</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>

    <dialog ref="renameDlg" class="cockpit-dialog ren-dlg" closedby="any" :aria-labelledby="renameTitleId">
      <form class="dialog-inner num" @submit.prevent="submitRename">
        <h1 :id="renameTitleId" class="dialog-title">{{ t('Rename node') }}</h1>
        <div class="field-group">
          <label class="field-label" :for="renameInputId">{{ t('New DNS name') }}</label>
          <input :id="renameInputId" v-model="renameForm.name" type="text" class="field-input" maxlength="63" :disabled="renameForm.busy" autofocus required />
          <p class="sec-desc">{{ t('Use 1–63 lowercase letters, digits, or hyphens. Start and end with a letter or digit; localhost is reserved.') }}</p>
        </div>
        <div v-if="renameForm.err" class="callout-banner err" role="alert">{{ renameForm.err }}</div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="closeRename">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary" :disabled="renameForm.busy">{{ t('Rename & broadcast') }}</button>
        </div>
      </form>
    </dialog>
  </section>
</template>

<style scoped>
.detail-card { border-top: 2px solid var(--accent); display: flex; flex-direction: column; gap: 14px; }
.detail-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; }
.detail-title { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.detail-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.detail-ops { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.source-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }
.src-box { padding: 12px 14px; border-radius: 10px; border: 1px solid var(--border-hairline); background: var(--bg-panel-alt); }
.src-head { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
.src-title { margin: 0; font-size: 0.84rem; font-weight: 700; color: var(--text-main); }
.chip-wrap { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
.routes-strip { display: flex; flex-direction: column; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border-hairline); }
.route-pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 8px; border-radius: 8px; background: var(--bg-subtle); border: 1px solid var(--border-hairline); }
.links-details { border-top: 1px solid var(--border-hairline); padding-top: 10px; }
.links-details summary { cursor: pointer; }
.links-tbl { margin-top: 10px; }
.node-link { color: var(--accent); font-weight: 600; text-decoration: none; }
.node-link:hover { text-decoration: underline; }
.ren-dlg { width: min(460px, calc(100vw - 28px)); }
</style>
