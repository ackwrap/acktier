<script setup>
import { reactive, ref } from 'vue';
import { policyVersionText } from '../../../shared/policy_version.js';
import CopyPill from './CopyPill.vue';
import { api, toast } from '../lib/api.js';
import { parseInventorySource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  isManaged: Boolean,
  policy: { type: Object, default: null },
});
const emit = defineEmits(['nav', 'saved']);

const enrollDlg = ref(null);
const routeDlg = ref(null);
const invDlg = ref(null);

const csv = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);

// --- 1. Direct Enrollment Approval (1-click, with optional custom name/IP/tags/routes) ---
const enr = reactive({
  req: null,
  quick: false,
  verified: false,
  name: '',
  ipv4: '',
  tags: '',
  advertised: [],
  checkedRoutes: [],
  extraRoutes: '',
  busy: false,
  err: '',
});

function openEnrollment(reqRow, quick = false) {
  if (enr.busy) return;
  enr.req = reqRow;
  enr.quick = quick && props.isManaged;
  enr.verified = false;
  enr.name = '';
  enr.ipv4 = '';
  enr.tags = '';
  enr.advertised = enr.quick ? [] : [...new Set(reqRow.advertisedRoutes || [])];
  enr.checkedRoutes = [];
  enr.extraRoutes = '';
  enr.err = '';
  enrollDlg.value?.showModal();
}

function addExitToEnroll() {
  const parts = csv(enr.extraRoutes);
  if (!parts.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    enr.extraRoutes = parts.join(', ');
  }
}

function allocateOfflineIP() {
  const members = props.policy?.members || [];
  const pool = props.policy?.overlay?.ipv4Pool || '10.77.77.0/24';
  const prefix = pool.split('/')[0].split('.').slice(0, 3).join('.');
  const used = new Set(members.map((m) => m.ipv4));
  for (let i = 1; i <= 250; i++) {
    if (i === 53) continue;
    const candidate = `${prefix}.${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return `${prefix}.100`;
}

async function submitEnrollment() {
  if (enr.busy || !enr.verified || !enr.req) return;
  enr.busy = true;
  enr.err = '';
  try {
    const routes = [...new Set([...enr.checkedRoutes, ...csv(enr.extraRoutes)])];
    const tags = csv(enr.tags);
    if (props.isManaged) {
      const approval = enr.quick ? { confirmed: true } : {
        confirmed: true,
        name: enr.name.trim(),
        ipv4: enr.ipv4.trim(),
        tags,
        routes,
      };
      const result = await api(`requests/${encodeURIComponent(enr.req.nodeKey)}/approve`, {
        method: 'POST',
        body: approval,
      });
      enrollDlg.value?.close();
      toast(t('Approved {0}. The device can now join automatically.', result.member.name));
      emit('saved');
      return;
    }
    // External offline-signing fallback (in-memory member passed up)
    const existing = props.policy?.members || [];
    const maxId = existing.reduce((acc, m) => Math.max(acc, Number(m.id || 0)), 0);
    const derived = (enr.name.trim() || enr.req.hostname || `device-${maxId + 1}`)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || `device-${maxId + 1}`;
    const customMember = {
      id: maxId + 1,
      nodeKey: enr.req.nodeKey,
      name: derived,
      ipv4: enr.ipv4.trim() || allocateOfflineIP(),
      tags,
      routes,
    };
    enrollDlg.value?.close();
    emit('saved', customMember);
  } catch (err) {
    enr.err = err.message;
  } finally {
    enr.busy = false;
  }
}

// --- 2. Direct Route Settings Editor ---
const rt = reactive({
  detail: null,
  prefixes: [],
  selected: [],
  extraRoutes: '',
  advertised: new Set(),
  published: new Set(),
  busy: false,
  err: '',
});

function openRouteEditor(detail) {
  if (rt.busy) return;
  rt.detail = detail;
  const adv = detail?.reported?.advertisedRoutes || [];
  const pub = detail?.signed?.routes || [];
  rt.advertised = new Set(adv);
  rt.published = new Set(pub);
  rt.prefixes = [...new Set([...adv, ...pub])];
  rt.selected = [...pub];
  rt.extraRoutes = '';
  rt.err = '';
  routeDlg.value?.showModal();
}

function addExitToRouteEditor() {
  if (!rt.prefixes.includes('0.0.0.0/0')) {
    rt.prefixes.push('0.0.0.0/0');
  }
  if (!rt.selected.includes('0.0.0.0/0')) {
    rt.selected.push('0.0.0.0/0');
  }
}

async function submitRoutes() {
  if (rt.busy || !rt.detail) return;
  rt.busy = true;
  rt.err = '';
  try {
    const routes = [...new Set([...rt.selected, ...csv(rt.extraRoutes)])];
    const res = await api(`nodes/${encodeURIComponent(rt.detail.nodeKey)}/routes`, {
      method: 'POST',
      body: { routes, baseVersion: policyVersionText(rt.detail.authorization?.versionText ?? rt.detail.authorization?.version) },
    });
    routeDlg.value?.close();
    toast(t('Routes updated and broadcast (v{0})', res.versionText || res.version));
    emit('saved');
  } catch (err) {
    rt.err = err.message;
  } finally {
    rt.busy = false;
  }
}

// --- 3. Import Manual Inventory JSON ---
const inv = reactive({
  nodeKey: '',
  text: '',
  parsed: null,
  busy: false,
  err: '',
});

function parseInvText() {
  inv.err = '';
  try {
    inv.parsed = parseInventorySource(inv.text);
  } catch (err) {
    inv.parsed = null;
    inv.err = t('Invalid inventory. ') + err.message;
  }
}

function openInventory(nodeKey, currentInv) {
  inv.nodeKey = nodeKey;
  const sample = currentInv
    ? {
      transports: currentInv.transports || [],
      endpoints: (currentInv.endpoints || []).map((e) => ({ proto: e.proto, addr: e.addr })),
      routes: currentInv.routes || [],
      note: currentInv.note || '',
    }
    : {
      transports: [{ proto: 'udp', port: 51820 }, { proto: 'hy2', port: 51821 }],
      endpoints: [{ proto: 'udp', addr: '203.0.113.15:51820' }],
      routes: ['192.168.10.0/24'],
      note: t('Datacenter inventory verification'),
    };
  inv.text = JSON.stringify(sample, null, 2);
  parseInvText();
  invDlg.value?.showModal();
}

async function onInvFile(ev) {
  const f = ev.target.files?.[0];
  if (!f) return;
  try {
    if (f.size > 64 * 1024) throw new Error(t('The inventory file exceeds 64 KiB.'));
    inv.text = await f.text();
    parseInvText();
  } catch (err) {
    inv.err = err.message;
  } finally {
    ev.target.value = '';
  }
}

async function submitInventory() {
  parseInvText();
  if (!inv.parsed || inv.busy) return;
  inv.busy = true;
  try {
    await api(`nodes/${encodeURIComponent(inv.nodeKey)}/inventory`, { method: 'PUT', body: inv.parsed });
    invDlg.value?.close();
    toast(t('Node inventory saved for comparison. NetMap and ACL are unchanged.'));
    emit('saved');
  } catch (err) {
    inv.err = err.message;
  } finally {
    inv.busy = false;
  }
}

defineExpose({ openEnrollment, openRouteEditor, openInventory });
</script>

<template>
  <!-- MODAL 1: ENROLLMENT REVIEW -->
  <dialog ref="enrollDlg" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-enr-title">
    <form class="dialog-inner num" @submit.prevent="submitEnrollment">
      <div class="mod-head">
        <h1 id="dlg-enr-title" class="dialog-title">{{ t('Review enrollment') }}</h1>
        <span v-if="enr.req" class="state-pill warn">{{ enr.req.hostname || t('Unnamed node') }} · {{ enr.req.os || t('Unknown OS') }}</span>
      </div>

      <p class="sec-desc">{{ t('Verify the public key before granting access.') }}</p>
      <p v-if="enr.quick" class="sec-desc">{{ t('Quick approval grants membership only. It does not approve any routes or tags.') }}</p>
      <CopyPill v-if="enr.req" :text="enr.req.nodeKey" :label="t('Copy requesting node\'s public key')" />

      <label class="verify-box">
        <input v-model="enr.verified" type="checkbox" required />
        <span>{{ t('I verified this public key through a trusted channel.') }}</span>
      </label>

      <div v-if="enr.advertised.length" class="route-box">
        <span class="field-label">{{ t('Advertised routes') }}</span>
        <label v-for="r in enr.advertised" :key="r" class="check-line">
          <code class="mono">{{ r }}</code>
          <input v-model="enr.checkedRoutes" type="checkbox" :value="r" />
        </label>
      </div>

      <details v-if="!enr.quick" class="adv-opts">
        <summary class="btn-link accent">{{ t('Customize name, IP, tags, or routes (optional)') }}</summary>
        <div class="adv-grid">
          <div class="two-col">
            <div class="field-group">
              <label class="field-label" for="enr-name">{{ t('Signed DNS name') }}</label>
              <input id="enr-name" v-model="enr.name" type="text" class="field-input" :placeholder="t('Leave blank to derive a name from the request')" />
            </div>
            <div class="field-group">
              <label class="field-label" for="enr-ip">{{ t('Signed overlay IPv4') }}</label>
              <input id="enr-ip" v-model="enr.ipv4" type="text" class="field-input" :placeholder="t('Leave blank to assign automatically')" />
            </div>
          </div>

          <div class="field-group">
            <label class="field-label" for="enr-tags">{{ t('Administrator-assigned ACL tags') }}</label>
            <input id="enr-tags" v-model="enr.tags" type="text" class="field-input" placeholder="tag:dev, tag:server" />
          </div>

          <div class="field-group">
            <div class="lbl-row">
              <label class="field-label" for="enr-routes">{{ t('Additional approved subnets and exits') }}</label>
              <button type="button" class="btn-link accent" @click="addExitToEnroll">{{ t('＋ Add default exit route 0.0.0.0/0') }}</button>
            </div>
            <input id="enr-routes" v-model="enr.extraRoutes" type="text" class="field-input" placeholder="192.168.10.0/24" />
          </div>
        </div>
      </details>

      <div v-if="enr.err" class="callout-banner err" role="alert">{{ enr.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="enrollDlg?.close()">{{ t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="enr.busy || !enr.verified">
          {{ enr.busy ? t('Applying…') : t('Approve and connect') }}
        </button>
      </div>
    </form>
  </dialog>

  <!-- MODAL 2: DIRECT ROUTE SETTINGS EDITOR -->
  <dialog ref="routeDlg" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-rt-title">
    <form class="dialog-inner num" @submit.prevent="submitRoutes">
      <h1 id="dlg-rt-title" class="dialog-title">{{ t('Route settings for {0}', rt.detail?.signed?.name || '') }}</h1>
      <p class="sec-desc">{{ t('Check routes to approve or uncheck to revoke. Saving signs and broadcasts the update immediately.') }}</p>

      <div v-if="rt.prefixes.length" class="route-box">
        <label v-for="prefix in rt.prefixes" :key="prefix" class="check-line">
          <span class="rt-label">
            <code class="mono">{{ prefix }}</code>
            <span v-if="rt.advertised.has(prefix)" class="mini-chip">{{ t('Reported by device') }}</span>
            <span v-if="rt.published.has(prefix)" class="state-pill ok">{{ t('Approved') }}</span>
          </span>
          <input v-model="rt.selected" type="checkbox" :value="prefix" />
        </label>
      </div>

      <div class="field-group">
        <div class="lbl-row">
          <label class="field-label" for="rt-extra">{{ t('Additional approved subnets and exits') }}</label>
          <button type="button" class="btn-link accent" @click="addExitToRouteEditor">{{ t('＋ Add default exit route 0.0.0.0/0') }}</button>
        </div>
        <input id="rt-extra" v-model="rt.extraRoutes" type="text" class="field-input" placeholder="192.168.10.0/24" />
      </div>

      <div v-if="rt.err" class="callout-banner err" role="alert">{{ rt.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="routeDlg?.close()">{{ t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="rt.busy">
          {{ rt.busy ? t('Applying…') : t('Save & apply') }}
        </button>
      </div>
    </form>
  </dialog>

  <!-- MODAL 3: IMPORT NODE INVENTORY -->
  <dialog ref="invDlg" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-inv-title">
    <form class="dialog-inner num" @submit.prevent="submitInventory">
      <h1 id="dlg-inv-title" class="dialog-title">{{ t('Import node capability inventory') }}</h1>
      <p class="sec-desc">{{ t('The imported inventory is tied to this node public key and appears alongside its reported capabilities. The center uses it for review only.') }}</p>

      <div class="field-group">
        <label class="field-label" for="inv-file">{{ t('Import inventory JSON (optional)') }}</label>
        <input id="inv-file" type="file" accept=".json,application/json" class="field-input" @change="onInvFile" />
      </div>

      <div class="field-group">
        <label class="field-label" for="inv-json">{{ t('Inventory JSON') }}</label>
        <textarea id="inv-json" v-model="inv.text" rows="10" class="field-textarea mono" @input="parseInvText"></textarea>
      </div>

      <div v-if="inv.err" class="callout-banner err" role="alert">{{ inv.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="invDlg?.close()">{{ t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="inv.busy || !inv.parsed">{{ t('Save imported inventory') }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.mod-dlg { width: min(600px, calc(100vw - 28px)); }
.mod-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; }
.verify-box {
  display: flex; align-items: center; gap: 9px; padding: 9px 11px; border-radius: 9px;
  background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--status-ok) 28%, transparent);
  font-size: 0.8rem; font-weight: 600; cursor: pointer;
}
.verify-box input { accent-color: var(--status-ok); }
.adv-opts summary { cursor: pointer; list-style: none; }
.adv-grid { display: flex; flex-direction: column; gap: 10px; margin-top: 10px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.route-box {
  padding: 9px 12px; border-radius: 9px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt); display: flex; flex-direction: column; gap: 6px;
}
.rt-label { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.lbl-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; }
</style>
