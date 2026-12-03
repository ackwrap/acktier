<script setup>
import { reactive, ref } from 'vue';
import CopyPill from './CopyPill.vue';
import { api, draftRevisionPath, toast } from '../lib/api.js';
import { parseInventorySource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const emit = defineEmits(['nav', 'saved']);

const enrollDlg = ref(null);
const routeDlg = ref(null);
const invDlg = ref(null);

const csv = (v) => String(v || '').split(',').map((s) => s.trim()).filter(Boolean);

// --- 1. Review Enrollment & Add to Draft ---
const enr = reactive({
  req: null,
  drafts: [],
  draftId: '__new__',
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

async function openEnrollment(reqRow) {
  enr.req = reqRow;
  enr.verified = false;
  enr.name = '';
  enr.ipv4 = '';
  enr.tags = '';
  enr.advertised = [...new Set(reqRow.advertisedRoutes || [])];
  enr.checkedRoutes = [];
  enr.extraRoutes = '';
  enr.err = '';
  enr.busy = false;
  try {
    const list = await api('drafts');
    enr.drafts = list || [];
    enr.draftId = enr.drafts.length ? enr.drafts[0].id : '__new__';
  } catch (err) {
    enr.err = err.message;
  }
  enrollDlg.value?.showModal();
}

function addExitToEnroll() {
  const parts = csv(enr.extraRoutes);
  if (!parts.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    enr.extraRoutes = parts.join(', ');
  }
}

async function submitEnrollment() {
  if (enr.busy || !enr.verified || !enr.req) return;
  enr.busy = true;
  enr.err = '';
  try {
    let draft;
    if (enr.draftId === '__new__') {
      const created = await api('drafts', {
        method: 'POST',
        body: { name: t('Enrollment draft ({0})', enr.req.hostname || t('Unnamed node')), fromActive: true },
      });
      draft = created.draft;
    } else {
      const loaded = await api(`drafts/${encodeURIComponent(enr.draftId)}`);
      draft = loaded.draft;
    }
    if ((draft.policy?.members || []).some((m) => m.nodeKey === enr.req.nodeKey)) {
      throw new Error(t('This device is already in the selected draft. Open the draft to review it.'));
    }
    const routes = [...new Set([...enr.checkedRoutes, ...csv(enr.extraRoutes)])];
    await api(draftRevisionPath(draft, '/members'), {
      method: 'POST',
      body: {
        nodeKey: enr.req.nodeKey,
        name: enr.name.trim(),
        ipv4: enr.ipv4.trim(),
        tags: csv(enr.tags),
        routes,
      },
    });
    enrollDlg.value?.close();
    toast(t('Node added to the draft. It remains pending until signed authorization is published.'));
    emit('saved');
    emit('nav', `policy/${encodeURIComponent(draft.id)}/review`);
  } catch (err) {
    enr.err = err.message;
  } finally {
    enr.busy = false;
  }
}

// --- 2. Route Settings Editor ---
const rt = reactive({
  detail: null,
  drafts: [],
  draftId: '__new__',
  draftObj: null,
  prefixes: [],
  selected: [],
  advertised: new Set(),
  published: new Set(),
  busy: false,
  err: '',
});

async function loadRouteDraft() {
  rt.err = '';
  rt.busy = true;
  try {
    if (rt.draftId === '__new__') {
      rt.draftObj = null;
      syncRouteChoices(rt.detail?.signed);
    } else {
      const data = await api(`drafts/${encodeURIComponent(rt.draftId)}`);
      rt.draftObj = data.draft;
      const member = (rt.draftObj.policy?.members || []).find((m) => m.nodeKey === rt.detail?.nodeKey);
      syncRouteChoices(member);
    }
  } catch (err) {
    rt.err = err.message;
  } finally {
    rt.busy = false;
  }
}

function syncRouteChoices(member) {
  if (!member) {
    rt.prefixes = [];
    rt.selected = [];
    rt.err = t('This device is not in the selected draft. Choose a draft that includes it.');
    return;
  }
  const orig = member.routes || [];
  rt.prefixes = [...new Set([...rt.advertised, ...rt.published, ...orig])];
  rt.selected = [...orig];
}

async function openRouteEditor(detail) {
  rt.detail = detail;
  rt.advertised = new Set(detail.reported?.advertisedRoutes || []);
  rt.published = new Set(detail.signed?.routes || []);
  rt.err = '';
  routeDlg.value?.showModal();
  try {
    const list = await api('drafts');
    rt.drafts = list || [];
    rt.draftId = rt.drafts.length ? rt.drafts[0].id : '__new__';
    await loadRouteDraft();
  } catch (err) {
    rt.err = err.message;
  }
}

async function submitRoutes() {
  if (rt.busy || !rt.detail) return;
  rt.busy = true;
  rt.err = '';
  try {
    let draft = rt.draftObj;
    if (!draft) {
      const created = await api('drafts', {
        method: 'POST',
        body: { name: t('Route approval draft ({0})', rt.detail.signed?.name || ''), fromActive: true },
      });
      draft = created.draft;
    }
    const picked = new Set(rt.selected);
    const members = (draft.policy?.members || []).map((m) =>
      m.nodeKey === rt.detail.nodeKey ? { ...m, routes: [...picked] } : m,
    );
    await api(draftRevisionPath(draft), {
      method: 'PUT',
      body: { policy: { ...draft.policy, members }, note: draft.note || '', requireValid: true },
    });
    routeDlg.value?.close();
    toast(t('Routes saved to the draft. A signed publication is required to apply them.'));
    emit('saved');
    emit('nav', `policy/${encodeURIComponent(draft.id)}/review`);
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
        <h1 id="dlg-enr-title" class="dialog-title">{{ t('Review request and add to a draft') }}</h1>
        <span v-if="enr.req" class="state-pill warn">{{ enr.req.hostname || t('Unnamed node') }} · {{ enr.req.os || t('Unknown OS') }}</span>
      </div>

      <p class="sec-desc">{{ t('Verify the public key before granting access.') }}</p>
      <CopyPill v-if="enr.req" :text="enr.req.nodeKey" :label="t('Copy requesting node\'s public key')" />

      <label class="verify-box">
        <input v-model="enr.verified" type="checkbox" required />
        <span>{{ t('I verified this public key through a trusted channel.') }}</span>
      </label>

      <div class="field-group">
        <label class="field-label" for="enr-draft">{{ t('Target policy draft') }}</label>
        <select id="enr-draft" v-model="enr.draftId" class="field-select">
          <option value="__new__">{{ t('＋ Create a draft from the active snapshot') }}</option>
          <option v-for="d in enr.drafts" :key="d.id" :value="d.id">{{ t('{0} ({1} member(s))', d.name, d.members) }}</option>
        </select>
      </div>

      <div v-if="enr.advertised.length" class="route-box">
        <span class="field-label">{{ t('Advertised routes') }}</span>
        <label v-for="r in enr.advertised" :key="r" class="check-line">
          <code class="mono">{{ r }}</code>
          <input v-model="enr.checkedRoutes" type="checkbox" :value="r" />
        </label>
      </div>

      <div class="two-col">
        <div class="field-group">
          <label class="field-label" for="enr-name">{{ t('Signed DNS name') }}</label>
          <input id="enr-name" v-model="enr.name" type="text" class="field-input" :placeholder="t('Leave blank to derive a name from the request')" />
        </div>
        <div class="field-group">
          <label class="field-label" for="enr-ip">{{ t('Signed overlay IPv4') }}</label>
          <input id="enr-ip" v-model="enr.ipv4" type="text" class="field-input" :placeholder="t('Leave blank to assign from the draft\'s IPv4 pool')" />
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

      <div v-if="enr.err" class="callout-banner err" role="alert">{{ enr.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="enrollDlg?.close()">{{ t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="enr.busy || !enr.verified">{{ t('Add to policy draft') }}</button>
      </div>
    </form>
  </dialog>

  <!-- MODAL 2: ROUTE SETTINGS EDITOR -->
  <dialog ref="routeDlg" class="cockpit-dialog mod-dlg" closedby="any" aria-labelledby="dlg-rt-title">
    <form class="dialog-inner num" @submit.prevent="submitRoutes">
      <h1 id="dlg-rt-title" class="dialog-title">{{ t('Route settings for {0}', rt.detail?.signed?.name || '') }}</h1>
      <p class="sec-desc">{{ t('Check a route to approve it in the draft. Uncheck it to remove approval. Devices use the published policy until a new signed authorization is published.') }}</p>

      <div class="field-group">
        <label class="field-label" for="rt-draft">{{ t('Target policy draft') }}</label>
        <select id="rt-draft" v-model="rt.draftId" class="field-select" @change="loadRouteDraft">
          <option value="__new__">{{ t('＋ Create a draft from the active snapshot') }}</option>
          <option v-for="d in rt.drafts" :key="d.id" :value="d.id">{{ d.name }}</option>
        </select>
      </div>

      <div v-if="rt.prefixes.length" class="route-box">
        <label v-for="prefix in rt.prefixes" :key="prefix" class="check-line">
          <span class="rt-label">
            <code class="mono">{{ prefix }}</code>
            <span v-if="rt.advertised.has(prefix)" class="mini-chip">{{ t('Reported by device') }}</span>
            <span v-if="rt.published.has(prefix)" class="state-pill ok">{{ t('Approved in published policy') }}</span>
          </span>
          <input v-model="rt.selected" type="checkbox" :value="prefix" />
        </label>
      </div>
      <p v-else-if="!rt.err" class="sec-desc">{{ t('This device has no published or reported routes.') }}</p>

      <div v-if="rt.err" class="callout-banner err" role="alert">{{ rt.err }}</div>

      <div class="dialog-footer">
        <button type="button" class="btn-link" @click="routeDlg?.close()">{{ t('Cancel') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="rt.busy || !rt.prefixes.length">{{ t('Save to policy draft') }}</button>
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
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.route-box {
  padding: 9px 12px; border-radius: 9px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt); display: flex; flex-direction: column; gap: 6px;
}
.rt-label { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.lbl-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; }
</style>
