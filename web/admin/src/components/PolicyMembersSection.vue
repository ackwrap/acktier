<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import PolicyExitDialog from '../../../shared/PolicyExitDialog.vue';
import { policyWithIPv4Exit } from '../../../shared/exit_policy.js';
import CopyPill from './CopyPill.vue';
import NodeActionModals from './NodeActionModals.vue';
import { api, confirmAction, draftRevisionPath, fmtRelative, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  draft: { type: Object, default: null },
  requestsOnly: { type: Boolean, default: false },
});

const emit = defineEmits(['saved', 'nav']);

const modalsRef = ref(null);
const editDlg = ref(null);
const exitDlg = ref(null);
const exitLabels = computed(() => ({
  title: t('Set up IPv4 exit'),
  hint: t('Adds public Internet access through approved exits and DNS for this device. Existing ACL rules still apply.'),
  sources: t('Devices to grant access'),
  cancel: t('Cancel'),
  add: t('Add to draft'),
}));

// Pending Join Requests
const reqList = ref([]);
const reqTotal = ref(0);
const reqPage = ref(1);
const reqSearch = ref('');
const reqLoading = ref(false);
const reqErr = ref('');
const pageSize = 15;

const reqPages = computed(() => Math.max(1, Math.ceil(reqTotal.value / pageSize)));

async function loadRequests() {
  reqLoading.value = true;
  reqErr.value = '';
  try {
    const params = new URLSearchParams({ q: reqSearch.value.trim(), page: String(reqPage.value), size: String(pageSize) });
    const res = await api(`requests?${params}`);
    reqList.value = res.items || [];
    reqTotal.value = res.total || 0;
  } catch (err) {
    reqErr.value = err.message;
  } finally {
    reqLoading.value = false;
  }
}

watch(reqPage, loadRequests);
onMounted(loadRequests);

// Draft Member Edit Modal
const memForm = reactive({
  nodeKey: '',
  id: 0,
  name: '',
  ipv4: '',
  ipv6: '',
  tags: '',
  routes: '',
  busy: false,
  err: '',
});

function openEditMember(member) {
  memForm.nodeKey = member.nodeKey;
  memForm.id = member.id;
  memForm.name = member.name || '';
  memForm.ipv4 = member.ipv4 || '';
  memForm.ipv6 = member.ipv6 || '';
  memForm.tags = (member.tags || []).join(', ');
  memForm.routes = (member.routes || []).join(', ');
  memForm.err = '';
  memForm.busy = false;
  editDlg.value?.showModal();
}

function addExitToMember() {
  const parts = memForm.routes.split(',').map((s) => s.trim()).filter(Boolean);
  if (!parts.includes('0.0.0.0/0')) {
    parts.push('0.0.0.0/0');
    memForm.routes = parts.join(', ');
  }
}

function openExitSetup(member) {
  const draft = props.draft;
  exitDlg.value?.open(member, draft.policy.members, async (selected) => {
    const policy = policyWithIPv4Exit(draft.policy, member.nodeKey, selected);
    if (!policy) throw new Error(t('Check the selected devices and any conflicting host aliases in the draft.'));
    if (policy === draft.policy) return;
    const saved = await api(draftRevisionPath(draft), {
      method: 'PUT',
      body: { policy, note: draft.note || '', requireValid: true },
    });
    emit('saved', saved);
    toast(t('IPv4 exit added to draft. Review and publish it to apply.'));
  });
}

async function submitEditMember() {
  if (!props.draft || memForm.busy) return;
  memForm.err = '';
  const name = memForm.name.trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(name)) {
    memForm.err = t('Use lowercase letters, digits, and hyphens. The name must start and end with a letter or digit.');
    return;
  }
  const tags = memForm.tags.split(',').map((s) => s.trim()).filter(Boolean);
  if (tags.some((tg) => !/^tag:[a-zA-Z0-9_-]+$/.test(tg))) {
    memForm.err = t('Start each tag with tag:, for example tag:dev.');
    return;
  }
  const routes = [...new Set(memForm.routes.split(',').map((s) => s.trim()).filter(Boolean))];
  memForm.busy = true;
  try {
    const nextPol = JSON.parse(JSON.stringify(props.draft.policy));
    const idx = (nextPol.members || []).findIndex((m) => m.nodeKey === memForm.nodeKey);
    if (idx < 0) throw new Error(t('This member was not found in the draft.'));
    const updated = { ...nextPol.members[idx], name, ipv4: memForm.ipv4.trim(), tags, routes };
    if (memForm.ipv6.trim()) updated.ipv6 = memForm.ipv6.trim();
    else delete updated.ipv6;
    nextPol.members[idx] = updated;
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { policy: nextPol, note: props.draft.note || '', requireValid: true },
    });
    editDlg.value?.close();
    toast(t('Updated draft member {0}', name));
    emit('saved', saved);
  } catch (err) {
    memForm.err = err.message;
  } finally {
    memForm.busy = false;
  }
}

async function removeDraftMember(member) {
  if (!props.draft) return;
  const ok = await confirmAction({
    title: t('Remove member from draft'),
    message: t('Remove {0} from this policy draft?', member.name),
    detail: t('The member keeps access until the updated draft is signed and published.'),
    confirmText: t('Remove'),
  });
  if (!ok) return;
  try {
    const nextPol = JSON.parse(JSON.stringify(props.draft.policy));
    nextPol.members = (nextPol.members || []).filter((m) => m.nodeKey !== member.nodeKey);
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { policy: nextPol, note: props.draft.note || '', requireValid: true },
    });
    toast(t('Removed {0} from draft', member.name));
    emit('saved', saved);
  } catch (err) {
    toast(err.message, true);
  }
}
</script>

<template>
  <div class="members-section">
    <!-- Pending Join Requests -->
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ t('Pending join requests') }} ({{ reqTotal }})</h3>
          <p class="sec-desc">{{ t('Verify each device public key independently before adding it to a policy draft.') }}</p>
        </div>
        <div class="bar-acts">
          <input
            v-model="reqSearch"
            type="search"
            class="field-input req-search"
            :placeholder="t('Search by reported hostname, OS, or node public key…')"
            @keydown.enter.prevent="reqPage = 1; loadRequests()"
          />
          <button type="button" class="btn btn-sm" :disabled="reqLoading" @click="reqPage = 1; loadRequests()">{{ t('Refresh') }}</button>
        </div>
      </div>

      <div v-if="reqErr" class="callout-banner err" role="alert">{{ reqErr }}</div>
      <div v-else-if="reqList.length" class="req-list">
        <div v-for="req in reqList" :key="req.nodeKey" class="req-row">
          <div class="req-info">
            <div class="req-top">
              <strong>{{ req.hostname || t('Unnamed node') }}</strong>
              <span class="sec-desc">· {{ req.os || t('Unknown OS') }}</span>
              <span v-if="req.lastSeen" class="sec-desc">· {{ fmtRelative(req.lastSeen) }}</span>
            </div>
            <CopyPill :text="req.nodeKey" :label="t('Copy requesting node\'s public key')" truncate />
            <div v-if="req.advertisedRoutes?.length" class="chip-row">
              <code v-for="rt in req.advertisedRoutes" :key="rt" class="mini-chip">{{ rt }}</code>
            </div>
          </div>
          <button type="button" class="btn btn-primary btn-sm" @click="modalsRef?.openEnrollment(req)">
            {{ t('Review enrollment') }}
          </button>
        </div>
      </div>
      <p v-else class="sec-desc empty-note">{{ t('No pending join requests.') }}</p>

      <div v-if="reqPages > 1" class="pager-row">
        <span class="sec-desc">{{ t('{0} total · Page {1} of {2}', reqTotal, reqPage, reqPages) }}</span>
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" :disabled="reqPage <= 1" @click="reqPage -= 1">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="reqPage >= reqPages" @click="reqPage += 1">{{ t('Next') }}</button>
        </div>
      </div>
    </section>

    <!-- Draft Authorized Members -->
    <section v-if="!requestsOnly && draft" class="sheet pane-block">
      <h3 class="sub-heading">{{ t('Authorized members') }} ({{ draft.policy?.members?.length || 0 }})</h3>
      <div v-if="draft.policy?.members?.length" class="table-wrapper mem-tbl" tabindex="0">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Node') }}</th>
              <th scope="col">{{ t('Overlay IPv4') }}</th>
              <th scope="col">{{ t('Authorized ACL tags') }}</th>
              <th scope="col">{{ t('Routes') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in draft.policy.members" :key="m.nodeKey">
              <th scope="row">
                <div>{{ m.name }} (#{{ m.id }})</div>
                  <code class="mono sec-desc">{{ String(m.nodeKey || '').slice(0, 22) }}…</code>
                  <div v-if="m.ipv4 && draft.policy.members.length > 1">
                    <button type="button" class="btn-link accent" @click="openExitSetup(m)">{{ exitLabels.title }}</button>
                  </div>
              </th>
              <td>
                <div>{{ m.ipv4 }}</div>
                <div v-if="m.ipv6" class="sec-desc">{{ m.ipv6 }}</div>
              </td>
              <td>
                <div v-if="m.tags?.length" class="chip-row"><code v-for="tg in m.tags" :key="tg" class="mini-chip">{{ tg }}</code></div>
                <span v-else class="sec-desc">—</span>
              </td>
              <td>
                <div v-if="m.routes?.length" class="chip-row"><code v-for="rt in m.routes" :key="rt" class="mini-chip">{{ rt }}</code></div>
                <span v-else class="sec-desc">—</span>
              </td>
              <td>
                <div class="bar-acts">
                  <button type="button" class="btn-link accent" @click="openEditMember(m)">{{ t('Edit') }}</button>
                  <button type="button" class="btn-link danger" @click="removeDraftMember(m)">{{ t('Remove') }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc empty-note">{{ t('No members in this draft yet.') }}</p>
    </section>

    <!-- EDIT DRAFT MEMBER DIALOG -->
    <dialog ref="editDlg" class="cockpit-dialog mod-dlg" closedby="any">
      <form class="dialog-inner num" @submit.prevent="submitEditMember">
        <h1 class="dialog-title">{{ t('Edit draft member {0}', memForm.name) }}</h1>
        <CopyPill v-if="memForm.nodeKey" :text="memForm.nodeKey" :label="t('Copy member public key')" />

        <div class="two-col">
          <div class="field-group"><label class="field-label">{{ t('Unique DNS name') }}</label><input v-model="memForm.name" type="text" class="field-input" required /></div>
          <div class="field-group"><label class="field-label">{{ t('Overlay IPv4') }}</label><input v-model="memForm.ipv4" type="text" class="field-input" required /></div>
        </div>
        <div class="two-col">
          <div class="field-group"><label class="field-label">{{ t('Overlay IPv6 (optional)') }}</label><input v-model="memForm.ipv6" type="text" class="field-input" placeholder="fd7a:115c:a1e0::11" /></div>
          <div class="field-group"><label class="field-label">{{ t('Authorized ACL tags') }}</label><input v-model="memForm.tags" type="text" class="field-input" placeholder="tag:dev, tag:server" /></div>
        </div>
        <div class="field-group">
          <div class="sec-head-row">
            <label class="field-label">{{ t('Approved subnets and exit routes') }}</label>
            <button type="button" class="btn-link accent" @click="addExitToMember">{{ t('＋ Add default exit route 0.0.0.0/0') }}</button>
          </div>
          <input v-model="memForm.routes" type="text" class="field-input" placeholder="192.168.10.0/24, 0.0.0.0/0" />
        </div>

        <div v-if="memForm.err" class="callout-banner err">{{ memForm.err }}</div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="editDlg?.close()">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary" :disabled="memForm.busy">{{ t('Save member changes') }}</button>
        </div>
      </form>
    </dialog>

    <PolicyExitDialog ref="exitDlg" :labels="exitLabels" />
    <NodeActionModals ref="modalsRef" @nav="(r) => emit('nav', r)" @saved="loadRequests(); emit('saved')" />
  </div>
</template>

<style scoped>
.members-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.req-search { width: min(280px, 100%); height: 32px; font-size: 0.8rem; }
.req-list { margin-top: 12px; display: flex; flex-direction: column; }
.req-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 0; border-bottom: 1px solid var(--border-hairline); }
.req-row:last-child { border-bottom: none; }
.req-info { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.req-top { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; }
.mem-tbl { margin-top: 12px; }
.empty-note { margin-top: 10px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.mod-dlg { width: min(580px, calc(100vw - 28px)); }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
</style>
