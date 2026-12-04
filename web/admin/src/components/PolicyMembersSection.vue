<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import PolicyExitDialog from '../../../shared/PolicyExitDialog.vue';
import PolicyMemberEditDialog from '../../../shared/PolicyMemberEditDialog.vue';
import PolicyMembersTable from '../../../shared/PolicyMembersTable.vue';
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
const savingMember = ref(false);
const exitLabels = computed(() => ({
  title: t('Set up IPv4 exit'),
  hint: t('Adds public Internet access through approved exits and DNS for this device. Existing ACL rules still apply.'),
  sources: t('Devices to grant access'),
  cancel: t('Cancel'),
  add: t('Add to draft'),
}));
const memberTableLabels = computed(() => ({
  title: t('Authorized members'),
  colNode: t('Node'),
  colOverlay: t('Overlay IPv4'),
  colTags: t('Authorized ACL tags'),
  colRoutes: t('Routes'),
  colActions: t('Actions'),
  setupExit: exitLabels.value.title,
  edit: t('Edit'),
  remove: t('Remove'),
  empty: t('No members in this draft yet.'),
}));
const memberEditLabels = computed(() => ({
  titlePrefix: t('Authorized members'),
  copyKeyLabel: t('Copy member public key'),
  dnsName: t('Unique DNS name'),
  overlayV4: t('Overlay IPv4'),
  overlayV6: t('Overlay IPv6 (optional)'),
  tags: t('Authorized ACL tags'),
  routes: t('Approved subnets and exit routes'),
  addExitRoute: t('＋ Add default exit route 0.0.0.0/0'),
  errName: t('Use lowercase letters, digits, and hyphens. The name must start and end with a letter or digit.'),
  errTag: t('Start each tag with tag:, for example tag:dev.'),
  cancel: t('Cancel'),
  save: t('Save member changes'),
  copy: t('Copy'),
  copied: t('Copied'),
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

function openEditMember(member) {
  editDlg.value?.open(member);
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

async function submitEditMember({ nodeKey, name, ipv4, ipv6, tags, routes }) {
  if (!props.draft || savingMember.value) return;
  savingMember.value = true;
  try {
    const nextPol = JSON.parse(JSON.stringify(props.draft.policy));
    const idx = (nextPol.members || []).findIndex((m) => m.nodeKey === nodeKey);
    if (idx < 0) throw new Error(t('This member was not found in the draft.'));
    const updated = { ...nextPol.members[idx], name, ipv4, tags, routes };
    if (ipv6) updated.ipv6 = ipv6;
    else delete updated.ipv6;
    nextPol.members[idx] = updated;
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { policy: nextPol, note: props.draft.note || '', requireValid: true },
    });
    await editDlg.value?.close();
    toast(t('Updated draft member {0}', name));
    emit('saved', saved);
  } catch (err) {
    editDlg.value?.setError(err.message);
  } finally {
    savingMember.value = false;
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
    <PolicyMembersTable
      v-if="!requestsOnly && draft"
      :members="draft.policy?.members || []"
      :labels="memberTableLabels"
      :framed="true"
      @edit="openEditMember"
      @remove="removeDraftMember"
      @setup-exit="openExitSetup"
    />

    <!-- EDIT DRAFT MEMBER DIALOG -->
    <PolicyMemberEditDialog
      ref="editDlg"
      :labels="memberEditLabels"
      :busy="savingMember"
      @save="submitEditMember"
      @copy="(_txt, lbl) => toast(lbl ? t('{0} copied', lbl) : t('Copied'))"
      @copy-error="() => toast(t('Copy failed'), true)"
    />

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
.empty-note { margin-top: 10px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
</style>
