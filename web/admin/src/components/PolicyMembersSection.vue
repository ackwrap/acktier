<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import PolicyExitDialog from '../../../shared/PolicyExitDialog.vue';
import PolicyMemberEditDialog from '../../../shared/PolicyMemberEditDialog.vue';
import PolicyMembersTable from '../../../shared/PolicyMembersTable.vue';
import { policyWithIPv4Exit } from '../../../shared/exit_policy.js';
import CopyPill from './CopyPill.vue';
import NodeActionModals from './NodeActionModals.vue';
import { api, confirmAction, fmtRelative, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  policy: { type: Object, default: null },
  baseVersion: { type: String, required: true },
  applying: { type: Boolean, default: false },
  requestsOnly: { type: Boolean, default: false },
  isManaged: Boolean,
  applyPolicy: { type: Function, required: true },
});

const emit = defineEmits(['approved', 'nav']);

const modalsRef = ref(null);
const editDlg = ref(null);
const exitDlg = ref(null);
const savingMember = ref(false);
const memberEditVersion = ref('');

const exitLabels = computed(() => ({
  title: t('Set up IPv4 exit'),
  hint: t('Adds public Internet access through approved exits and DNS for this device. Existing ACL rules still apply.'),
  sources: t('Devices to grant access'),
  cancel: t('Cancel'),
  add: t('Apply now'),
}));

const memberTableLabels = computed(() => ({
  title: t('Authorized members'),
  searchPlaceholder: t('Search by name, IP, tag, or route…'),
  colNode: t('Node'),
  colOverlay: t('Overlay IPv4'),
  colTags: t('Authorized ACL tags'),
  colRoutes: t('Routes'),
  colActions: t('Actions'),
  setupExit: exitLabels.value.title,
  exitShort: t('Exit'),
  edit: t('Edit'),
  remove: t('Remove'),
  empty: t('No authorized members yet.'),
  emptyNoMatch: t('No matching nodes'),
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
  save: t('Save & apply'),
  copy: t('Copy'),
  copied: t('Copied'),
}));

const reqTableLabels = computed(() => ({
  '--label-2': JSON.stringify(t('Node public key')),
  '--label-3': JSON.stringify(t('Advertised routes')),
  '--label-4': JSON.stringify(t('Last seen')),
  '--label-5': JSON.stringify(t('Actions')),
}));

// Pending Join Requests
const reqList = ref([]);
const reqTotal = ref(0);
const reqPage = ref(1);
const reqSearch = ref('');
const requestQuery = ref('');
const reqLoading = ref(false);
const reqBusyKey = ref('');
const reqErr = ref('');
const onlineByKey = ref({});
const pageSize = 15;
let requestLoad = null;

const reqPages = computed(() => Math.max(1, Math.ceil(reqTotal.value / pageSize)));

async function loadRequests() {
  requestLoad?.abort();
  const request = new AbortController();
  requestLoad = request;
  reqLoading.value = true;
  reqErr.value = '';
  try {
    const params = new URLSearchParams({ q: requestQuery.value, page: String(reqPage.value), size: String(pageSize) });
    const [res, nodesRes] = await Promise.all([
      api(`requests?${params}`, { signal: request.signal }),
      api('nodes?size=200', { signal: request.signal }).catch(() => null),
    ]);
    if (request.signal.aborted) return;
    reqList.value = res.items || [];
    reqTotal.value = res.total || 0;
    if (reqPage.value > reqPages.value) reqPage.value = reqPages.value;
    if (nodesRes?.items) {
      const map = {};
      for (const n of nodesRes.items) map[n.nodeKey] = Boolean(n.online);
      onlineByKey.value = map;
    }
  } catch (err) {
    if (!request.signal.aborted) reqErr.value = err.message;
  } finally {
    if (requestLoad === request && !request.signal.aborted) {
      requestLoad = null;
      reqLoading.value = false;
    }
  }
}

function refreshRequests() {
  requestQuery.value = reqSearch.value.trim();
  if (reqPage.value === 1) {
    void loadRequests();
  } else {
    requestLoad?.abort();
    reqPage.value = 1;
  }
}

function quickApprove(req) {
  if (!props.isManaged || reqBusyKey.value) return;
  modalsRef.value?.openEnrollment(req, true);
}

async function rejectRequest(req) {
  if (reqBusyKey.value) return;
  const label = req.hostname || req.nodeKey.slice(0, 18);
  const ok = await confirmAction({
    title: t('Reject join request'),
    message: t('Reject and block {0}?', label),
    detail: t('This revokes the device public key so it cannot submit further join requests.'),
    confirmText: t('Reject'),
  });
  if (!ok) return;
  reqBusyKey.value = req.nodeKey;
  try {
    await api(`nodes/${encodeURIComponent(req.nodeKey)}/revoke`, { method: 'POST' });
    toast(t('Join request rejected'));
    await loadRequests();
    emit('approved');
  } catch (err) {
    toast(err.message, true);
  } finally {
    reqBusyKey.value = '';
  }
}

watch(reqPage, loadRequests);
onMounted(loadRequests);
onBeforeUnmount(() => requestLoad?.abort());

function openEditMember(member) {
  memberEditVersion.value = props.baseVersion;
  editDlg.value?.open(member);
}

function openExitSetup(member) {
  if (!props.policy) return;
  exitDlg.value?.open(member, props.policy.members || [], async (selected) => {
    const nextPolicy = policyWithIPv4Exit(props.policy, member.nodeKey, selected);
    if (!nextPolicy) throw new Error(t('Check the selected devices and any conflicting host aliases.'));
    if (nextPolicy === props.policy) return;
    await props.applyPolicy(nextPolicy, 'member.exit_setup', {
      successMsg: t('IPv4 exit configured'),
      silentError: true,
    });
  });
}

async function submitEditMember({ nodeKey, name, ipv4, ipv6, tags, routes }) {
  if (!props.policy || savingMember.value) return;
  savingMember.value = true;
  try {
    const nextPol = JSON.parse(JSON.stringify(props.policy));
    const idx = (nextPol.members || []).findIndex((m) => m.nodeKey === nodeKey);
    if (idx < 0) throw new Error(t('Member not found in policy.'));
    const updated = { ...nextPol.members[idx], name, ipv4, tags, routes };
    if (ipv6) updated.ipv6 = ipv6;
    else delete updated.ipv6;
    nextPol.members[idx] = updated;
    await props.applyPolicy(nextPol, 'member.update', {
      baseVersion: memberEditVersion.value,
      successMsg: t('Updated member {0}', name),
      silentError: true,
    });
    await editDlg.value?.close();
  } catch (err) {
    editDlg.value?.setError(err.message);
  } finally {
    savingMember.value = false;
  }
}

async function removeMember(member) {
  if (!props.policy || props.applying) return;
  const ok = await confirmAction({
    title: t('Remove member'),
    message: t('Remove {0} from the network?', member.name),
    detail: props.isManaged
      ? t('This signs and broadcasts a new policy immediately, revoking data-plane access for {0}.', member.name)
      : t('Export and sign policy.json offline to publish this removal.'),
    confirmText: t('Remove'),
  });
  if (!ok) return;
  const nextPol = JSON.parse(JSON.stringify(props.policy));
  nextPol.members = (nextPol.members || []).filter((m) => m.nodeKey !== member.nodeKey);
  await props.applyPolicy(nextPol, 'member.remove', {
    successMsg: t('Removed member {0}', member.name),
  });
}

async function onRequestApproved(customOfflineMember) {
  await loadRequests();
  if (customOfflineMember && !props.isManaged && props.policy) {
    const nextPol = JSON.parse(JSON.stringify(props.policy));
    nextPol.members = [...(nextPol.members || []), customOfflineMember];
    await props.applyPolicy(nextPol, 'member.approve');
    return;
  }
  emit('approved');
}
</script>

<template>
  <div class="members-section">
    <!-- Pending Join Requests (compact single-row bar when idle, full table when active) -->
    <section class="sheet pane-block" :class="{ 'idle-req-bar': !reqList.length && !reqSearch.trim() && !reqErr }">
      <div class="sec-head-row">
        <div class="req-title-wrap">
          <h3 class="sub-heading">
            {{ t('Pending join requests') }}
            <span class="req-badge num" :class="{ 'has-pending': reqTotal > 0 }">{{ reqTotal }}</span>
          </h3>
          <p v-if="reqList.length || reqSearch.trim() || reqErr" class="sec-desc">{{ t('Verify the public key before granting access.') }}</p>
          <span v-else class="sec-desc idle-req-note">· {{ t('No pending join requests.') }}</span>
        </div>
        <div class="req-tools">
          <input
            v-if="reqList.length || reqSearch.trim()"
            v-model="reqSearch"
            type="search"
            class="field-input req-search"
            :placeholder="t('Search by reported hostname, OS, or node public key…')"
            @keydown.enter.prevent="refreshRequests"
          />
          <button type="button" class="btn btn-sm" :disabled="reqLoading" @click="refreshRequests">{{ t('Refresh') }}</button>
        </div>
      </div>

      <div v-if="reqErr" class="callout-banner err" role="alert">{{ reqErr }}</div>
      <div v-else-if="reqList.length" class="table-wrapper req-tbl" tabindex="0" role="region" :aria-label="t('Pending join requests')">
        <table class="mesh-table num" :style="reqTableLabels">
          <thead>
            <tr>
              <th scope="col">{{ t('Device') }}</th>
              <th scope="col">{{ t('Node public key') }}</th>
              <th scope="col">{{ t('Advertised routes') }}</th>
              <th scope="col">{{ t('Last seen') }}</th>
              <th scope="col" class="ta-r">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="req in reqList" :key="req.nodeKey">
              <th scope="row">
                <div>{{ req.hostname || t('Unnamed node') }}</div>
                <div class="sec-desc">{{ req.os || t('Unknown OS') }}</div>
              </th>
              <td>
                <CopyPill :text="req.nodeKey" :label="t('Copy requesting node\'s public key')" truncate />
              </td>
              <td>
                <div v-if="req.advertisedRoutes?.length" class="chip-row">
                  <code v-for="rt in req.advertisedRoutes" :key="rt" class="mini-chip">{{ rt }}</code>
                </div>
                <span v-else class="sec-desc">—</span>
              </td>
              <td class="num">{{ req.lastSeen ? fmtRelative(req.lastSeen) : '—' }}</td>
              <td class="ta-r">
                <div class="req-row-ops">
                  <button
                    v-if="isManaged"
                    type="button"
                    class="btn btn-primary btn-sm"
                    :disabled="reqLoading || reqBusyKey === req.nodeKey"
                    @click="quickApprove(req)"
                  >
                    {{ t('Quick approve') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    :class="{ 'btn-primary': !isManaged }"
                    :disabled="reqLoading || reqBusyKey === req.nodeKey"
                    @click="modalsRef?.openEnrollment(req)"
                  >
                    {{ isManaged ? t('Customize…') : t('Review enrollment') }}
                  </button>
                  <button
                    type="button"
                    class="btn-link danger"
                    :disabled="reqLoading || reqBusyKey === req.nodeKey"
                    @click="rejectRequest(req)"
                  >
                    {{ t('Reject') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else-if="reqSearch.trim()" class="sec-desc empty-note">{{ t('No matching nodes') }}</p>

      <div v-if="reqPages > 1" class="pager-row">
        <span class="sec-desc">{{ t('{0} total · Page {1} of {2}', reqTotal, reqPage, reqPages) }}</span>
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" :disabled="reqPage <= 1" @click="reqPage -= 1">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="reqPage >= reqPages" @click="reqPage += 1">{{ t('Next') }}</button>
        </div>
      </div>
    </section>

    <!-- Authorized Members -->
    <PolicyMembersTable
      v-if="!requestsOnly && policy"
      :members="policy.members || []"
      :online-by-key="onlineByKey"
      :labels="memberTableLabels"
      :framed="true"
      @edit="openEditMember"
      @remove="removeMember"
      @setup-exit="openExitSetup"
    />

    <PolicyMemberEditDialog
      ref="editDlg"
      :labels="memberEditLabels"
      :busy="savingMember"
      @save="submitEditMember"
      @copy="(_txt, lbl) => toast(lbl ? t('{0} copied', lbl) : t('Copied'))"
      @copy-error="() => toast(t('Copy failed'), true)"
    />

    <PolicyExitDialog ref="exitDlg" :labels="exitLabels" />
    <NodeActionModals ref="modalsRef" :is-managed="isManaged" :policy="policy" @nav="(r) => emit('nav', r)" @saved="onRequestApproved" />
  </div>
</template>

<style scoped>
.members-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.idle-req-bar { padding-block: 11px; }
.req-title-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.idle-req-bar .req-title-wrap { flex-direction: row; }
.members-section section:not(.idle-req-bar) .req-title-wrap { flex-direction: column; align-items: flex-start; gap: 2px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; display: inline-flex; align-items: center; gap: 6px; }
.req-badge {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 20px; height: 20px; padding: 0 6px; border-radius: 999px; font-size: 0.72rem; font-weight: 700;
  background: color-mix(in srgb, var(--text-main) 8%, transparent); color: var(--text-muted);
}
.req-badge.has-pending {
  background: color-mix(in srgb, var(--status-warn) 18%, transparent); color: var(--status-warn);
}
.idle-req-note { font-size: 0.8rem; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.req-tools { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; max-width: 100%; }
.req-tools .btn { flex-shrink: 0; white-space: nowrap; }
.req-search { width: 240px; flex: 0 1 240px; min-width: 140px; height: 32px; font-size: 0.8rem; }
.req-tbl { margin-top: 14px; }
.ta-r { text-align: right; }
.ta-r .btn { white-space: nowrap; }
.req-row-ops { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; white-space: nowrap; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; }
.empty-note { margin-top: 10px; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
</style>
