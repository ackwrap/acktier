<script setup>
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import PolicyExitDialog from '../../shared/PolicyExitDialog.vue';
import PolicyMemberEditDialog from '../../shared/PolicyMemberEditDialog.vue';
import { policyWithIPv4Exit } from '../../shared/exit_policy.js';
import { policyVersionText } from '../../shared/policy_version.js';
import { api, confirmAction, fmtRelative, toast } from './lib/api.js';
import { t } from './lib/i18n.js';
import CenterMetrics from './CenterMetrics.vue';
import CopyPill from './components/CopyPill.vue';
import NodeActionModals from './components/NodeActionModals.vue';
import NodeDetailCard from './components/NodeDetailCard.vue';
import { useCenterOverview } from './useCenterOverview.js';

const props = defineProps({
  navTo: { type: Function, required: true },
  selectedKey: { type: String, default: '' },
  updateChrome: { type: Function, required: true },
  isManaged: Boolean,
});

const { data: overview, reload: reloadOverview } = useCenterOverview(props.updateChrome);
const modalsRef = ref(null);
const memberEditDlg = ref(null);
const exitDlg = ref(null);
const savingMember = ref(false);
const memberBaseVersion = ref('');
const rowBusyKey = ref('');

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

const exitLabels = computed(() => ({
  title: t('Set up IPv4 exit'),
  hint: t('Adds public Internet access through approved exits and DNS for this device. Existing ACL rules still apply.'),
  sources: t('Devices to grant access'),
  cancel: t('Cancel'),
  add: t('Apply now'),
}));

const metrics = computed(() => {
  const counts = overview.value?.counts || {};
  return [
    { label: t('Signed members'), value: counts.members || 0, icon: 'members', href: '#nodes/status:member' },
    { label: t('Online members'), value: counts.membersOnline || 0, icon: 'online' },
    { label: t('Pending join requests'), value: counts.requests || 0, icon: 'requests', tone: '#3b82f6', href: '#requests' },
    { label: t('Tracked devices'), value: counts.records || 0, icon: 'members', tone: 'var(--status-mesh)' },
  ];
});

const isFilter = computed(() => props.selectedKey.startsWith('status:'));
const detailKey = computed(() => (isFilter.value ? '' : props.selectedKey));

const status = ref(props.selectedKey.startsWith('status:') ? props.selectedKey.slice('status:'.length) : '');
const system = ref('');
const tag = ref('');
const seen = ref('');
const route = ref('');
const filtersOpen = ref(false);
const searchInput = ref('');
const searchQuery = ref('');
const page = ref(1);
const pageSize = 20;
const revision = ref(0);
const list = shallowRef(null);
const loading = ref(true);
const listError = ref('');
const detailObj = shallowRef(null);
const detailError = ref('');

let searchTimer = null;
watch(searchInput, (val) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    searchQuery.value = val.trim();
    page.value = 1;
  }, 180);
});
onBeforeUnmount(() => clearTimeout(searchTimer));

watch(() => props.selectedKey, (next) => {
  if (next.startsWith('status:')) {
    status.value = next.slice('status:'.length);
    page.value = 1;
  }
});

const statusTabs = computed(() => [
  { value: '', label: t('All nodes') },
  { value: 'member', label: t('Signed members') },
  { value: 'request', label: t('Pending requests') },
  { value: 'revoked', label: t('Revoked') },
]);

const query = computed(() => new URLSearchParams({
  q: searchQuery.value,
  status: status.value,
  os: system.value,
  tag: tag.value,
  seen: seen.value,
  route: route.value,
  page: String(page.value),
  size: String(pageSize),
}).toString());

const filterCount = computed(() => [system.value, tag.value, seen.value, route.value].filter(Boolean).length);
const pageCount = computed(() => Math.max(1, Math.ceil((list.value?.total || 0) / pageSize)));

function clearFilters() {
  system.value = tag.value = seen.value = route.value = '';
  page.value = 1;
}

watch([query, revision], async ([params], _, onCleanup) => {
  const controller = new AbortController();
  onCleanup(() => controller.abort());
  loading.value = true;
  listError.value = '';
  try {
    list.value = await api(`nodes?${params}`, { signal: controller.signal });
    if (page.value > pageCount.value) page.value = pageCount.value;
  } catch (err) {
    if (!controller.signal.aborted) {
      list.value = null;
      listError.value = err.message;
    }
  } finally {
    if (!controller.signal.aborted) loading.value = false;
  }
}, { immediate: true });

watch([detailKey, revision], async ([key], _, onCleanup) => {
  detailObj.value = null;
  detailError.value = '';
  if (!key) return;
  const controller = new AbortController();
  onCleanup(() => controller.abort());
  try {
    detailObj.value = await api(`nodes/${encodeURIComponent(key)}`, { signal: controller.signal });
  } catch (err) {
    if (!controller.signal.aborted) detailError.value = err.message;
  }
}, { immediate: true });

const rows = computed(() => (list.value?.items || []).map((node) => {
  const identity = node.status === 'member'
    ? { label: t('Signed #{0}', node.memberId), tone: 'ok' }
    : node.status === 'revoked'
      ? { label: t('Revoked'), tone: 'err' }
      : { label: t('Awaiting approval'), tone: 'warn' };
  const routes = [...(node.advertisedRoutes || []), ...(node.approvedRoutes || [])];
  return {
    ...node,
    displayName: node.name || node.hostname || t('Unnamed node'),
    platform: node.os || t('Unknown OS'),
    href: `#nodes/${encodeURIComponent(node.nodeKey)}`,
    selected: detailKey.value === node.nodeKey,
    identity,
    hasSubnet: routes.some((r) => !r.endsWith('/0')),
    hasExit: routes.some((r) => r.endsWith('/0')),
  };
}));

async function openRowRoutes(node) {
  try {
    const full = await api(`nodes/${encodeURIComponent(node.nodeKey)}`);
    if (full?.signed && !full.flags?.revoked) modalsRef.value?.openRouteEditor(full);
  } catch (err) {
    listError.value = err.message;
  }
}

async function openEditMember(node) {
  if (savingMember.value) return;
  savingMember.value = true;
  try {
    const detail = await api(`nodes/${encodeURIComponent(node.nodeKey)}`);
    if (!detail?.signed || detail.flags?.revoked) return;
    memberBaseVersion.value = policyVersionText(detail.authorization?.versionText ?? detail.authorization?.version);
    memberEditDlg.value?.open({ ...detail.signed, nodeKey: detail.nodeKey });
  } catch (err) {
    toast(err.message, true);
  } finally {
    savingMember.value = false;
  }
}

async function submitEditMember({ nodeKey, name, ipv4, ipv6, tags, routes }) {
  if (savingMember.value) return;
  savingMember.value = true;
  try {
    const res = await api(`nodes/${encodeURIComponent(nodeKey)}/member`, {
      method: 'PUT',
      body: { name, ipv4, ipv6: ipv6 || '', tags, routes, baseVersion: memberBaseVersion.value },
    });
    await memberEditDlg.value?.close();
    toast(t('Updated member {0} (v{1})', res.member?.name || name, res.versionText || res.version));
    handleRefresh();
  } catch (err) {
    memberEditDlg.value?.setError(err.message);
  } finally {
    savingMember.value = false;
  }
}

async function openSetupExit(node) {
  try {
    const act = await api('policy/active');
    if (act?.policySourceAvailable === false) {
      throw new Error(t('The active policy source is unavailable. Import the complete policy.json before making changes.'));
    }
    const pol = act?.policy;
    if (!pol?.members?.length) return;
    const member = pol.members.find((m) => m.nodeKey === node.nodeKey);
    if (!member) return;
    exitDlg.value?.open(member, pol.members, async (selected) => {
      const nextPolicy = policyWithIPv4Exit(pol, member.nodeKey, selected);
      if (!nextPolicy) throw new Error(t('Check the selected devices and any conflicting host aliases.'));
      if (nextPolicy === pol) return;
      const res = await api('policy/active', {
        method: 'PUT',
        body: {
          baseVersion: policyVersionText(act.authorization?.versionText ?? act.authorization?.version),
          policy: nextPolicy,
          action: 'member.exit_setup',
        },
      });
      toast(`${t('IPv4 exit configured')} (v${res.versionText || res.version})`);
      handleRefresh();
    });
  } catch (err) {
    toast(err.message, true);
  }
}

function quickApproveNode(node) {
  if (!props.isManaged || rowBusyKey.value) return;
  modalsRef.value?.openEnrollment(node, true);
}

async function revokeOrRejectNode(node) {
  if (rowBusyKey.value) return;
  const label = node.displayName || node.hostname || node.nodeKey.slice(0, 18);
  const isMember = node.status === 'member';
  const ok = await confirmAction({
    title: props.isManaged && isMember ? t('Revoke & remove') : !isMember ? t('Reject join request') : t('Revoke coordination key'),
    message: props.isManaged && isMember ? t('Revoke and remove {0} now?', label) : t('Reject and block {0}?', label),
    detail: props.isManaged && isMember
      ? t('This immediately disconnects the node, revokes its public key, and removes it from the signed policy across the network.')
      : t('The center immediately rejects future registrations for this public key.'),
    confirmText: props.isManaged && isMember ? t('Revoke & remove') : t('Reject'),
  });
  if (!ok) return;
  rowBusyKey.value = node.nodeKey;
  try {
    const res = await api(`nodes/${encodeURIComponent(node.nodeKey)}/revoke`, { method: 'POST' });
    toast(res?.removedFromPolicy
      ? t('Node revoked and removed from policy (v{0})', res.versionText || res.version)
      : t(isMember ? 'Node coordination key revoked' : 'Join request rejected'));
    handleRefresh();
  } catch (err) {
    toast(err.message, true);
  } finally {
    rowBusyKey.value = '';
  }
}

function handleRefresh() {
  revision.value += 1;
  reloadOverview();
}
</script>

<template>
  <div class="admin-view nodes-view">
    <CenterMetrics :items="metrics" />

    <div v-if="detailError" class="callout-banner err" role="alert">{{ detailError }}</div>
    <NodeDetailCard
      v-if="detailObj"
      :detail="detailObj"
      :can-rename="isManaged"
      @refresh="handleRefresh"
      @quick-approve="quickApproveNode"
      @enroll="(req) => modalsRef?.openEnrollment(req)"
      @edit-member="openEditMember"
      @setup-exit="openSetupExit"
      @edit-routes="(d) => modalsRef?.openRouteEditor(d)"
      @import-inventory="(k, inv) => modalsRef?.openInventory(k, inv)"
    />

    <section class="sheet pane-block">
      <div class="nodes-toolbar">
        <div class="seg-control" role="group" :aria-label="t('Node status')">
          <button
            v-for="tab in statusTabs"
            :key="tab.value"
            type="button"
            class="seg-option"
            :class="{ active: status === tab.value }"
            @click="status = tab.value; page = 1"
          >
            {{ tab.label }}
          </button>
        </div>

        <div class="nodes-search-ops">
          <input
            v-model="searchInput"
            type="search"
            class="field-input nodes-search"
            :placeholder="t('Search by name, IP, or public key…')"
            :aria-label="t('Search nodes')"
          />
          <button type="button" class="btn btn-sm" @click="filtersOpen = !filtersOpen">
            {{ filterCount ? `${t('Filters')} (${filterCount})` : t('Filters') }}
          </button>
        </div>
      </div>

      <div v-if="filtersOpen" class="adv-filters">
        <div class="field-group">
          <label class="field-label" for="nf-os">{{ t('Operating system') }}</label>
          <select id="nf-os" v-model="system" class="field-select" @change="page = 1">
            <option value="">{{ t('All') }}</option>
            <option v-for="os in list?.filters?.os || []" :key="os" :value="os">{{ os }}</option>
          </select>
        </div>
        <div class="field-group">
          <label class="field-label" for="nf-tag">{{ t('Signed tag') }}</label>
          <select id="nf-tag" v-model="tag" class="field-select" @change="page = 1">
            <option value="">{{ t('All') }}</option>
            <option v-for="tg in list?.filters?.tags || []" :key="tg" :value="tg">{{ tg }}</option>
          </select>
        </div>
        <div class="field-group">
          <label class="field-label" for="nf-seen">{{ t('Connection status') }}</label>
          <select id="nf-seen" v-model="seen" class="field-select" @change="page = 1">
            <option value="">{{ t('All') }}</option>
            <option value="online">{{ t('Online') }}</option>
            <option value="offline">{{ t('Offline') }}</option>
            <option value="unreported">{{ t('No report') }}</option>
          </select>
        </div>
        <div class="field-group">
          <label class="field-label" for="nf-rt">{{ t('Route status') }}</label>
          <select id="nf-rt" v-model="route" class="field-select" @change="page = 1">
            <option value="">{{ t('All') }}</option>
            <option value="subnet">{{ t('Subnet routes') }}</option>
            <option value="exit">{{ t('Exit routes') }}</option>
            <option value="review">{{ t('Routes need review') }}</option>
          </select>
        </div>
        <button v-if="filterCount" type="button" class="btn-link danger" @click="clearFilters">{{ t('Clear') }}</button>
      </div>

      <div v-if="listError" class="callout-banner err" role="alert">{{ listError }}</div>
      <p v-else-if="loading && !list" class="sec-desc">{{ t('Loading nodes…') }}</p>
      <div v-else-if="rows.length" class="table-wrapper nodes-tbl" tabindex="0" role="region" :aria-label="t('Nodes')">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Node') }}</th>
              <th scope="col">{{ t('Identity') }}</th>
              <th scope="col">{{ t('Overlay IPv4') }}</th>
              <th scope="col">{{ t('Heartbeat') }}</th>
              <th scope="col">{{ t('Routes') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="node in rows" :key="node.nodeKey" :class="{ 'row-selected': node.selected }">
              <th scope="row">
                <a class="node-link" :href="node.href">{{ node.displayName }}</a>
                <div class="sec-desc">{{ node.platform }}</div>
              </th>
              <td>
                <span class="state-pill" :class="node.identity.tone">{{ node.identity.label }}</span>
              </td>
              <td>
                <CopyPill v-if="node.ipv4" :text="node.ipv4" :label="t('Copy overlay IPv4')" />
                <span v-else class="sec-desc">—</span>
              </td>
              <td>
                <span class="hb-row">
                  <span class="dot" :class="node.online ? 'ok' : ''"></span>
                  <span>{{ node.online ? t('Online') : t('Offline') }}</span>
                  <span v-if="node.online && node.controlMapPath === 'relay' && node.controlViaRelay" class="state-pill warn">{{ t('Control via {0}', node.controlViaRelay) }}</span>
                  <span v-if="node.lastSeen" class="sec-desc">· {{ fmtRelative(node.lastSeen) }}</span>
                </span>
              </td>
              <td>
                <div class="chip-row">
                  <span v-if="node.hasExit" class="state-pill ok">EXIT</span>
                  <span v-if="node.hasSubnet" class="mini-chip">SUBNET</span>
                  <span v-if="node.routesReview" class="state-pill warn">{{ t('Review') }}</span>
                  <span v-if="!node.hasExit && !node.hasSubnet" class="sec-desc">—</span>
                </div>
              </td>
              <td>
                <div class="row-ops">
                  <a class="btn-link accent" :href="node.href">{{ t('Details') }}</a>
                  <template v-if="node.status === 'request'">
                    <button
                      v-if="isManaged"
                      type="button"
                      class="btn-link accent"
                      :disabled="rowBusyKey === node.nodeKey"
                      @click="quickApproveNode(node)"
                    >
                      {{ t('Quick approve') }}
                    </button>
                    <button
                      type="button"
                      class="btn-link"
                      :disabled="rowBusyKey === node.nodeKey"
                      @click="modalsRef?.openEnrollment(node)"
                    >
                      {{ isManaged ? t('Customize…') : t('Review enrollment') }}
                    </button>
                    <button
                      type="button"
                      class="btn-link danger"
                      :disabled="rowBusyKey === node.nodeKey"
                      @click="revokeOrRejectNode(node)"
                    >
                      {{ t('Reject') }}
                    </button>
                  </template>
                  <template v-else-if="node.status === 'member'">
                    <button v-if="isManaged" type="button" class="btn-link accent" @click="openEditMember(node)">
                      {{ t('Edit') }}
                    </button>
                    <button type="button" class="btn-link" @click="openRowRoutes(node)">
                      {{ t('Routes') }}
                    </button>
                    <button v-if="isManaged" type="button" class="btn-link" @click="openSetupExit(node)">
                      {{ t('Exit') }}
                    </button>
                    <button v-if="isManaged" type="button" class="btn-link danger" :disabled="rowBusyKey === node.nodeKey" @click="revokeOrRejectNode(node)">
                      {{ t('Remove') }}
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc">{{ t('No nodes match the filters.') }}</p>

      <div v-if="list && list.total > 0" class="pager-row">
        <span class="sec-desc">{{ t('{0} total · Page {1} of {2}', list.total, page, pageCount) }}</span>
        <div v-if="pageCount > 1" class="pager-btns">
          <button type="button" class="btn btn-sm" :disabled="page <= 1" @click="page -= 1">{{ t('Previous') }}</button>
          <button type="button" class="btn btn-sm" :disabled="page >= pageCount" @click="page += 1">{{ t('Next') }}</button>
        </div>
      </div>
    </section>

    <PolicyMemberEditDialog
      ref="memberEditDlg"
      :labels="memberEditLabels"
      :busy="savingMember"
      @save="submitEditMember"
      @copy="(_txt, lbl) => toast(lbl ? t('{0} copied', lbl) : t('Copied'))"
      @copy-error="() => toast(t('Copy failed'), true)"
    />
    <PolicyExitDialog ref="exitDlg" :labels="exitLabels" />
    <NodeActionModals ref="modalsRef" :is-managed="isManaged" @nav="navTo" @saved="handleRefresh" />
  </div>
</template>

<style scoped>
.nodes-toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.nodes-search-ops { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.nodes-search { width: min(280px, 100%); height: 32px; font-size: 0.8rem; }
.adv-filters {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px;
  margin-top: 12px; padding: 12px; border-radius: 10px;
  background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); align-items: end;
}
.nodes-tbl { margin-top: 12px; }
.row-selected { background: color-mix(in srgb, var(--accent) 8%, transparent); }
.node-link { color: var(--text-main); font-weight: 700; text-decoration: none; }
.node-link:hover { color: var(--accent); text-decoration: underline; }
.hb-row { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.row-ops { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
.pager-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.pager-btns { display: flex; gap: 8px; }
</style>
