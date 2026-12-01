<script setup>
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import { api, copyableCode, createSearchInput, fmtRelative, fmtTime } from '/admin/assets/api.js';
import { translateMessage as t } from '/admin/assets/i18n.js';
import { buildNodeDetailCard } from '/admin/assets/views_nodes.js';
import { openAddMemberModal } from '/admin/assets/views_overview.js';
import { vDomNodes } from './dom-nodes.js';

const props = defineProps({
  navTo: { type: Function, required: true },
  selectedKey: { type: String, default: '' },
});
const isFilter = props.selectedKey.startsWith('status:');
const detailKey = isFilter ? '' : props.selectedKey;
const status = ref(isFilter ? props.selectedKey.slice('status:'.length) : '');
const system = ref('');
const tag = ref('');
const seen = ref('');
const route = ref('');
const filtersOpen = ref(false);
const searchQuery = ref('');
const page = ref(1);
const pageSize = 20;
const revision = ref(0);
const list = shallowRef(null);
const loading = ref(true);
const listError = ref('');
const detail = shallowRef([]);
const detailError = ref('');
const actionError = ref('');
let openingReview = false;
const actionController = new AbortController();
onBeforeUnmount(() => actionController.abort());

const filters = [
  { value: '', label: t('All nodes') },
  { value: 'member', label: t('Signed members') },
  { value: 'request', label: t('Pending requests') },
  { value: 'revoked', label: t('Revoked') },
];
const searchNodes = [createSearchInput({
  placeholder: t('Search by name, IP, or public key…'),
  ariaLabel: t('Search nodes'),
  onSearch: (value) => {
    searchQuery.value = value;
    page.value = 1;
  },
})];

function selectFilter(value) {
  status.value = value;
  page.value = 1;
}

const query = computed(() => new URLSearchParams({
  q: searchQuery.value, status: status.value, os: system.value, tag: tag.value,
  seen: seen.value, route: route.value, page: String(page.value), size: String(pageSize),
}).toString());
const filterCount = computed(() => [system.value, tag.value, seen.value, route.value].filter(Boolean).length);
const pageCount = computed(() => Math.max(1, Math.ceil((list.value?.total || 0) / pageSize)));

function clearFilters() {
  system.value = tag.value = seen.value = route.value = '';
  page.value = 1;
}

watch([query, revision], async ([params], _, onCleanup) => {
  const controller = new AbortController();
  const { signal } = controller;
  onCleanup(() => controller.abort());
  loading.value = true;
  listError.value = '';
  actionError.value = '';
  try {
    list.value = await api(`nodes?${params}`, { signal });
    if (page.value > pageCount.value) page.value = pageCount.value;
  } catch (err) {
    if (!signal.aborted) {
      list.value = null;
      listError.value = err.message;
    }
  } finally {
    if (!signal.aborted) loading.value = false;
  }
}, { immediate: true });

if (detailKey) {
  watch(revision, async (_, __, onCleanup) => {
    const controller = new AbortController();
    const { signal } = controller;
    onCleanup(() => controller.abort());
    detailError.value = '';
    try {
      const node = await api(`nodes/${encodeURIComponent(detailKey)}`, { signal });
      detail.value = [buildNodeDetailCard(node, props.navTo, () => { revision.value++; })];
    } catch (err) {
      if (!signal.aborted) {
        detail.value = [];
        detailError.value = err.message;
      }
    }
  }, { immediate: true });
}

const rows = computed(() => (list.value?.items || []).map((node) => {
  const identity = node.status === 'member'
    ? { label: t('Signed #{0}', node.memberId), tone: 'ok' }
    : node.status === 'revoked'
      ? { label: t('Revoked'), tone: 'err' }
      : { label: t('Awaiting approval'), tone: 'warn' };
  const reported = node.advertisedRoutes || [];
  const approved = node.approvedRoutes || [];
  const routes = [...reported, ...approved];
  return {
    ...node,
    name: node.name || node.hostname || t('Unnamed node'),
    platform: (node.os || t('Unknown OS')) + (node.name && node.hostname && node.name !== node.hostname
      ? t(' · reported as {0}', node.hostname) : ''),
    href: `#nodes/${encodeURIComponent(node.nodeKey)}`,
    identity,
    hasSubnet: routes.some((route) => !route.endsWith('/0')),
    hasExit: routes.some((route) => route.endsWith('/0')),
    reviewRoutes: node.routesReview,
    addressNodes: node.ipv4 ? [copyableCode(node.ipv4, t('Copy overlay IPv4'))] : [],
  };
}));

async function reviewEnrollment(node, event) {
  if (openingReview) return;
  actionError.value = '';
  openingReview = true;
  try {
    await openAddMemberModal(node, props.navTo, { signal: actionController.signal, trigger: event.currentTarget });
  } catch (err) {
    if (!actionController.signal.aborted) actionError.value = err.message;
  } finally {
    openingReview = false;
  }
}
</script>

<template>
  <div class="admin-view nodes-view">
    <header class="page-head node-page-head">
      <h1>{{ t('Devices') }}</h1>
      <p>{{ t('Review pending devices and open device details to manage subnet and exit routes.') }}</p>
      <a class="btn secondary" href="#requests">{{ t('Join requests') }}</a>
    </header>

    <template v-if="detailKey">
      <div v-if="detailError" class="callout error icon-start" role="alert">{{ detailError }}</div>
      <div v-else-if="detail.length" v-dom-nodes="detail"></div>
      <p v-else class="empty-state" role="status">{{ t('Loading node details…') }}</p>
    </template>

    <section class="node-inventory" :aria-busy="loading">
      <component is="search" class="node-inventory-toolbar" :aria-label="t('Search nodes')">
        <div class="node-inventory-search" v-dom-nodes="searchNodes"></div>
        <button
          id="node-filter-toggle"
          type="button"
          class="btn secondary node-filter-toggle"
          aria-controls="node-inventory-filters"
          :aria-expanded="filtersOpen"
          @click="filtersOpen = !filtersOpen"
        >{{ t('Device filters') }} <span v-if="filterCount" class="badge accent">{{ filterCount }}</span></button>
        <div class="segmented" role="group" :aria-label="t('Filter by node status')">
          <button
            v-for="filter in filters"
            :key="filter.value"
            type="button"
            class="seg-btn"
            :aria-pressed="filter.value === status"
            @click="selectFilter(filter.value)"
          >{{ filter.label }}</button>
        </div>
        <span class="node-result-count muted" role="status">{{ list ? t('Devices: {0}', list.total) : '' }}</span>
      </component>
      <div
        id="node-inventory-filters"
        class="management-filters node-filter-panel"
        role="region"
        aria-labelledby="node-filter-toggle"
        :hidden="!filtersOpen"
      >
        <div class="management-filter-grid">
          <label class="field">
            <span>{{ t('Operating system') }}</span>
            <select v-model="system" name="os" @change="page = 1">
              <option value="">{{ t('Any OS') }}</option>
              <option v-for="item in list?.filters?.systems" :key="item" :value="item">{{ item }}</option>
            </select>
          </label>
          <label class="field">
            <span>{{ t('Signed tag') }}</span>
            <select v-model="tag" name="tag" @change="page = 1">
              <option value="">{{ t('Any tag') }}</option>
              <option v-for="item in list?.filters?.tags" :key="item" :value="item">{{ item }}</option>
            </select>
          </label>
          <label class="field">
            <span>{{ t('Connection status') }}</span>
            <select v-model="seen" name="seen" @change="page = 1">
              <option value="">{{ t('All statuses') }}</option>
              <option value="online">{{ t('Online') }}</option>
              <option value="offline">{{ t('Offline') }}</option>
              <option value="unreported">{{ t('No report') }}</option>
            </select>
          </label>
          <label class="field">
            <span>{{ t('Route status') }}</span>
            <select v-model="route" name="route" @change="page = 1">
              <option value="">{{ t('Any routes') }}</option>
              <option value="subnet">{{ t('Subnet routes') }}</option>
              <option value="exit">{{ t('Exit routes') }}</option>
              <option value="review">{{ t('Routes need review') }}</option>
            </select>
          </label>
        </div>
        <button v-if="filterCount" type="button" class="btn ghost sm" @click="clearFilters">{{ t('Clear device filters') }}</button>
      </div>

      <div v-if="actionError" class="callout error icon-start" role="alert">{{ actionError }}</div>
      <div v-if="listError" class="callout error icon-start" role="alert">{{ listError }}</div>
      <div v-else-if="rows.length" class="table-wrapper compact-table-wrapper node-table-scroll" tabindex="0" role="region" aria-labelledby="nodes-cap">
        <table class="node-table compact-table" role="table">
          <caption id="nodes-cap">{{ t('Devices') }}</caption>
          <thead role="rowgroup">
            <tr role="row">
              <th class="node-table-name" scope="col" role="columnheader">{{ t('Node name') }}</th>
              <th class="node-table-address" scope="col" role="columnheader">{{ t('Overlay IPv4') }}</th>
              <th scope="col" role="columnheader">{{ t('Authorization and capabilities') }}</th>
              <th class="node-table-connection" scope="col" role="columnheader">{{ t('Last heartbeat') }}</th>
              <th class="compact-table-actions" scope="col" role="columnheader">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <tr v-for="node in rows" :key="node.nodeKey" role="row">
              <th class="node-table-name" scope="row" role="rowheader">
                <div class="compact-table-heading">
                  <a class="node-row-link" :href="node.href" :aria-label="t('View capability details for {0}', node.name)">
                    {{ node.name }}
                  </a>
                  <span class="node-platform">{{ node.platform }}</span>
                </div>
              </th>
              <td class="node-table-address" role="cell" :class="{ 'compact-table-cell-empty': !node.ipv4 }">
                <span class="node-address-label" aria-hidden="true">{{ t('Overlay IPv4') }}</span>
                <span v-if="node.addressNodes.length" v-dom-nodes="node.addressNodes"></span>
                <span v-else class="muted">—</span>
              </td>
              <td class="node-table-authorization" role="cell">
                <div class="node-row-badges">
                  <span class="badge icon-start" :class="node.identity.tone">{{ node.identity.label }}</span>
                  <span v-if="node.hasSubnet" class="badge neutral">{{ t('Subnet routes') }}</span>
                  <span v-if="node.hasExit" class="badge neutral">{{ t('Exit routes') }}</span>
                  <span v-if="node.reviewRoutes" class="badge warn icon-start">{{ t('Routes need review') }}</span>
                  <span v-if="node.inventory" class="badge accent icon-start">{{ t('Imported inventory') }}</span>
                  <code v-for="signedTag in node.tags?.slice(0, 4)" :key="signedTag" class="chip">{{ signedTag }}</code>
                </div>
              </td>
              <td class="node-table-connection" role="cell">
                <div class="node-heartbeat">
                  <span class="node-presence">
                    <span class="status-dot" :class="{ online: node.reported && node.online, warn: !node.reported }" aria-hidden="true"></span>
                    {{ !node.reported ? t('No report') : node.online ? t('Online') : t('Offline') }}
                  </span>
                  <time
                    v-if="node.reported && !node.online && node.lastSeen"
                    class="node-last-seen"
                    :datetime="node.lastSeen"
                    :title="fmtTime(node.lastSeen)"
                  >{{ fmtRelative(node.lastSeen) }}</time>
                </div>
              </td>
              <td class="compact-table-actions" role="cell" :class="{ 'compact-table-cell-empty': node.status !== 'request' }">
                <button
                  v-if="node.status === 'request'"
                  type="button"
                  class="btn ghost sm node-draft-action"
                  :aria-label="t('Review enrollment for {0}', node.name)"
                  @click="reviewEnrollment(node, $event)"
                >{{ t('Review enrollment') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="empty-state" role="status">
        {{ loading ? t('Loading nodes…') : t('No nodes or keys match these filters.') }}
      </p>

      <div v-if="list && pageCount > 1" class="toolbar-row between node-pagination">
        <span class="muted" role="status">{{ t('Page {0} of {1}', list.page, pageCount) }}</span>
        <div class="toolbar-row">
          <button type="button" class="btn secondary sm" :disabled="loading || page <= 1" @click="page--">{{ t('Previous') }}</button>
          <button type="button" class="btn secondary sm" :disabled="loading || page >= pageCount" @click="page++">{{ t('Next') }}</button>
        </div>
      </div>
    </section>
  </div>
</template>
