<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue';
import CopyPill from '../components/CopyPill.vue';
import { api, confirmAction, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  activeTenantId: { type: String, default: '' },
  defaultTenantId: { type: String, default: 'default' },
  storageDriver: { type: String, default: 'sqlite' },
});

const emit = defineEmits(['switch-tenant', 'tenants-changed']);

const tenants = ref([]);
const defaultId = ref(props.defaultTenantId || 'default');
const driver = ref(props.storageDriver || 'sqlite');
const loading = ref(true);
const loadErr = ref('');
const searchQuery = ref('');
const statusFilter = ref('all');

let abortCtrl = null;

// Create dialog state
const createDlgRef = ref(null);
const createForm = reactive({
  name: '',
  slug: '',
  slugTouched: false,
  maxNodes: 0,
  maxRelayMbps: 0,
  switchAfterCreate: true,
  busy: false,
  errMsg: '',
});

// Edit dialog state
const editDlgRef = ref(null);
const editForm = reactive({
  id: '',
  slug: '',
  name: '',
  status: 'active',
  maxNodes: 0,
  maxRelayMbps: 0,
  busy: false,
  errMsg: '',
});

const storageLabel = computed(() => {
  const raw = String(driver.value || 'sqlite').toLowerCase();
  if (raw.includes('postgres') || raw === 'pg') return t('PostgreSQL');
  if (raw === 'sqlite') return t('SQLite');
  return driver.value || 'SQLite';
});

const summary = computed(() => {
  const list = tenants.value;
  let active = 0;
  let totalNodes = 0;
  let onlineNodes = 0;
  for (const item of list) {
    if (item.status !== 'suspended') active += 1;
    totalNodes += Number(item.nodeCount || 0);
    onlineNodes += Number(item.onlineCount || 0);
  }
  return { total: list.length, active, totalNodes, onlineNodes };
});

const filteredTenants = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return tenants.value.filter((item) => {
    const st = item.status || 'active';
    if (statusFilter.value !== 'all' && st !== statusFilter.value) return false;
    if (!q) return true;
    const hay = `${item.name || ''} ${item.slug || ''} ${item.id || ''} ${item.networkId || ''}`.toLowerCase();
    return hay.includes(q);
  });
});

function modeBadge(item) {
  if (item.ownerMode === 'managed') return { label: t('Managed'), tone: 'ok' };
  if (item.ownerMode === 'trusted-node') return { label: t('Trusted node'), tone: 'off' };
  if (item.ownerMode === 'trusted-node-waiting') return { label: t('Waiting for pairing'), tone: 'warn' };
  return { label: t('Setup pending'), tone: 'warn' };
}

function slugify(input) {
  return String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

function onNameInput() {
  if (!createForm.slugTouched) {
    createForm.slug = slugify(createForm.name);
  }
}

async function loadTenants() {
  abortCtrl?.abort();
  const ctrl = new AbortController();
  abortCtrl = ctrl;
  loading.value = true;
  loadErr.value = '';
  try {
    const res = await api('tenants', { signal: ctrl.signal });
    tenants.value = Array.isArray(res?.tenants) ? res.tenants : [];
    if (res?.defaultTenantId) defaultId.value = res.defaultTenantId;
    if (res?.storageDriver) driver.value = res.storageDriver;
  } catch (err) {
    if (!ctrl.signal.aborted) loadErr.value = err.message;
  } finally {
    if (abortCtrl === ctrl) loading.value = false;
  }
}

function openCreateModal() {
  createForm.name = '';
  createForm.slug = '';
  createForm.slugTouched = false;
  createForm.maxNodes = 0;
  createForm.maxRelayMbps = 0;
  createForm.switchAfterCreate = true;
  createForm.errMsg = '';
  createDlgRef.value?.showModal();
}

function closeCreateModal() {
  createDlgRef.value?.close();
}

async function submitCreate() {
  if (createForm.busy) return;
  createForm.busy = true;
  createForm.errMsg = '';
  try {
    const res = await api('tenants', {
      method: 'POST',
      body: {
        name: createForm.name.trim(),
        slug: createForm.slug.trim().toLowerCase(),
        maxNodes: Math.max(0, Number(createForm.maxNodes) || 0),
        maxRelayMbps: Math.max(0, Number(createForm.maxRelayMbps) || 0),
      },
    });
    const created = res?.tenant;
    toast(t('Tenant {0} created', created?.name || createForm.name.trim()));
    closeCreateModal();
    await loadTenants();
    emit('tenants-changed');
    if (createForm.switchAfterCreate && created?.id) {
      emit('switch-tenant', created.id);
    }
  } catch (err) {
    createForm.errMsg = err.message;
  } finally {
    createForm.busy = false;
  }
}

function openEditModal(item) {
  editForm.id = item.id;
  editForm.slug = item.slug || item.id;
  editForm.name = item.name || '';
  editForm.status = item.status || 'active';
  editForm.maxNodes = Number(item.maxNodes || 0);
  editForm.maxRelayMbps = Number(item.maxRelayMbps || 0);
  editForm.errMsg = '';
  editDlgRef.value?.showModal();
}

function closeEditModal() {
  editDlgRef.value?.close();
}

async function submitEdit() {
  if (editForm.busy || !editForm.id) return;
  editForm.busy = true;
  editForm.errMsg = '';
  try {
    await api(`tenants/${encodeURIComponent(editForm.id)}`, {
      method: 'PATCH',
      body: {
        name: editForm.name.trim(),
        status: editForm.status,
        maxNodes: Math.max(0, Number(editForm.maxNodes) || 0),
        maxRelayMbps: Math.max(0, Number(editForm.maxRelayMbps) || 0),
      },
    });
    toast(t('Tenant {0} updated', editForm.name.trim() || editForm.slug));
    closeEditModal();
    await loadTenants();
    emit('tenants-changed');
  } catch (err) {
    editForm.errMsg = err.message;
  } finally {
    editForm.busy = false;
  }
}

async function toggleSuspend(item) {
  const isSuspended = item.status === 'suspended';
  const nextStatus = isSuspended ? 'active' : 'suspended';
  if (!isSuspended) {
    const ok = await confirmAction({
      title: t('Suspend tenant'),
      message: t('Suspend tenant {0}?', item.name || item.slug),
      detail: t('Nodes in a suspended tenant will not be able to establish new control or relay sessions until reactivated.'),
      confirmText: t('Confirm suspension'),
      danger: true,
    });
    if (!ok) return;
  }
  try {
    await api(`tenants/${encodeURIComponent(item.id)}`, {
      method: 'PATCH',
      body: {
        name: item.name,
        status: nextStatus,
        maxNodes: Number(item.maxNodes || 0),
        maxRelayMbps: Number(item.maxRelayMbps || 0),
      },
    });
    toast(isSuspended ? t('Tenant {0} activated', item.name || item.slug) : t('Tenant {0} suspended', item.name || item.slug));
    await loadTenants();
    emit('tenants-changed');
  } catch (err) {
    toast(err.message, true);
  }
}

async function handleDelete(item) {
  if (item.id === defaultId.value) return;
  const ok = await confirmAction({
    title: t('Delete tenant'),
    message: t('Delete tenant {0} permanently?', item.name || item.slug),
    detail: t('All nodes, policies, enrollment keys, and audit logs belonging to this tenant will be permanently removed.'),
    confirmText: t('Confirm deletion'),
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`tenants/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
    toast(t('Tenant {0} deleted', item.name || item.slug));
    await loadTenants();
    if (item.id === props.activeTenantId) {
      emit('switch-tenant', defaultId.value);
    } else {
      emit('tenants-changed');
    }
  } catch (err) {
    toast(err.message, true);
  }
}

onMounted(loadTenants);
onBeforeUnmount(() => abortCtrl?.abort());
</script>

<template>
  <div class="admin-view tenants-view">
    <section class="metric-deck four-metrics num">
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Total tenants') }}</span>
        <strong class="stat-v">{{ summary.total }}</strong>
        <span class="stat-sub">{{ t('{0} active', summary.active) }}</span>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Online nodes (all tenants)') }}</span>
        <strong class="stat-v">{{ summary.onlineNodes }}</strong>
        <span class="stat-sub">{{ t('{0} total registered', summary.totalNodes) }}</span>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Storage backend') }}</span>
        <strong class="stat-v">{{ storageLabel }}</strong>
        <span class="stat-sub mono">{{ driver }}</span>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Default tenant') }}</span>
        <strong class="stat-v mono">{{ defaultId }}</strong>
        <span class="stat-sub">{{ t('Active tenant') }}: {{ activeTenantId || defaultId }}</span>
      </div>
    </section>

    <section class="sheet pane-block">
      <div class="toolbar-row between head-row">
        <div>
          <h2 class="sec-heading">{{ t('Tenant directory') }}</h2>
          <p class="sec-desc">{{ t('Manage isolated virtual networks, signing modes, status, and resource quotas across this center.') }}</p>
        </div>
        <div class="toolbar-row">
          <button type="button" class="btn btn-sm" :disabled="loading" @click="loadTenants">{{ t('Refresh') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="openCreateModal">{{ t('Create tenant') }}</button>
        </div>
      </div>

      <div class="toolbar-row filter-row">
        <input
          v-model="searchQuery"
          type="search"
          class="field-input search-input"
          :placeholder="t('Search tenants…')"
          :aria-label="t('Search tenants')"
        />
        <select v-model="statusFilter" class="field-select filter-select" :aria-label="t('Filter tenant status')">
          <option value="all">{{ t('All statuses') }}</option>
          <option value="active">{{ t('Active') }}</option>
          <option value="suspended">{{ t('Suspended') }}</option>
        </select>
      </div>

      <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>
      <p v-else-if="loading && !tenants.length" class="empty-state" role="status">{{ t('Loading tenants…') }}</p>
      <p v-else-if="!filteredTenants.length" class="empty-state">
        {{ tenants.length ? t('No tenants match the current filters.') : t('No tenants configured yet.') }}
      </p>

      <div v-else class="table-wrapper" tabindex="0">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Tenant') }}</th>
              <th scope="col">{{ t('Status') }}</th>
              <th scope="col">{{ t('Signing mode') }}</th>
              <th scope="col">{{ t('Network ID') }}</th>
              <th scope="col">{{ t('Nodes') }}</th>
              <th scope="col">{{ t('Quotas') }}</th>
              <th scope="col">{{ t('Created') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in filteredTenants" :key="item.id">
              <th scope="row">
                <div class="tenant-cell">
                  <span class="tenant-name">{{ item.name || item.slug }}</span>
                  <div class="tenant-tags">
                    <code class="mini-chip">{{ item.slug || item.id }}</code>
                    <span v-if="item.id === defaultId" class="badge neutral">{{ t('Default') }}</span>
                    <span v-if="item.id === activeTenantId" class="badge ok">{{ t('Current') }}</span>
                  </div>
                </div>
              </th>
              <td>
                <span class="state-pill" :class="item.status === 'suspended' ? 'err' : 'ok'">
                  {{ item.status === 'suspended' ? t('Suspended') : t('Active') }}
                </span>
              </td>
              <td>
                <span class="state-pill" :class="modeBadge(item).tone">
                  {{ modeBadge(item).label }}
                </span>
              </td>
              <td>
                <CopyPill v-if="item.networkId" :text="item.networkId" :label="t('Network ID')" truncate />
                <span v-else class="dim-val">—</span>
              </td>
              <td>
                <strong>{{ item.onlineCount || 0 }}</strong> / {{ item.nodeCount || 0 }}
              </td>
              <td>
                <div class="quota-cell">
                  <span>{{ item.maxNodes > 0 ? t('Max {0} nodes', item.maxNodes) : t('Unlimited nodes') }}</span>
                  <span class="dim-val">{{ item.maxRelayMbps > 0 ? t('{0} Mbps relay', item.maxRelayMbps) : t('Unlimited relay') }}</span>
                </div>
              </td>
              <td class="mono">{{ fmtTime(item.createdAt) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn-link accent"
                    @click="emit('switch-tenant', item.id)"
                  >
                    {{ item.id === activeTenantId ? t('Open') : t('Switch') }}
                  </button>
                  <button type="button" class="btn-link" @click="openEditModal(item)">{{ t('Edit') }}</button>
                  <button
                    v-if="item.id !== defaultId"
                    type="button"
                    class="btn-link"
                    @click="toggleSuspend(item)"
                  >
                    {{ item.status === 'suspended' ? t('Activate') : t('Suspend') }}
                  </button>
                  <button
                    type="button"
                    class="btn-link danger"
                    :disabled="item.id === defaultId"
                    :title="item.id === defaultId ? t('Default tenant cannot be deleted') : ''"
                    @click="handleDelete(item)"
                  >
                    {{ t('Delete') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Create Tenant Dialog -->
    <dialog ref="createDlgRef" class="cockpit-dialog" aria-labelledby="create-tenant-title">
      <form class="dialog-inner" @submit.prevent="submitCreate">
        <h2 id="create-tenant-title" class="dialog-title">{{ t('Create tenant') }}</h2>
        <div v-if="createForm.errMsg" class="callout-banner err" role="alert">{{ createForm.errMsg }}</div>

        <div class="field-group">
          <label class="field-label" for="ct-name">{{ t('Tenant name') }}</label>
          <input
            id="ct-name"
            v-model="createForm.name"
            type="text"
            class="field-input"
            maxlength="80"
            required
            :placeholder="t('For example, Acme Corp')"
            @input="onNameInput"
          />
        </div>

        <div class="field-group">
          <label class="field-label" for="ct-slug">{{ t('Tenant slug') }}</label>
          <input
            id="ct-slug"
            v-model="createForm.slug"
            type="text"
            class="field-input mono"
            pattern="[a-z0-9][a-z0-9-]{0,47}"
            maxlength="48"
            required
            :placeholder="t('For example, acme')"
            @input="createForm.slugTouched = true"
          />
          <span class="sec-desc">{{ t('Lowercase letters, numbers, and hyphens only. Used as subdomain or unique tenant identifier.') }}</span>
        </div>

        <div class="two-col">
          <div class="field-group">
            <label class="field-label" for="ct-max-nodes">{{ t('Max nodes (0 = unlimited)') }}</label>
            <input id="ct-max-nodes" v-model.number="createForm.maxNodes" type="number" min="0" max="1000000" class="field-input num" />
          </div>
          <div class="field-group">
            <label class="field-label" for="ct-max-relay">{{ t('Max relay bandwidth in Mbps (0 = unlimited)') }}</label>
            <input id="ct-max-relay" v-model.number="createForm.maxRelayMbps" type="number" min="0" max="100000" class="field-input num" />
          </div>
        </div>

        <label class="check-line">
          <span>{{ t('Switch to the new tenant immediately after creation') }}</span>
          <input v-model="createForm.switchAfterCreate" type="checkbox" class="toggle-switch" />
        </label>

        <div class="dialog-footer">
          <button type="button" class="btn-link" :disabled="createForm.busy" @click="closeCreateModal">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="createForm.busy || !createForm.name.trim() || !createForm.slug.trim()">
            {{ createForm.busy ? t('Creating…') : t('Create') }}
          </button>
        </div>
      </form>
    </dialog>

    <!-- Edit Tenant Dialog -->
    <dialog ref="editDlgRef" class="cockpit-dialog" aria-labelledby="edit-tenant-title">
      <form class="dialog-inner" @submit.prevent="submitEdit">
        <h2 id="edit-tenant-title" class="dialog-title">{{ t('Edit tenant') }} · <span class="mono">{{ editForm.slug }}</span></h2>
        <div v-if="editForm.errMsg" class="callout-banner err" role="alert">{{ editForm.errMsg }}</div>

        <div class="field-group">
          <label class="field-label" for="et-name">{{ t('Tenant name') }}</label>
          <input id="et-name" v-model="editForm.name" type="text" class="field-input" maxlength="80" required />
        </div>

        <div class="field-group">
          <label class="field-label" for="et-status">{{ t('Status') }}</label>
          <select id="et-status" v-model="editForm.status" class="field-select" :disabled="editForm.id === defaultId">
            <option value="active">{{ t('Active') }}</option>
            <option value="suspended">{{ t('Suspended') }}</option>
          </select>
        </div>

        <div class="two-col">
          <div class="field-group">
            <label class="field-label" for="et-max-nodes">{{ t('Max nodes (0 = unlimited)') }}</label>
            <input id="et-max-nodes" v-model.number="editForm.maxNodes" type="number" min="0" max="1000000" class="field-input num" />
          </div>
          <div class="field-group">
            <label class="field-label" for="et-max-relay">{{ t('Max relay bandwidth in Mbps (0 = unlimited)') }}</label>
            <input id="et-max-relay" v-model.number="editForm.maxRelayMbps" type="number" min="0" max="100000" class="field-input num" />
          </div>
        </div>

        <div class="dialog-footer">
          <button type="button" class="btn-link" :disabled="editForm.busy" @click="closeEditModal">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="editForm.busy || !editForm.name.trim()">
            {{ editForm.busy ? t('Saving…') : t('Save changes') }}
          </button>
        </div>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.stat-tile {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.stat-k { font-size: 0.76rem; color: var(--text-muted); font-weight: 500; }
.stat-v { font-size: 1.35rem; font-weight: 800; color: var(--text-main); line-height: 1.2; }
.stat-sub { font-size: 0.74rem; color: var(--text-dim); }
.head-row { margin-bottom: 12px; }
.filter-row { margin-bottom: 12px; }
.search-input { flex: 1 1 240px; max-width: 340px; }
.filter-select { width: 160px; flex: 0 0 auto; }
.tenant-cell { display: flex; flex-direction: column; gap: 3px; }
.tenant-name { font-weight: 600; color: var(--text-main); }
.tenant-tags { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.quota-cell { display: flex; flex-direction: column; gap: 2px; font-size: 0.78rem; }
.dim-val { color: var(--text-dim); }
.row-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
.row-actions .btn-link:disabled { opacity: 0.4; cursor: not-allowed; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
</style>
