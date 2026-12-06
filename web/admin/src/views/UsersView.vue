<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue';
import { api, confirmAction, fmtTime, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  session: { type: Object, required: true },
});

const users = ref([]);
const tenants = ref([]);
const loading = ref(true);
const loadErr = ref('');
const searchQuery = ref('');
const roleFilter = ref('all');

let abortCtrl = null;

// Create user modal state
const createDlgRef = ref(null);
const createForm = reactive({
  username: '',
  password: '',
  showPassword: false,
  role: 'tenant_admin',
  tenantIds: [],
  busy: false,
  errMsg: '',
});

// Edit user modal state
const editDlgRef = ref(null);
const editForm = reactive({
  id: '',
  username: '',
  role: 'tenant_admin',
  tenantIds: [],
  disabled: false,
  password: '',
  showPassword: false,
  busy: false,
  errMsg: '',
});

const tenantMap = computed(() => {
  const m = new Map();
  for (const item of tenants.value) {
    m.set(item.id, item);
  }
  return m;
});

const summary = computed(() => {
  let superAdmins = 0;
  let tenantAdmins = 0;
  let disabled = 0;
  for (const u of users.value) {
    if (u.role === 'super_admin') superAdmins += 1;
    else tenantAdmins += 1;
    if (u.disabled) disabled += 1;
  }
  return { total: users.value.length, superAdmins, tenantAdmins, disabled };
});

function isCurrentUser(u) {
  const cur = props.session?.user;
  if (!cur || !u) return false;
  return (cur.id && u.id === cur.id) || (cur.username && u.username === cur.username);
}

function tenantLabel(id) {
  const found = tenantMap.value.get(id);
  if (!found) return id;
  return found.name && found.name !== found.slug ? `${found.name} (${found.slug})` : (found.slug || id);
}

const filteredUsers = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  return users.value.filter((u) => {
    if (roleFilter.value !== 'all' && u.role !== roleFilter.value) return false;
    if (!q) return true;
    const tNames = (u.tenantIds || []).map((id) => tenantLabel(id)).join(' ');
    const hay = `${u.username || ''} ${u.role || ''} ${tNames}`.toLowerCase();
    return hay.includes(q);
  });
});

async function loadData() {
  abortCtrl?.abort();
  const ctrl = new AbortController();
  abortCtrl = ctrl;
  loading.value = true;
  loadErr.value = '';
  try {
    const [uRes, tRes] = await Promise.all([
      api('users', { signal: ctrl.signal }),
      api('tenants', { signal: ctrl.signal }).catch(() => ({ tenants: props.session?.tenants || [] })),
    ]);
    users.value = Array.isArray(uRes?.users) ? uRes.users : [];
    tenants.value = Array.isArray(tRes?.tenants) ? tRes.tenants : [];
  } catch (err) {
    if (!ctrl.signal.aborted) loadErr.value = err.message;
  } finally {
    if (abortCtrl === ctrl) loading.value = false;
  }
}

function toggleTenantSelection(list, id) {
  const idx = list.indexOf(id);
  if (idx >= 0) list.splice(idx, 1);
  else list.push(id);
}

function selectAllTenants(target) {
  target.tenantIds = tenants.value.map((item) => item.id);
}

function openCreateModal() {
  createForm.username = '';
  createForm.password = '';
  createForm.showPassword = false;
  createForm.role = 'tenant_admin';
  createForm.tenantIds = tenants.value.length === 1 ? [tenants.value[0].id] : [];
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
    const uname = createForm.username.trim();
    await api('users', {
      method: 'POST',
      body: {
        username: uname,
        password: createForm.password,
        role: createForm.role,
        tenantIds: createForm.role === 'tenant_admin' ? [...createForm.tenantIds] : [],
      },
    });
    toast(t('User {0} created', uname));
    closeCreateModal();
    await loadData();
  } catch (err) {
    createForm.errMsg = err.message;
  } finally {
    createForm.busy = false;
  }
}

function openEditModal(u) {
  editForm.id = u.id;
  editForm.username = u.username;
  editForm.role = u.role || 'tenant_admin';
  editForm.tenantIds = Array.isArray(u.tenantIds) ? [...u.tenantIds] : [];
  editForm.disabled = Boolean(u.disabled);
  editForm.password = '';
  editForm.showPassword = false;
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
    const body = {
      role: editForm.role,
      tenantIds: editForm.role === 'tenant_admin' ? [...editForm.tenantIds] : [],
      disabled: Boolean(editForm.disabled),
    };
    if (editForm.password) {
      body.password = editForm.password;
    }
    await api(`users/${encodeURIComponent(editForm.id)}`, { method: 'PATCH', body });
    toast(t('User {0} updated', editForm.username));
    closeEditModal();
    await loadData();
  } catch (err) {
    editForm.errMsg = err.message;
  } finally {
    editForm.busy = false;
  }
}

async function toggleDisable(u) {
  if (isCurrentUser(u)) return;
  const nextDisabled = !u.disabled;
  if (nextDisabled) {
    const ok = await confirmAction({
      title: t('Disable user'),
      message: t('Disable user {0}?', u.username),
      detail: t('Active sessions for this user will be invalidated and sign-in will be blocked until re-enabled.'),
      confirmText: t('Confirm disable'),
      danger: true,
    });
    if (!ok) return;
  }
  try {
    await api(`users/${encodeURIComponent(u.id)}`, {
      method: 'PATCH',
      body: {
        role: u.role,
        tenantIds: Array.isArray(u.tenantIds) ? u.tenantIds : [],
        disabled: nextDisabled,
      },
    });
    toast(nextDisabled ? t('User {0} disabled', u.username) : t('User {0} enabled', u.username));
    await loadData();
  } catch (err) {
    toast(err.message, true);
  }
}

async function handleDelete(u) {
  if (isCurrentUser(u)) return;
  const ok = await confirmAction({
    title: t('Delete user'),
    message: t('Delete user {0} permanently?', u.username),
    detail: t('This administrator account will be removed immediately and cannot sign in again.'),
    confirmText: t('Confirm deletion'),
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`users/${encodeURIComponent(u.id)}`, { method: 'DELETE' });
    toast(t('User {0} deleted', u.username));
    await loadData();
  } catch (err) {
    toast(err.message, true);
  }
}

onMounted(loadData);
onBeforeUnmount(() => abortCtrl?.abort());
</script>

<template>
  <div class="admin-view users-view">
    <section class="metric-deck four-metrics num">
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Total users') }}</span>
        <strong class="stat-v">{{ summary.total }}</strong>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Super admins') }}</span>
        <strong class="stat-v">{{ summary.superAdmins }}</strong>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Tenant admins') }}</span>
        <strong class="stat-v">{{ summary.tenantAdmins }}</strong>
      </div>
      <div class="sheet stat-tile">
        <span class="stat-k">{{ t('Disabled accounts') }}</span>
        <strong class="stat-v">{{ summary.disabled }}</strong>
      </div>
    </section>

    <section class="sheet pane-block">
      <div class="toolbar-row between head-row">
        <div>
          <h2 class="sec-heading">{{ t('Users & RBAC') }}</h2>
          <p class="sec-desc">{{ t('Manage platform super-administrators and tenant-scoped administrators.') }}</p>
        </div>
        <div class="toolbar-row">
          <button type="button" class="btn btn-sm" :disabled="loading" @click="loadData">{{ t('Refresh') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="openCreateModal">{{ t('Create user') }}</button>
        </div>
      </div>

      <div class="toolbar-row filter-row">
        <input
          v-model="searchQuery"
          type="search"
          class="field-input search-input"
          :placeholder="t('Search users…')"
          :aria-label="t('Search users')"
        />
        <select v-model="roleFilter" class="field-select filter-select" :aria-label="t('Filter user role')">
          <option value="all">{{ t('All roles') }}</option>
          <option value="super_admin">{{ t('Super Admin') }}</option>
          <option value="tenant_admin">{{ t('Tenant Admin') }}</option>
        </select>
      </div>

      <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>
      <p v-else-if="loading && !users.length" class="empty-state" role="status">{{ t('Loading users…') }}</p>
      <p v-else-if="!filteredUsers.length" class="empty-state">
        {{ users.length ? t('No users match the current filters.') : t('No users found.') }}
      </p>

      <div v-else class="table-wrapper" tabindex="0">
        <table class="mesh-table num">
          <thead>
            <tr>
              <th scope="col">{{ t('Username') }}</th>
              <th scope="col">{{ t('Role') }}</th>
              <th scope="col">{{ t('Assigned tenants') }}</th>
              <th scope="col">{{ t('Status') }}</th>
              <th scope="col">{{ t('Updated') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in filteredUsers" :key="u.id">
              <th scope="row">
                <div class="user-cell">
                  <span class="mono">{{ u.username }}</span>
                  <span v-if="isCurrentUser(u)" class="badge ok">{{ t('You') }}</span>
                </div>
              </th>
              <td>
                <span class="state-pill" :class="u.role === 'super_admin' ? 'ok' : 'off'">
                  {{ u.role === 'super_admin' ? t('Super Admin') : t('Tenant Admin') }}
                </span>
              </td>
              <td class="tenants-col">
                <span v-if="u.role === 'super_admin'" class="dim-val">{{ t('All tenants') }}</span>
                <div v-else-if="u.tenantIds?.length" class="chip-wrap">
                  <span v-for="tid in u.tenantIds" :key="tid" class="mini-chip">{{ tenantLabel(tid) }}</span>
                </div>
                <span v-else class="state-pill warn">{{ t('None assigned') }}</span>
              </td>
              <td>
                <span class="state-pill" :class="u.disabled ? 'err' : 'ok'">
                  {{ u.disabled ? t('Disabled') : t('Active') }}
                </span>
              </td>
              <td class="mono">{{ fmtTime(u.updatedAt || u.createdAt) }}</td>
              <td>
                <div class="row-actions">
                  <button type="button" class="btn-link" @click="openEditModal(u)">{{ t('Edit') }}</button>
                  <button
                    type="button"
                    class="btn-link"
                    :disabled="isCurrentUser(u)"
                    :title="isCurrentUser(u) ? t('You cannot disable or delete your own account.') : ''"
                    @click="toggleDisable(u)"
                  >
                    {{ u.disabled ? t('Enable') : t('Disable') }}
                  </button>
                  <button
                    type="button"
                    class="btn-link danger"
                    :disabled="isCurrentUser(u)"
                    :title="isCurrentUser(u) ? t('You cannot disable or delete your own account.') : ''"
                    @click="handleDelete(u)"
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

    <!-- Create User Dialog -->
    <dialog ref="createDlgRef" class="cockpit-dialog" aria-labelledby="create-user-title">
      <form class="dialog-inner" @submit.prevent="submitCreate">
        <h2 id="create-user-title" class="dialog-title">{{ t('Create user') }}</h2>
        <div v-if="createForm.errMsg" class="callout-banner err" role="alert">{{ createForm.errMsg }}</div>

        <div class="field-group">
          <label class="field-label" for="cu-name">{{ t('Username') }}</label>
          <input id="cu-name" v-model="createForm.username" type="text" class="field-input mono" maxlength="64" required autocomplete="off" />
        </div>

        <div class="field-group">
          <label class="field-label" for="cu-pw">{{ t('Password') }}</label>
          <div class="pw-row">
            <input
              id="cu-pw"
              v-model="createForm.password"
              :type="createForm.showPassword ? 'text' : 'password'"
              class="field-input"
              minlength="12"
              maxlength="256"
              required
              autocomplete="new-password"
              :placeholder="t('At least 12 characters')"
            />
            <button type="button" class="btn btn-sm" @click="createForm.showPassword = !createForm.showPassword">
              {{ createForm.showPassword ? t('Hide') : t('Show') }}
            </button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label" for="cu-role">{{ t('Role') }}</label>
          <select id="cu-role" v-model="createForm.role" class="field-select">
            <option value="tenant_admin">{{ t('Tenant Admin') }}</option>
            <option value="super_admin">{{ t('Super Admin') }}</option>
          </select>
        </div>

        <div v-if="createForm.role === 'tenant_admin'" class="field-group">
          <div class="toolbar-row between">
            <span class="field-label">{{ t('Assigned tenants') }}</span>
            <div class="toolbar-row">
              <button type="button" class="btn-link accent" @click="selectAllTenants(createForm)">{{ t('Select all') }}</button>
              <button type="button" class="btn-link" @click="createForm.tenantIds = []">{{ t('Clear') }}</button>
            </div>
          </div>
          <div class="tenant-picker">
            <label v-for="item in tenants" :key="item.id" class="picker-item">
              <input
                type="checkbox"
                :checked="createForm.tenantIds.includes(item.id)"
                @change="toggleTenantSelection(createForm.tenantIds, item.id)"
              />
              <span class="picker-name">{{ item.name || item.slug }}</span>
              <code class="mini-chip">{{ item.slug || item.id }}</code>
            </label>
          </div>
          <span class="sec-desc">{{ t('Select one or more tenants this administrator can manage.') }}</span>
        </div>
        <p v-else class="sec-desc">{{ t('Super Admins automatically have access to all tenants and platform settings.') }}</p>

        <div class="dialog-footer">
          <button type="button" class="btn-link" :disabled="createForm.busy" @click="closeCreateModal">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="createForm.busy || !createForm.username.trim() || createForm.password.length < 12">
            {{ createForm.busy ? t('Creating…') : t('Create') }}
          </button>
        </div>
      </form>
    </dialog>

    <!-- Edit User Dialog -->
    <dialog ref="editDlgRef" class="cockpit-dialog" aria-labelledby="edit-user-title">
      <form class="dialog-inner" @submit.prevent="submitEdit">
        <h2 id="edit-user-title" class="dialog-title">{{ t('Edit user') }} · <span class="mono">{{ editForm.username }}</span></h2>
        <div v-if="editForm.errMsg" class="callout-banner err" role="alert">{{ editForm.errMsg }}</div>

        <div class="field-group">
          <label class="field-label" for="eu-role">{{ t('Role') }}</label>
          <select id="eu-role" v-model="editForm.role" class="field-select" :disabled="isCurrentUser(editForm)">
            <option value="tenant_admin">{{ t('Tenant Admin') }}</option>
            <option value="super_admin">{{ t('Super Admin') }}</option>
          </select>
        </div>

        <div v-if="editForm.role === 'tenant_admin'" class="field-group">
          <div class="toolbar-row between">
            <span class="field-label">{{ t('Assigned tenants') }}</span>
            <div class="toolbar-row">
              <button type="button" class="btn-link accent" @click="selectAllTenants(editForm)">{{ t('Select all') }}</button>
              <button type="button" class="btn-link" @click="editForm.tenantIds = []">{{ t('Clear') }}</button>
            </div>
          </div>
          <div class="tenant-picker">
            <label v-for="item in tenants" :key="item.id" class="picker-item">
              <input
                type="checkbox"
                :checked="editForm.tenantIds.includes(item.id)"
                @change="toggleTenantSelection(editForm.tenantIds, item.id)"
              />
              <span class="picker-name">{{ item.name || item.slug }}</span>
              <code class="mini-chip">{{ item.slug || item.id }}</code>
            </label>
          </div>
        </div>
        <p v-else class="sec-desc">{{ t('Super Admins automatically have access to all tenants and platform settings.') }}</p>

        <label class="check-line">
          <span>{{ t('Account disabled') }}</span>
          <input v-model="editForm.disabled" type="checkbox" class="toggle-switch" :disabled="isCurrentUser(editForm)" />
        </label>

        <div class="field-group">
          <label class="field-label" for="eu-pw">{{ t('Reset password (optional)') }}</label>
          <div class="pw-row">
            <input
              id="eu-pw"
              v-model="editForm.password"
              :type="editForm.showPassword ? 'text' : 'password'"
              class="field-input"
              :minlength="editForm.password ? 12 : undefined"
              maxlength="256"
              autocomplete="new-password"
              :placeholder="t('Leave blank to keep current password')"
            />
            <button type="button" class="btn btn-sm" @click="editForm.showPassword = !editForm.showPassword">
              {{ editForm.showPassword ? t('Hide') : t('Show') }}
            </button>
          </div>
        </div>

        <div class="dialog-footer">
          <button type="button" class="btn-link" :disabled="editForm.busy" @click="closeEditModal">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="editForm.busy || (Boolean(editForm.password) && editForm.password.length < 12)">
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
.head-row { margin-bottom: 12px; }
.filter-row { margin-bottom: 12px; }
.search-input { flex: 1 1 240px; max-width: 340px; }
.filter-select { width: 170px; flex: 0 0 auto; }
.user-cell { display: flex; align-items: center; gap: 6px; }
.tenants-col { white-space: normal; max-width: 320px; }
.chip-wrap { display: flex; flex-wrap: wrap; gap: 4px; }
.dim-val { color: var(--text-dim); }
.row-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
.row-actions .btn-link:disabled { opacity: 0.4; cursor: not-allowed; }
.pw-row { display: flex; gap: 8px; }
.pw-row .field-input { flex: 1; min-width: 0; }
.tenant-picker {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 180px;
  overflow-y: auto;
  padding: 8px 10px;
  border-radius: 9px;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
}
.picker-item {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--text-sm);
  cursor: pointer;
}
.picker-name { font-weight: 500; color: var(--text-main); }
</style>
