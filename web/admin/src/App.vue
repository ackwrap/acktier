<script setup>
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, ref } from 'vue';
import AckTierLogo from '../../shared/AckTierLogo.vue';
import AuthShell from './components/AuthShell.vue';
import ConfirmModal from './components/ConfirmModal.vue';
import SetupWizard from './components/SetupWizard.vue';
import OverviewView from './OverviewView.vue';
import {
  activeTenantId,
  api,
  onSessionExpired,
  setActiveTenantId,
  setSessionCSRF,
  toast,
  useToasts,
} from './lib/api.js';
import { languageRef, setLanguage, t } from './lib/i18n.js';

const NodesView = defineAsyncComponent(() => import('./NodesView.vue'));
const DiagnosticsView = defineAsyncComponent(() => import('./DiagnosticsView.vue'));
const PolicyStudioView = defineAsyncComponent(() => import('./views/PolicyStudioView.vue'));
const SecurityView = defineAsyncComponent(() => import('./views/SecurityView.vue'));
const AuditView = defineAsyncComponent(() => import('./views/AuditView.vue'));
const TenantsView = defineAsyncComponent(() => import('./views/TenantsView.vue'));
const UsersView = defineAsyncComponent(() => import('./views/UsersView.vue'));
const SystemView = defineAsyncComponent(() => import('./views/SystemView.vue'));

const toasts = useToasts();

// Theme state (persisted in localStorage)
const THEME_KEY = 'acktier-console-theme';
const theme = ref((() => {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === 'dark' || saved === 'light') return saved;
  } catch {}
  return 'light';
})());

function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark';
  try { window.localStorage.setItem(THEME_KEY, theme.value); } catch {}
}

// Session & global chrome state
const booted = ref(false);
const session = ref({ authenticated: false, setupPending: true, passwordConfigured: true });
const authNotice = ref('');
const pendingRequestsCount = ref(0);
const viewDirty = ref(false);
const viewSeq = ref(0);
const switchingTenant = ref(false);
let sessionRequest = 0;

const currentUser = computed(() => session.value?.user || null);
const isSuperAdmin = computed(() => currentUser.value?.role === 'super_admin');
const roleLabel = computed(() => (
  isSuperAdmin.value ? t('Super Admin') : t('Tenant Admin')
));
const tenants = computed(() => (Array.isArray(session.value?.tenants) ? session.value.tenants : []));
const activeTenant = computed(() => (
  tenants.value.find((item) => item.id === activeTenantId.value)
  || tenants.value.find((item) => item.id === session.value?.activeTenantId)
  || tenants.value[0]
  || null
));

const readOnly = computed(() => session.value?.ownerMode === 'trusted-node');
const ownerBadge = computed(() => {
  if (session.value?.setupPending) {
    return session.value?.ownerMode === 'trusted-node-waiting'
      ? t('Waiting for pairing')
      : t('Setup pending');
  }
  return session.value?.ownerMode === 'managed' ? t('Managed signing') : t('Trusted node · Read-only');
});
const ownerBadgeTone = computed(() => {
  if (session.value?.setupPending) return 'warn';
  return session.value?.ownerMode === 'managed' ? 'ok' : 'off';
});

const showContextBar = computed(() => (
  tenants.value.length > 0 || Boolean(currentUser.value?.username)
));

// Hash routing
const currentHash = ref(window.location.hash || '#overview');

function parseRoute(hashStr) {
  const raw = String(hashStr || '#overview').replace(/^#\/?/, '');
  const [page, seg = '', sec = ''] = raw.split('/');
  const dec = (v) => { try { return decodeURIComponent(v); } catch { return v; } };
  return { page: page || 'overview', param: dec(seg), section: dec(sec) };
}

const route = computed(() => parseRoute(currentHash.value));

const readOnlyAllowed = new Set(['overview', 'diagnostics', 'audit']);
const platformViews = new Set(['tenants', 'users', 'system']);

const activeView = computed(() => {
  const p = route.value.page;
  if (platformViews.has(p)) {
    return isSuperAdmin.value ? p : 'overview';
  }
  if (session.value?.setupPending) return 'setup';
  if (readOnly.value && !readOnlyAllowed.has(p)) return 'overview';
  if (['policy', 'requests', 'dns', 'publish'].includes(p)) return 'policy';
  if (p === 'security' && route.value.param === 'keys') return 'policy';
  if (['overview', 'nodes', 'diagnostics', 'security', 'audit'].includes(p)) return p;
  return 'overview';
});

const isPlatformView = computed(() => platformViews.has(activeView.value));

const policySubTab = computed(() => {
  const { page, param, section } = route.value;
  if (page === 'requests') return 'members';
  if (page === 'dns') return 'dns';
  if (page === 'publish') return 'publish';
  if (page === 'security' && param === 'keys') return 'keys';
  if (page === 'policy') {
    if (param === 'device' || section === 'members') return 'members';
    if (section === 'review') return 'publish';
    if (section === 'access') return 'access';
  }
  return 'acl';
});

const tenantNavTabs = computed(() => {
  if (session.value?.setupPending) {
    return [{ id: 'setup', href: '#overview', label: t('Setup') }];
  }
  const all = [
    { id: 'overview', href: '#overview', label: t('Overview') },
    { id: 'nodes', href: '#nodes', label: t('Nodes') },
    { id: 'policy', href: '#policy', label: t('Policy & ACL'), badge: pendingRequestsCount.value },
    { id: 'diagnostics', href: '#diagnostics', label: t('Diagnostics') },
    { id: 'security', href: '#security', label: t('Security') },
    { id: 'audit', href: '#audit', label: t('Audit logs') },
  ];
  return readOnly.value ? all.filter((item) => readOnlyAllowed.has(item.id)) : all;
});

const platformNavTabs = computed(() => {
  if (!isSuperAdmin.value) return [];
  return [
    { id: 'tenants', href: '#tenants', label: t('Tenants') },
    { id: 'users', href: '#users', label: t('Users') },
    { id: 'system', href: '#system', label: t('System') },
  ];
});

function tenantOptionLabel(item) {
  const name = item.name || item.slug || item.id;
  const slug = item.slug && item.slug !== name ? ` (${item.slug})` : '';
  let tag = '';
  if (item.status === 'suspended') tag = ` · ${t('Suspended')}`;
  else if (item.ownerMode === 'unbound' || item.ownerMode === 'trusted-node-waiting') tag = ` · ${t('Setup pending')}`;
  else if (item.ownerMode === 'trusted-node') tag = ` · ${t('Trusted node')}`;
  return `${name}${slug}${tag}`;
}

function canLeave() {
  if (!viewDirty.value) return true;
  return window.confirm(t('You have unsaved changes. Discard them?'));
}

function navTo(target) {
  const nextHash = '#' + String(target || 'overview').replace(/^#/, '');
  if (window.location.hash === nextHash) {
    if (canLeave()) {
      viewDirty.value = false;
      viewSeq.value += 1;
    }
  } else {
    window.location.hash = nextHash;
  }
}

function applySession(next) {
  sessionRequest++;
  session.value = next || { authenticated: false, setupPending: true };
  setSessionCSRF(session.value.csrf || '');
  if (session.value.authenticated) {
    authNotice.value = '';
    const resolvedTenant = session.value.activeTenantId
      || (Array.isArray(session.value.tenants) && session.value.tenants[0]?.id)
      || '';
    setActiveTenantId(resolvedTenant);
  } else {
    setActiveTenantId('');
    pendingRequestsCount.value = 0;
  }
}

async function loadSessionSafe() {
  try {
    return await api('session');
  } catch (err) {
    // If a stale stored tenantId caused 403/404, clear it and retry once.
    if (activeTenantId.value && (err.status === 403 || err.status === 404)) {
      return await api('session', { tenantId: '' });
    }
    throw err;
  }
}

async function reloadSession() {
  if (switchingTenant.value) return;
  const request = ++sessionRequest;
  try {
    const next = await loadSessionSafe();
    if (request === sessionRequest) applySession(next);
  } catch {
    // 401 handled by session listener
  }
}

async function handleSwitchTenant(nextId, targetRoute = null) {
  const targetId = String(nextId || '').trim();
  if (!targetId || switchingTenant.value) return;
  if (targetId === activeTenantId.value) {
    if (targetRoute) navTo(targetRoute);
    return;
  }
  if (!canLeave()) return;
  switchingTenant.value = true;
  const request = ++sessionRequest;
  try {
    const next = await api('session', { tenantId: targetId });
    if (request !== sessionRequest) return;
    viewDirty.value = false;
    applySession(next);
    if (!next.authenticated) return;
    pendingRequestsCount.value = 0;
    viewSeq.value += 1;
    const picked = (next?.tenants || []).find((item) => item.id === next?.activeTenantId);
    if (picked) {
      toast(t('Switched to tenant {0}', picked.name || picked.slug));
    }
    if (targetRoute) {
      navTo(targetRoute);
    } else if (isPlatformView.value) {
      navTo('overview');
    }
    if (!next?.setupPending) {
      refreshGlobalChrome();
    }
  } catch (err) {
    toast(err.message, true);
  } finally {
    switchingTenant.value = false;
  }
}

function onTenantSelectChange(ev) {
  const nextId = ev.target.value;
  ev.target.value = activeTenantId.value;
  handleSwitchTenant(nextId);
}

function updateTopChrome(overviewData) {
  if (!overviewData || !session.value.authenticated ||
      (overviewData.tenantId && overviewData.tenantId !== activeTenantId.value)) return;
  if (overviewData.ownerMode) {
    session.value = { ...session.value, ownerMode: overviewData.ownerMode };
  }
  pendingRequestsCount.value = overviewData.counts?.requests || 0;
}

async function refreshGlobalChrome() {
  if (!session.value.authenticated || session.value.setupPending) return;
  try {
    updateTopChrome(await api('overview'));
  } catch {
    // 401 handled by session listener
  }
}

async function handleLogout() {
  if (!canLeave()) return;
  viewDirty.value = false;
  try {
    applySession(await api('logout', { method: 'POST' }));
  } catch {
    applySession({ authenticated: false, setupPending: session.value.setupPending, passwordConfigured: true });
  }
}

function handleRefresh() {
  if (!canLeave()) return;
  viewDirty.value = false;
  viewSeq.value += 1;
  reloadSession();
  refreshGlobalChrome();
}

function onHashChange() {
  if (!canLeave()) {
    window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search + currentHash.value);
    return;
  }
  viewDirty.value = false;
  currentHash.value = window.location.hash || '#overview';
  window.scrollTo(0, 0);
}

function onBeforeUnload(ev) {
  if (viewDirty.value && session.value.authenticated && !session.value.setupPending) {
    ev.preventDefault();
    ev.returnValue = '';
  }
}

onMounted(async () => {
  window.addEventListener('hashchange', onHashChange);
  window.addEventListener('beforeunload', onBeforeUnload);
  onSessionExpired(() => {
    viewDirty.value = false;
    applySession({ authenticated: false, setupPending: session.value.setupPending, passwordConfigured: true });
    authNotice.value = t('The administrator session expired or was reset. Sign in again.');
  });
  try {
    applySession(await loadSessionSafe());
  } catch {
    applySession({ authenticated: false, setupPending: true });
  } finally {
    booted.value = true;
  }
});

onBeforeUnmount(() => {
  window.removeEventListener('hashchange', onHashChange);
  window.removeEventListener('beforeunload', onBeforeUnload);
});
</script>

<template>
  <div class="cockpit-root" :data-theme="theme">
    <template v-if="booted">
      <!-- 1. Sign-in Shell -->
      <AuthShell
        v-if="!session.authenticated"
        :session="session"
        :notice="authNotice"
        :theme="theme"
        @authenticated="applySession"
        @toggle-theme="toggleTheme"
      />

      <!-- 2. Main Center Console (per-tenant setup renders inline so Super Admin never gets trapped) -->
      <template v-else>
        <header class="topbar">
          <div class="topbar-inner admin-topbar-row">
            <div class="brand-lockup">
              <AckTierLogo :size="30" />
              <h1 class="brand-wordmark">AckTier</h1>
            </div>

            <nav class="main-nav" aria-label="AckTier Center Console Navigation">
              <a
                v-for="tab in tenantNavTabs"
                :key="tab.id"
                :href="tab.href"
                class="nav-item"
                :class="{ active: activeView === tab.id }"
                :aria-current="activeView === tab.id ? 'page' : undefined"
              >
                <span>{{ tab.label }}</span>
                <span v-if="tab.badge > 0" class="nav-count">{{ tab.badge }}</span>
              </a>

              <span v-if="platformNavTabs.length" class="nav-divider" aria-hidden="true"></span>

              <a
                v-for="tab in platformNavTabs"
                :key="tab.id"
                :href="tab.href"
                class="nav-item platform-nav-item"
                :class="{ active: activeView === tab.id }"
                :aria-current="activeView === tab.id ? 'page' : undefined"
              >
                <span>{{ tab.label }}</span>
              </a>
            </nav>

            <div class="topbar-right">
              <button
                type="button"
                class="theme-toggle-btn"
                :aria-label="theme === 'dark' ? t('Light theme') : t('Dark theme')"
                @click="toggleTheme"
              >
                <svg v-if="theme === 'dark'" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
                </svg>
                <svg v-else width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
                </svg>
                <span>{{ theme === 'dark' ? t('Light theme') : t('Dark theme') }}</span>
              </button>

              <button type="button" class="btn btn-sm" @click="handleRefresh">{{ t('Refresh') }}</button>
              <button type="button" class="btn-link" @click="handleLogout">{{ t('Sign out') }}</button>
            </div>
          </div>

          <div v-if="showContextBar" class="context-bar">
            <div class="context-bar-inner">
              <div class="context-left">
                <template v-if="tenants.length > 0">
                  <label class="context-label" for="tenant-switcher">{{ t('Tenant') }}</label>
                  <select
                    id="tenant-switcher"
                    class="field-select tenant-select"
                    :value="activeTenant?.id || activeTenantId"
                    :disabled="switchingTenant"
                    :aria-label="t('Switch tenant')"
                    @change="onTenantSelectChange"
                  >
                    <option v-for="item in tenants" :key="item.id" :value="item.id">
                      {{ tenantOptionLabel(item) }}
                    </option>
                  </select>
                </template>
                <span class="state-pill" :class="ownerBadgeTone" :title="ownerBadge">
                  {{ ownerBadge }}
                </span>
                <span v-if="activeTenant?.status === 'suspended'" class="state-pill err">
                  {{ t('Suspended') }}
                </span>
              </div>

              <div class="context-right">
                <div v-if="session.setupPending" class="seg-control compact-lang" role="group" :aria-label="t('Language')">
                  <button type="button" class="seg-option" :class="{ active: languageRef === 'zh-CN' }" @click="setLanguage('zh-CN')">中文</button>
                  <button type="button" class="seg-option" :class="{ active: languageRef === 'en' }" @click="setLanguage('en')">EN</button>
                </div>
                <div v-if="currentUser?.username" class="user-chip">
                  <span class="user-name mono">{{ currentUser.username }}</span>
                  <span class="state-pill" :class="isSuperAdmin ? 'ok' : 'off'">
                    {{ roleLabel }}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </header>

        <main class="workspace" :inert="switchingTenant">
          <!-- Super-Admin Platform Views (never blocked by a single tenant's setupPending or readOnly) -->
          <TenantsView
            v-if="activeView === 'tenants'"
            :key="`tn-${viewSeq}`"
            :active-tenant-id="activeTenant?.id || activeTenantId"
            :default-tenant-id="session.defaultTenantId || 'default'"
            :storage-driver="session.storageDriver || 'sqlite'"
            @switch-tenant="(id) => handleSwitchTenant(id, 'overview')"
            @tenants-changed="reloadSession"
          />

          <UsersView
            v-else-if="activeView === 'users'"
            :key="`us-${viewSeq}`"
            :session="session"
          />

          <SystemView
            v-else-if="activeView === 'system'"
            :key="`sy-${viewSeq}-${activeTenantId}`"
            :session="session"
            :refresh-global="refreshGlobalChrome"
          />

          <!-- Tenant-Admin with zero assigned tenants -->
          <div v-else-if="currentUser?.role === 'tenant_admin' && tenants.length === 0" class="callout-banner warn">
            {{ t('No tenants assigned to this account.') }}
          </div>

          <!-- Per-Tenant First-Run Setup Wizard (embedded inside console chrome) -->
          <SetupWizard
            v-else-if="activeView === 'setup'"
            :key="`setup-${activeTenant?.id || activeTenantId}-${viewSeq}`"
            :session="session"
            :tenant="activeTenant"
            :theme="theme"
            :embedded="true"
            @session-updated="applySession"
            @logout="handleLogout"
            @toggle-theme="toggleTheme"
          />

          <!-- Tenant-Scoped Views -->
          <template v-else>
            <div v-if="readOnly" class="callout-banner info">
              {{ t('The center is read-only in trusted node mode. Make changes on the trusted node.') }}
            </div>

            <OverviewView
              v-if="activeView === 'overview'"
              :key="`ov-${activeTenantId}-${viewSeq}`"
              :update-chrome="updateTopChrome"
              :read-only="readOnly"
            />

            <NodesView
              v-else-if="activeView === 'nodes'"
              :key="`nd-${activeTenantId}-${viewSeq}`"
              :nav-to="navTo"
              :selected-key="route.param"
              :update-chrome="updateTopChrome"
              :is-managed="session.ownerMode === 'managed'"
            />

            <PolicyStudioView
              v-else-if="activeView === 'policy'"
              :key="`pol-${activeTenantId}-${viewSeq}`"
              :initial-sub-tab="policySubTab"
              :nav-to="navTo"
              :refresh-global="refreshGlobalChrome"
              @dirty-change="(v) => (viewDirty = v)"
            />

            <DiagnosticsView
              v-else-if="activeView === 'diagnostics'"
              :key="`dg-${activeTenantId}-${viewSeq}`"
              :update-chrome="updateTopChrome"
            />

            <SecurityView
              v-else-if="activeView === 'security'"
              :key="`sec-${activeTenantId}-${viewSeq}`"
              :session="session"
              :active-tenant="activeTenant"
              :refresh-global="refreshGlobalChrome"
              @logout="handleLogout"
            />

            <AuditView v-else-if="activeView === 'audit'" :key="`au-${activeTenantId}-${viewSeq}`" />
          </template>
        </main>
      </template>
    </template>

    <ConfirmModal />

    <div class="toast-stack" aria-live="polite">
      <div v-for="item in toasts" :key="item.id" class="toast-item" :class="{ err: item.err }">
        {{ item.text }}
      </div>
    </div>
  </div>
</template>

<style scoped>
.admin-topbar-row {
  gap: 12px;
}
.nav-item {
  padding: 0 11px;
}
.nav-divider {
  width: 1px;
  align-self: center;
  height: 20px;
  margin: 0 6px;
  background: var(--border-strong);
  flex-shrink: 0;
}
.nav-count {
  margin-inline-start: 5px;
  padding: 0 6px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--status-warn) 18%, transparent);
  color: var(--status-warn);
  font-size: 0.68rem;
  font-weight: 700;
}
.context-bar {
  border-top: 1px solid var(--border-faint);
  background: var(--bg-panel-alt);
}
.context-bar-inner {
  max-inline-size: var(--workspace-width);
  margin-inline: auto;
  padding: 6px var(--workspace-inset);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
}
.context-left,
.context-right {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.context-label {
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--text-muted);
  white-space: nowrap;
}
.tenant-select {
  width: auto;
  min-width: 170px;
  max-width: 300px;
  height: 28px;
  line-height: 26px;
  padding: 0 10px;
  font-size: 0.78rem;
  font-weight: 600;
}
.user-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 0.78rem;
}
.user-name {
  font-weight: 600;
  color: var(--text-main);
}
.compact-lang .seg-option {
  padding: 2px 8px;
  font-size: 0.74rem;
}
@container (width < 760px) {
  .nav-divider {
    display: none;
  }
  .tenant-select {
    min-width: 130px;
    max-width: 210px;
  }
}
</style>
