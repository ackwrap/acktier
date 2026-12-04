<script setup>
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, ref } from 'vue';
import AckTierLogo from '../../shared/AckTierLogo.vue';
import AuthShell from './components/AuthShell.vue';
import ConfirmModal from './components/ConfirmModal.vue';
import SetupWizard from './components/SetupWizard.vue';
import OverviewView from './OverviewView.vue';
import { api, onSessionExpired, setSessionCSRF, useToasts } from './lib/api.js';
import { t } from './lib/i18n.js';

const NodesView = defineAsyncComponent(() => import('./NodesView.vue'));
const DiagnosticsView = defineAsyncComponent(() => import('./DiagnosticsView.vue'));
const PolicyStudioView = defineAsyncComponent(() => import('./views/PolicyStudioView.vue'));
const SecurityView = defineAsyncComponent(() => import('./views/SecurityView.vue'));
const AuditView = defineAsyncComponent(() => import('./views/AuditView.vue'));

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

const readOnly = computed(() => session.value?.ownerMode === 'trusted-node');
const ownerBadge = computed(() =>
  session.value?.ownerMode === 'managed' ? t('Managed signing') : t('Trusted node · Read-only'),
);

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

const activeView = computed(() => {
  const p = route.value.page;
  if (readOnly.value && !readOnlyAllowed.has(p)) return 'overview';
  if (['policy', 'requests', 'dns', 'publish'].includes(p)) return 'policy';
  if (p === 'security' && route.value.param === 'keys') return 'policy';
  if (['overview', 'nodes', 'diagnostics', 'security', 'audit'].includes(p)) return p;
  return 'overview';
});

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

const policyDraftParam = computed(() => {
  const { page, param } = route.value;
  if ((page === 'policy' || page === 'dns' || page === 'publish') && param && param !== 'device') {
    return param;
  }
  return '';
});

const navTabs = computed(() => {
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
  session.value = next || { authenticated: false, setupPending: true };
  setSessionCSRF(session.value.csrf || '');
  if (session.value.authenticated) authNotice.value = '';
}

function updateTopChrome(overviewData) {
  if (!overviewData) return;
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
    applySession(await api('session'));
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

      <!-- 2. First-Run Setup Wizard -->
      <SetupWizard
        v-else-if="session.setupPending"
        :session="session"
        :theme="theme"
        @session-updated="applySession"
        @logout="handleLogout"
        @toggle-theme="toggleTheme"
      />

      <!-- 3. Main Center Console -->
      <template v-else>
        <header class="topbar">
          <div class="topbar-inner topbar-with-nav">
            <div class="brand-lockup">
              <AckTierLogo :size="30" />
              <h1 class="brand-wordmark">AckTier</h1>
            </div>
            <div class="topbar-status">
              <span class="brand-badge" :title="ownerBadge">
                <span class="topbar-status-label">{{ ownerBadge }}</span>
              </span>
            </div>

            <nav class="main-nav" aria-label="AckTier Center Console Navigation">
              <a
                v-for="tab in navTabs"
                :key="tab.id"
                :href="tab.href"
                class="nav-item"
                :class="{ active: activeView === tab.id }"
                :aria-current="activeView === tab.id ? 'page' : undefined"
              >
                <span>{{ tab.label }}</span>
                <span v-if="tab.badge > 0" class="nav-count">{{ tab.badge }}</span>
              </a>
            </nav>

            <div class="topbar-right">
              <button
                type="button"
                class="theme-toggle-btn"
                :aria-label="theme === 'dark' ? t('Light') : t('Dark')"
                @click="toggleTheme"
              >
                <svg v-if="theme === 'dark'" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
                </svg>
                <svg v-else width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
                </svg>
                <span>{{ theme === 'dark' ? t('Light') : t('Dark') }}</span>
              </button>

              <button type="button" class="btn btn-sm" @click="handleRefresh">{{ t('Refresh') }}</button>
              <button type="button" class="btn-link" @click="handleLogout">{{ t('Sign out') }}</button>
            </div>
          </div>
        </header>

        <main class="workspace">
          <div v-if="readOnly" class="callout-banner info">
            {{ t('The center is read-only in trusted node mode. Make changes on the trusted node.') }}
          </div>

          <OverviewView
            v-if="activeView === 'overview'"
            :key="`ov-${viewSeq}`"
            :update-chrome="updateTopChrome"
            :read-only="readOnly"
          />

          <NodesView
            v-else-if="activeView === 'nodes'"
            :key="`nd-${viewSeq}`"
            :nav-to="navTo"
            :selected-key="route.param"
            :update-chrome="updateTopChrome"
            :can-rename="session.ownerMode === 'managed'"
          />

          <PolicyStudioView
            v-else-if="activeView === 'policy'"
            :key="`pol-${viewSeq}`"
            :initial-sub-tab="policySubTab"
            :initial-draft-id="policyDraftParam"
            :nav-to="navTo"
            :refresh-global="refreshGlobalChrome"
            @dirty-change="(v) => (viewDirty = v)"
          />

          <DiagnosticsView
            v-else-if="activeView === 'diagnostics'"
            :key="`dg-${viewSeq}`"
            :update-chrome="updateTopChrome"
          />

          <SecurityView
            v-else-if="activeView === 'security'"
            :key="`sec-${viewSeq}`"
            :session="session"
            :refresh-global="refreshGlobalChrome"
            @logout="handleLogout"
          />

          <AuditView v-else-if="activeView === 'audit'" :key="`au-${viewSeq}`" />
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
.nav-count {
  margin-inline-start: 5px;
  padding: 0 6px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--status-warn) 18%, transparent);
  color: var(--status-warn);
  font-size: 0.68rem;
  font-weight: 700;
}
</style>
