<script setup>
defineProps({
  t: { type: Object, required: true },
  subTab: { type: String, required: true },
  publishing: { type: Boolean, default: false },
});

const emit = defineEmits(['select', 'add-rule', 'import-policy', 'export-policy', 'sync-all']);
</script>

<template>
  <aside class="pol-left-rail">
    <!-- Card 1: Section Navigation -->
    <section class="sheet rail-box">
      <h3 class="rail-heading">{{ t.navPolicy }}</h3>
      <nav class="rail-nav" :aria-label="t.navPolicy">
        <button type="button" class="rnav-btn" :class="{ active: subTab === 'acl' }" @click="emit('select', 'acl')">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" /><path d="m9 12 2 2 4-4" />
          </svg>
          <span>{{ t.tnSubAcl }}</span>
        </button>

        <button type="button" class="rnav-btn" :class="{ active: subTab === 'members' }" @click="emit('select', 'members')">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" />
            <path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" />
          </svg>
          <span>{{ t.tnSubMembers }}</span>
        </button>

        <button type="button" class="rnav-btn" :class="{ active: subTab === 'keys' }" @click="emit('select', 'keys')">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="7.5" cy="15.5" r="5.5" /><path d="m21 2-9.6 9.6M15.5 7.5 19 11" />
          </svg>
          <span>{{ t.tnSubKeys }}</span>
        </button>

        <button type="button" class="rnav-btn" :class="{ active: subTab === 'dns' }" @click="emit('select', 'dns')">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="10" /><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10Z" />
          </svg>
          <span>{{ t.tnSubDns }}</span>
        </button>

        <button type="button" class="rnav-btn" :class="{ active: subTab === 'json' }" @click="emit('select', 'json')">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1" />
            <path d="M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1" />
          </svg>
          <span>{{ t.tnSubJson }}</span>
        </button>
      </nav>
    </section>

    <!-- Card 2: Quick Actions -->
    <section class="sheet rail-box">
      <h3 class="rail-heading">{{ t.polQuickOps }}</h3>
      <div class="quick-stack">
        <button type="button" class="qact-btn qact-accent" @click="emit('add-rule')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true">
            <path d="M12 5v14M5 12h14" />
          </svg>
          <span>{{ t.tnAclNew }}</span>
        </button>

        <button type="button" class="qact-btn" @click="emit('import-policy')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12" />
          </svg>
          <span>{{ t.polImportPolicy }}</span>
        </button>

        <button type="button" class="qact-btn" @click="emit('export-policy')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3" />
          </svg>
          <span>{{ t.polExportCfg }}</span>
        </button>

        <button type="button" class="qact-btn" :disabled="publishing" @click="emit('sync-all')">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" /><path d="M3 3v5h5" />
            <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16" /><path d="M16 16h5v5" />
          </svg>
          <span>{{ publishing ? t.tnPublishing : t.polSyncAll }}</span>
        </button>
      </div>
    </section>
  </aside>
</template>

<style scoped>
.pol-left-rail { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.rail-box { padding: 13px 12px; display: flex; flex-direction: column; gap: 10px; }
.rail-heading { margin: 0 4px; font-size: 0.84rem; font-weight: 700; color: var(--text-main); }

.rail-nav { display: flex; flex-direction: column; gap: 3px; }
.rnav-btn {
  position: relative;
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 0.8rem;
  font-weight: 500;
  padding: 8px 10px;
  border-radius: 9px;
  text-align: left;
  cursor: pointer;
  transition: background 0.14s, color 0.14s;
}
.rnav-btn:hover { background: var(--bg-subtle); color: var(--text-main); }
.rnav-btn.active {
  background: color-mix(in srgb, var(--status-ok) 12%, transparent);
  color: var(--status-ok);
  font-weight: 700;
}
.rnav-btn.active::before {
  content: "";
  position: absolute;
  left: 0;
  top: 7px;
  bottom: 7px;
  width: 3px;
  border-radius: 0 3px 3px 0;
  background: var(--status-ok);
}

.quick-stack { display: flex; flex-direction: column; gap: 7px; }
.qact-btn {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  padding: 8px 11px;
  border-radius: 9px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  color: var(--text-main);
  font-size: 0.78rem;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.14s, border-color 0.14s, color 0.14s;
}
.qact-btn:hover:not(:disabled) {
  background: var(--bg-surface);
  border-color: color-mix(in srgb, var(--accent) 45%, var(--border-hairline));
  color: var(--accent);
}
.qact-btn:disabled { opacity: 0.55; cursor: not-allowed; }
.qact-accent {
  border-color: color-mix(in srgb, var(--status-ok) 35%, var(--border-hairline));
  background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-surface));
  color: var(--status-ok);
}
.qact-accent:hover:not(:disabled) {
  background: color-mix(in srgb, var(--status-ok) 14%, var(--bg-surface));
  border-color: var(--status-ok);
  color: var(--status-ok);
}
</style>
