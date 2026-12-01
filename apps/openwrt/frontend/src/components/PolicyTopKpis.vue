<script setup>
import { computed, useId } from 'vue';

const props = defineProps({
  t: { type: Object, required: true },
  version: { type: Number, default: 1 },
  validFor: { type: String, default: '168h' },
  ruleCount: { type: Number, default: 0 },
  allowCount: { type: Number, default: 0 },
  dropCount: { type: Number, default: 0 },
  groupCount: { type: Number, default: 0 },
  hostCount: { type: Number, default: 0 },
  memberCount: { type: Number, default: 0 },
  totalHits: { type: Number, default: 0 },
  dropHits: { type: Number, default: 0 },
});

const uid = useId();

const allowHits = computed(() => Math.max(0, props.totalHits - props.dropHits));
const blockRate = computed(() => {
  if (!props.totalHits) return '0.00%';
  return `${((props.dropHits / props.totalHits) * 100).toFixed(2)}%`;
});

const hitBars = [36, 48, 42, 66, 78, 52, 86, 60, 74, 92, 68, 82, 56, 70, 88, 64];
</script>

<template>
  <section class="pol5-deck num">
    <!-- 1. Policy State -->
    <article class="pol5-card">
      <div class="pol5-left">
        <div class="pol5-head">
          <span class="pol5-ico ico-mint" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </span>
          <span class="pol5-lbl">{{ t.polStatus }}</span>
        </div>
        <strong class="pol5-val ok">{{ t.polActive }}</strong>
        <span class="pol5-sub">v{{ version }} · {{ validFor }}</span>
      </div>
      <svg class="pol5-spark" viewBox="0 0 84 32" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient :id="`ps1-${uid}`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.34" />
            <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path d="M0,26 C12,24 18,16 30,18 C42,20 50,10 62,12 C72,14 78,7 84,10 L84,32 L0,32 Z" :fill="`url(#ps1-${uid})`" />
        <path d="M0,26 C12,24 18,16 30,18 C42,20 50,10 62,12 C72,14 78,7 84,10" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" />
      </svg>
    </article>

    <!-- 2. ACL Rule Count -->
    <article class="pol5-card">
      <div class="pol5-left">
        <div class="pol5-head">
          <span class="pol5-ico ico-teal" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 2 3 7v10l9 5 9-5V7l-9-5Z" /><path d="m3 7 9 5 9-5M12 22V12" />
            </svg>
          </span>
          <span class="pol5-lbl">{{ t.polRuleCount }}</span>
        </div>
        <strong class="pol5-val">{{ ruleCount }}</strong>
        <span class="pol5-sub">{{ t.tnActAccept }} {{ allowCount }} · {{ t.tnActDrop }} {{ dropCount }}</span>
      </div>
    </article>

    <!-- 3. Groups / Hosts -->
    <article class="pol5-card">
      <div class="pol5-left">
        <div class="pol5-head">
          <span class="pol5-ico ico-mint" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
              <circle cx="9" cy="7" r="4" />
              <path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" />
            </svg>
          </span>
          <span class="pol5-lbl">{{ t.polGroupsHosts }}</span>
        </div>
        <strong class="pol5-val">{{ groupCount }} / {{ hostCount }}</strong>
        <span class="pol5-sub">{{ t.tnSubMembers }} {{ memberCount }} · Hosts {{ hostCount }}</span>
      </div>
    </article>

    <!-- 4. Policy Hits (24h) -->
    <article class="pol5-card">
      <div class="pol5-left">
        <div class="pol5-head">
          <span class="pol5-ico ico-teal" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 8h15m0 0-3-3m3 3-3 3M20 16H5m0 0 3-3m-3 3 3 3" />
            </svg>
          </span>
          <span class="pol5-lbl">{{ t.polHits24h }}</span>
        </div>
        <strong class="pol5-val">{{ totalHits.toLocaleString() }}</strong>
        <span class="pol5-sub">{{ t.tnActAccept }} {{ allowHits.toLocaleString() }} · {{ t.tnActDrop }} {{ dropHits.toLocaleString() }}</span>
      </div>
      <div class="pol5-bars" aria-hidden="true">
        <span v-for="(h, i) in hitBars" :key="i" :style="{ height: `${h}%` }"></span>
      </div>
    </article>

    <!-- 5. Block Rate -->
    <article class="pol5-card pol5-last">
      <div class="pol5-left">
        <div class="pol5-head">
          <span class="pol5-ico ico-mint" aria-hidden="true">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
              <path d="M12 8v4m0 4h.01" />
            </svg>
          </span>
          <span class="pol5-lbl">{{ t.polBlockRate }}</span>
        </div>
        <strong class="pol5-val">{{ blockRate }}</strong>
        <span class="pol5-sub">Drop {{ dropHits.toLocaleString() }}</span>
      </div>
      <svg class="pol5-spark" viewBox="0 0 84 32" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient :id="`ps2-${uid}`" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--status-ok)" stop-opacity="0.3" />
            <stop offset="100%" stop-color="var(--status-ok)" stop-opacity="0.02" />
          </linearGradient>
        </defs>
        <path d="M0,26 C10,22 20,25 32,18 C44,12 52,20 64,10 C72,6 78,12 84,10 L84,32 L0,32 Z" :fill="`url(#ps2-${uid})`" />
        <path d="M0,26 C10,22 20,25 32,18 C44,12 52,20 64,10 C72,6 78,12 84,10" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" />
      </svg>
    </article>
  </section>
</template>

<style scoped>
.pol5-deck {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@container (min-width: 900px) {
  .pol5-deck { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@container (min-width: 1140px) {
  .pol5-deck { grid-template-columns: repeat(5, minmax(0, 1fr)); }
}
.pol5-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-hairline);
  border-radius: 14px;
  padding: 12px 14px;
  box-shadow: var(--card-shadow);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}
.pol5-left { display: flex; flex-direction: column; gap: 3px; min-width: 0; flex: 1; }
.pol5-head { display: flex; align-items: center; gap: 6px; }
.pol5-ico {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.ico-mint { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.ico-teal { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.pol5-lbl { font-size: 0.74rem; font-weight: 500; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.pol5-val { font-size: 1.18rem; font-weight: 800; letter-spacing: -0.025em; line-height: 1.2; color: var(--text-main); white-space: nowrap; }
.pol5-val.ok { color: var(--status-ok); }
.pol5-sub { font-size: 0.71rem; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.pol5-spark { width: 66px; height: 32px; flex-shrink: 0; }
.pol5-bars { height: 28px; display: flex; align-items: flex-end; gap: 2px; flex-shrink: 0; }
.pol5-bars span {
  width: 3px;
  border-radius: 2px;
  background: linear-gradient(180deg, var(--status-ok), color-mix(in srgb, var(--status-ok) 32%, transparent));
}
@container (width < 680px) {
  .pol5-spark, .pol5-bars { display: none; }
  .pol5-last { grid-column: span 2; }
}
</style>
