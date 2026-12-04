<script setup>
import { computed, ref, watch } from 'vue';
import CopyPill from './CopyPill.vue';

const props = defineProps({
  members: { type: Array, default: () => [] },
  labels: { type: Object, required: true },
  framed: { type: Boolean, default: false },
  onlineByKey: { type: Object, default: null },
});

const emit = defineEmits(['edit', 'remove', 'setup-exit']);

const query = ref('');
const showSearch = computed(() => props.members.length > 1);

watch(showSearch, (visible) => {
  if (!visible) query.value = '';
});

const filteredMembers = computed(() => {
  const list = (props.members || []).map((member, index) => ({ member, index }));
  const q = query.value.trim().toLowerCase();
  if (!q) return list;
  return list.filter(({ member }) => {
    const hay = [
      member.name || '',
      `#${member.id || ''}`,
      member.ipv4 || '',
      member.ipv6 || '',
      member.nodeKey || '',
      ...(member.tags || []),
      ...(member.routes || []),
    ].join(' ').toLowerCase();
    return hay.includes(q);
  });
});

function shortKey(raw) {
  const s = String(raw || '');
  if (s.length <= 22) return s;
  return `${s.slice(0, 14)}…${s.slice(-6)}`;
}

function isExitRoute(rt) {
  return rt === '0.0.0.0/0' || rt === '::/0';
}

const tableLabels = computed(() => ({
  '--label-2': JSON.stringify(props.labels.colOverlay),
  '--label-3': JSON.stringify(props.labels.colTags),
  '--label-4': JSON.stringify(props.labels.colRoutes),
  '--label-5': JSON.stringify(props.labels.colActions),
}));
</script>

<template>
  <section class="pane-block" :class="{ sheet: framed }">
    <div class="sec-head-row">
      <h3 class="sub-heading">{{ labels.title }} ({{ members.length }})</h3>
      <input
        v-if="showSearch"
        v-model="query"
        type="search"
        class="field-input mem-search"
        :placeholder="labels.searchPlaceholder || 'Search name, IP, tag, or route…'"
        :aria-label="labels.title"
      />
    </div>

    <div v-if="filteredMembers.length" tabindex="0" role="region" :aria-label="labels.title" class="table-wrapper mem-tbl">
      <table class="mesh-table num" :style="tableLabels">
        <thead>
          <tr>
            <th scope="col">{{ labels.colNode }}</th>
            <th scope="col">{{ labels.colOverlay }}</th>
            <th scope="col">{{ labels.colTags }}</th>
            <th scope="col">{{ labels.colRoutes }}</th>
            <th scope="col" class="ta-r">{{ labels.colActions }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="{ member, index } in filteredMembers" :key="(member.nodeKey || '') + index">
            <th scope="row">
              <div class="mem-name-row">
                <span v-if="onlineByKey" class="dot" :class="onlineByKey[member.nodeKey] ? 'ok' : ''"></span>
                <strong class="mem-name">{{ member.name }}</strong>
                <span class="mem-id">#{{ member.id }}</span>
              </div>
              <code class="mono key-sub">{{ shortKey(member.nodeKey) }}</code>
            </th>
            <td>
              <div class="ip-stack">
                <CopyPill v-if="member.ipv4" :text="member.ipv4" :label="labels.colOverlay" />
                <code v-if="member.ipv6" class="mono sec-desc">{{ member.ipv6 }}</code>
              </div>
            </td>
            <td>
              <div v-if="member.tags?.length" class="chip-row">
                <code v-for="tag in member.tags" :key="tag" class="tag-chip">{{ tag }}</code>
              </div>
              <span v-else class="sec-desc">—</span>
            </td>
            <td>
              <div v-if="member.routes?.length" class="chip-row">
                <code
                  v-for="route in member.routes"
                  :key="route"
                  class="route-chip"
                  :class="{ 'is-exit': isExitRoute(route) }"
                >
                  <span v-if="isExitRoute(route)" class="exit-tag">EXIT</span>
                  <span>{{ route }}</span>
                </code>
              </div>
              <span v-else class="sec-desc">—</span>
            </td>
            <td class="ta-r">
              <div class="mem-ops">
                <button
                  v-if="member.ipv4 && members.length > 1"
                  type="button"
                  class="btn-link"
                  @click="emit('setup-exit', member)"
                >
                  {{ labels.exitShort || labels.setupExit }}
                </button>
                <button type="button" class="btn-link accent" @click="emit('edit', member, index)">{{ labels.edit }}</button>
                <button type="button" class="btn-link danger" @click="emit('remove', member, index)">{{ labels.remove }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc empty-note">
      {{ members.length ? (labels.emptyNoMatch || 'No matching members.') : labels.empty }}
    </p>
  </section>
</template>

<style scoped>
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.mem-search { width: 240px; max-width: 100%; height: 32px; font-size: 0.8rem; }
.mem-tbl { margin-top: 12px; }
.mem-tbl tbody th { background: var(--bg-surface); }
.ta-r { text-align: right; }
.mem-name-row { display: inline-flex; align-items: center; gap: 6px; }
.mem-name { font-weight: 700; color: var(--text-main); }
.mem-id {
  font-size: 0.68rem; font-weight: 600; color: var(--text-muted);
  padding: 0 5px; border-radius: 4px; background: color-mix(in srgb, var(--text-main) 6%, transparent);
}
.key-sub { display: block; margin-top: 2px; font-size: 0.72rem; color: var(--text-muted); }
.ip-stack { display: flex; flex-direction: column; align-items: flex-start; gap: 3px; }
.empty-note { margin-top: 10px; }
.chip-row { display: flex; flex-wrap: wrap; gap: 5px; }
.tag-chip {
  display: inline-flex; align-items: center; padding: 2px 7px; border-radius: 6px; font-size: 0.72rem; font-weight: 600;
  background: color-mix(in srgb, var(--status-mesh, #0ea5e9) 10%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--status-mesh, #0ea5e9) 28%, var(--border-hairline));
  color: var(--text-main); white-space: nowrap;
}
.route-chip {
  display: inline-flex; align-items: center; gap: 5px; padding: 2px 7px; border-radius: 6px; font-size: 0.72rem;
  background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); color: var(--text-main); white-space: nowrap;
}
.route-chip.is-exit {
  background: color-mix(in srgb, var(--status-ok) 11%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, var(--status-ok) 32%, var(--border-hairline));
}
.exit-tag { font-size: 0.65rem; font-weight: 800; color: var(--status-ok); letter-spacing: 0.03em; }
.mem-ops { display: inline-flex; align-items: center; justify-content: flex-end; gap: 8px; white-space: nowrap; }
</style>
