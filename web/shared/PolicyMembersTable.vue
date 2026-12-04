<script setup>
import { computed } from 'vue';

const props = defineProps({
  members: { type: Array, default: () => [] },
  labels: { type: Object, required: true },
  framed: { type: Boolean, default: false },
});

const emit = defineEmits(['edit', 'remove', 'setup-exit']);

const tableLabels = computed(() => ({
  '--label-2': JSON.stringify(props.labels.colOverlay),
  '--label-3': JSON.stringify(props.labels.colTags),
  '--label-4': JSON.stringify(props.labels.colRoutes),
  '--label-5': JSON.stringify(props.labels.colActions),
}));
</script>

<template>
  <section class="pane-block" :class="{ sheet: framed }">
    <h3 class="sub-heading">{{ labels.title }} ({{ members.length }})</h3>
    <div v-if="members.length" tabindex="0" role="region" :aria-label="labels.title" class="table-wrapper mem-tbl">
      <table class="mesh-table num" :style="tableLabels">
        <thead>
          <tr>
            <th scope="col">{{ labels.colNode }}</th>
            <th scope="col">{{ labels.colOverlay }}</th>
            <th scope="col">{{ labels.colTags }}</th>
            <th scope="col">{{ labels.colRoutes }}</th>
            <th scope="col">{{ labels.colActions }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(member, index) in members" :key="(member.nodeKey || '') + index">
            <th scope="row">
              <div>{{ member.name }} (#{{ member.id }})</div>
              <code class="mono sec-desc">{{ String(member.nodeKey || '').slice(0, 22) }}…</code>
              <div v-if="member.ipv4 && members.length > 1">
                <button type="button" class="btn-link accent" @click="emit('setup-exit', member)">
                  {{ labels.setupExit }}
                </button>
              </div>
            </th>
            <td>
              <div>{{ member.ipv4 }}</div>
              <div v-if="member.ipv6" class="sec-desc">{{ member.ipv6 }}</div>
            </td>
            <td>
              <div v-if="member.tags?.length" class="chip-row">
                <code v-for="tag in member.tags" :key="tag" class="mini-chip">{{ tag }}</code>
              </div>
              <span v-else class="sec-desc">—</span>
            </td>
            <td>
              <div v-if="member.routes?.length" class="chip-row">
                <code v-for="route in member.routes" :key="route" class="mini-chip">{{ route }}</code>
              </div>
              <span v-else class="sec-desc">—</span>
            </td>
            <td>
              <div class="mem-ops">
                <button type="button" class="btn-link accent" @click="emit('edit', member, index)">{{ labels.edit }}</button>
                <button type="button" class="btn-link danger" @click="emit('remove', member, index)">{{ labels.remove }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="sec-desc empty-note">{{ labels.empty }}</p>
  </section>
</template>

<style scoped>
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.mem-tbl { margin-top: 12px; }
.empty-note { margin-top: 10px; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.mini-chip {
  display: inline-block; padding: 1px 7px; border-radius: 5px; font-size: 0.72rem;
  background: var(--bg-subtle); border: 1px solid var(--border-hairline); color: var(--text-main);
}
.mem-ops { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
</style>
