<script setup>
defineProps({
  members: { type: Array, required: true },
  t: { type: Object, required: true },
});

const emit = defineEmits(['edit', 'revoke', 'setup-exit']);
</script>

<template>
  <section class="pane-block">
    <h3 class="sub-heading">{{ t.tnApprovedMembers }}</h3>
    <div tabindex="0" role="region" :aria-label="t.tnApprovedMembers" class="table-wrapper">
      <table class="mesh-table num">
        <thead>
          <tr>
            <th scope="col">{{ t.colNode }}</th>
            <th scope="col">{{ t.colOverlay }}</th>
            <th scope="col">{{ t.tnTags }}</th>
            <th scope="col">{{ t.tnRoutes }}</th>
            <th scope="col">{{ t.colActions }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(member, index) in members" :key="member.nodeKey + index">
            <th scope="row">
              <div>{{ member.name }} (#{{ member.id }})</div>
              <div class="sub-muted mono">{{ String(member.nodeKey || '').slice(0, 22) }}…</div>
              <button v-if="member.ipv4 && members.length > 1" type="button" class="btn-link accent" @click="emit('setup-exit', member)">
                {{ t.exitSetup.title }}
              </button>
            </th>
            <td>
              <div>{{ member.ipv4 }}</div>
              <div v-if="member.ipv6" class="sub-muted">{{ member.ipv6 }}</div>
            </td>
            <td>
              <div v-if="member.tags?.length" class="chip-row">
                <code v-for="tag in member.tags" :key="tag" class="mini-chip">{{ tag }}</code>
              </div>
              <span v-else class="sub-muted">—</span>
            </td>
            <td>
              <div v-if="member.routes?.length" class="chip-row">
                <code v-for="route in member.routes" :key="route" class="mini-chip">{{ route }}</code>
              </div>
              <span v-else class="sub-muted">—</span>
            </td>
            <td>
              <div class="mem-ops">
                <button type="button" class="btn-link accent" @click="emit('edit', member, index)">{{ t.tnEdit }}</button>
                <button type="button" class="btn-link danger" @click="emit('revoke', index)">{{ t.tnRevoke }}</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.table-wrapper { margin-top: 12px; }
.sub-muted { color: var(--text-muted); font-size: var(--text-sm); font-weight: 400; }
.chip-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.mini-chip {
  display: inline-block; padding: 1px 7px; border-radius: 5px; font-size: 0.72rem;
  background: var(--bg-subtle); border: 1px solid var(--border-hairline); color: var(--text-main);
}
.mem-ops { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
</style>
