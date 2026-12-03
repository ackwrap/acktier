<script setup>
import DashboardMetric from '../../shared/DashboardMetric.vue';

defineProps({ items: { type: Array, required: true } });
</script>

<template>
  <section class="metric-deck" :class="{ 'four-metrics': items.length === 4 }">
    <DashboardMetric
      v-for="item in items"
      :key="item.label"
      :label="item.label"
      :href="item.href"
      :value="item.value"
      :detail="item.detail"
      :tone="item.tone"
    >
      <template #icon>
        <svg v-if="item.icon === 'shield'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" /><path d="m9 12 2 2 4-4" />
        </svg>
        <svg v-else-if="item.icon === 'online'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Z" /><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5" />
        </svg>
        <svg v-else-if="item.icon === 'requests'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><path d="M19 8v6M22 11h-6" />
        </svg>
        <svg v-else-if="item.icon === 'drafts'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" /><path d="M14 2v6h6M8 13h8M8 17h5" />
        </svg>
        <svg v-else-if="item.icon === 'relay'" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 8h15m0 0-3-3m3 3-3 3M20 16H5m0 0 3-3m-3 3 3 3" />
        </svg>
        <svg v-else width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
          <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" /><circle cx="9" cy="7" r="4" /><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" />
        </svg>
      </template>
    </DashboardMetric>

    <slot />
  </section>
</template>

<style scoped>
.metric-deck :deep(.metric-label) { white-space: normal; overflow-wrap: anywhere; }
@container (width < 680px) {
  .metric-deck:not(.four-metrics) > :nth-child(5) { grid-column: 1 / -1; }
}
</style>
