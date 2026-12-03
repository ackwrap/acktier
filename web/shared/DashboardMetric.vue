<script setup>
defineProps({
  label: { type: String, required: true },
  href: { type: String, default: '' },
  value: { type: [Number, String], default: '' },
  detail: { type: String, default: '' },
  tone: { type: String, default: 'var(--status-ok)' },
});
</script>

<template>
  <component :is="href ? 'a' : 'article'" :href="href || undefined" class="panel-surface cockpit-metric num">
    <div class="metric-main">
      <div class="metric-head">
        <span v-if="$slots.icon" class="metric-icon" :style="{ '--metric-tone': tone }" aria-hidden="true"><slot name="icon" /></span>
        <span class="metric-label" :title="label">{{ label }}</span>
      </div>
      <slot>
        <strong class="metric-value">{{ value }}</strong>
        <span v-if="detail" class="metric-detail">{{ detail }}</span>
      </slot>
    </div>
    <slot name="visual" />
  </component>
</template>

<style scoped>
.cockpit-metric {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-inline-size: 0;
  padding: 12px 14px;
}
a.cockpit-metric { text-decoration: none; }
a.cockpit-metric:hover { border-color: var(--accent); }
.metric-main {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 3px;
  min-inline-size: 0;
}
.metric-head {
  display: flex;
  align-items: center;
  gap: 6px;
}
.metric-icon {
  display: grid;
  place-items: center;
  flex: none;
  inline-size: 22px;
  block-size: 22px;
  border-radius: 7px;
  color: var(--metric-tone);
  background: color-mix(in srgb, var(--metric-tone) 14%, transparent);
}
.metric-label {
  color: var(--text-muted);
  font-size: 0.74rem;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.metric-value {
  color: var(--text-main);
  font-size: 1.16rem;
  font-weight: 800;
  letter-spacing: -0.025em;
  line-height: 1.2;
  overflow-wrap: anywhere;
}
.metric-detail {
  color: var(--text-muted);
  font-size: 0.71rem;
}
@container (width < 680px) {
  .cockpit-metric { padding: 10px 12px; }
}
</style>
