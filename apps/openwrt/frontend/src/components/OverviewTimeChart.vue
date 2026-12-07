<script setup>
defineProps({
  height: { type: Number, required: true },
  maximum: { type: Number, required: true },
  startLabel: { type: String, required: true },
  endLabel: { type: String, required: true },
});

const top = 8;
const bottom = 22;
</script>

<template>
  <svg class="chart-svg" :height="height">
    <svg class="chart-plot" :y="top" :height="height - top - bottom"
         viewBox="0 0 100 100" preserveAspectRatio="none">
      <line v-for="y in [0, 50, 100]" :key="y" x1="0" x2="100" :y1="y" :y2="y" class="grid-line" />
      <slot />
    </svg>
    <text v-for="step in [0, 0.5, 1]" :key="step" x="-4" :y="top + (1 - step) * (height - top - bottom) + 3"
          text-anchor="end" class="axis-txt">{{ maximum * step }}</text>
    <text x="0" :y="height - 6" class="axis-txt">{{ startLabel }}</text>
    <text x="100%" :y="height - 6" text-anchor="end" class="axis-txt">{{ endLabel }}</text>
  </svg>
</template>

<style scoped>
.chart-svg {
  display: block;
  width: calc(100% - 26px - 8px);
  margin-left: 26px;
  min-width: 0;
  overflow: visible;
}
.chart-plot {
  overflow: visible;
}
.grid-line {
  stroke: var(--border-hairline);
  stroke-width: 0.8;
  stroke-dasharray: 2 3;
  vector-effect: non-scaling-stroke;
}
.axis-txt {
  font-size: 10px;
  font-variant-numeric: tabular-nums;
  fill: var(--text-dim);
}
</style>
