<script setup>
import { computed } from 'vue';

const props = defineProps({
  values: { type: Array, default: () => [] },
  color: { type: String, default: 'currentColor' },
  height: { type: Number, default: 30 },
});

const gradId = `spark-${Math.random().toString(36).slice(2, 9)}`;

const geometry = computed(() => {
  const vals = props.values.length >= 2 ? props.values : [0, 0];
  const max = Math.max(...vals, 1);
  const min = Math.min(...vals, 0);
  const span = Math.max(max - min, 1);
  const w = 180;
  const h = props.height;
  const pts = vals.map((v, idx) => {
    const x = (idx / (vals.length - 1)) * w;
    const y = h - 4 - ((v - min) / span) * (h - 8);
    return [Number(x.toFixed(1)), Number(y.toFixed(1))];
  });
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
  const area = `${line} L${w},${h} L0,${h} Z`;
  const last = pts[pts.length - 1];
  return { line, area, last, w, h };
});
</script>

<template>
  <svg
    class="sparkline-svg"
    :style="{ height: `${height}px` }"
    :viewBox="`0 0 ${geometry.w} ${geometry.h}`"
    preserveAspectRatio="none"
    aria-hidden="true"
  >
    <defs>
      <linearGradient :id="gradId" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" :stop-color="color" stop-opacity="0.2" />
        <stop offset="100%" :stop-color="color" stop-opacity="0" />
      </linearGradient>
    </defs>
    <path :d="geometry.area" :fill="`url(#${gradId})`" />
    <path :d="geometry.line" fill="none" :stroke="color" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
    <circle :cx="geometry.last[0]" :cy="geometry.last[1]" r="2.6" :fill="color" />
  </svg>
</template>

<style scoped>
.sparkline-svg {
  width: 100%;
  height: 30px;
  display: block;
}
</style>
