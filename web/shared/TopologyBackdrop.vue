<script setup>
import { computed, useId } from 'vue';
import { buildWorldMapPath } from './worldMapPath.js';

const props = defineProps({
  width: { type: Number, required: true },
  height: { type: Number, required: true },
});
const patternId = `world-dots-${useId()}`;
const path = computed(() => buildWorldMapPath(props.width, props.height, 14, 14));
</script>

<template>
  <defs>
    <pattern :id="patternId" width="7.5" height="7.5" patternUnits="userSpaceOnUse">
      <circle cx="3.75" cy="3.75" r="1.25" fill="var(--topo-dot)" />
    </pattern>
  </defs>
  <path :d="path" :fill="`url(#${patternId})`" aria-hidden="true" pointer-events="none" />
</template>
