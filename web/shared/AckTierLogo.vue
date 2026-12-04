<script setup>
import { useId } from 'vue';

defineProps({
  size: { type: Number, default: 30 },
});

const uid = useId();
const leftId = `at-l-${uid}`;
const rightId = `at-r-${uid}`;
const foldId = `at-f-${uid}`;
const wingId = `at-w-${uid}`;
const sheenId = `at-s-${uid}`;
const clipRId = `at-cr-${uid}`;
const clipLId = `at-cl-${uid}`;
</script>

<template>
  <svg
    class="acktier-logo"
    :width="size"
    :height="size"
    viewBox="0 0 64 64"
    fill="none"
    aria-hidden="true"
  >
    <defs>
      <linearGradient :id="leftId" x1="9" y1="54" x2="36" y2="6" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#0d9488" />
        <stop offset="52%" stop-color="#14b8a6" />
        <stop offset="100%" stop-color="#3ce0cc" />
      </linearGradient>

      <linearGradient :id="rightId" x1="34" y1="14" x2="56" y2="55" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#1b87c6" />
        <stop offset="56%" stop-color="#3b73e0" />
        <stop offset="100%" stop-color="#5856d6" />
      </linearGradient>

      <linearGradient :id="foldId" x1="32" y1="18" x2="43" y2="30" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#082f49" stop-opacity="0.48" />
        <stop offset="100%" stop-color="#082f49" stop-opacity="0" />
      </linearGradient>

      <linearGradient :id="wingId" x1="25" y1="51" x2="39" y2="38" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#14b8a6" />
        <stop offset="55%" stop-color="#2ca4da" />
        <stop offset="100%" stop-color="#6366f1" />
      </linearGradient>

      <linearGradient :id="sheenId" x1="26" y1="7" x2="12" y2="48" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#ffffff" stop-opacity="0.38" />
        <stop offset="48%" stop-color="#ffffff" stop-opacity="0.06" />
        <stop offset="100%" stop-color="#ffffff" stop-opacity="0" />
      </linearGradient>

      <clipPath :id="clipRId">
        <path
          d="M 32.0 13.0
             L 38.0 13.0
             L 56.2 49.4
             C 57.6 52.2 55.6 55.5 52.4 55.5
             L 46.8 55.5
             C 44.6 55.5 42.7 54.2 41.8 52.2
             L 31.2 28.4
             Z"
        />
      </clipPath>

      <clipPath :id="clipLId">
        <path
          d="M 27.6 9.8
             C 29.4 6.2 34.6 6.2 36.4 9.8
             L 40.2 17.4
             C 36.6 19.8 33.8 23.0 32.0 26.8
             L 22.2 52.2
             C 21.3 54.2 19.4 55.5 17.2 55.5
             L 11.6 55.5
             C 8.4 55.5 6.4 52.2 7.8 49.4
             Z"
        />
      </clipPath>
    </defs>

    <!-- Tier 2: Right Descending Ribbon -->
    <path
      d="M 32.0 13.0
         L 38.0 13.0
         L 56.2 49.4
         C 57.6 52.2 55.6 55.5 52.4 55.5
         L 46.8 55.5
         C 44.6 55.5 42.7 54.2 41.8 52.2
         L 31.2 28.4
         Z"
      :fill="`url(#${rightId})`"
    />

    <!-- Clipped origami fold crease shadow -->
    <path
      d="M 30.0 24.0 L 40.4 16.4 L 46.5 29.0 L 35.0 37.5 Z"
      :fill="`url(#${foldId})`"
      :clip-path="`url(#${clipRId})`"
    />

    <!-- Tier 1: Left Ascending Ribbon + Apex Cap -->
    <path
      d="M 27.6 9.8
         C 29.4 6.2 34.6 6.2 36.4 9.8
         L 40.2 17.4
         C 36.6 19.8 33.8 23.0 32.0 26.8
         L 22.2 52.2
         C 21.3 54.2 19.4 55.5 17.2 55.5
         L 11.6 55.5
         C 8.4 55.5 6.4 52.2 7.8 49.4
         Z"
      :fill="`url(#${leftId})`"
    />

    <!-- Clipped optical bevel sheen -->
    <path
      d="M 5.0 55.0 L 26.0 2.0 L 42.0 2.0 L 41.0 14.5 C 34.8 13.2 31.0 15.0 28.6 19.4 L 13.2 55.5 Z"
      :fill="`url(#${sheenId})`"
      :clip-path="`url(#${clipLId})`"
    />

    <!-- Tier 3: Symmetrically centered Floating Ack-Chevron -->
    <path
      d="M 30.2 39.2
         C 31.0 37.6 33.0 37.6 33.8 39.2
         L 38.4 48.2
         C 39.2 49.8 38.4 51.8 36.6 52.2
         L 33.4 49.8
         C 32.6 49.2 31.4 49.2 30.6 49.8
         L 27.4 52.2
         C 25.6 51.8 24.8 49.8 25.6 48.2
         Z"
      :fill="`url(#${wingId})`"
    />
  </svg>
</template>

<style scoped>
.acktier-logo {
  display: block;
  flex-shrink: 0;
  filter: drop-shadow(0 2px 5px rgba(29, 134, 196, 0.22));
}
</style>
