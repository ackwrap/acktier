<template>
  <section class="sheet">
    <div class="topo-split">
      <div class="topo-card">
        <div class="globe-panel"><slot /></div>
      </div>
      <aside class="detail-card"><slot name="detail" /></aside>
    </div>
  </section>
</template>

<style scoped>
.topo-card,
.detail-card {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
}
.topo-card { border-block-end: 1px solid var(--border-hairline); }
@container (min-width: 1020px) {
  .topo-card {
    border-block-end: 0;
    border-inline-end: 1px solid var(--border-hairline);
  }
}
</style>
