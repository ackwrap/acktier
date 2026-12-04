<script setup>
import { computed, ref } from 'vue';
import { computeRuleReach, formatAclToken, validateAclRule } from './acl_policy.js';

const props = defineProps({
  rules: { type: Array, default: () => [] },
  members: { type: Array, default: () => [] },
  groups: { type: Object, default: () => ({}) },
  hosts: { type: Object, default: () => ({}) },
  labels: { type: Object, required: true },
  showHits: { type: Boolean, default: false },
  ruleHits: { type: Array, default: () => [] },
});

const emit = defineEmits(['edit', 'move', 'remove']);

const searchQuery = ref('');

function formatToken(token) {
  return formatAclToken(token, {
    members: props.members || [],
    groups: props.groups || {},
    internetLabel: props.labels.internetShort || 'Internet',
  });
}

function ruleWarnings(rule) {
  return validateAclRule(rule, {
    hosts: props.hosts || {},
    groups: props.groups || {},
  });
}

function ruleReach(rule) {
  return computeRuleReach(rule, {
    members: props.members || [],
    acl: { groups: props.groups || {}, hosts: props.hosts || {} },
  });
}

const isSearching = computed(() => searchQuery.value.trim().length > 0);

const visibleRules = computed(() => {
  const list = props.rules || [];
  const terms = searchQuery.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return list
    .map((rule, idx) => ({ rule, idx }))
    .filter(({ rule, idx }) => {
      if (!terms.length) return true;
      const hay = [
        `#${idx + 1}`,
        rule.action || 'accept',
        rule.proto || '*',
        ...(rule.src || []),
        ...(rule.src || []).map(formatToken),
        ...(rule.dst || []),
        ...(rule.dst || []).map(formatToken),
      ].join(' ').toLowerCase();
      return terms.every((term) => hay.includes(term));
    });
});

const tableStyle = computed(() => {
  const base = {
    '--label-2': JSON.stringify(props.labels.colProto),
    '--label-3': JSON.stringify(props.labels.colSrc),
    '--label-4': JSON.stringify(props.labels.colDst),
    '--label-5': JSON.stringify(props.labels.colScope),
  };
  if (props.showHits) {
    return {
      ...base,
      '--label-6': JSON.stringify(props.labels.colHits),
      '--label-7': JSON.stringify(props.labels.colState),
      '--label-8': JSON.stringify(props.labels.colActions),
    };
  }
  return {
    ...base,
    '--label-6': JSON.stringify(props.labels.colActions),
  };
});
</script>

<template>
  <div v-if="rules.length" class="acl-search-row">
    <input
      v-model="searchQuery"
      type="search"
      class="field-input acl-search"
      :placeholder="labels.searchPlaceholder"
      :aria-label="labels.searchAria"
    />
    <span v-if="isSearching" class="search-hint">{{ labels.orderHint }}</span>
  </div>

  <div v-if="visibleRules.length" tabindex="0" role="region" :aria-label="labels.tableAria" class="table-wrapper acl-tbl-wrap">
    <table class="mesh-table acl-tbl num" :style="tableStyle">
      <thead>
        <tr>
          <th scope="col">{{ labels.colRule }}</th>
          <th scope="col">{{ labels.colProto }}</th>
          <th scope="col">{{ labels.colSrc }}</th>
          <th scope="col">{{ labels.colDst }}</th>
          <th scope="col">{{ labels.colScope }}</th>
          <th v-if="showHits" scope="col">{{ labels.colHits }}</th>
          <th v-if="showHits" scope="col">{{ labels.colState }}</th>
          <th scope="col">{{ labels.colActions }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="{ rule, idx } in visibleRules" :key="idx">
          <th scope="row">
            <span class="act-cell">
              <span class="rule-idx">#{{ idx + 1 }}</span>
              <span class="dot" :class="rule.action === 'drop' ? 'err' : 'ok'"></span>
              <span :class="rule.action === 'drop' ? 'act-drop' : 'act-ok'">
                {{ rule.action === 'drop' ? labels.deny : labels.allow }}
              </span>
            </span>
          </th>
          <td><code class="mini-chip">{{ (rule.proto || '*').toUpperCase() }}</code></td>
          <td class="wrap-cell">
            {{ (rule.src || []).map(formatToken).join(', ') }}
            <div v-if="ruleWarnings(rule).length" class="row-err">{{ ruleWarnings(rule)[0] }}</div>
          </td>
          <td class="wrap-cell">{{ (rule.dst || []).map(formatToken).join(', ') }}</td>
          <td class="muted-cell">{{ ruleReach(rule) }}</td>
          <td v-if="showHits" class="hits-cell">{{ (ruleHits[idx] || 0).toLocaleString() }}</td>
          <td v-if="showHits"><span class="state-pill">{{ labels.statusEnabled }}</span></td>
          <td>
            <div class="row-ops">
              <button type="button" class="btn-link accent" @click="emit('edit', idx)">{{ labels.edit }}</button>
              <button type="button" class="btn-link" :disabled="isSearching || idx === 0" @click="emit('move', idx, -1)">↑</button>
              <button type="button" class="btn-link" :disabled="isSearching || idx === rules.length - 1" @click="emit('move', idx, 1)">↓</button>
              <button type="button" class="btn-link danger" @click="emit('remove', idx)">{{ labels.remove }}</button>
            </div>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <p v-else class="sec-desc empty-note">
    {{ isSearching ? labels.emptyNoMatch : labels.emptyDefault }}
  </p>
</template>

<style scoped>
.acl-search-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-top: 10px;
}
.acl-search { max-width: 340px; height: 32px; font-size: 0.8rem; }
.search-hint { font-size: 0.74rem; color: var(--status-warn); font-weight: 600; }
.acl-tbl-wrap { margin-top: 10px; }
.acl-tbl th, .acl-tbl td { padding: 9px 10px; font-size: 0.78rem; }
.act-cell { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.rule-idx { color: var(--text-dim); min-width: 20px; }
.act-ok { color: var(--status-ok); font-weight: 700; }
.act-drop { color: var(--status-err); font-weight: 700; }
.wrap-cell { white-space: normal; word-break: break-word; min-width: 110px; }
.muted-cell { color: var(--text-muted); font-size: var(--text-sm); white-space: nowrap; }
.hits-cell { font-weight: 700; color: var(--text-main); white-space: nowrap; }
.state-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.7rem;
  font-weight: 700;
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--status-ok);
  white-space: nowrap;
}
.row-err { color: var(--status-err); font-size: 0.74rem; margin-top: 3px; }
.row-ops { display: inline-flex; align-items: center; gap: 2px; white-space: nowrap; }
.empty-note { margin-top: 10px; }

@container (width < 680px) {
  .mesh-table td:nth-child(7)::before { content: var(--label-7) ": "; color: var(--text-muted); font-weight: 500; }
  .mesh-table td:nth-child(8)::before { content: var(--label-8) ": "; color: var(--text-muted); font-weight: 500; }
}
</style>
