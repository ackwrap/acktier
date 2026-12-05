<script setup>
import { computed, ref, watch } from 'vue';
import {
  computeRuleReach,
  describeAclPrincipal,
  describeAclTarget,
  formatAclToken,
  validateAclRule,
} from './acl_policy.js';

const props = defineProps({
  rules: { type: Array, default: () => [] },
  members: { type: Array, default: () => [] },
  groups: { type: Object, default: () => ({}) },
  hosts: { type: Object, default: () => ({}) },
  overlay: { type: Object, default: null },
  labels: { type: Object, required: true },
  search: { type: String, default: undefined },
  hideSearch: { type: Boolean, default: false },
  showHits: { type: Boolean, default: false },
  ruleHits: { type: Array, default: () => [] },
});

const emit = defineEmits(['edit', 'duplicate', 'move', 'remove', 'allow-mesh', 'update:search']);

const internalSearch = ref('');
const activeSearch = computed({
  get: () => (props.search !== undefined ? props.search : internalSearch.value),
  set: (v) => {
    internalSearch.value = v;
    emit('update:search', v);
  },
});

watch(() => props.rules.length, (count) => {
  if (count === 0 && activeSearch.value) activeSearch.value = '';
}, { immediate: true });

const tokenOpts = computed(() => ({
  members: props.members || [],
  groups: props.groups || {},
  hosts: props.hosts || {},
  anyLabel: props.labels.anySrc || props.labels.any || 'All members',
  anyTargetLabel: props.labels.anyDst || props.labels.any || 'All targets',
  internetLabel: props.labels.internetShort || 'Internet',
}));

function formatToken(token) {
  return formatAclToken(token, {
    members: props.members || [],
    groups: props.groups || {},
    internetLabel: props.labels.internetShort || 'Internet',
  });
}

function srcChips(rule) {
  return (rule?.src || []).map((s) => describeAclPrincipal(s, tokenOpts.value));
}

function dstChips(rule) {
  return (rule?.dst || []).map((d) => describeAclTarget(d, tokenOpts.value));
}

function protoText(proto) {
  const raw = String(proto || '*').trim();
  return raw === '*' || raw.toLowerCase() === 'any' ? (props.labels.anyProto || 'ALL') : raw.toUpperCase();
}

function isAnyProto(proto) {
  const raw = String(proto || '*').trim();
  return raw === '*' || raw.toLowerCase() === 'any';
}

function ruleWarnings(rule) {
  return validateAclRule(rule, {
    hosts: props.hosts || {},
    groups: props.groups || {},
  });
}

function ruleReach(rule) {
  return computeRuleReach(
    rule,
    {
      overlay: props.overlay,
      members: props.members || [],
      acl: { groups: props.groups || {}, hosts: props.hosts || {} },
    },
    { internetLabel: props.labels.internetShort || 'Internet' },
  );
}

const isSearching = computed(() => activeSearch.value.trim().length > 0);

const visibleRules = computed(() => {
  const list = props.rules || [];
  const terms = activeSearch.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return list
    .map((rule, idx) => ({ rule, idx }))
    .filter(({ rule, idx }) => {
      if (!terms.length) return true;
      const hay = [
        `#${idx + 1}`,
        rule.action || 'accept',
        rule.proto || '*',
        protoText(rule.proto),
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
  <div v-if="!hideSearch && rules.length" class="acl-search-row">
    <input
      v-model="activeSearch"
      type="search"
      class="field-input acl-search"
      :placeholder="labels.searchPlaceholder"
      :aria-label="labels.searchAria"
    />
    <span v-if="isSearching" class="search-hint">{{ labels.orderHint }}</span>
  </div>
  <p v-else-if="hideSearch && isSearching" class="search-hint inline-order-hint">{{ labels.orderHint }}</p>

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
          <th scope="col" class="ta-r">{{ labels.colActions }}</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="{ rule, idx } in visibleRules" :key="idx">
          <th scope="row">
            <span class="act-cell">
              <span class="rule-idx">#{{ idx + 1 }}</span>
              <span class="act-pill" :class="rule.action === 'drop' ? 'is-drop' : 'is-allow'">
                <span class="dot" :class="rule.action === 'drop' ? 'err' : 'ok'"></span>
                <span>{{ rule.action === 'drop' ? labels.deny : labels.allow }}</span>
              </span>
            </span>
          </th>
          <td>
            <code class="proto-pill" :class="{ 'is-any': isAnyProto(rule.proto) }">{{ protoText(rule.proto) }}</code>
          </td>
          <td class="wrap-cell">
            <div class="pill-flow">
              <span v-for="(chip, ci) in srcChips(rule)" :key="ci" class="sel-pill" :class="`kind-${chip.kind}`">
                <span class="sel-lbl">{{ chip.label }}</span>
                <span v-if="chip.meta" class="sel-meta">{{ chip.meta }}</span>
              </span>
            </div>
            <div v-if="ruleWarnings(rule).length" class="row-err">{{ ruleWarnings(rule)[0] }}</div>
          </td>
          <td class="wrap-cell">
            <div class="pill-flow">
              <span v-for="(chip, ci) in dstChips(rule)" :key="ci" class="dst-capsule" :class="`kind-${chip.kind}`">
                <span class="sel-lbl">{{ chip.label }}</span>
                <span v-if="chip.meta && chip.kind !== 'host'" class="sel-meta">{{ chip.meta }}</span>
                <code v-if="!chip.wildcardPort" class="dst-port">:{{ chip.port }}</code>
                <span v-else-if="chip.kind === 'any'" class="dst-port is-all">{{ labels.allPorts || '*' }}</span>
              </span>
            </div>
          </td>
          <td class="muted-cell">
            <span class="reach-pill">{{ ruleReach(rule) }}</span>
          </td>
           <td v-if="showHits" class="hits-cell">{{ ruleHits[idx]?.toLocaleString() ?? '—' }}</td>
          <td v-if="showHits"><span class="state-pill">{{ labels.statusEnabled }}</span></td>
          <td class="ta-r">
            <div class="row-ops">
              <div class="move-grp" role="group">
                <button
                  type="button"
                  class="move-btn"
                  :disabled="isSearching || idx === 0"
                  title="↑"
                  aria-label="Move rule up"
                  @click="emit('move', idx, -1)"
                >↑</button>
                <button
                  type="button"
                  class="move-btn"
                  :disabled="isSearching || idx === rules.length - 1"
                  title="↓"
                  aria-label="Move rule down"
                  @click="emit('move', idx, 1)"
                >↓</button>
              </div>
              <button type="button" class="btn-link accent" @click="emit('edit', idx)">{{ labels.edit }}</button>
              <button v-if="labels.duplicate" type="button" class="btn-link" @click="emit('duplicate', idx)">{{ labels.duplicate }}</button>
              <button type="button" class="btn-link danger" @click="emit('remove', idx)">{{ labels.remove }}</button>
            </div>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <div v-else class="empty-acl-row">
    <p class="sec-desc empty-note">
      {{ isSearching ? labels.emptyNoMatch : labels.emptyDefault }}
    </p>
    <button
      v-if="!isSearching && labels.allowMeshBtn"
      type="button"
      class="btn btn-primary btn-sm"
      @click="emit('allow-mesh')"
    >
      {{ labels.allowMeshBtn }}
    </button>
  </div>
</template>

<style scoped>
.acl-search-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  margin-top: 10px;
}
.acl-search { max-width: 320px; height: 32px; font-size: 0.8rem; }
.search-hint { font-size: 0.74rem; color: var(--status-warn); font-weight: 600; }
.inline-order-hint { margin: 8px 0 0; }
.acl-tbl-wrap { margin-top: 12px; }
.acl-tbl th, .acl-tbl td { padding: 10px 10px; font-size: 0.78rem; vertical-align: middle; }
.acl-tbl tbody th { background: var(--bg-surface); }
.ta-r { text-align: right; }

.act-cell { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; }
.rule-idx { color: var(--text-dim); min-width: 22px; font-size: 0.74rem; font-weight: 600; }
.act-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.73rem;
  font-weight: 700;
}
.act-pill.is-allow {
  background: color-mix(in srgb, var(--status-ok) 12%, transparent);
  color: var(--status-ok);
}
.act-pill.is-drop {
  background: color-mix(in srgb, var(--status-err) 12%, transparent);
  color: var(--status-err);
}

.proto-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 40px;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  background: color-mix(in srgb, var(--accent) 10%, var(--bg-panel-alt));
  border: 1px solid color-mix(in srgb, var(--accent) 22%, var(--border-hairline));
  color: var(--text-main);
}
.proto-pill.is-any {
  background: var(--bg-panel-alt);
  border-color: var(--border-hairline);
  color: var(--text-muted);
}

.wrap-cell { white-space: normal; min-width: 140px; }
.pill-flow { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }

.sel-pill, .dst-capsule {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  max-width: 100%;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.75rem;
  line-height: 1.35;
  white-space: nowrap;
  background: var(--bg-panel-alt);
  border: 1px solid var(--border-hairline);
  color: var(--text-main);
}
.sel-lbl { font-weight: 600; overflow: hidden; text-overflow: ellipsis; }
.sel-meta {
  font-size: 0.68rem;
  font-weight: 600;
  color: var(--text-muted);
  padding: 0 4px;
  border-radius: 4px;
  background: color-mix(in srgb, var(--text-main) 6%, transparent);
}

.kind-any {
  background: color-mix(in srgb, var(--text-main) 4%, transparent);
  border-style: dashed;
  color: var(--text-muted);
}
.kind-any .sel-lbl { font-weight: 500; }

.kind-group {
  background: color-mix(in srgb, var(--accent) 9%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, var(--accent) 26%, var(--border-hairline));
}
.kind-tag {
  background: color-mix(in srgb, var(--status-mesh, #0ea5e9) 10%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, var(--status-mesh, #0ea5e9) 28%, var(--border-hairline));
}
.kind-internet {
  background: color-mix(in srgb, #3b82f6 11%, var(--bg-panel-alt));
  border-color: color-mix(in srgb, #3b82f6 30%, var(--border-hairline));
  color: color-mix(in srgb, #2563eb 80%, var(--text-main));
}
.kind-host, .kind-cidr { font-family: var(--font-mono, ui-monospace, monospace); font-size: 0.73rem; }

.dst-port {
  margin-inline-start: 2px;
  padding-inline-start: 6px;
  border-inline-start: 1px solid var(--border-hairline);
  font-family: var(--font-mono, ui-monospace, monospace);
  font-size: 0.72rem;
  font-weight: 700;
  color: var(--accent);
}
.dst-port.is-all {
  font-family: inherit;
  font-weight: 500;
  color: var(--text-muted);
}

.muted-cell { white-space: nowrap; }
.reach-pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--text-muted);
  background: color-mix(in srgb, var(--text-main) 5%, transparent);
}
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
.row-err { color: var(--status-err); font-size: 0.74rem; margin-top: 4px; }

.row-ops { display: inline-flex; align-items: center; justify-content: flex-end; gap: 6px; white-space: nowrap; }
.move-grp {
  display: inline-flex;
  align-items: center;
  border: 1px solid var(--border-hairline);
  border-radius: 6px;
  overflow: hidden;
  background: var(--bg-panel-alt);
}
.move-btn {
  appearance: none;
  border: 0;
  background: transparent;
  color: var(--text-muted);
  width: 22px;
  height: 22px;
  padding: 0;
  font-size: 0.72rem;
  line-height: 1;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.move-btn + .move-btn { border-inline-start: 1px solid var(--border-hairline); }
.move-btn:hover:not(:disabled) { background: color-mix(in srgb, var(--accent) 12%, transparent); color: var(--accent); }
.move-btn:disabled { opacity: 0.32; cursor: default; }

.empty-acl-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-top: 12px; }
.empty-note { margin: 0; }

@container (width < 680px) {
  .mesh-table td:nth-child(7)::before { content: var(--label-7) ": "; color: var(--text-muted); font-weight: 500; }
  .mesh-table td:nth-child(8)::before { content: var(--label-8) ": "; color: var(--text-muted); font-weight: 500; }
}
</style>
