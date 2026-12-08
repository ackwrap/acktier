<script setup>
import { computed, ref, useId, watch } from 'vue';
import { useDialogClose } from '../utils/useDialog.js';
import {
  formatExitBypassAdvBadge,
  isValidBypassIpCidr,
  looksLikeDomainCandidate,
  normalizeBypassDnsEntry,
  normalizeBypassDomainRule,
  splitBypassTokens,
} from '../utils/exitBypass.js';

const props = defineProps({
  t: { type: Object, required: true },
  items: { type: Array, default: () => [] },
  domains: { type: Array, default: () => [] },
  bypassCn: { type: Boolean, default: false },
  directDns: { type: Array, default: () => [] },
  busy: { type: Boolean, default: false },
});

const emit = defineEmits(['save']);

const uid = useId();
const dialogRef = ref(null);
const closeDialog = useDialogClose(dialogRef);

const draft = ref([]);
const draftDomains = ref([]);
const draftCn = ref(false);
const draftDns = ref([]);

const input = ref('');
const domainInput = ref('');
const dnsInput = ref('');

const error = ref('');
const domainError = ref('');
const dnsError = ref('');
const domainExpanded = ref(false);

const advBadge = computed(() => formatExitBypassAdvBadge({
  domains: draftDomains.value,
  bypassCn: draftCn.value,
  directDns: draftDns.value,
}, props.t));

const hasAnyRule = computed(() =>
  draft.value.length > 0 || draftDomains.value.length > 0 || draftCn.value || draftDns.value.length > 0,
);

function syncFromProps() {
  draft.value = [...(props.items || [])];
  draftDomains.value = [...(props.domains || [])];
  draftCn.value = Boolean(props.bypassCn);
  draftDns.value = [...(props.directDns || [])];
}

function open() {
  syncFromProps();
  input.value = '';
  domainInput.value = '';
  dnsInput.value = '';
  error.value = '';
  domainError.value = '';
  dnsError.value = '';
  domainExpanded.value = false;
  dialogRef.value?.showModal();
}

function addItems() {
  const tokens = splitBypassTokens(input.value);
  if (!tokens.length) return true;
  const invalid = [];
  const domainLike = [];
  let added = 0;
  for (const tok of tokens) {
    if (!isValidBypassIpCidr(tok)) {
      if (looksLikeDomainCandidate(tok)) domainLike.push(tok);
      else invalid.push(tok);
      continue;
    }
    if (draft.value.some((e) => e.toLowerCase() === tok.toLowerCase())) continue;
    draft.value.push(tok);
    added += 1;
  }
  if (domainLike.length) {
    const tpl = props.t.exitBypassDomainInIpHint || `${props.t.exitBypassInvalid}: {0}`;
    error.value = tpl.replace('{0}', domainLike.join(', '));
    return false;
  }
  if (invalid.length) {
    error.value = `${props.t.exitBypassInvalid}: ${invalid.join(', ')}`;
    return false;
  }
  if (added === 0) {
    error.value = props.t.exitBypassDuplicate;
    input.value = '';
    return true;
  }
  error.value = '';
  input.value = '';
  return true;
}

function addDomainItems() {
  const tokens = splitBypassTokens(domainInput.value);
  if (!tokens.length) return true;
  const invalid = [];
  let added = 0;
  for (const tok of tokens) {
    const norm = normalizeBypassDomainRule(tok);
    if (!norm) {
      invalid.push(tok);
      continue;
    }
    if (draftDomains.value.includes(norm)) continue;
    draftDomains.value.push(norm);
    added += 1;
  }
  if (invalid.length) {
    domainError.value = `${props.t.exitBypassDomainInvalid || props.t.exitBypassInvalid}: ${invalid.join(', ')}`;
    return false;
  }
  if (added === 0) {
    domainError.value = props.t.exitBypassDuplicate;
    domainInput.value = '';
    return true;
  }
  domainError.value = '';
  domainInput.value = '';
  return true;
}

function addDnsItems() {
  const tokens = splitBypassTokens(dnsInput.value);
  if (!tokens.length) return true;
  const invalid = [];
  let added = 0;
  for (const tok of tokens) {
    const norm = normalizeBypassDnsEntry(tok);
    if (!norm) {
      invalid.push(tok);
      continue;
    }
    if (draftDns.value.some((e) => e.toLowerCase() === norm.toLowerCase())) continue;
    draftDns.value.push(norm);
    added += 1;
  }
  if (invalid.length) {
    dnsError.value = `${props.t.exitBypassDnsInvalid || props.t.exitBypassInvalid}: ${invalid.join(', ')}`;
    return false;
  }
  if (added === 0) {
    dnsError.value = props.t.exitBypassDuplicate;
    dnsInput.value = '';
    return true;
  }
  dnsError.value = '';
  dnsInput.value = '';
  return true;
}

function removeItem(item) {
  draft.value = draft.value.filter((x) => x !== item);
}

function removeDomain(rule) {
  draftDomains.value = draftDomains.value.filter((x) => x !== rule);
}

function removeDns(addr) {
  draftDns.value = draftDns.value.filter((x) => x !== addr);
}

function clearAll() {
  draft.value = [];
  draftDomains.value = [];
  draftCn.value = false;
  draftDns.value = [];
  error.value = '';
  domainError.value = '';
  dnsError.value = '';
}

async function submit() {
  if (input.value.trim() && !addItems()) return;
  if (domainInput.value.trim() && !addDomainItems()) {
    domainExpanded.value = true;
    return;
  }
  if (dnsInput.value.trim() && !addDnsItems()) {
    domainExpanded.value = true;
    return;
  }
  const payload = {
    exitBypass: [...draft.value],
    exitBypassDomains: [...draftDomains.value],
    exitBypassCn: Boolean(draftCn.value),
    exitBypassDns: [...draftDns.value],
  };
  await closeDialog();
  emit('save', payload);
}

watch(
  () => [props.items, props.domains, props.bypassCn, props.directDns],
  () => {
    if (!dialogRef.value?.open) syncFromProps();
  },
);

defineExpose({ open });
</script>

<template>
  <dialog ref="dialogRef" class="cockpit-dialog bypass-dialog" :aria-labelledby="`${uid}-title`">
    <form class="dialog-inner bypass-form" @submit.prevent="submit">
      <div class="bypass-header">
        <h2 :id="`${uid}-title`" class="dialog-title">{{ t.exitBypass }}</h2>
        <p class="sec-desc">{{ t.exitBypassDialogHint }}</p>
      </div>

      <div class="bypass-block">
        <label class="bypass-field-label" :for="`${uid}-ip-input`">{{ t.exitBypassIpLabel }}</label>
        <div class="bypass-add-row">
          <input
            :id="`${uid}-ip-input`"
            v-model="input"
            class="field-input num"
            :placeholder="t.exitBypassInputPlaceholder"
            :disabled="busy"
            :aria-invalid="error ? 'true' : undefined"
            :aria-describedby="error ? `${uid}-ip-err` : undefined"
            @input="error = ''"
            @keydown.enter.prevent="addItems"
          />
          <button
            type="button"
            class="btn btn-sm"
            :disabled="busy"
            :aria-label="`${t.exitBypassAdd} (${t.exitBypassIpLabel})`"
            @click="addItems"
          >
            + {{ t.exitBypassAdd }}
          </button>
        </div>
        <p v-if="error" :id="`${uid}-ip-err`" class="bypass-err" role="alert">{{ error }}</p>

        <div v-if="draft.length" class="bypass-chips num">
          <span v-for="item in draft" :key="item" class="bypass-chip">
            <code>{{ item }}</code>
            <button type="button" class="chip-del" :aria-label="`${t.exitBypassRemove} ${item}`" @click="removeItem(item)">×</button>
          </span>
        </div>
        <div v-else class="bypass-empty">{{ t.exitBypassEmpty }}</div>
      </div>

      <div class="bypass-adv-box" :class="{ expanded: domainExpanded }">
        <button
          type="button"
          class="bypass-adv-toggle"
          :aria-expanded="domainExpanded"
          @click="domainExpanded = !domainExpanded"
        >
          <span class="bypass-adv-title">{{ t.exitBypassAdvTitle }}</span>
          <span class="bypass-adv-meta">
            <span class="bypass-adv-badge num" :class="{ active: advBadge.active }">{{ advBadge.text }}</span>
            <span class="bypass-adv-chevron" aria-hidden="true">{{ domainExpanded ? '▾' : '▸' }}</span>
          </span>
        </button>

        <div v-if="domainExpanded" class="bypass-adv-body">
          <label class="bypass-cn-row" :for="`${uid}-cn-toggle`">
            <span class="bypass-cn-copy">
              <strong class="bypass-cn-title">{{ t.exitBypassCnTitle }}</strong>
              <span class="bypass-cn-desc">{{ t.exitBypassCnDesc }}</span>
            </span>
            <input
              :id="`${uid}-cn-toggle`"
              v-model="draftCn"
              type="checkbox"
              class="toggle-switch"
              :disabled="busy"
            />
          </label>

          <div class="bypass-sub-block">
            <label class="bypass-field-label" :for="`${uid}-domain-input`">{{ t.exitBypassDomainLabel }}</label>
            <p :id="`${uid}-domain-hint`" class="bypass-sub-hint">{{ t.exitBypassDomainHint }}</p>
            <div class="bypass-add-row">
              <input
                :id="`${uid}-domain-input`"
                v-model="domainInput"
                class="field-input mono"
                :placeholder="t.exitBypassDomainPlaceholder"
                :disabled="busy"
                :aria-invalid="domainError ? 'true' : undefined"
                :aria-describedby="domainError ? `${uid}-domain-err` : `${uid}-domain-hint`"
                @input="domainError = ''"
                @keydown.enter.prevent="addDomainItems"
              />
              <button
                type="button"
                class="btn btn-sm"
                :disabled="busy"
                :aria-label="`${t.exitBypassAdd} (${t.exitBypassDomainLabel})`"
                @click="addDomainItems"
              >
                + {{ t.exitBypassAdd }}
              </button>
            </div>
            <p v-if="domainError" :id="`${uid}-domain-err`" class="bypass-err" role="alert">{{ domainError }}</p>

            <div v-if="draftDomains.length" class="bypass-chips mono">
              <span v-for="rule in draftDomains" :key="rule" class="bypass-chip">
                <code>{{ rule }}</code>
                <button type="button" class="chip-del" :aria-label="`${t.exitBypassRemove} ${rule}`" @click="removeDomain(rule)">×</button>
              </span>
            </div>
            <div v-else class="bypass-empty compact">{{ t.exitBypassDomainEmpty }}</div>
          </div>

          <div class="bypass-sub-block">
            <label class="bypass-field-label" :for="`${uid}-dns-input`">{{ t.exitBypassDnsLabel }}</label>
            <p :id="`${uid}-dns-hint`" class="bypass-sub-hint">{{ t.exitBypassDnsHint }}</p>
            <div class="bypass-add-row">
              <input
                :id="`${uid}-dns-input`"
                v-model="dnsInput"
                class="field-input num"
                :placeholder="t.exitBypassDnsPlaceholder"
                :disabled="busy"
                :aria-invalid="dnsError ? 'true' : undefined"
                :aria-describedby="dnsError ? `${uid}-dns-err` : `${uid}-dns-hint`"
                @input="dnsError = ''"
                @keydown.enter.prevent="addDnsItems"
              />
              <button
                type="button"
                class="btn btn-sm"
                :disabled="busy"
                :aria-label="`${t.exitBypassAdd} (${t.exitBypassDnsLabel})`"
                @click="addDnsItems"
              >
                + {{ t.exitBypassAdd }}
              </button>
            </div>
            <p v-if="dnsError" :id="`${uid}-dns-err`" class="bypass-err" role="alert">{{ dnsError }}</p>

            <div v-if="draftDns.length" class="bypass-chips num">
              <span v-for="addr in draftDns" :key="addr" class="bypass-chip">
                <code>{{ addr }}</code>
                <button type="button" class="chip-del" :aria-label="`${t.exitBypassRemove} ${addr}`" @click="removeDns(addr)">×</button>
              </span>
            </div>
            <div v-else class="bypass-dns-auto">{{ t.exitBypassDnsAutoEmpty }}</div>
          </div>
        </div>
      </div>

      <div class="dialog-footer">
        <button v-if="hasAnyRule" type="button" class="btn-link danger" :disabled="busy" @click="clearAll">
          {{ t.exitBypassClearAll }}
        </button>
        <button type="button" class="btn-link" @click="closeDialog">{{ t.dlgCancel }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy">{{ t.exitBypassSaveApply }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.bypass-dialog {
  width: min(560px, calc(100vw - 24px));
  max-height: min(88vh, 780px);
  overflow-y: auto;
}
.bypass-header .sec-desc { margin: 4px 0 0; }
.bypass-block, .bypass-sub-block { display: flex; flex-direction: column; gap: 6px; }
.bypass-field-label { font-size: 0.78rem; font-weight: 600; color: var(--text-main); }
.bypass-sub-hint { margin: 0; font-size: 0.75rem; color: var(--text-muted); line-height: 1.4; }
.bypass-add-row { display: flex; gap: 8px; align-items: center; }
.bypass-add-row .field-input { flex: 1; min-width: 0; }
.bypass-err { margin: 2px 0 0; font-size: 0.78rem; color: var(--status-err, #ef4444); line-height: 1.4; }
.bypass-chips {
  display: flex; flex-wrap: wrap; gap: 7px; margin-top: 2px;
  max-height: 148px; overflow-y: auto; padding: 9px 10px;
  border-radius: 10px; border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
}
.bypass-chip {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 3px 8px 3px 10px; border-radius: 999px;
  border: 1px solid var(--border-hairline); background: var(--bg-surface);
  font-size: 0.79rem; max-width: 100%;
}
.bypass-chip code { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chip-del {
  border: 0; background: transparent; color: var(--text-muted);
  cursor: pointer; font-size: 0.95rem; line-height: 1; padding: 0 2px;
}
.chip-del:hover { color: var(--status-err, #ef4444); }
.bypass-empty {
  margin-top: 2px; padding: 14px 12px; text-align: center;
  border-radius: 10px; border: 1px dashed var(--border-hairline);
  color: var(--text-muted); font-size: 0.8rem;
}
.bypass-empty.compact { padding: 10px 12px; font-size: 0.77rem; }
.bypass-adv-box {
  border-radius: 12px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  overflow: hidden;
}
.bypass-adv-toggle {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 13px;
  border: 0;
  background: transparent;
  cursor: pointer;
  text-align: left;
  transition: background-color 0.14s ease;
}
.bypass-adv-toggle:hover { background: var(--bg-hover); }
.bypass-adv-title { font-size: 0.84rem; font-weight: 600; color: var(--text-main); }
.bypass-adv-meta { display: inline-flex; align-items: center; gap: 8px; flex-shrink: 0; }
.bypass-adv-badge {
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 600;
  background: var(--bg-subtle);
  color: var(--text-muted);
  border: 1px solid var(--border-hairline);
}
.bypass-adv-badge.active {
  background: var(--accent-tint);
  color: var(--accent);
  border-color: color-mix(in srgb, var(--accent) 34%, transparent);
}
.bypass-adv-chevron { font-size: 0.82rem; color: var(--text-muted); width: 12px; text-align: center; }
.bypass-adv-body {
  padding: 12px 13px 13px;
  border-top: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  display: flex;
  flex-direction: column;
  gap: 13px;
}
.bypass-cn-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 11px;
  border-radius: 10px;
  background: var(--bg-subtle);
  border: 1px solid var(--border-faint);
  cursor: pointer;
}
.bypass-cn-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.bypass-cn-title { font-size: 0.82rem; font-weight: 600; color: var(--text-main); }
.bypass-cn-desc { font-size: 0.74rem; color: var(--text-muted); line-height: 1.38; }
.bypass-dns-auto {
  padding: 7px 10px;
  border-radius: 8px;
  background: var(--bg-subtle);
  color: var(--text-muted);
  font-size: 0.76rem;
}
.dialog-footer .danger { margin-inline-end: auto; color: var(--status-err, #ef4444); }
</style>
