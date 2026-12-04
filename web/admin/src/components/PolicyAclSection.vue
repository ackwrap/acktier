<script setup>
import { computed, reactive, ref, watch } from 'vue';
import AclRuleDialog from '../../../shared/AclRuleDialog.vue';
import { api, draftRevisionPath, toast } from '../lib/api.js';
import {
  buildPresetRules,
  computeRuleReach,
  formatAclToken,
  memberSelector,
  mergeGroupMembers,
  splitGroupMembers,
  validateAclRule,
} from '../lib/aclPolicy.js';
import { parseACLSource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  draft: { type: Object, required: true },
  analysis: { type: Object, default: null },
});

const emit = defineEmits(['saved', 'dirty-change']);

const working = reactive({
  groups: {},
  hosts: {},
  acls: [],
});

const savedSnapshot = ref('');
const rawAclJson = ref('');
const saving = ref(false);
const saveErr = ref('');
const searchQuery = ref('');

function hydrateFromDraft() {
  const acl = props.draft?.policy?.acl || {};
  working.groups = acl.groups ? JSON.parse(JSON.stringify(acl.groups)) : {};
  working.hosts = acl.hosts ? { ...acl.hosts } : {};
  working.acls = (acl.acls || []).map((r) => ({
    action: r.action || 'accept',
    proto: r.proto || '*',
    src: Array.isArray(r.src) ? [...r.src] : [],
    dst: Array.isArray(r.dst) ? [...r.dst] : [],
  }));
  const clean = buildCleanAcl();
  savedSnapshot.value = JSON.stringify(clean, null, 2);
  rawAclJson.value = savedSnapshot.value;
  saveErr.value = '';
}

function buildCleanAcl() {
  return {
    ...(Object.keys(working.groups).length ? { groups: working.groups } : {}),
    ...(Object.keys(working.hosts).length ? { hosts: working.hosts } : {}),
    acls: working.acls.map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: [...(r.src || [])],
      dst: [...(r.dst || [])],
    })),
  };
}

watch(() => props.draft?.updatedAt, hydrateFromDraft, { immediate: true });
watch(() => props.draft?.id, hydrateFromDraft);

const currentText = computed(() => JSON.stringify(buildCleanAcl(), null, 2));
const dirty = computed(() => currentText.value !== savedSnapshot.value);
watch(dirty, (v) => emit('dirty-change', v), { immediate: true });

const members = computed(() => props.draft?.policy?.members || []);
const allTags = computed(() => {
  const set = new Set();
  for (const m of members.value) {
    for (const tg of m.tags || []) if (tg) set.add(tg.startsWith('tag:') ? tg : `tag:${tg}`);
  }
  return [...set].sort();
});
const allGroups = computed(() => Object.keys(working.groups).sort());
const groupEntries = computed(() => Object.entries(working.groups));
const hostEntries = computed(() => Object.entries(working.hosts));

function formatToken(token) {
  return formatAclToken(token, {
    members: members.value,
    groups: working.groups,
    internetLabel: t('Internet'),
  });
}

function ruleWarnings(rule) {
  return validateAclRule(rule, { hosts: working.hosts, groups: working.groups });
}

function ruleReach(rule) {
  return computeRuleReach(rule, { members: members.value, acl: working });
}

const isSearching = computed(() => searchQuery.value.trim().length > 0);
const visibleRules = computed(() => {
  const terms = searchQuery.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return working.acls
    .map((rule, idx) => ({ rule, idx }))
    .filter(({ rule, idx }) => {
      if (!terms.length) return true;
      const hay = [
        `#${idx + 1}`, rule.action, rule.proto,
        ...(rule.src || []), ...(rule.src || []).map(formatToken),
        ...(rule.dst || []), ...(rule.dst || []).map(formatToken),
      ].join(' ').toLowerCase();
      return terms.every((term) => hay.includes(term));
    });
});

function moveRule(idx, delta) {
  const next = idx + delta;
  if (next < 0 || next >= working.acls.length) return;
  const [item] = working.acls.splice(idx, 1);
  working.acls.splice(next, 0, item);
  rawAclJson.value = currentText.value;
}

function removeRule(idx) {
  working.acls.splice(idx, 1);
  rawAclJson.value = currentText.value;
}

// --- Rule Add/Edit Dialog ---
const ruleDlg = ref(null);
const ruleDialogLabels = computed(() => ({
  addRule: t('Add rule'),
  editRule: t('Edit rule'),
  presetExit: t('Allow exit internet'),
  presetOps: t('Ops SSH/HTTPS'),
  presetBlock: t('Block SMB/RDP'),
  presetMesh: t('Allow full mesh'),
  action: t('Action'),
  allow: t('Allow'),
  deny: t('Deny'),
  protocol: t('Protocol'),
  source: t('Source'),
  destination: t('Destination / port'),
  ports: t('Destination ports'),
  portDisabledHint: t('ICMP rules always match wildcard port (*).'),
  scope: t('Scope'),
  noneSelected: t('None selected'),
  quickPick: t('Quick select'),
  any: t('Any'),
  internetShort: t('Internet'),
  internetExit: t('Internet via exit'),
  members: t('Members'),
  groups: t('Groups'),
  tags: t('Tags'),
  hosts: t('Host aliases'),
  filterPlaceholder: t('Filter options…'),
  customCidr: 'IP / CIDR',
  customSrcHint: t('Custom IP / CIDR / selector'),
  customDstHint: t('Custom IP, CIDR, or IP:port'),
  clickToEditPort: t('Click a destination chip to edit its port'),
  editingPortFor: t('Editing port for'),
  done: t('Done'),
  add: t('Add'),
  remove: t('Remove'),
  cancel: t('Cancel'),
  save: t('Save'),
}));

function openRuleModal(idx = -1) {
  const existing = idx >= 0 ? working.acls[idx] : null;
  ruleDlg.value?.open(idx, existing);
}

function onSaveRule(entry, idx) {
  if (idx >= 0) working.acls.splice(idx, 1, entry);
  else working.acls.push(entry);
  rawAclJson.value = currentText.value;
}

// --- Quick Rule Scenario Wizard ---
const quickDlg = ref(null);
const quick = reactive({ kind: 'oneway', target: '', source: '*', allowAccess: true, allowInternet: true });
const quickPlan = computed(() => buildPresetRules(quick.kind, quick));

function openQuickModal() {
  if (!quick.target && members.value.length) {
    const ex = members.value.find((m) => (m.routes || []).some((r) => r.endsWith('/0')));
    quick.target = memberSelector(ex || members.value[0]);
  }
  quickDlg.value?.showModal();
}

function submitQuickModal() {
  const plan = quickPlan.value;
  if (!plan.prepend.length && !plan.append.length) return;
  if (plan.prepend.length) working.acls.unshift(...plan.prepend);
  if (plan.append.length) working.acls.push(...plan.append);
  rawAclJson.value = currentText.value;
  quickDlg.value?.close();
}

// --- Groups & Hosts Modals ---
const grpDlg = ref(null);
const hostDlg = ref(null);
const grpForm = reactive({ name: '', selectedNodes: [], extra: '', originalByCanonical: {} });
const hostForm = reactive({ name: '', cidr: '' });

function openGroupModal(existing = '') {
  const items = existing ? working.groups[existing] || [] : [];
  const { selectedNodes, extra, originalByCanonical } = splitGroupMembers(items, members.value);
  grpForm.name = existing;
  grpForm.selectedNodes = selectedNodes;
  grpForm.extra = extra.join(', ');
  grpForm.originalByCanonical = originalByCanonical;
  grpDlg.value?.showModal();
}

function saveGroup() {
  const raw = grpForm.name.trim();
  if (!raw) return;
  const key = raw.startsWith('group:') ? raw : `group:${raw}`;
  const extras = grpForm.extra.split(',').map((s) => s.trim()).filter(Boolean);
  working.groups[key] = mergeGroupMembers(grpForm.selectedNodes, extras, grpForm.originalByCanonical);
  rawAclJson.value = currentText.value;
  grpDlg.value?.close();
}

function deleteGroup(name) {
  delete working.groups[name];
  rawAclJson.value = currentText.value;
}

function openHostModal(existing = '') {
  hostForm.name = existing;
  hostForm.cidr = existing ? working.hosts[existing] || '' : '';
  hostDlg.value?.showModal();
}

function saveHost() {
  const name = hostForm.name.trim();
  const cidr = hostForm.cidr.trim();
  if (!name || !cidr) return;
  working.hosts[name] = cidr;
  rawAclJson.value = currentText.value;
  hostDlg.value?.close();
}

function deleteHost(name) {
  delete working.hosts[name];
  rawAclJson.value = currentText.value;
}

// --- Advanced JSON Load & Save Draft ---
function loadJsonIntoTable() {
  saveErr.value = '';
  try {
    const parsed = parseACLSource(rawAclJson.value);
    working.groups = parsed.groups ? JSON.parse(JSON.stringify(parsed.groups)) : {};
    working.hosts = parsed.hosts ? { ...parsed.hosts } : {};
    working.acls = (parsed.acls || []).map((r) => ({
      action: r.action || 'accept',
      proto: r.proto || '*',
      src: [...(r.src || [])],
      dst: [...(r.dst || [])],
    }));
    toast(t('JSON loaded into the rule table'));
  } catch (err) {
    saveErr.value = err.message;
  }
}

async function saveAclDraft() {
  if (saving.value) return;
  saving.value = true;
  saveErr.value = '';
  try {
    const nextPolicy = { ...props.draft.policy, acl: buildCleanAcl() };
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { note: props.draft.note || '', policy: nextPolicy, requireValid: true },
    });
    toast(t('Draft ACL validated and saved'));
    emit('saved', saved);
  } catch (err) {
    saveErr.value = err.message;
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div class="acl-section">
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ t('Access rules') }} ({{ working.acls.length }})</h3>
          <p class="sec-desc">{{ t('Rules match from top to bottom. The first match applies. Unmatched traffic is denied.') }}</p>
        </div>
        <div class="bar-acts">
          <button type="button" class="btn btn-sm" @click="openQuickModal">{{ t('Quick rule') }}</button>
          <button type="button" class="btn btn-primary btn-sm" @click="openRuleModal(-1)">{{ t('Add rule') }}</button>
        </div>
      </div>

      <div v-if="working.acls.length" class="search-row">
        <input
          v-model="searchQuery"
          type="search"
          class="field-input acl-search"
          :placeholder="t('Search by source, destination, port, or protocol…')"
          :aria-label="t('Search access rules')"
        />
        <span v-if="isSearching" class="warn-hint">{{ t('Clear the search to change rule order.') }}</span>
      </div>

      <div v-if="visibleRules.length" class="table-wrapper acl-tbl-wrap" tabindex="0">
        <table class="mesh-table acl-tbl num">
          <thead>
            <tr>
              <th scope="col">{{ t('Rule') }}</th>
              <th scope="col">{{ t('Protocol') }}</th>
              <th scope="col">{{ t('Source') }}</th>
              <th scope="col">{{ t('Destination / port') }}</th>
              <th scope="col">{{ t('Scope') }}</th>
              <th scope="col">{{ t('Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="{ rule, idx } in visibleRules" :key="idx">
              <th scope="row">
                <span class="act-cell">
                  <span class="rule-idx">#{{ idx + 1 }}</span>
                  <span class="dot" :class="rule.action === 'drop' ? 'err' : 'ok'"></span>
                  <span :class="rule.action === 'drop' ? 'act-drop' : 'act-ok'">
                    {{ rule.action === 'drop' ? t('Deny') : t('Allow') }}
                  </span>
                </span>
              </th>
              <td><code class="mini-chip">{{ (rule.proto || '*').toUpperCase() }}</code></td>
              <td class="wrap-cell">
                {{ (rule.src || []).map(formatToken).join(', ') }}
                <div v-if="ruleWarnings(rule).length" class="row-err">{{ ruleWarnings(rule)[0] }}</div>
              </td>
              <td class="wrap-cell">{{ (rule.dst || []).map(formatToken).join(', ') }}</td>
              <td class="sec-desc">{{ ruleReach(rule) }}</td>
              <td>
                <div class="row-ops">
                  <button type="button" class="btn-link accent" @click="openRuleModal(idx)">{{ t('Edit') }}</button>
                  <button type="button" class="btn-link" :disabled="isSearching || idx === 0" @click="moveRule(idx, -1)">↑</button>
                  <button type="button" class="btn-link" :disabled="isSearching || idx === working.acls.length - 1" @click="moveRule(idx, 1)">↓</button>
                  <button type="button" class="btn-link danger" @click="removeRule(idx)">{{ t('Delete') }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-else class="sec-desc empty-note">
        {{ isSearching ? t('No matching rules') : t('An empty ACL denies traffic between members by default. Select Add rule to begin.') }}
      </p>

      <div class="save-bar">
        <span class="sec-desc" role="status">
          {{ saving ? t('Validating and saving…') : dirty ? t('Unsaved changes') : t('No changes to save') }}
        </span>
        <div class="bar-acts">
          <button v-if="dirty" type="button" class="btn-link danger" :disabled="saving" @click="hydrateFromDraft">{{ t('Discard changes') }}</button>
          <button type="button" class="btn btn-primary btn-sm" :disabled="saving || !dirty" @click="saveAclDraft">{{ t('Validate and save draft') }}</button>
        </div>
      </div>

      <div v-if="saveErr" class="callout-banner err" role="alert">{{ saveErr }}</div>

      <details class="adv-json">
        <summary class="sub-heading">{{ t('Advanced ACL JSON') }}</summary>
        <div class="adv-body">
          <textarea v-model="rawAclJson" rows="10" class="field-textarea mono"></textarea>
          <div class="bar-acts">
            <button type="button" class="btn btn-sm" @click="loadJsonIntoTable">{{ t('Load rule table') }}</button>
            <button type="button" class="btn-link" @click="rawAclJson = currentText">{{ t('Restore from rule table') }}</button>
          </div>
        </div>
      </details>
    </section>

    <!-- FLOATING 2-COLUMN GROUPS & HOSTS CARD -->
    <div class="sheet alias-split">
      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Groups') }} ({{ groupEntries.length }})</h3>
          <button type="button" class="btn btn-sm" @click="openGroupModal('')">{{ t('Add group') }}</button>
        </div>
        <dl v-if="groupEntries.length" class="kv-list">
          <div v-for="[gname, gvals] in groupEntries" :key="gname" class="kv-row">
            <dt class="kv-key"><strong>{{ gname }}</strong></dt>
            <dd class="kv-val alias-val">
              <span class="sec-desc">{{ (gvals || []).map(formatToken).join(', ') }}</span>
              <button type="button" class="btn-link accent" @click="openGroupModal(gname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" @click="deleteGroup(gname)">{{ t('Delete') }}</button>
            </dd>
          </div>
        </dl>
        <p v-else class="sec-desc empty-note">—</p>
      </section>

      <section class="pane-block alias-col">
        <div class="sec-head-row">
          <h3 class="sub-heading">{{ t('Host aliases') }} ({{ hostEntries.length }})</h3>
          <button type="button" class="btn btn-sm" @click="openHostModal('')">{{ t('Add host') }}</button>
        </div>
        <dl v-if="hostEntries.length" class="kv-list num">
          <div v-for="[hname, hcidr] in hostEntries" :key="hname" class="kv-row">
            <dt class="kv-key"><strong>{{ hname }}</strong></dt>
            <dd class="kv-val alias-val">
              <code class="mono">{{ hcidr }}</code>
              <button type="button" class="btn-link accent" @click="openHostModal(hname)">{{ t('Edit') }}</button>
              <button type="button" class="btn-link danger" @click="deleteHost(hname)">{{ t('Delete') }}</button>
            </dd>
          </div>
        </dl>
        <p v-else class="sec-desc empty-note">—</p>
      </section>
    </div>

    <!-- MODAL: ADD / EDIT RULE -->
    <AclRuleDialog
      ref="ruleDlg"
      :members="members"
      :groups="working.groups"
      :hosts="working.hosts"
      :labels="ruleDialogLabels"
      @save="onSaveRule"
    />

    <!-- MODAL: QUICK RULE WIZARD -->
    <dialog ref="quickDlg" class="cockpit-dialog mod-dlg" closedby="any">
      <form class="dialog-inner num" @submit.prevent="submitQuickModal">
        <h1 class="dialog-title">{{ t('Quick ACL rule') }}</h1>
        <div class="scenario-list">
          <label
            v-for="sc in [
              { id: 'oneway', title: t('One-way isolate node / exit'), desc: t('Others can access it (and use it as an exit); it cannot initiate connections to other nodes.') },
              { id: 'exit', title: t('Allow internet via exit'), desc: t('Allow selected members to reach the internet through an approved exit node.') },
              { id: 'mesh', title: t('Allow full mesh'), desc: t('Allow all members to reach all members on all ports.') },
            ]"
            :key="sc.id"
            class="scenario-card"
            :class="{ active: quick.kind === sc.id }"
          >
            <input v-model="quick.kind" type="radio" name="preset" :value="sc.id" />
            <span class="scenario-copy"><strong>{{ sc.title }}</strong><span class="sec-desc">{{ sc.desc }}</span></span>
          </label>
        </div>

        <div v-if="quick.kind === 'oneway'" class="field-group">
          <label class="field-label">{{ t('Isolated node / exit') }}</label>
          <select v-model="quick.target" class="field-select" required>
            <option v-for="m in members" :key="memberSelector(m)" :value="memberSelector(m)">{{ m.name }} ({{ memberSelector(m) }})</option>
            <option v-for="tg in allTags" :key="tg" :value="tg">{{ tg }}</option>
          </select>
        </div>

        <div v-if="quick.kind === 'oneway' || quick.kind === 'exit'" class="field-group">
          <label class="field-label">{{ t('Allowed callers') }}</label>
          <select v-model="quick.source" class="field-select">
            <option value="*">* ({{ t('Any') }})</option>
            <option v-for="g in allGroups" :key="g" :value="g">{{ g }}</option>
            <option v-for="tg in allTags" :key="tg" :value="tg">{{ tg }}</option>
            <option v-for="m in members" :key="memberSelector(m)" :value="memberSelector(m)">{{ m.name }} ({{ memberSelector(m) }})</option>
          </select>
        </div>

        <div v-if="quick.kind === 'oneway'" class="check-box">
          <label class="check-line"><span>{{ t('Allow callers to access this node') }}</span><input v-model="quick.allowAccess" type="checkbox" /></label>
          <label class="check-line"><span>{{ t('Allow callers to reach the internet via exit') }}</span><input v-model="quick.allowInternet" type="checkbox" /></label>
        </div>

        <div class="prev-box">
          <span class="field-label">{{ t('Rules to be added') }}</span>
          <div v-for="(r, i) in quickPlan.prepend" :key="`p-${i}`" class="prev-row">
            <span class="state-pill err">{{ t('Top') }}</span><span class="state-pill err">{{ t('Deny') }}</span>
            <span>{{ formatToken(r.src[0]) }} → *:*</span>
          </div>
          <div v-for="(r, i) in quickPlan.append" :key="`a-${i}`" class="prev-row">
            <span class="state-pill ok">{{ t('Allow') }}</span>
            <span>{{ formatToken(r.src[0]) }} → {{ r.dst.map(formatToken).join(', ') }}</span>
          </div>
        </div>

        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="quickDlg?.close()">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary">{{ t('Add to rule table') }}</button>
        </div>
      </form>
    </dialog>

    <!-- MODAL: GROUP & HOST -->
    <dialog ref="grpDlg" class="cockpit-dialog mod-dlg" closedby="any">
      <form class="dialog-inner" @submit.prevent="saveGroup">
        <h1 class="dialog-title">{{ t('Groups') }}</h1>
        <div class="field-group"><label class="field-label">Group</label><input v-model="grpForm.name" type="text" class="field-input" required placeholder="group:ops" /></div>
        <div class="node-checks">
          <template v-for="m in members" :key="memberSelector(m) || m.name">
            <label v-if="memberSelector(m)" class="check-line"><span>{{ m.name }} ({{ memberSelector(m) }})</span><input v-model="grpForm.selectedNodes" type="checkbox" :value="memberSelector(m)" /></label>
          </template>
        </div>
        <div class="field-group"><label class="field-label">Tags / CIDR</label><input v-model="grpForm.extra" type="text" class="field-input" placeholder="tag:admin" /></div>
        <div class="dialog-footer"><button type="button" class="btn-link" @click="grpDlg?.close()">{{ t('Cancel') }}</button><button type="submit" class="btn btn-primary">{{ t('Save') }}</button></div>
      </form>
    </dialog>

    <dialog ref="hostDlg" class="cockpit-dialog mod-dlg" closedby="any">
      <form class="dialog-inner num" @submit.prevent="saveHost">
        <h1 class="dialog-title">{{ t('Host aliases') }}</h1>
        <div class="field-group"><label class="field-label">Name</label><input v-model="hostForm.name" type="text" class="field-input" required placeholder="home-lan" /></div>
        <div class="field-group"><label class="field-label">IP / CIDR</label><input v-model="hostForm.cidr" type="text" class="field-input" required placeholder="192.168.10.0/24" /></div>
        <div class="dialog-footer"><button type="button" class="btn-link" @click="hostDlg?.close()">{{ t('Cancel') }}</button><button type="submit" class="btn btn-primary">{{ t('Save') }}</button></div>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.acl-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.bar-acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.search-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; margin-top: 10px; }
.acl-search { max-width: 340px; height: 32px; font-size: 0.8rem; }
.warn-hint { font-size: 0.74rem; color: var(--status-warn); font-weight: 600; }
.acl-tbl-wrap { margin-top: 10px; }
.acl-tbl th, .acl-tbl td { padding: 9px 10px; font-size: 0.8rem; }
.act-cell { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.rule-idx { color: var(--text-dim); min-width: 20px; }
.act-ok { color: var(--status-ok); font-weight: 700; }
.act-drop { color: var(--status-err); font-weight: 700; }
.wrap-cell { white-space: normal; word-break: break-word; min-width: 110px; }
.row-err { color: var(--status-err); font-size: 0.74rem; margin-top: 3px; }
.row-ops { display: inline-flex; align-items: center; gap: 2px; white-space: nowrap; }
.empty-note { margin-top: 10px; }
.save-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border-hairline); }
.adv-json { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--border-hairline); }
.adv-json summary { cursor: pointer; }
.adv-body { display: flex; flex-direction: column; gap: 8px; margin-top: 10px; }
.alias-split { display: grid; grid-template-columns: minmax(0, 1fr); }
.alias-col { border-block-end: 0; }
.alias-col + .alias-col { border-block-start: 1px solid var(--border-hairline); }
@container (min-width: 780px) {
  .alias-split { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .alias-col + .alias-col { border-block-start: 0; border-inline-start: 1px solid var(--border-hairline); }
}
.alias-val { display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
.wide-dlg { width: min(680px, calc(100vw - 28px)); }
.mod-dlg { width: min(580px, calc(100vw - 28px)); }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
.dlg-sec { display: flex; flex-direction: column; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border-faint); }
.chip-wrap { display: flex; flex-wrap: wrap; gap: 6px; min-height: 26px; }
.sel-chip { display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 6px; background: var(--bg-subtle); border: 1px solid var(--border-hairline); font-size: 0.78rem; }
.chip-x { border: none; background: transparent; cursor: pointer; color: var(--text-muted); }
.add-row { display: grid; grid-template-columns: 1.4fr 1fr auto; gap: 8px; }
.add-row.dst-row { grid-template-columns: 1.3fr 0.7fr 0.9fr auto; }
.scenario-list { display: flex; flex-direction: column; gap: 8px; }
.scenario-card { display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border-hairline); background: var(--bg-panel-alt); cursor: pointer; }
.scenario-card.active { border-color: var(--status-ok); background: color-mix(in srgb, var(--status-ok) 8%, var(--bg-surface)); }
.scenario-copy { display: flex; flex-direction: column; gap: 2px; font-size: 0.82rem; }
.check-box { padding: 8px 12px; border-radius: 9px; background: var(--bg-panel-alt); border: 1px solid var(--border-hairline); }
.prev-box { padding: 10px 12px; border-radius: 9px; background: var(--bg-subtle); display: flex; flex-direction: column; gap: 6px; font-size: 0.78rem; }
.prev-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.node-checks { max-height: 180px; overflow: auto; border: 1px solid var(--border-hairline); border-radius: 8px; padding: 4px 10px; }
</style>
