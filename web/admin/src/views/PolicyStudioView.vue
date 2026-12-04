<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import CenterMetrics from '../CenterMetrics.vue';
import EnrollmentKeysPanel from '../components/EnrollmentKeysPanel.vue';
import PolicyAccessPreview from '../components/PolicyAccessPreview.vue';
import PolicyAclSection from '../components/PolicyAclSection.vue';
import PolicyDnsSection from '../components/PolicyDnsSection.vue';
import PolicyMembersSection from '../components/PolicyMembersSection.vue';
import PolicyPublishSection from '../components/PolicyPublishSection.vue';
import { api, confirmAction, draftRevisionPath, fmtTime, toast } from '../lib/api.js';
import { parsePolicySource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';
import { translateCenterMessage } from '../i18n/center_messages.js';

const props = defineProps({
  initialSubTab: { type: String, default: 'acl' },
  initialDraftId: { type: String, default: '' },
  navTo: { type: Function, required: true },
  refreshGlobal: { type: Function, required: true },
});

const emit = defineEmits(['dirty-change']);

const subTab = ref(props.initialSubTab || 'acl');
const activeData = ref(null);
const drafts = ref([]);
const selectedId = ref(props.initialDraftId || '');
const currentDraft = ref(null);
const currentAnalysis = ref(null);
const loading = ref(true);
const loadErr = ref('');
const hasUnsavedChild = ref(false);
const importInputRef = ref(null);

watch(() => props.initialSubTab, (next) => {
  if (next) subTab.value = next;
});
watch(() => props.initialDraftId, (next) => {
  if (next && next !== selectedId.value) {
    selectedId.value = next;
    loadSelectedDraft();
  }
});
watch(hasUnsavedChild, (v) => emit('dirty-change', v));

const isManaged = computed(() => activeData.value?.ownerMode === 'managed');

const metrics = computed(() => {
  const auth = activeData.value?.authorization;
  const pol = currentDraft.value?.policy || activeData.value?.snapshot;
  return [
    {
      label: t('Authorization status'),
      value: auth ? t(auth.expired ? 'Expired' : 'Active') : '—',
      detail: auth ? t('Expires {0}', fmtTime(auth.expiresAt)) : t('No signed authorization published.'),
      icon: 'shield',
      tone: !auth || auth.expired ? 'var(--status-warn)' : 'var(--status-ok)',
    },
    {
      label: t('Access rules'),
      value: pol?.acl?.acls?.length ?? auth?.rules ?? 0,
      detail: currentDraft.value ? currentDraft.value.name : t('Published policy'),
      icon: 'drafts',
      tone: 'var(--accent)',
    },
    {
      label: t('Signed members'),
      value: pol?.members?.length ?? auth?.members ?? 0,
      detail: t('Groups: {0}', Object.keys(pol?.acl?.groups || {}).length),
      icon: 'members',
    },
    {
      label: t('Policy drafts'),
      value: drafts.value.length,
      detail: isManaged.value ? t('Managed signing') : t('Offline signing'),
      icon: 'drafts',
      tone: 'var(--status-mesh)',
    },
    {
      label: 'MagicDNS',
      value: pol?.dns?.enableMagicDNS ? t('Enabled') : t('Disabled'),
      detail: pol?.dns?.magicDNSSuffix || 'ack.internal',
      icon: 'online',
      tone: '#3b82f6',
    },
  ];
});

const tabs = computed(() => [
  { id: 'acl', label: t('ACL rules') },
  { id: 'members', label: t('Members & requests') },
  { id: 'keys', label: t('Enrollment keys') },
  { id: 'dns', label: 'DNS & STUN' },
  { id: 'access', label: t('Preview access') },
  { id: 'publish', label: t('Authorization') },
]);

async function loadAll() {
  loading.value = true;
  loadErr.value = '';
  try {
    const [act, list] = await Promise.all([api('policy/active'), api('drafts')]);
    activeData.value = act;
    drafts.value = list || [];
    if (!selectedId.value || !drafts.value.some((d) => d.id === selectedId.value)) {
      selectedId.value = drafts.value[0]?.id || '';
    }
    await loadSelectedDraft();
  } catch (err) {
    loadErr.value = err.message;
  } finally {
    loading.value = false;
  }
}

async function loadSelectedDraft() {
  hasUnsavedChild.value = false;
  if (!selectedId.value) {
    currentDraft.value = null;
    currentAnalysis.value = null;
    return;
  }
  try {
    const res = await api(`drafts/${encodeURIComponent(selectedId.value)}`);
    currentDraft.value = res.draft;
    currentAnalysis.value = res.analysis;
  } catch (err) {
    toast(err.message, true);
  }
}

// Draft Create / Rename modal
const metaDlg = ref(null);
const metaForm = reactive({ mode: 'create', name: '', note: '', busy: false, err: '' });

function openDraftMeta(mode) {
  metaForm.mode = mode;
  metaForm.name = mode === 'create' ? t('Policy draft') : (currentDraft.value?.name || '');
  metaForm.note = mode === 'create' ? '' : (currentDraft.value?.note || '');
  metaForm.err = '';
  metaForm.busy = false;
  metaDlg.value?.showModal();
}

async function submitDraftMeta() {
  if (metaForm.busy) return;
  metaForm.busy = true;
  metaForm.err = '';
  try {
    if (metaForm.mode === 'create') {
      const res = await api('drafts', {
        method: 'POST',
        body: { name: metaForm.name.trim(), note: metaForm.note.trim(), fromActive: true },
      });
      selectedId.value = res.draft.id;
      toast(t('Policy draft created'));
    } else if (currentDraft.value) {
      await api(draftRevisionPath(currentDraft.value), {
        method: 'PUT',
        body: { name: metaForm.name.trim(), note: metaForm.note.trim() },
      });
      toast(t('Draft metadata updated'));
    }
    metaDlg.value?.close();
    await loadAll();
    props.refreshGlobal();
  } catch (err) {
    metaForm.err = err.message;
  } finally {
    metaForm.busy = false;
  }
}

async function deleteCurrentDraft() {
  if (!currentDraft.value) return;
  const ok = await confirmAction({
    title: t('Delete policy draft'),
    message: t('Delete draft {0} permanently?', currentDraft.value.name),
    detail: t('Deletion discards unpublished draft changes. The published authorization stays active.'),
    confirmText: t('Confirm draft deletion'),
  });
  if (!ok) return;
  try {
    await api(draftRevisionPath(currentDraft.value), { method: 'DELETE' });
    selectedId.value = '';
    toast(t('Draft deleted'));
    await loadAll();
    props.refreshGlobal();
  } catch (err) {
    toast(err.message, true);
  }
}

async function onImportPolicyFile(ev) {
  const f = ev.target.files?.[0];
  if (!f) return;
  try {
    if (f.size > 512 * 1024) throw new Error(t('The policy file exceeds 512 KiB.'));
    const policy = parsePolicySource(await f.text());
    const created = await api('drafts', {
      method: 'POST',
      body: { name: f.name.replace(/\.json$/i, ''), policy },
    });
    selectedId.value = created.draft.id;
    toast(t('Imported policy.json as an unsigned draft'));
    await loadAll();
    props.refreshGlobal();
  } catch (err) {
    toast(t('Import failed. ') + err.message, true);
  } finally {
    ev.target.value = '';
  }
}

async function handleDraftSaved(saved) {
  if (saved?.draft) {
    currentDraft.value = saved.draft;
    currentAnalysis.value = saved.analysis;
    const idx = drafts.value.findIndex((d) => d.id === saved.draft.id);
    if (idx >= 0) drafts.value[idx] = { ...drafts.value[idx], updatedAt: saved.draft.updatedAt, members: saved.draft.policy?.members?.length || 0 };
  } else {
    await loadAll();
  }
  props.refreshGlobal();
}

onMounted(loadAll);
</script>

<template>
  <div class="admin-view policy-studio">
    <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>
    <p v-else-if="loading && !activeData" class="sheet pane-block sec-desc">{{ t('Loading policy studio…') }}</p>
    <template v-else>
      <CenterMetrics :items="metrics" />

      <!-- Unified Sub-Tab & Draft Control Bar -->
      <section class="sheet">
        <div class="pane-block sub-bar">
          <div class="seg-control" role="tablist" :aria-label="t('Policy & ACL')">
            <button
              v-for="item in tabs"
              :key="item.id"
              type="button"
              role="tab"
              :aria-selected="subTab === item.id"
              class="seg-option"
              :class="{ active: subTab === item.id }"
              @click="subTab = item.id"
            >
              {{ item.label }}
            </button>
          </div>
        </div>

        <div class="draft-strip num">
          <div class="draft-left">
            <span class="draft-lbl">{{ t('Policy drafts') }}:</span>
            <select v-if="drafts.length" v-model="selectedId" class="field-select draft-sel" @change="loadSelectedDraft">
              <option v-for="d in drafts" :key="d.id" :value="d.id">
                {{ d.name }} ({{ fmtTime(d.updatedAt) }})
              </option>
            </select>
            <span v-else class="sec-desc">{{ t('No drafts yet') }}</span>
            <span v-if="hasUnsavedChild" class="dirty-tag">· {{ t('Unsaved changes') }}</span>
          </div>

          <div class="draft-ops">
            <input ref="importInputRef" type="file" accept=".json,application/json" hidden @change="onImportPolicyFile" />
            <button type="button" class="btn-link" @click="importInputRef?.click()">{{ t('Import full policy.json') }}</button>
            <button v-if="currentDraft" type="button" class="btn-link" @click="openDraftMeta('edit')">{{ t('Rename or edit note') }}</button>
            <button v-if="currentDraft" type="button" class="btn-link danger" @click="deleteCurrentDraft">{{ t('Delete draft') }}</button>
            <button type="button" class="btn btn-sm" @click="openDraftMeta('create')">{{ t('New draft') }}</button>
            <button v-if="currentDraft && subTab !== 'publish'" type="button" class="btn btn-primary btn-sm" @click="subTab = 'publish'">
              {{ isManaged ? t('Review & publish') : t('Authorization') }}
            </button>
          </div>
        </div>
      </section>

      <div v-if="currentAnalysis && !currentAnalysis.valid && currentAnalysis.issues?.length" class="callout-banner warn">
        {{ translateCenterMessage(currentAnalysis.issues[0].message) }}
      </div>

      <!-- SUB-VIEWS -->
      <template v-if="subTab === 'acl'">
        <PolicyAclSection
          v-if="currentDraft"
          :draft="currentDraft"
          :analysis="currentAnalysis"
          @saved="handleDraftSaved"
          @dirty-change="(v) => (hasUnsavedChild = v)"
        />
        <section v-else class="sheet pane-block empty-draft">
          <p class="sec-desc">{{ t('Create a policy draft from the active snapshot or import policy.json to edit ACL rules.') }}</p>
          <button type="button" class="btn btn-primary btn-sm" @click="openDraftMeta('create')">{{ t('New draft') }}</button>
        </section>
      </template>

      <PolicyMembersSection
        v-else-if="subTab === 'members'"
        :draft="currentDraft"
        @saved="handleDraftSaved"
        @nav="navTo"
      />

      <EnrollmentKeysPanel v-else-if="subTab === 'keys'" :is-managed="isManaged" @changed="refreshGlobal" />

      <PolicyDnsSection
        v-else-if="subTab === 'dns'"
        :active="activeData"
        :draft="currentDraft"
        :analysis="currentAnalysis"
        @saved="handleDraftSaved"
        @dirty-change="(v) => (hasUnsavedChild = v)"
      />

      <PolicyAccessPreview
        v-else-if="subTab === 'access'"
        :published="activeData?.snapshot"
        :draft="currentDraft"
      />

      <PolicyPublishSection
        v-else-if="subTab === 'publish'"
        :is-managed="isManaged"
        :draft="currentDraft"
        :analysis="currentAnalysis"
        @published="loadAll(); refreshGlobal()"
      />
    </template>

    <!-- CREATE / RENAME DRAFT DIALOG -->
    <dialog ref="metaDlg" class="cockpit-dialog meta-dlg" closedby="any">
      <form class="dialog-inner" @submit.prevent="submitDraftMeta">
        <h1 class="dialog-title">{{ metaForm.mode === 'create' ? t('New policy draft') : t('Edit draft name and note') }}</h1>
        <div v-if="metaForm.err" class="callout-banner err">{{ metaForm.err }}</div>
        <div class="field-group">
          <label class="field-label" for="dm-name">{{ t('Draft name') }}</label>
          <input id="dm-name" v-model="metaForm.name" type="text" maxlength="64" class="field-input" required />
        </div>
        <div class="field-group">
          <label class="field-label" for="dm-note">{{ t('Change note (optional)') }}</label>
          <input id="dm-note" v-model="metaForm.note" type="text" maxlength="240" class="field-input" />
        </div>
        <div class="dialog-footer">
          <button type="button" class="btn-link" @click="metaDlg?.close()">{{ t('Cancel') }}</button>
          <button type="submit" class="btn btn-primary" :disabled="metaForm.busy">
            {{ metaForm.mode === 'create' ? t('Create draft') : t('Save details') }}
          </button>
        </div>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.sub-bar { padding-block: 10px; background: var(--bg-surface); }
.draft-strip {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 8px 12px; padding: 9px var(--panel-inset);
  background: var(--bg-panel-alt); font-size: 0.78rem;
}
.draft-left, .draft-ops { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.draft-lbl { font-weight: 600; color: var(--text-muted); }
.draft-sel { width: auto; min-width: 200px; max-width: 300px; height: 30px; line-height: 28px; font-size: 0.78rem; }
.dirty-tag { color: var(--status-warn); font-weight: 700; }
.empty-draft { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
.meta-dlg { width: min(500px, calc(100vw - 28px)); }
</style>
