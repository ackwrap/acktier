<script setup>
import { computed, onMounted, ref, watch } from 'vue';
import { policyVersionText } from '../../../shared/policy_version.js';
import CenterMetrics from '../CenterMetrics.vue';
import EnrollmentKeysPanel from '../components/EnrollmentKeysPanel.vue';
import PolicyAccessPreview from '../components/PolicyAccessPreview.vue';
import PolicyAclSection from '../components/PolicyAclSection.vue';
import PolicyDnsSection from '../components/PolicyDnsSection.vue';
import PolicyMembersSection from '../components/PolicyMembersSection.vue';
import PolicyPublishSection from '../components/PolicyPublishSection.vue';
import { api, confirmAction, downloadFile, downloadText, fmtTime, toast } from '../lib/api.js';
import { parsePolicySource } from '../lib/artifacts.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  initialSubTab: { type: String, default: 'acl' },
  navTo: { type: Function, required: true },
  refreshGlobal: { type: Function, required: true },
});

const emit = defineEmits(['dirty-change']);

const subTab = ref(props.initialSubTab || 'acl');
const activeData = ref(null);
const workingPolicy = ref(null);
const baseVersion = ref('0');
const loading = ref(true);
const loadErr = ref('');
const applying = ref(false);
const offlineDirty = ref(false);
const importInputRef = ref(null);

watch(() => props.initialSubTab, (next) => {
  if (next) subTab.value = next;
});
watch(offlineDirty, (v) => emit('dirty-change', v));

const isManaged = computed(() => activeData.value?.ownerMode === 'managed');
const sourceMissing = computed(() => activeData.value?.policySourceAvailable === false && !offlineDirty.value);
const missingSourceMessage = 'The active policy source is unavailable. Import the complete policy.json before making changes.';

const metrics = computed(() => {
  const auth = activeData.value?.authorization;
  const pol = workingPolicy.value || activeData.value?.snapshot;
  const dnsOn = Boolean(pol?.dns?.enableMagicDNS);
  const dnsSuffix = pol?.dns?.magicDNSSuffix || 'ack.internal';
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
      detail: `${t('Groups')}: ${Object.keys(pol?.acl?.groups || {}).length} · ${t('Host aliases')}: ${Object.keys(pol?.acl?.hosts || {}).length}`,
      icon: 'drafts',
      tone: 'var(--accent)',
    },
    {
      label: t('Signed members'),
      value: pol?.members?.length ?? auth?.members ?? 0,
      detail: isManaged.value ? t('Managed signing') : t('Offline signing'),
      icon: 'members',
    },
    {
      label: t('Overlay & MagicDNS'),
      value: pol?.overlay?.ipv4Pool || '10.77.77.0/24',
      detail: dnsOn ? `MagicDNS · ${dnsSuffix}` : t('MagicDNS disabled'),
      icon: 'online',
      tone: '#3b82f6',
    },
  ];
});

const tabs = computed(() => {
  const pol = workingPolicy.value;
  const ruleCount = pol?.acl?.acls?.length ?? 0;
  const memCount = pol?.members?.length ?? 0;
  return [
    { id: 'acl', label: t('ACL rules'), count: ruleCount },
    { id: 'members', label: t('Members & requests'), count: memCount },
    { id: 'keys', label: t('Enrollment keys') },
    { id: 'dns', label: 'DNS & STUN' },
    { id: 'access', label: t('Preview access') },
    { id: 'publish', label: t('Authorization') },
  ];
});

async function loadAll() {
  loading.value = true;
  loadErr.value = '';
  try {
    const act = await api('policy/active');
    activeData.value = act;
    const src = act?.policy || act?.snapshot || {
      members: [],
      acl: { groups: {}, hosts: {}, acls: [] },
      dns: { enableMagicDNS: true, magicDNSSuffix: 'ack.internal', nameservers: [] },
    };
    workingPolicy.value = JSON.parse(JSON.stringify(src));
    const auth = act?.authorization;
    baseVersion.value = auth ? policyVersionText(auth.versionText ?? auth.version) : '0';
    offlineDirty.value = false;
  } catch (err) {
    loadErr.value = err.message;
  } finally {
    loading.value = false;
  }
}

async function applyPolicy(nextPolicy, action = 'policy.apply', {
  successMsg = '', silentError = false, replace = false, baseVersion: version = baseVersion.value,
} = {}) {
  if (sourceMissing.value && !replace) {
    const message = t(missingSourceMessage);
    if (silentError) throw new Error(message);
    toast(message, true);
    return false;
  }
  if (!isManaged.value) {
    workingPolicy.value = JSON.parse(JSON.stringify(nextPolicy));
    offlineDirty.value = true;
    toast(t('Updated local policy. Export policy.json to sign offline.'));
    return true;
  }
  if (applying.value) {
    if (silentError) throw new Error(t('Applying…'));
    return false;
  }
  applying.value = true;
  try {
    const res = await api('policy/active', {
      method: 'PUT',
      body: {
        baseVersion: version,
        policy: nextPolicy,
        action,
        replace,
      },
    });
    activeData.value = {
      ...activeData.value,
      hasActive: true,
      authorization: res.authorization,
      policy: res.policy,
      policySourceAvailable: res.policySourceAvailable,
      snapshot: res.snapshot,
    };
    workingPolicy.value = JSON.parse(JSON.stringify(res.policy));
    baseVersion.value = policyVersionText(res.versionText ?? res.version ?? res.authorization?.version);
    offlineDirty.value = false;
    props.refreshGlobal();
    const verText = res.versionText || res.version;
    toast(successMsg ? `${successMsg} (v${verText})` : t('Policy signed and broadcast (v{0})', verText));
    return true;
  } catch (err) {
    if (err?.code === 'owner_changed' || err?.code === 'policy_source_required') {
      await loadAll();
    }
    if (!silentError) {
      toast(err.message, true);
      return false;
    }
    throw err;
  } finally {
    applying.value = false;
  }
}

async function onImportPolicyFile(ev) {
  const f = ev.target.files?.[0];
  if (!f) return;
  try {
    if (f.size > 512 * 1024) throw new Error(t('The policy file exceeds 512 KiB.'));
    const parsed = parsePolicySource(await f.text());
    const version = baseVersion.value;
    if (isManaged.value) {
      if (!Array.isArray(parsed.acl?.acls)) throw new Error(t('A complete policy.json must include its ACL rules, even when empty.'));
      const confirmed = await confirmAction({
        title: t('Replace the active policy'),
        message: t('Sign and publish this policy.json now?'),
        detail: t('This replaces the active members, access rules, and network settings.'),
        confirmText: t('Replace and publish'),
      });
      if (!confirmed) return;
    }
    await applyPolicy(parsed, 'policy.import', { successMsg: t('Imported policy.json'), replace: true, baseVersion: version });
  } catch (err) {
    toast(t('Import failed. ') + err.message, true);
  } finally {
    ev.target.value = '';
  }
}

async function exportCurrentPolicy() {
  try {
    if (!isManaged.value && offlineDirty.value && workingPolicy.value) {
      downloadText(JSON.stringify(workingPolicy.value, null, 2) + '\n', 'policy.json');
      toast(t('Exported policy.json'));
      return;
    }
    await downloadFile('policy/export', 'policy.json');
    toast(t('Exported policy.json'));
  } catch (err) {
    toast(err.message, true);
  }
}

onMounted(loadAll);
</script>

<template>
  <div class="admin-view policy-studio">
    <div v-if="loadErr" class="callout-banner err" role="alert">{{ loadErr }}</div>
    <p v-else-if="loading && !workingPolicy" class="sheet pane-block sec-desc">{{ t('Loading policy studio…') }}</p>
    <template v-else-if="workingPolicy">
      <CenterMetrics :items="metrics" />
      <p v-if="sourceMissing" class="callout-banner warn" role="status">{{ t(missingSourceMessage) }}</p>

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
              <span>{{ item.label }}</span>
              <span v-if="item.count !== undefined" class="tab-cnt num">{{ item.count }}</span>
            </button>
          </div>

          <div v-if="subTab !== 'keys'" class="studio-ops num">
            <span v-if="applying" class="state-pill warn">{{ t('Applying…') }}</span>
            <span v-else-if="!isManaged && offlineDirty" class="dirty-tag">· {{ t('Unsigned local edits') }}</span>
            <button type="button" class="btn btn-sm" :disabled="applying" @click="importInputRef?.click()">{{ t('Import policy.json') }}</button>
            <button type="button" class="btn btn-sm" :disabled="sourceMissing" @click="exportCurrentPolicy">{{ t('Export policy.json') }}</button>
            <button v-if="!isManaged && offlineDirty && subTab !== 'publish'" type="button" class="btn btn-primary btn-sm" @click="subTab = 'publish'">
              {{ t('Authorization') }}
            </button>
          </div>
        </div>
        <input ref="importInputRef" type="file" accept=".json,application/json" hidden @change="onImportPolicyFile" />
      </section>

      <!-- SUB-VIEWS -->
      <PolicyAclSection
        v-if="subTab === 'acl'"
        :policy="workingPolicy"
        :applying="applying"
        :is-managed="isManaged"
        :apply-policy="applyPolicy"
      />

      <PolicyMembersSection
        v-else-if="subTab === 'members'"
        :policy="workingPolicy"
        :base-version="baseVersion"
        :applying="applying"
        :is-managed="isManaged"
        :apply-policy="applyPolicy"
        @approved="loadAll(); refreshGlobal()"
        @nav="navTo"
      />

      <EnrollmentKeysPanel v-else-if="subTab === 'keys'" :is-managed="isManaged" @changed="refreshGlobal" />

      <PolicyDnsSection
        v-else-if="subTab === 'dns'"
        :policy="workingPolicy"
        :applying="applying"
        :is-managed="isManaged"
        :apply-policy="applyPolicy"
      />

      <PolicyAccessPreview
        v-else-if="subTab === 'access'"
        :published="activeData?.snapshot"
        :policy="!isManaged && offlineDirty ? workingPolicy : null"
      />

      <PolicyPublishSection
        v-else-if="subTab === 'publish'"
        :is-managed="isManaged"
        @export-policy="exportCurrentPolicy"
        @published="loadAll(); refreshGlobal()"
      />
    </template>
  </div>
</template>

<style scoped>
.sub-bar {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 10px 14px; padding-block: 10px; background: var(--bg-surface);
}
.studio-ops { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; max-width: 100%; }
.studio-ops .btn { flex-shrink: 0; white-space: nowrap; }
.dirty-tag { color: var(--status-warn); font-weight: 700; font-size: 0.78rem; white-space: nowrap; }
.tab-cnt {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 18px; height: 18px; padding: 0 5px; margin-inline-start: 5px;
  border-radius: 999px; font-size: 0.68rem; font-weight: 700;
  background: color-mix(in srgb, var(--text-main) 9%, transparent);
  color: var(--text-muted);
}
.seg-option.active .tab-cnt {
  background: rgba(255, 255, 255, 0.24);
  color: #ffffff;
}
</style>
