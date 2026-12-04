<script setup>
import { computed, reactive, ref, watch } from 'vue';
import PolicyDnsForm from '../../../shared/PolicyDnsForm.vue';
import { api, draftRevisionPath, toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  active: { type: Object, default: null },
  draft: { type: Object, default: null },
  analysis: { type: Object, default: null },
});

const emit = defineEmits(['saved', 'dirty-change']);

const dnsLabels = computed(() => ({
  enableMagicDNS: t('Enable MagicDNS'),
  magicDNSSuffix: t('MagicDNS suffix'),
  upstreamDns: t('Upstream DNS servers'),
  primaryStun: t('Primary STUN (literal IP:port)'),
  secondaryStun: t('Secondary STUN (literal IP:port)'),
}));

const form = reactive({
  enableMagicDNS: true,
  magicDNSSuffix: 'ack.internal',
  nameserversText: '',
  stunAddr: '',
  stunAltAddr: '',
});

const savedState = ref('');
const saving = ref(false);
const errMsg = ref('');

function parseNameservers(txt) {
  return String(txt || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
}

function hydrate() {
  const p = props.draft?.policy;
  if (!p) return;
  form.enableMagicDNS = Boolean(p.dns?.enableMagicDNS);
  form.magicDNSSuffix = p.dns?.magicDNSSuffix || '';
  form.nameserversText = (p.dns?.nameservers || []).join('\n');
  form.stunAddr = p.stunAddr || '';
  form.stunAltAddr = p.stunAltAddr || '';
  savedState.value = serialize();
  errMsg.value = '';
}

function serialize() {
  return JSON.stringify([
    form.enableMagicDNS,
    form.magicDNSSuffix.trim(),
    parseNameservers(form.nameserversText),
    form.stunAddr.trim(),
    form.stunAltAddr.trim(),
  ]);
}

watch(() => props.draft?.updatedAt, hydrate, { immediate: true });
watch(() => props.draft?.id, hydrate);

const dirty = computed(() => Boolean(props.draft) && serialize() !== savedState.value);
watch(dirty, (v) => emit('dirty-change', v), { immediate: true });

const snap = computed(() => props.active?.snapshot || null);

async function submitDns() {
  if (!props.draft || saving.value || !dirty.value) return;
  saving.value = true;
  errMsg.value = '';
  try {
    const nextPolicy = {
      ...props.draft.policy,
      dns: {
        ...(props.draft.policy.dns || {}),
        enableMagicDNS: form.enableMagicDNS,
        magicDNSSuffix: form.magicDNSSuffix.trim(),
        nameservers: parseNameservers(form.nameserversText),
      },
      stunAddr: form.stunAddr.trim(),
      stunAltAddr: form.stunAltAddr.trim(),
    };
    const saved = await api(draftRevisionPath(props.draft), {
      method: 'PUT',
      body: { note: props.draft.note || '', policy: nextPolicy, requireValid: props.analysis?.valid ?? true },
    });
    toast(t('DNS / STUN settings saved to draft'));
    emit('saved', saved);
  } catch (err) {
    errMsg.value = err.message;
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <div class="dns-section">
    <!-- Published DNS Summary -->
    <section class="sheet pane-block">
      <div class="sec-head-row">
        <h3 class="sub-heading">{{ t('Published DNS settings') }}</h3>
        <span v-if="active?.authorization?.expired" class="state-pill err">{{ t('Expired') }}</span>
      </div>
      <dl v-if="snap" class="kv-list num">
        <div class="kv-row">
          <dt class="kv-key">MagicDNS</dt>
          <dd class="kv-val">
            <span class="state-pill" :class="snap.dns?.enableMagicDNS ? 'ok' : 'off'">
              {{ snap.dns?.enableMagicDNS ? t('Enabled') : t('Disabled') }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('MagicDNS suffix') }}</dt>
          <dd class="kv-val"><code class="mono">{{ snap.dns?.magicDNSSuffix || 'ack.internal' }}</code></dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('Nameservers') }}</dt>
          <dd class="kv-val">{{ (snap.dns?.nameservers || []).join(', ') || t('None configured') }}</dd>
        </div>
        <div class="kv-row">
          <dt class="kv-key">{{ t('Signed STUN addresses') }}</dt>
          <dd class="kv-val">{{ [snap.stunAddr, snap.stunAltAddr].filter(Boolean).join(', ') || t('None configured') }}</dd>
        </div>
      </dl>
      <p v-else class="sec-desc empty-note">{{ t('No signed DNS settings have been published.') }}</p>
    </section>

    <!-- Draft DNS & STUN Editor -->
    <form v-if="draft" class="sheet pane-block dns-form" @submit.prevent="submitDns">
      <div class="sec-head-row">
        <div>
          <h3 class="sub-heading">{{ draft.name }}</h3>
          <p class="sec-desc">{{ t('DNS changes take effect after the owner signs and publishes the draft.') }}</p>
        </div>
        <span class="mini-chip">{{ t('Unsigned draft') }}</span>
      </div>

      <PolicyDnsForm
        v-model:enable-magic-d-n-s="form.enableMagicDNS"
        v-model:magic-d-n-s-suffix="form.magicDNSSuffix"
        v-model:nameservers-text="form.nameserversText"
        v-model:stun-addr="form.stunAddr"
        v-model:stun-alt-addr="form.stunAltAddr"
        :labels="dnsLabels"
      />

      <div v-if="errMsg" class="callout-banner err" role="alert">{{ errMsg }}</div>

      <div class="save-bar">
        <span class="sec-desc">{{ saving ? t('Validating and saving…') : dirty ? t('Unsaved changes') : t('No changes to save') }}</span>
        <div class="bar-acts">
          <button v-if="dirty" type="button" class="btn-link danger" :disabled="saving" @click="hydrate">{{ t('Discard changes') }}</button>
          <button type="submit" class="btn btn-primary btn-sm" :disabled="saving || !dirty">{{ t('Save DNS / STUN to draft') }}</button>
        </div>
      </div>
    </form>
  </div>
</template>

<style scoped>
.dns-section { display: flex; flex-direction: column; gap: var(--panel-gap); }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.empty-note { margin-top: 8px; }
.dns-form { display: flex; flex-direction: column; gap: 14px; }
.save-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; padding-top: 10px; border-top: 1px solid var(--border-hairline); }
.bar-acts { display: flex; gap: 8px; align-items: center; }
</style>
