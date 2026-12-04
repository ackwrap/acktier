<script setup>
import { computed, reactive, ref, watch } from 'vue';
import PolicyDnsForm from '../../../shared/PolicyDnsForm.vue';
import { t } from '../lib/i18n.js';

const props = defineProps({
  policy: { type: Object, required: true },
  applying: { type: Boolean, default: false },
  isManaged: { type: Boolean, default: true },
  applyPolicy: { type: Function, required: true },
});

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
const errMsg = ref('');

function parseNameservers(txt) {
  return String(txt || '').split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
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

function hydrate() {
  const p = props.policy;
  if (!p) return;
  form.enableMagicDNS = Boolean(p.dns?.enableMagicDNS);
  form.magicDNSSuffix = p.dns?.magicDNSSuffix || '';
  form.nameserversText = (p.dns?.nameservers || []).join('\n');
  form.stunAddr = p.stunAddr || '';
  form.stunAltAddr = p.stunAltAddr || '';
  savedState.value = serialize();
  errMsg.value = '';
}

watch(() => props.policy, hydrate, { immediate: true, deep: true });

const dirty = computed(() => serialize() !== savedState.value);

async function submitDns() {
  if (props.applying || !dirty.value) return;
  errMsg.value = '';
  try {
    const nextPolicy = {
      ...JSON.parse(JSON.stringify(props.policy)),
      dns: {
        ...(props.policy.dns || {}),
        enableMagicDNS: form.enableMagicDNS,
        magicDNSSuffix: form.magicDNSSuffix.trim(),
        nameservers: parseNameservers(form.nameserversText),
      },
      stunAddr: form.stunAddr.trim(),
      stunAltAddr: form.stunAltAddr.trim(),
    };
    await props.applyPolicy(nextPolicy, 'dns.update', {
      successMsg: t('DNS / STUN settings applied'),
      silentError: true,
    });
  } catch (err) {
    errMsg.value = err.message;
  }
}
</script>

<template>
  <form class="sheet pane-block dns-form" @submit.prevent="submitDns">
    <div class="sec-head-row">
      <div>
        <h3 class="sub-heading">DNS & STUN</h3>
        <p class="sec-desc">
          {{ isManaged
            ? t('Save to sign and broadcast updated MagicDNS and STUN settings to all online nodes immediately.')
            : t('Save to update local policy, then export policy.json for offline signing.') }}
        </p>
      </div>
      <div class="dns-acts">
        <button v-if="dirty" type="button" class="btn-link danger" :disabled="applying" @click="hydrate">{{ t('Discard changes') }}</button>
        <button type="submit" class="btn btn-primary btn-sm" :disabled="applying || !dirty">
          {{ applying ? t('Applying…') : isManaged ? t('Save & apply') : t('Save') }}
        </button>
      </div>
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
  </form>
</template>

<style scoped>
.dns-form { display: flex; flex-direction: column; gap: 14px; }
.sec-head-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.sub-heading { margin: 0; font-size: var(--text-body); font-weight: 700; }
.dns-acts { display: flex; flex-wrap: nowrap; align-items: center; gap: 8px; flex-shrink: 0; }
.dns-acts .btn { flex-shrink: 0; white-space: nowrap; }
</style>
