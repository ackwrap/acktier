<script setup>
import { computed } from 'vue';
import { natLabels } from '../../../shared/nat.js';
import { t } from '../lib/i18n.js';

const props = defineProps({ report: { type: Object, default: null } });
const nat = computed(() => natLabels(props.report, t));
</script>

<template>
  <div class="kv-row">
    <dt class="kv-key">{{ t('Reported IPv4 NAT') }}</dt>
    <dd class="kv-val">{{ report ? nat.type : t('No current NAT report') }}</dd>
  </div>
  <template v-if="report">
    <div class="kv-row"><dt class="kv-key">{{ t('UDP mapping') }}</dt><dd class="kv-val">{{ nat.mapping }}</dd></div>
    <div class="kv-row"><dt class="kv-key">{{ t('UDP inbound filtering') }}</dt><dd class="kv-val">{{ nat.filtering }}</dd></div>
  </template>
</template>
