<script setup>
import SharedCopyPill from '../../../shared/CopyPill.vue';
import { toast } from '../lib/api.js';
import { t } from '../lib/i18n.js';

const props = defineProps({
  text: { type: String, required: true },
  label: { type: String, default: '' },
  truncate: { type: Boolean, default: false },
  terminal: { type: Boolean, default: false },
});

function onCopied() {
  toast(props.label ? t('{0} copied', props.label) : t('Copied'));
}

function onCopyError() {
  toast(t('Copy failed'), true);
}
</script>

<template>
  <SharedCopyPill
    :text="text"
    :label="label"
    :truncate="truncate"
    :terminal="terminal"
    :copy-label="t('Copy')"
    :copied-label="t('Copied')"
    @copied="onCopied"
    @copy-error="onCopyError"
  />
</template>
