<script setup>
import { useId } from 'vue';

defineProps({
  enableMagicDNS: { type: Boolean, default: true },
  magicDNSSuffix: { type: String, default: '' },
  nameserversText: { type: String, default: '' },
  stunAddr: { type: String, default: '' },
  stunAltAddr: { type: String, default: '' },
  labels: { type: Object, required: true },
});

const emit = defineEmits([
  'update:enableMagicDNS',
  'update:magicDNSSuffix',
  'update:nameserversText',
  'update:stunAddr',
  'update:stunAltAddr',
  'change',
]);

const uid = useId();
const sfxId = `${uid}-dns-sfx`;
const nsId = `${uid}-dns-ns`;
const stun1Id = `${uid}-dns-stun1`;
const stun2Id = `${uid}-dns-stun2`;

function onField(evName, value) {
  emit(evName, value);
  emit('change');
}
</script>

<template>
  <div class="dns-fields">
    <label class="check-line">
      <span>{{ labels.enableMagicDNS }}</span>
      <input
        type="checkbox"
        class="toggle-switch"
        :checked="enableMagicDNS"
        @change="onField('update:enableMagicDNS', $event.target.checked)"
      />
    </label>

    <div class="two-col">
      <div class="field-group">
        <label class="field-label" :for="sfxId">{{ labels.magicDNSSuffix }}</label>
        <input
          :id="sfxId"
          type="text"
          class="field-input"
          placeholder="ack.internal"
          :value="magicDNSSuffix"
          @input="onField('update:magicDNSSuffix', $event.target.value)"
        />
      </div>
      <div class="field-group">
        <label class="field-label" :for="nsId">{{ labels.upstreamDns }}</label>
        <textarea
          :id="nsId"
          rows="3"
          class="field-textarea mono"
          placeholder="1.1.1.1&#10;223.5.5.5"
          :value="nameserversText"
          @input="onField('update:nameserversText', $event.target.value)"
        ></textarea>
      </div>
    </div>

    <div class="two-col num">
      <div class="field-group">
        <label class="field-label" :for="stun1Id">{{ labels.primaryStun }}</label>
        <input
          :id="stun1Id"
          type="text"
          class="field-input"
          placeholder="203.0.113.10:3478"
          :value="stunAddr"
          @input="onField('update:stunAddr', $event.target.value)"
        />
      </div>
      <div class="field-group">
        <label class="field-label" :for="stun2Id">{{ labels.secondaryStun }}</label>
        <input
          :id="stun2Id"
          type="text"
          class="field-input"
          placeholder="203.0.113.10:3479"
          :value="stunAltAddr"
          @input="onField('update:stunAltAddr', $event.target.value)"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.dns-fields { display: flex; flex-direction: column; gap: 14px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
</style>
