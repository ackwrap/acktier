<script setup>
import { computed, useId } from 'vue';

const props = defineProps({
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

const dnsPresets = ['223.5.5.5', '119.29.29.29', '1.1.1.1', '8.8.8.8'];

const activeNsList = computed(() =>
  String(props.nameserversText || '')
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean),
);

const stunCount = computed(() =>
  [props.stunAddr, props.stunAltAddr].filter((v) => String(v || '').trim()).length,
);

function onField(evName, value) {
  emit(evName, value);
  emit('change');
}

function togglePresetNs(ip) {
  const cur = [...activeNsList.value];
  const idx = cur.indexOf(ip);
  if (idx >= 0) cur.splice(idx, 1);
  else cur.push(ip);
  onField('update:nameserversText', cur.join('\n'));
}
</script>

<template>
  <div class="dns-cards-grid">
    <!-- Left Card: MagicDNS & Upstream Resolver -->
    <div class="sub-box">
      <div class="sub-box-head">
        <span class="sub-box-title">MagicDNS</span>
        <label class="toggle-wrap">
          <span class="sec-desc">{{ labels.enableMagicDNS }}</span>
          <input
            type="checkbox"
            class="toggle-switch"
            :checked="enableMagicDNS"
            @change="onField('update:enableMagicDNS', $event.target.checked)"
          />
        </label>
      </div>

      <div class="field-group" :class="{ 'is-dim': !enableMagicDNS }">
        <label class="field-label" :for="sfxId">{{ labels.magicDNSSuffix }}</label>
        <input
          :id="sfxId"
          type="text"
          class="field-input mono"
          placeholder="ack.internal"
          :value="magicDNSSuffix"
          @input="onField('update:magicDNSSuffix', $event.target.value)"
        />
      </div>

      <div class="field-group">
        <div class="lbl-row">
          <label class="field-label" :for="nsId">{{ labels.upstreamDns }}</label>
          <div class="preset-chips num">
            <button
              v-for="ip in dnsPresets"
              :key="ip"
              type="button"
              class="ns-chip"
              :class="{ active: activeNsList.includes(ip) }"
              @click="togglePresetNs(ip)"
            >
              {{ activeNsList.includes(ip) ? '✓' : '+' }} {{ ip }}
            </button>
          </div>
        </div>
        <textarea
          :id="nsId"
          rows="2"
          class="field-textarea mono"
          placeholder="223.5.5.5&#10;1.1.1.1"
          :value="nameserversText"
          @input="onField('update:nameserversText', $event.target.value)"
        ></textarea>
      </div>
    </div>

    <!-- Right Card: Primary & Secondary STUN -->
    <div class="sub-box num">
      <div class="sub-box-head">
        <span class="sub-box-title">STUN NAT</span>
        <span class="stun-pill" :class="stunCount === 2 ? 'ok' : stunCount === 1 ? 'warn' : ''">
          {{ stunCount }} / 2
        </span>
      </div>

      <div class="field-group">
        <label class="field-label" :for="stun1Id">{{ labels.primaryStun }}</label>
        <input
          :id="stun1Id"
          type="text"
          class="field-input mono"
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
          class="field-input mono"
          placeholder="203.0.113.10:3479"
          :value="stunAltAddr"
          @input="onField('update:stunAltAddr', $event.target.value)"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.dns-cards-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
}
@container (min-width: 720px) {
  .dns-cards-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.sub-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
}
.sub-box-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border-hairline);
}
.sub-box-title { font-size: 0.84rem; font-weight: 700; color: var(--text-main); }
.toggle-wrap { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; font-size: 0.78rem; }
.is-dim { opacity: 0.58; }
.lbl-row { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; }
.preset-chips { display: flex; flex-wrap: wrap; gap: 4px; }
.ns-chip {
  appearance: none;
  border: 1px solid var(--border-hairline);
  background: var(--bg-surface);
  color: var(--text-muted);
  font-size: 0.68rem;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  cursor: pointer;
}
.ns-chip:hover { border-color: var(--accent); color: var(--accent); }
.ns-chip.active {
  background: color-mix(in srgb, var(--accent) 12%, var(--bg-surface));
  border-color: color-mix(in srgb, var(--accent) 32%, var(--border-hairline));
  color: var(--accent);
}
.stun-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 0.7rem;
  font-weight: 700;
  background: color-mix(in srgb, var(--text-main) 7%, transparent);
  color: var(--text-muted);
}
.stun-pill.ok { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.stun-pill.warn { background: color-mix(in srgb, var(--status-warn) 16%, transparent); color: var(--status-warn); }
</style>
