<script setup>
import { computed, ref, useId, watch } from 'vue';
import { natLabels } from '../../../../../web/shared/nat.js';
import { formatPeerRtt } from '../utils/peers.js';

const props = defineProps({
  canPing: { type: Boolean, default: true },
  canCheck: { type: Boolean, default: true },
  canLookupDns: { type: Boolean, default: true },
  canRoam: { type: Boolean, default: true },
  t: { type: Object, required: true },
  status: { type: Object, default: null },
  netcheckData: { type: Object, default: null },
  scanning: { type: Boolean, default: false },
  dnsResult: { type: Object, default: null },
  dnsError: { type: String, default: '' },
  pingBusy: { type: String, default: '' },
  lastPing: { type: Object, default: null },
});

const emit = defineEmits(['run-netcheck', 'lookup-dns', 'trigger-roam', 'ping', 'copy']);

const uid = useId();
const dnsQuery = ref('tokyo-cn2-exit');
const pingTarget = ref('');
const pingHistory = ref([]);

const onlinePeers = computed(() => (props.status?.peers || []).filter((p) => p.online));

watch(
  onlinePeers,
  (list) => {
    if (!pingTarget.value && list.length) {
      pingTarget.value = list[0].name;
    }
  },
  { immediate: true },
);

watch(
  () => props.lastPing,
  (res) => {
    if (!res) return;
    pingHistory.value = [
      ...pingHistory.value.slice(-9),
      {
        id: Date.now(),
        name: res.targetName,
        rtt: Number(res.rttMillis || 0),
        via: res.via || 'direct',
        time: new Date().toTimeString().slice(0, 8),
      },
    ];
  },
);

const authorized = computed(() => props.status?.state === 'Running' && props.status.networkAuthorized === true);
const natReport = computed(() => authorized.value ? props.status.nat : null);
const nat = computed(() => natLabels(natReport.value, (label) => props.t.nat?.[label] ?? label));
const publicEp = computed(() => natReport.value?.publicUdpAddr || '—');
const upnp = computed(() => natReport.value?.upnpMappedUdp || natReport.value?.upnpMappedTcp || props.t.labUnmapped);
const relayRtt = computed(() => Number(authorized.value ? props.status.centerRelayRttMs || 0 : 0));

const protoChecks = computed(() => {
  const cands = props.netcheckData?.candidates || [];
  const protos = new Set(cands.map((c) => String(c.protocol || c.proto || '').toLowerCase()));
  return [
    { key: 'udp', label: 'UDP Direct', ok: protos.has('udp') || cands.length > 0 },
    { key: 'hy2', label: 'Hysteria 2', ok: protos.has('hy2') || Boolean(props.netcheckData?.relayConnected) },
    { key: 'anytls', label: 'AnyTLS', ok: protos.has('anytls') || Boolean(props.netcheckData?.relayConnected) },
    { key: 'tcp', label: 'TCP Direct', ok: protos.has('tcp') || Boolean(props.netcheckData?.relayConnected) },
  ];
});

const okProtoCount = computed(() => protoChecks.value.filter((p) => p.ok).length);
const ringCirc = 2 * Math.PI * 17;
const protoOffset = computed(() => ringCirc * (1 - okProtoCount.value / Math.max(1, protoChecks.value.length)));

const maxPingRtt = computed(() => Math.max(60, ...pingHistory.value.map((p) => p.rtt)));

function submitDns() {
  if (!dnsQuery.value.trim()) return;
  emit('lookup-dns', dnsQuery.value.trim());
}

function runPingProbe() {
  if (!pingTarget.value) return;
  emit('ping', pingTarget.value);
}
</script>

<template>
  <div class="lab-page">
    <!-- Top 4 Floating Diagnostics KPI Cards with Sparkline / Bars / Ring Gauge -->
    <section class="lab-kpis num">
      <article class="panel-surface dk-card">
        <div class="dk-left">
          <div class="dk-head">
            <span class="dk-ico ico-mint" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2" /></svg>
            </span>
            <span class="dk-lbl">{{ t.labConnectivity }}</span>
          </div>
          <strong class="dk-val ok">{{ netcheckData?.relayConnected === false ? t.stateOffline : t.badgeNormal }}</strong>
          <span class="dk-sub">{{ onlinePeers.length }} / {{ status?.peers?.length || 0 }} {{ t.badgeOnline }}</span>
        </div>
        <svg class="dk-spark" viewBox="0 0 76 30" preserveAspectRatio="none" aria-hidden="true">
          <path d="M0,24 C14,20 22,12 36,14 C50,16 60,7 76,10 L76,30 L0,30 Z" fill="var(--status-ok)" opacity="0.18" />
          <path d="M0,24 C14,20 22,12 36,14 C50,16 60,7 76,10" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" />
        </svg>
      </article>

      <article class="panel-surface dk-card">
        <div class="dk-left">
          <div class="dk-head">
            <span class="dk-ico ico-blue" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><rect x="3" y="11" width="18" height="10" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></svg>
            </span>
            <span class="dk-lbl">{{ t.labNatLocal }}</span>
          </div>
          <strong class="dk-val">{{ nat.type }}</strong>
        </div>
      </article>

      <article class="panel-surface dk-card">
        <div class="dk-left">
          <div class="dk-head">
            <span class="dk-ico ico-teal" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg>
            </span>
            <span class="dk-lbl">{{ t.labRelayRtt }}</span>
          </div>
          <strong class="dk-val">{{ relayRtt ? `${relayRtt.toFixed(1)} ms` : '-' }}</strong>
          <span class="dk-sub">{{ publicEp }}</span>
        </div>
        <div class="dk-bars" aria-hidden="true">
          <span v-for="(h, i) in [52, 68, 44, 62, 50, 74, 48]" :key="`${uid}-b-${i}`" :style="{ height: `${h}%` }"></span>
        </div>
      </article>

      <article class="panel-surface dk-card">
        <div class="dk-left">
          <div class="dk-head">
            <span class="dk-ico ico-indigo" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" /><path d="m9 12 2 2 4-4" /></svg>
            </span>
            <span class="dk-lbl">{{ t.labProtoAvail }}</span>
          </div>
          <strong class="dk-val">{{ okProtoCount }} / {{ protoChecks.length }}</strong>
          <span class="dk-sub">UDP / HY2 / AnyTLS / TCP</span>
        </div>
        <div class="dk-ring" aria-hidden="true">
          <svg width="42" height="42" viewBox="0 0 42 42">
            <circle cx="21" cy="21" r="17" fill="none" stroke="var(--border-hairline)" stroke-width="3.6" />
            <circle
              cx="21" cy="21" r="17" fill="none" stroke="var(--status-ok)" stroke-width="3.6" stroke-linecap="round"
              :stroke-dasharray="ringCirc" :stroke-dashoffset="protoOffset" transform="rotate(-90 21 21)"
            />
          </svg>
          <span class="dk-ring-txt">{{ Math.round((okProtoCount / protoChecks.length) * 100) }}%</span>
        </div>
      </article>
    </section>

    <div class="lab-grid">
      <section v-if="canPing" class="sheet pane-block">
        <h2 class="sec-heading">{{ t.labPingTool }}</h2>
        <div class="probe-controls">
          <select v-model="pingTarget" class="field-select num" :aria-label="t.labPingPick">
            <option v-for="p in onlinePeers" :key="p.name" :value="p.name">
              {{ p.name }} ({{ p.ipv4 }} · {{ formatPeerRtt(p) }})
            </option>
          </select>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            :disabled="!pingTarget || pingBusy === pingTarget"
            @click="runPingProbe"
          >
            {{ pingBusy === pingTarget ? '...' : t.radarPingNow }}
          </button>
        </div>

        <div v-if="pingHistory.length" class="ping-hist num">
          <div class="ping-bars">
            <div v-for="item in pingHistory" :key="item.id" class="pbar-col" :title="`${item.name}: ${item.rtt} ms (${item.via})`">
              <span class="pbar-val">{{ item.rtt.toFixed(0) }}</span>
              <span class="pbar-track">
                <span class="pbar-fill" :style="{ height: `${Math.max(12, Math.round((item.rtt / maxPingRtt) * 100))}%` }"></span>
              </span>
              <span class="pbar-lbl">{{ item.time.slice(3) }}</span>
            </div>
          </div>
          <div class="ping-latest">
            <strong>{{ pingHistory[pingHistory.length - 1].name }}</strong>
            <span>{{ pingHistory[pingHistory.length - 1].rtt }} ms via {{ pingHistory[pingHistory.length - 1].via }}</span>
          </div>
        </div>
        <p v-else class="sec-desc" style="margin-top: 10px;">{{ t.labNoPingYet }}</p>
      </section>

      <section v-if="canLookupDns" class="sheet pane-block">
        <h2 class="sec-heading">{{ t.dnsTitle }}</h2>
        <form class="probe-controls" @submit.prevent="submitDns">
          <input v-model="dnsQuery" type="text" class="field-input" :placeholder="t.dnsPlaceholder" :aria-label="t.dnsTitle" />
          <button type="submit" class="btn btn-primary btn-sm">{{ t.dnsLookup }}</button>
        </form>

        <dl v-if="dnsResult" class="kv-list num">
          <div class="kv-row"><dt class="kv-key">FQDN</dt><dd class="kv-val">{{ dnsResult.fqdn }}</dd></div>
          <div class="kv-row">
            <dt class="kv-key">IPv4</dt>
            <dd class="kv-val"><button type="button" class="meta-copy" @click="emit('copy', dnsResult.ipv4)">{{ dnsResult.ipv4 || '-' }}</button></dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">IPv6</dt>
            <dd class="kv-val"><button type="button" class="meta-copy" @click="emit('copy', dnsResult.ipv6)">{{ dnsResult.ipv6 || '-' }}</button></dd>
          </div>
        </dl>
        <p v-else-if="dnsError" class="dns-err">{{ dnsError }}</p>
      </section>

      <section v-if="canCheck && netcheckData?.candidates?.length" class="sheet pane-block">
        <h2 class="sec-heading">{{ t.labCandidates }}</h2>
        <dl class="kv-list num">
          <div v-for="(c, idx) in netcheckData.candidates" :key="idx" class="kv-row">
            <dt class="kv-key">
              <span class="proto-chip">{{ (c.protocol || c.proto || 'udp').toUpperCase() }}</span>
              <span>{{ c.source || 'local' }}</span>
            </dt>
            <dd class="kv-val">
              <button type="button" class="meta-copy" @click="emit('copy', c.address || c.addr)">
                {{ c.address || c.addr || JSON.stringify(c) }}
              </button>
            </dd>
          </div>
        </dl>
      </section>

      <section class="sheet pane-block">
        <div class="lab-head">
          <h2 class="sec-heading">{{ t.labTitle }}</h2>
          <div class="lab-actions">
            <button v-if="canRoam" type="button" class="btn btn-sm" @click="emit('trigger-roam')">{{ t.btnRoam }}</button>
            <button v-if="canCheck" type="button" class="btn btn-primary btn-sm" :disabled="scanning || !authorized" @click="emit('run-netcheck')">
              {{ scanning ? t.labScanning : t.labRunCheck }}
            </button>
          </div>
        </div>

        <p role="status" class="sec-desc"><span v-if="canCheck && netcheckData && !scanning && authorized">{{ t.labNatDone }}</span></p>

        <dl class="kv-list num">
          <div class="kv-row">
            <dt class="kv-key">{{ t.labNatMapping }}</dt>
            <dd class="kv-val">{{ nat.mapping }}</dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">{{ t.labNatFiltering }}</dt>
            <dd class="kv-val">{{ nat.filtering }}</dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">{{ t.labPublicEp }}</dt>
            <dd class="kv-val">{{ publicEp }}</dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">{{ t.labUpnp }}</dt>
            <dd class="kv-val">{{ authorized ? upnp : '—' }}</dd>
          </div>
          <div class="kv-row">
            <dt class="kv-key">{{ t.labRelayRtt }}</dt>
            <dd class="kv-val">{{ relayRtt ? `${relayRtt.toFixed(1)} ms` : '-' }}</dd>
          </div>
          <div v-for="pr in protoChecks" :key="pr.key" class="kv-row">
            <dt class="kv-key">{{ pr.label }}</dt>
            <dd class="kv-val">
              <span class="reach-pill" :class="pr.ok ? 'ok' : 'off'">
                {{ pr.ok ? `✓ ${t.labReachable}` : t.stateOffline }}
              </span>
            </dd>
          </div>
        </dl>
      </section>
    </div>
  </div>
</template>

<style scoped>
.lab-page { display: flex; flex-direction: column; gap: var(--panel-gap); }
.lab-kpis { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--panel-gap); }
@container (min-width: 920px) { .lab-kpis { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
.dk-card {
  padding: 13px 16px;
  display: flex; align-items: center; justify-content: space-between; gap: 10px; min-width: 0;
}
.dk-left { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.dk-head { display: flex; align-items: center; gap: 7px; }
.dk-ico { width: 22px; height: 22px; border-radius: 7px; display: grid; place-items: center; }
.ico-mint { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.ico-blue { background: color-mix(in srgb, #3b82f6 14%, transparent); color: #3b82f6; }
.ico-teal { background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent); }
.ico-indigo { background: color-mix(in srgb, var(--status-mesh) 14%, transparent); color: var(--status-mesh); }
.dk-lbl { font-size: 0.74rem; color: var(--text-muted); font-weight: 500; }
.dk-val { font-size: 1.18rem; font-weight: 800; color: var(--text-main); line-height: 1.2; overflow-wrap: anywhere; }
.dk-val.ok { color: var(--status-ok); }
.dk-sub { font-size: 0.72rem; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.dk-spark { width: 72px; height: 30px; flex-shrink: 0; }
.dk-bars { height: 28px; display: flex; align-items: flex-end; gap: 3px; flex-shrink: 0; }
.dk-bars span { width: 4px; border-radius: 2px; background: linear-gradient(180deg, var(--accent), color-mix(in srgb, var(--accent) 30%, transparent)); }
.dk-ring { position: relative; width: 42px; height: 42px; display: grid; place-items: center; flex-shrink: 0; }
.dk-ring-txt { position: absolute; font-size: 0.68rem; font-weight: 800; color: var(--status-ok); }

.lab-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--panel-gap); }
.lab-grid > .sheet { border-block-end: 1px solid var(--border-hairline); }
@container (min-width: 960px) {
  .lab-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .lab-grid > :last-child:nth-child(odd) { grid-column: 1 / -1; }
}
.lab-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.lab-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

.probe-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-block-start: 12px; }
.probe-controls :is(.field-select, .field-input) { flex: 1 1 180px; min-inline-size: 0; }
.ping-hist { margin-top: 14px; display: flex; flex-direction: column; gap: 10px; }
.ping-bars {
  height: 92px;
  padding: 8px 10px 4px;
  border-radius: 10px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  display: flex; align-items: flex-end; gap: 8px;
}
.pbar-col { flex: 1; display: flex; flex-direction: column; align-items: center; gap: 3px; height: 100%; }
.pbar-val { font-size: 0.68rem; font-weight: 700; color: var(--text-main); }
.pbar-track { flex: 1; width: 100%; max-width: 24px; display: flex; align-items: flex-end; }
.pbar-fill { width: 100%; border-radius: 4px 4px 2px 2px; background: linear-gradient(180deg, var(--status-ok), #3b82f6); }
.pbar-lbl { font-size: 0.65rem; color: var(--text-dim); }
.ping-latest { display: flex; justify-content: space-between; font-size: 0.78rem; color: var(--text-muted); }
.ping-latest strong { color: var(--status-ok); }

.proto-chip {
  display: inline-block; inline-size: 5.2em; text-align: center; overflow-wrap: anywhere;
  padding: 1px 6px; border-radius: 5px; margin-inline-end: 7px;
  background: color-mix(in srgb, var(--accent) 13%, transparent);
  color: var(--accent); font-size: 0.7rem; font-weight: 700;
}
.reach-pill { padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
.reach-pill.ok { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.reach-pill.off { background: var(--bg-subtle); color: var(--text-muted); }
.dns-err { margin: 10px 0 0; color: var(--status-err); font-size: var(--text-sm); }
@container (width < 640px) { .dk-spark, .dk-bars, .dk-ring { display: none; } }
</style>
