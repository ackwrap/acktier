<script setup>
import { computed, reactive, ref, watch } from 'vue';
import { downloadText } from '../utils/download.js';

const props = defineProps({
  config: { type: Object, default: null },
  status: { type: Object, default: null },
  t: { type: Object, required: true },
  locale: { type: String, default: 'zh' },
  saving: { type: Boolean, default: false },
  isTrustedNode: { type: Boolean, default: false },
});

const emit = defineEmits(['save', 'restart', 'notify', 'open-trust', 'open-pair', 'set-locale']);

const importInputRef = ref(null);

const form = reactive({
  enabled: true,
  server_url: '',
  auth_key: '',
  hostname: '',
  owner_trust: '/etc/acktier/owner-trust.json',
  tls_ca: '',
  tun_mode: 'auto',
  ifname: 'acktier0',
  mtu: 1280,
  exit_forwarding: 'auto',
  firewall_masquerade: true,
  advertised_routes: '',
  udp_addr: '0.0.0.0:0',
  tcp_addr: '0.0.0.0:0',
  hy2_addr: '0.0.0.0:0',
  anytls_addr: '0.0.0.0:0',
  upnp: true,
  lan_discovery: true,
  relay_mode: 'auto',
  relay_max_mbps: '0',
  control_lease_ttl: '4h',
  insecure_http: false,
});

function updateForm(values) {
  if (!values) return;
  for (const key of Object.keys(form)) {
    if (values[key] !== undefined) form[key] = values[key];
  }
}

watch(() => props.config, updateForm, { immediate: true });

const overviewItems = computed(() => [
  { label: props.t.lblEnabled, val: form.enabled ? props.t.cfgEnabledOn : props.t.cfgEnabledOff, ok: form.enabled },
  { label: props.t.tunDev, val: form.ifname || 'acktier0', ok: true },
  { label: props.t.lblExitFwd, val: form.exit_forwarding || 'auto', ok: true },
  { label: 'NAT / MASQUERADE', val: form.firewall_masquerade ? props.t.cfgEnabledOn : props.t.cfgEnabledOff, ok: form.firewall_masquerade },
  { label: props.t.labUpnp, val: form.upnp ? props.t.cfgEnabledOn : props.t.cfgEnabledOff, ok: form.upnp },
  { label: 'L2 LAN', val: form.lan_discovery ? props.t.cfgEnabledOn : props.t.cfgEnabledOff, ok: form.lan_discovery },
]);

function submit() {
  emit('save', { ...form, mtu: Number(form.mtu || 1280) });
}

function exportConfigJson() {
  downloadText(
    JSON.stringify({ ...form }, null, 2),
    `acktier-openwrt-uci-${new Date().toISOString().slice(0, 10)}.json`,
    'application/json',
  );
}

function triggerImport() {
  importInputRef.value?.click();
}

function onImportFile(ev) {
  const file = ev.target.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(String(reader.result || '{}'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new TypeError('Expected a configuration object');
      updateForm(parsed);
      emit('notify', { text: props.t.cfgRestoreOk, err: false });
    } catch {
      emit('notify', { text: props.t.cfgRestoreErr, err: true });
    }
  };
  reader.readAsText(file);
  ev.target.value = '';
}
</script>

<template>
  <form class="cfg-studio" @submit.prevent="submit">
    <!-- Left Main Column: Header + Live Status Strip + Compact UCI Form -->
    <div class="cfg-main">
      <!-- Header Card -->
      <section class="sheet">
        <div class="pane-block">
          <div class="cfg-head">
            <div class="cfg-title-lockup">
              <span class="head-ico ico-mint" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="12" cy="12" r="3" />
                  <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" />
                </svg>
              </span>
              <h2 class="sec-heading">{{ t.configTitle }}</h2>
              <span class="run-pill" :class="{ off: config && config.daemonRunning === false }">
                <span class="dot" :class="config?.daemonRunning === false ? '' : 'ok'"></span>
                {{ config?.daemonRunning === false ? t.stateStopped : t.cfgRunning }}
              </span>
            </div>

            <div class="cfg-actions">
              <button type="button" class="btn btn-sm" @click="emit('restart')">{{ t.btnRestart }}</button>
              <button type="submit" class="btn btn-primary btn-sm" :disabled="saving">
                {{ saving ? t.configSaving : t.configSaveApply }}
              </button>
            </div>
          </div>
        </div>
      </section>

      <!-- Live Service & System Summary Row -->
      <div class="sheet svc-row num">
        <section class="pane-block svc-card">
          <div class="svc-left">
            <span class="svc-check" aria-hidden="true">✓</span>
            <div>
              <span class="svc-kicker">{{ t.cfgSvcStatus }}</span>
              <strong class="svc-title">{{ config?.daemonRunning === false ? t.stateStopped : t.cfgSvcRunningDesc }}</strong>
              <span class="svc-sub">{{ status?.ipv4 || '10.77.0.1' }} · NetMap #{{ status?.revision ?? 0 }}</span>
            </div>
          </div>
          <svg class="svc-wave" viewBox="0 0 96 34" preserveAspectRatio="none" aria-hidden="true">
            <path d="M0,26 C18,22 26,14 42,16 C56,18 66,8 80,12 C86,14 90,9 96,7 L96,34 L0,34 Z" fill="var(--status-ok)" opacity="0.16" />
            <path d="M0,26 C18,22 26,14 42,16 C56,18 66,8 80,12 C86,14 90,9 96,7" fill="none" stroke="var(--status-ok)" stroke-width="1.8" stroke-linecap="round" />
          </svg>
        </section>

        <section class="pane-block sys-card">
          <span class="svc-kicker">{{ t.cfgSysInfo }}</span>
          <div class="sys-chips">
            <span class="sys-chip"><strong>UCI</strong> OpenWrt</span>
            <span class="sys-chip"><strong>TUN</strong> {{ form.ifname }}</span>
            <span class="sys-chip"><strong>MTU</strong> {{ form.mtu }}</span>
            <span class="sys-chip"><strong>FWD</strong> {{ form.exit_forwarding }}</span>
          </div>
        </section>
      </div>

      <!-- Main Compact 2-Column UCI Settings Sheet -->
      <section class="sheet">
        <div class="cfg-columns">
          <div class="cfg-col">
            <section class="pane-block">
              <h3 class="group-heading">{{ t.secCore }}</h3>
              <label class="check-line check-top">
                <span>{{ t.lblEnabled }}</span>
                <input v-model="form.enabled" type="checkbox" class="toggle-switch" />
              </label>

              <div class="pair-grid">
                <div class="field-group">
                  <label class="field-label" for="cfg-server">{{ t.lblServerUrl }}</label>
                  <input id="cfg-server" v-model="form.server_url" type="url" class="field-input" placeholder="https://ctrl.example.com" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-hostname">{{ t.lblHostname }}</label>
                  <input id="cfg-hostname" v-model="form.hostname" type="text" class="field-input" placeholder="openwrt-router" />
                </div>
              </div>

              <div class="pair-grid">
                <div class="field-group">
                  <label class="field-label" for="cfg-authkey">{{ t.lblAuthKey }}</label>
                  <input id="cfg-authkey" v-model="form.auth_key" type="password" class="field-input" autocomplete="off" placeholder="ak_live_..." />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-ca">{{ t.lblTlsCa }}</label>
                  <input id="cfg-ca" v-model="form.tls_ca" type="text" class="field-input" placeholder="/etc/acktier/ca.pem" />
                </div>
              </div>

              <div class="field-group">
                <label class="field-label" for="cfg-trust">{{ t.lblOwnerTrust }}</label>
                <input id="cfg-trust" v-model="form.owner_trust" type="text" class="field-input" />
              </div>
            </section>

            <section class="pane-block">
              <h3 class="group-heading">{{ t.secTransports }}</h3>
              <div class="quad-grid num">
                <div class="field-group">
                  <label class="field-label" for="cfg-udp">UDP Direct</label>
                  <input id="cfg-udp" v-model="form.udp_addr" type="text" class="field-input" placeholder="0.0.0.0:0" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-tcp">TCP Direct</label>
                  <input id="cfg-tcp" v-model="form.tcp_addr" type="text" class="field-input" placeholder="0.0.0.0:0" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-hy2">Hysteria 2</label>
                  <input id="cfg-hy2" v-model="form.hy2_addr" type="text" class="field-input" placeholder="0.0.0.0:0" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-anytls">AnyTLS</label>
                  <input id="cfg-anytls" v-model="form.anytls_addr" type="text" class="field-input" placeholder="0.0.0.0:0" />
                </div>
              </div>
            </section>
          </div>

          <div class="cfg-col">
            <section class="pane-block">
              <h3 class="group-heading">{{ t.secNetwork }}</h3>
              <div class="pair-grid num">
                <div class="field-group">
                  <label class="field-label" for="cfg-tun">{{ t.lblTunMode }}</label>
                  <select id="cfg-tun" v-model="form.tun_mode" class="field-select">
                    <option value="auto">auto</option>
                    <option value="os">os (/dev/net/tun)</option>
                    <option value="memory">memory</option>
                  </select>
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-ifname">{{ t.lblIfname }}</label>
                  <input id="cfg-ifname" v-model="form.ifname" type="text" class="field-input" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-mtu">{{ t.lblMtu }}</label>
                  <input id="cfg-mtu" v-model.number="form.mtu" type="number" min="1280" max="65535" class="field-input" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-fwd">{{ t.lblExitFwd }}</label>
                  <select id="cfg-fwd" v-model="form.exit_forwarding" class="field-select">
                    <option value="auto">auto</option>
                    <option value="kernel">kernel</option>
                    <option value="userspace">userspace</option>
                  </select>
                </div>
              </div>

              <div class="field-group" style="margin-top: 9px;">
                <label class="field-label" for="cfg-routes">{{ t.lblAdvertisedRoutes }}</label>
                <input id="cfg-routes" v-model="form.advertised_routes" type="text" class="field-input" placeholder="192.168.1.0/24" />
              </div>

              <div class="check-group">
                <label class="check-line">
                  <span>{{ t.lblFirewallMasq }}</span>
                  <input v-model="form.firewall_masquerade" type="checkbox" class="toggle-switch" />
                </label>
                <label class="check-line">
                  <span>{{ t.lblUpnp }}</span>
                  <input v-model="form.upnp" type="checkbox" class="toggle-switch" />
                </label>
                <label class="check-line">
                  <span>{{ t.lblLanDiscovery }}</span>
                  <input v-model="form.lan_discovery" type="checkbox" class="toggle-switch" />
                </label>
              </div>
            </section>

            <section class="pane-block">
              <h3 class="group-heading">{{ t.secRelay }}</h3>
              <div class="tri-grid num">
                <div class="field-group">
                  <label class="field-label" for="cfg-relay">{{ t.lblRelayMode }}</label>
                  <select id="cfg-relay" v-model="form.relay_mode" class="field-select">
                    <option value="auto">auto</option>
                    <option value="on">on</option>
                    <option value="off">off</option>
                  </select>
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-mbps">{{ t.lblMaxRelay }}</label>
                  <input id="cfg-mbps" v-model="form.relay_max_mbps" type="number" min="0" class="field-input" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="cfg-lease">{{ t.lblLeaseTtl }}</label>
                  <input id="cfg-lease" v-model="form.control_lease_ttl" type="text" class="field-input" placeholder="4h" />
                </div>
              </div>

              <label class="check-line" style="margin-top: 6px;">
                <span>{{ t.lblInsecureHttp }}</span>
                <input v-model="form.insecure_http" type="checkbox" class="toggle-switch" />
              </label>
            </section>
          </div>
        </div>
      </section>
    </div>

    <!-- Right Rail: Live Config Overview + Real Working Actions -->
    <aside class="cfg-rail">
      <section class="sheet rail-card num">
        <h3 class="group-heading">{{ t.cfgOverview }}</h3>
        <ul class="ov-list">
          <li v-for="item in overviewItems" :key="item.label" class="ov-row">
            <span class="ov-k"><span class="dot" :class="item.ok ? 'ok' : ''"></span>{{ item.label }}</span>
            <strong class="ov-v" :class="{ ok: item.ok }">{{ item.val }}</strong>
          </li>
        </ul>
      </section>

      <section class="sheet rail-card">
        <h3 class="group-heading">{{ t.cfgLanguage }}</h3>
        <div class="seg-control lang-seg" role="group" :aria-label="t.cfgLanguage">
          <button
            type="button"
            class="seg-option"
            :class="{ active: locale === 'zh' }"
            @click="emit('set-locale', 'zh')"
          >
            简体中文
          </button>
          <button
            type="button"
            class="seg-option"
            :class="{ active: locale === 'en' }"
            @click="emit('set-locale', 'en')"
          >
            English
          </button>
        </div>
      </section>

      <section class="sheet rail-card">
        <h3 class="group-heading">{{ t.cfgOps }}</h3>
        <div class="ops-stack">
          <button type="button" class="btn btn-sm" @click="emit('open-trust')">{{ t.btnTrust }}</button>
          <button v-if="!isTrustedNode" type="button" class="btn btn-sm" @click="emit('open-pair')">{{ t.tnPairOpen }}</button>
          <button type="button" class="btn btn-sm" @click="exportConfigJson">{{ t.cfgBackup }}</button>
          <button type="button" class="btn btn-sm" @click="triggerImport">{{ t.cfgRestore }}</button>
          <input ref="importInputRef" type="file" accept="application/json,.json" hidden @change="onImportFile" />
        </div>
      </section>
    </aside>
  </form>
</template>

<style scoped>
.cfg-studio {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: var(--panel-gap);
  align-items: start;
}
@container (min-width: 1120px) {
  .cfg-studio { grid-template-columns: minmax(0, 1fr) var(--insights-width); }
}
.cfg-main { display: grid; gap: var(--panel-gap); min-inline-size: 0; container: cfg-main / inline-size; }
.cfg-rail { display: flex; flex-direction: column; gap: var(--panel-gap); }
.rail-card { padding: 14px var(--panel-inset); }
.lang-seg { width: 100%; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
.lang-seg .seg-option { justify-content: center; text-align: center; }

.cfg-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
.cfg-title-lockup { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.head-ico { width: 24px; height: 24px; border-radius: 7px; display: grid; place-items: center; }
.ico-mint { background: color-mix(in srgb, var(--status-ok) 14%, transparent); color: var(--status-ok); }
.run-pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px;
  background: color-mix(in srgb, var(--status-ok) 14%, transparent);
  color: var(--status-ok); font-size: 0.72rem; font-weight: 700;
}
.run-pill.off { background: var(--bg-subtle); color: var(--text-muted); }
.cfg-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

.svc-row,
.cfg-columns { display: grid; grid-template-columns: minmax(0, 1fr); }
.svc-row > .pane-block { border-block-end: 0; }
.svc-row > .pane-block + .pane-block,
.cfg-col + .cfg-col { border-block-start: 1px solid var(--border-hairline); }
@container cfg-main (min-width: 740px) {
  .svc-row,
  .cfg-columns { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .svc-row > .pane-block + .pane-block,
  .cfg-col + .cfg-col {
    border-block-start: 0;
    border-inline-start: 1px solid var(--border-hairline);
  }
}
.svc-card {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
}
.svc-left { display: flex; align-items: center; gap: 11px; }
.svc-check {
  width: 32px; height: 32px; border-radius: 50%;
  background: var(--status-ok); color: #ffffff;
  font-size: 0.9rem; font-weight: 800; display: grid; place-items: center; flex-shrink: 0;
}
.svc-kicker { display: block; font-size: 0.7rem; color: var(--text-muted); font-weight: 600; }
.svc-title { display: block; font-size: 0.92rem; color: var(--text-main); font-weight: 800; }
.svc-sub { font-size: 0.72rem; color: var(--text-muted); }
.svc-wave { width: 86px; height: 32px; flex-shrink: 0; }
.sys-card { display: flex; flex-direction: column; justify-content: center; gap: 8px; }
.sys-chips { display: flex; flex-wrap: wrap; gap: 7px; }
.sys-chip {
  padding: 4px 10px; border-radius: 8px;
  border: 1px solid var(--border-hairline);
  background: var(--bg-panel-alt);
  font-size: 0.74rem; color: var(--text-muted);
}
.sys-chip strong { color: var(--text-main); margin-right: 4px; }

.cfg-col { container: cfg-column / inline-size; }
.group-heading { margin: 0 0 10px; font-size: 0.88rem; font-weight: 700; color: var(--text-main); }
.check-top { margin-bottom: 10px; }
.check-group { margin-top: 6px; }
.pair-grid,
.tri-grid,
.quad-grid {
  display: grid;
  gap: 8px 10px;
  align-items: end;
}
.pair-grid, .quad-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.pair-grid { margin-block-end: 9px; }
.tri-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
:is(.pair-grid, .tri-grid, .quad-grid) > .field-group { margin-block-end: 0; }
@supports (grid-template-rows: subgrid) {
  :is(.pair-grid, .tri-grid, .quad-grid) > .field-group {
    display: grid;
    grid-row: span 2;
    grid-template-rows: subgrid;
    row-gap: 3px;
    align-self: stretch;
  }
}
@container cfg-column (width >= 480px) { .quad-grid { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
@container cfg-column (width < 440px) { .tri-grid { grid-template-columns: minmax(0, 1fr); } }
@container cfg-column (width < 380px) { .pair-grid { grid-template-columns: minmax(0, 1fr); } }

.ov-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.ov-row { display: flex; justify-content: space-between; align-items: center; font-size: 0.78rem; padding: 4px 0; border-bottom: 1px solid var(--border-faint); }
.ov-row:last-child { border-bottom: none; }
.ov-k { display: inline-flex; align-items: center; gap: 7px; color: var(--text-muted); }
.ov-v { color: var(--text-main); font-size: 0.76rem; }
.ov-v.ok { color: var(--status-ok); }
.ops-stack { display: flex; flex-direction: column; gap: 8px; }
.ops-stack .btn { width: 100%; }
</style>
