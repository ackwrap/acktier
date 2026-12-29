// Build the OpenWrt frontend first, then run: node scripts/check-openwrt-browser.mjs <Chrome/Chromium executable>
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

async function checkView(source) {
  const result = { errors: [], tabs: {} };
  console.error = (...args) => result.errors.push(args.map(String).join(' '));
  addEventListener('error', (event) => result.errors.push(event.message || 'Resource error'));
  addEventListener('unhandledrejection', (event) => result.errors.push(String(event.reason)));

  const originalFetch = window.fetch;
  window.fetch = (url, options) => {
    if (url.endsWith('/manifest.json')) result.manifestCache = options.cache;
    return originalFetch(url, options);
  };

  async function waitFor(find, attempts = 100) {
    for (let attempt = 0; attempt < attempts; attempt++) {
      const element = find();
      if (element) return element;
      await new Promise((done) => setTimeout(done, 40));
    }
    throw new Error(`Expected the tab to render: ${find}`);
  }

  try {
    const luCIView = { extend: (view) => view };
    const calls = [];
    let paired = false;
    let running = false;
    let icmpSimulation = { enabled: false, minMs: 15, maxMs: 25 };
    result.icmpWrites = [];
    let trafficPolls = 0;
    let direct = true;
    let exitNode = '';
    let internetExit = '';
    let allowLanAccess = true;
    let exitBypass = [];
    let exitBypassDomains = [];
    let exitBypassDns = [];
    let exitSystemRoutesEnabled = false;
    let exitAvailability = 'online';
    let blockDirectBypass = false;
    let exitNoFallback = false;
    let selfIsExitNode = false;
    let exitConflictCleared = '';
    let exitConflictPending = '';
    let rejectExitSave = false;
    const savedConfig = { block_direct_bypass: false, exit_no_fallback: true };
    const configWrites = [];
    const exitWrites = result.exitWrites = [];
    let upstream = { enabled: true, poolSize: 1, mode: 'random', activeExitIp: '192.0.2.42' };
    const rpc = { declare: ({ method, params }) => async (...args) => {
      if (method === 'exit_choices') return {
        enabled: true, selected: internetExit, choices: [
          {id:'direct',name:'Direct',kind:'direct'},
          {id:'feed:01',name:'Tokyo 01',port:'20011',kind:'node'},
          {id:'custom:office',name:'Office',kind:'custom'},
        ],
      };
      if (method === 'set_exit_choice') {
        result.internetExitWrite = args;
        internetExit = args[2];
        return {selected: internetExit};
      }
      if (method === 'exit_upstream_status') return upstream || { enabled: false };
      if (method === 'set_icmp_simulation') {
        result.icmpWrites.push(args);
        const [enabled, minMs, maxMs] = args;
        icmpSimulation = { enabled, minMs, maxMs };
        return icmpSimulation;
      }
      if (method === 'set_exit_protection') {
        exitWrites.push(args);
        const [expected, block, noFallback] = args;
        if (exitNode !== expected) return { error: 'Global exit node changed or was cleared' };
        if (rejectExitSave) return { error: 'test exit protection failure' };
        blockDirectBypass = block;
        exitNoFallback = noFallback;
        return { exitNode };
      }
      if (method === 'set_exit_node') {
        exitWrites.push(args);
        const [nextExit, nextLan, nextBypass, nextStrict, nextNoFallback, nextDomains, nextDns] = args;
        if (rejectExitSave) return { ok: false, error: 'test exit protection failure' };
        if (!(nextExit ?? exitNode) && nextNoFallback === true) {
          return { ok: false, error: 'exit no-fallback requires a global exit node' };
        }
        exitNode = nextExit ?? exitNode;
        allowLanAccess = nextLan !== false;
        if (nextBypass != null) exitBypass = [...nextBypass];
        if (nextDomains != null) exitBypassDomains = [...nextDomains];
        if (nextDns != null) exitBypassDns = [...nextDns];
        if (typeof nextStrict === 'boolean') blockDirectBypass = nextStrict;
        if (!exitNode) exitNoFallback = false;
        else if (typeof nextNoFallback === 'boolean') exitNoFallback = nextNoFallback;
        return { exitNode };
      }
      if (method === 'set_config') {
        const update = Object.fromEntries(params.map((p, index) => [p, args[index]]));
        configWrites.push(update);
        await new Promise((done) => setTimeout(done, 100));
        Object.assign(savedConfig, update);
        return { ok: true, restarted: false, daemonRunning: running };
      }
      if (method === 'trusted_pair') {
        calls.push(method);
        paired = true;
        setTimeout(() => { running = paired; }, 150);
        return { ok: true, localJoinPending: true };
      }
      if (method === 'delete_enrollment') {
        calls.push(method);
        paired = running = false;
        return { ok: true, daemonRunning: false };
      }
      if (method === 'trusted_status') return { paired };
      if (method === 'overview') {
        if (!running) return { daemonRunning: false, status: null };
        trafficPolls++;
        return { daemonRunning: true, status: {
          state: 'Running',
          networkAuthorized: true,
          icmpSimulation,
          exitUpstream: upstream,
          exitNodePublicKey: exitNode ? 'nodekey:center' : undefined,
          exitNode, selfIsExitNode, exitConflictPending, exitConflictCleared, allowLanAccess, exitBypass, exitBypassDomains, exitBypassDns, exitSystemRoutes: Boolean(exitConflictPending) || (exitSystemRoutesEnabled && Boolean(exitNode)), blockDirectBypass, exitNoFallback,
          exitNodeWarning: exitAvailability === 'online' ? '' : 'Selected exit is unavailable. Captured traffic is blocked until it returns or the exit is changed.',
          centerNodeKey: 'nodekey:center',
          serverUrl: 'https://center.example.test:15662',
          relayConnected: true,
          centerRelayRttMs: 5.1,
          peers: exitAvailability === 'missing' ? [] : [{
            name: 'measured-peer', nodeKey: 'peer-key', nodePublicKey: 'nodekey:center', ipv4: '100.64.0.2',
            online: exitAvailability === 'online', activePath: direct ? 'direct-udp' : '', rttMillis: direct ? 37 : 0, lossRate: 0,
            rxBytes: 500_000 * trafficPolls, txBytes: 250_000 * trafficPolls,
          }],
        } };
      }
      if (method === 'get_config') return { ...savedConfig, enabled: running };
      if (method === 'logs') return { logs: '' };
      return {};
    } };
    const element = (tag, attributes) => {
      const node = document.createElement(tag);
      for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
      return node;
    };
    const resource = { resource: (path) => `/luci-static/resources/${path}` };
    const view = new Function('view', 'rpc', 'E', 'L', '_', source)(luCIView, rpc, element, resource, (text) => text);
    const systemScheme = new EventTarget();
    systemScheme.matches = false;
    const matchMedia = window.matchMedia.bind(window);
    window.matchMedia = (query) => query === '(prefers-color-scheme: dark)' ? systemScheme : matchMedia(query);
    document.documentElement.lang = 'en-GB';
    const surface = document.createElement('main');
    surface.style.backgroundColor = '#1e1e1e';
    document.body.append(surface);
    const host = view.render();
    surface.append(host);

    const root = host.shadowRoot;
    const cockpit = () => root.querySelector('.cockpit-root');
    await waitFor(() => root.textContent.includes('Diagnostics'));
    result.initialTheme = cockpit().dataset.theme;
    const workspace = root.querySelector('.workspace');
    const header = root.querySelector('.topbar-inner');
    const exitSelectInitial = root.querySelector('.cmd-exit select');
    const protectionSelectInitial = root.querySelector('.cmd-protection-select');
    const bypassButton = root.querySelector('.cmd-exit button');
    result.wideBypass = bypassButton.getBoundingClientRect().width > 0;
    result.wideProtection = protectionSelectInitial.getBoundingClientRect().width > 0
      && exitSelectInitial.nextElementSibling?.contains(protectionSelectInitial);
    result.wideLayout = cockpit().clientWidth > 1360
      && workspace.clientWidth === cockpit().clientWidth
      && header.clientWidth === workspace.clientWidth;
    surface.style.width = '768px';
    result.mediumLayout = workspace.scrollWidth <= workspace.clientWidth
      && protectionSelectInitial.getBoundingClientRect().right <= workspace.getBoundingClientRect().right;
    surface.style.width = '390px';
    result.narrowBypass = bypassButton.getBoundingClientRect().right <= workspace.getBoundingClientRect().right
      && protectionSelectInitial.getBoundingClientRect().right <= workspace.getBoundingClientRect().right;
    result.narrowLayout = workspace.clientWidth === 390
      && workspace.scrollWidth <= workspace.clientWidth
      && header.scrollWidth <= header.clientWidth;
    surface.style.removeProperty('width');
    document.documentElement.lang = 'zh-cn';
    surface.style.backgroundColor = 'color(srgb 0.97 0.98 1)';
    await waitFor(() => cockpit()?.dataset.theme === 'light' && root.textContent.includes('诊断'));
    const traffic = root.querySelector('.traffic-body');
    result.emptyTraffic = !traffic.querySelector('.chart-svg')
      && [...traffic.querySelectorAll('.stat-val')].every((value) => value.textContent.trim() === '—');
    result.emptyKpi = !root.querySelector('.metric-deck .health-ring') && !root.textContent.includes('+2.6%');
    const tabs = [['诊断', '.lab-kpis'], ['配置', '.cfg-studio'], ['日志', '.logs-page']];
    for (const [name, selector] of tabs) {
      const button = await waitFor(() => [...root.querySelectorAll('button')]
        .find((candidate) => candidate.textContent.trim() === name));
      button.click();
      const panel = await waitFor(() => root.querySelector(selector));
      result.tabs[name] = panel.getBoundingClientRect().width;
      if (name === '诊断') result.diagnosticsGrid = getComputedStyle(panel).display === 'grid';
      if (name === '配置') result.localLanguageControl = panel.querySelector('.lang-seg').getClientRects().length > 0;
    }
    result.localThemeControl = !!root.querySelector('.theme-toggle-btn');
    result.offline = root.textContent.includes('服务未运行');

    document.documentElement.lang = 'fr-FR';
    document.documentElement.style.colorScheme = 'dark';
    surface.style.backgroundColor = 'transparent';
    await waitFor(() => cockpit()?.dataset.theme === 'dark' && root.textContent.includes('Diagnostics'));
    document.documentElement.style.colorScheme = 'normal';
    await waitFor(() => cockpit()?.dataset.theme === 'light');
    systemScheme.matches = true;
    systemScheme.dispatchEvent(new Event('change'));
    await waitFor(() => cockpit()?.dataset.theme === 'dark');
    result.followedSystem = true;

    document.documentElement.lang = 'zh-cn';
    const button = (text) => waitFor(() => [...root.querySelectorAll('button')]
      .find((candidate) => candidate.textContent.trim() === text));
    (await button('配置')).click();
    (await button('配对为可信节点')).click();
    const pairDialog = await waitFor(() => root.querySelector('dialog[open]'));
    function fill(selector, value) {
      const input = pairDialog.querySelector(selector);
      input.value = value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
    fill('input[type="url"]', 'https://center.example.test');
    fill('input[id$="-pair-code"]', 'a'.repeat(32));
    pairDialog.querySelector('form').requestSubmit();
    await waitFor(() => root.querySelector('.nav-item.active')?.textContent.trim() === '策略与 ACL');
    result.pairStatus = root.textContent.includes('配对成功，路由器正在启动组网。');
    await waitFor(() => running);
    (await button('概览')).click();
    const trafficChart = await waitFor(() => root.querySelector('.traffic-body .chart-svg'), 200);
    function chartAxesFit(chart) {
      const labels = [...chart.querySelectorAll('text')];
      const curve = chart.querySelector('path[stroke]').getBoundingClientRect();
      const [start, end] = labels.slice(-2).map(label => label.getBoundingClientRect());
      return labels.length === 5 && labels.every(label => {
        const { a, d } = label.getScreenCTM();
        return Math.abs(a - d) < 0.01;
      }) && Math.abs(start.left - curve.left) < 1 && Math.abs(end.right - curve.right) < 1
        && start.right < end.left;
    }
    result.wideChartAxes = chartAxesFit(trafficChart);
    const [receive, send] = [...trafficChart.closest('.traffic-body').querySelectorAll('.stat-val')]
      .map((element) => parseFloat(element.textContent));
    result.measuredTraffic = send > 0 && Math.abs(receive * 1000 / send - 2) < 0.05;
    result.analyticsTitles = [...root.querySelectorAll('.analytics-grid .ana-title')]
      .map((element) => element.textContent.trim());
    const center = await waitFor(() => root.querySelector('.combined-center'));
    const stage = center.closest('.topo-stage');
    const renderedLinks = () => [...stage.querySelectorAll('[data-link]')].map((line) => line.dataset.link);
    result.mergedCenter = !stage.querySelector('.control-center, .m-center-card')
      && center.textContent.includes('center.example.test:15662')
      && center.textContent.includes('100.64.0.2')
      && center.querySelector('.hub-state').textContent.trim() === 'UDP · 37 ms'
      && !stage.textContent.includes('5.1 ms');
    result.directLinks = renderedLinks();
    surface.style.width = '390px';
    result.narrowChartAxes = chartAxesFit(trafficChart);
    const mobile = stage.querySelector('.topo-mobile');
    result.narrowMerged = getComputedStyle(mobile).display !== 'none'
      && mobile.querySelectorAll('.m-peer-item').length === 1
      && mobile.querySelector('.m-peer-rtt').textContent.includes('37 ms');
    surface.style.removeProperty('width');
    document.documentElement.lang = 'en-GB';
    await waitFor(() => root.textContent.includes('Diagnostics'));
    direct = false;
    const fallback = await waitFor(() => {
      const state = root.querySelector('.combined-center .hub-state');
      return state?.textContent.includes('5.1 ms') && state;
    }, 200);
    result.fallbackLinks = [...fallback.closest('.topo-stage').querySelectorAll('[data-link]')]
      .map((line) => line.dataset.link);
    result.fallbackLabel = fallback.textContent.trim();
    const select = root.querySelector('.cmd-exit select');
    const protectionSelect = root.querySelector('.cmd-protection-select');
    result.strictDisabledWithoutExit = protectionSelect.querySelector('option[value="strict"]').disabled;
    select.value = 'measured-peer';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => root.querySelector('.toast-item.err')?.textContent.includes('system routes'));
    result.prematureExitSuccess = [...root.querySelectorAll('.toast-item')].some(el => el.textContent.includes('Exit node updated'));
    const internet = await waitFor(() => root.querySelector('.cmd-internet-exit select'));
    if (!internet.textContent.includes('Tokyo 01')) throw new Error('Feed node name missing');
    internet.value = 'custom:office';
    internet.dispatchEvent(new Event('change',{bubbles:true}));
    (await waitFor(() => root.querySelector('.apply-internet-exit'))).click();
    await waitFor(() => internetExit === 'custom:office' && !root.querySelector('.apply-internet-exit'));
    exitNode = '100.64.0.2'; // Label changes between the click and the refreshed status.
    root.querySelector('.cmd-check input').click();
    await waitFor(() => !select.disabled && select.value === exitNode && !allowLanAccess
      && [...root.querySelectorAll('.toast-item:not(.err)')].some(el => el.textContent.includes('Exit node updated')));
    const topologyShowsExit = () => select.options.length === 2 && root.querySelector('.detail-actions .btn-danger')
      && root.querySelector('.exit-tag') && root.querySelector('.m-exit');
    result.ipExitInTopology = Boolean(topologyShowsExit());
    exitNode = 'nodekey:center';
    await waitFor(() => select.value === exitNode, 200);
    result.keyExitInTopology = Boolean(topologyShowsExit());
    const retry = await button('Retry exit');
    const beforeRetry = exitWrites.length;
    const previousToasts = new Set(root.querySelectorAll('.toast-item'));
    exitNode = 'measured-peer';
    exitSystemRoutesEnabled = true;
    retry.click();
    await waitFor(() => exitWrites.length === beforeRetry + 1 && select.value === exitNode && !select.disabled);
    await waitFor(() => [...root.querySelectorAll('.toast-item:not(.err)')].some(el =>
      !previousToasts.has(el) && el.textContent.includes('Exit node updated')));
    root.querySelector('.cmd-exit button').click();
    const bypassDialog = await waitFor(() => root.querySelector('.bypass-dialog[open]'));
    result.bypassDomainCollapsedByDefault = !bypassDialog.querySelector('.bypass-adv-body')
      && bypassDialog.querySelector('.bypass-adv-toggle')?.getAttribute('aria-expanded') === 'false';
    const draft = bypassDialog.querySelector('input');
    draft.value = 'baidu.com';
    draft.dispatchEvent(new Event('input', { bubbles: true }));
    bypassDialog.querySelector('.bypass-add-row button').click();
    await waitFor(() => bypassDialog.querySelector('.bypass-err')?.textContent.includes('Direct rules'));
    result.domainInIpHintShown = bypassDialog.querySelector('.bypass-adv-title')?.textContent.trim() === 'Direct rules';
    draft.value = '192.168.50.0/24';
    draft.dispatchEvent(new Event('input', { bubbles: true }));
    bypassDialog.querySelector('.bypass-adv-toggle').click();
    const advBody = await waitFor(() => bypassDialog.querySelector('.bypass-adv-body'));
    result.noCnToggleInAdvBody = !advBody.querySelector('input[type="checkbox"]');
    const [, domainField, dnsField] = [...bypassDialog.querySelectorAll('input')];
    domainField.value = '*.baidu.com, cn';
    domainField.dispatchEvent(new Event('input', { bubbles: true }));
    dnsField.value = '223.5.5.5';
    dnsField.dispatchEvent(new Event('input', { bubbles: true }));
    bypassDialog.querySelector('form').requestSubmit();
    await waitFor(() => [...root.querySelectorAll('.toast-item:not(.err)')].some(el => el.textContent.includes('Exit node updated'))
      && root.querySelector('.cmd-exit button')?.textContent.includes('(3)'));
    result.bypassButtonCountWithDomains = root.querySelector('.cmd-exit button').textContent.includes('(3)');
    root.querySelector('.cmd-exit button').click();
    const reopenedBypass = await waitFor(() => root.querySelector('.bypass-dialog[open]'));
    result.reopenedCollapsedWithBadge = !reopenedBypass.querySelector('.bypass-adv-body')
      && reopenedBypass.querySelector('.bypass-adv-badge.active')?.textContent.trim() === '2 domains · Custom DNS';
    reopenedBypass.querySelector('.bypass-adv-toggle').click();
    const reopenedAdv = await waitFor(() => reopenedBypass.querySelector('.bypass-adv-body'));
    for (const del of [...reopenedAdv.querySelectorAll('.chip-del')]) del.click();
    reopenedBypass.querySelector('form').requestSubmit();
    await waitFor(() => !root.querySelector('.bypass-dialog[open]')
      && root.querySelector('.cmd-exit button')?.textContent.includes('(1)'));

    // Verify all 4 legacy boolean combinations map cleanly into the 3-tier selector.
    result.legacyCombinations = [];
    for (const [b, n, expected] of [
      [true, false, 'runtime'],
      [false, true, 'strict'],
      [false, false, 'off'],
      [true, true, 'strict'],
      [false, false, 'off'],
    ]) {
      blockDirectBypass = b;
      exitNoFallback = n;
      await waitFor(() => protectionSelect.value === expected, 200);
      result.legacyCombinations.push([b, n, protectionSelect.value]);
    }

    // Switch off -> runtime without selecting an exit or rewriting LAN exceptions.
    const beforeRuntime = exitWrites.length;
    exitSystemRoutesEnabled = false;
    protectionSelect.value = 'runtime';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => exitWrites.length === beforeRuntime + 1 && !protectionSelect.disabled && protectionSelect.value === 'runtime');
    result.runtimeSavedInactive = [...root.querySelectorAll('.toast-item:not(.err)')]
      .some(el => el.textContent.includes('Exit protection saved; system exit routes are inactive.'));
    exitSystemRoutesEnabled = true;
    await waitFor(() => !protectionSelect.querySelector('option[value="strict"]').disabled, 200);

    // Open strict confirm dialog: inspect details and cancel (0 requests).
    const beforeCancel = exitWrites.length;
    protectionSelect.value = 'strict';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    const confirmDialog = await waitFor(() => root.querySelector('dialog[open] .nf-dialog'));
    result.strictDialogDetails = confirmDialog.textContent.includes('measured-peer')
      && confirmDialog.textContent.includes('Currently not allowed')
      && confirmDialog.textContent.includes('192.168.50.0/24')
      && confirmDialog.textContent.includes('Direct local WAN');
    result.controlledDuringDialog = protectionSelect.value === 'runtime';
    confirmDialog.querySelector('button[type="button"]').click();
    await waitFor(() => !root.querySelector('dialog[open] .nf-dialog'));
    result.cancelSentZero = exitWrites.length === beforeCancel && protectionSelect.value === 'runtime';

    // Clear the exit between polls: even the stale confirmation request must be harmless.
    const beforeRace = exitWrites.length;
    protectionSelect.value = 'strict';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    const raceDialog = await waitFor(() => root.querySelector('dialog[open] .nf-dialog'));
    exitNode = '';
    raceDialog.requestSubmit();
    await waitFor(() => !root.querySelector('dialog[open] .nf-dialog'));
    await waitFor(() => [...root.querySelectorAll('.toast-item.err')].some(el => el.textContent.includes('changed or was cleared')));
    result.raceAborted = exitWrites.length === beforeRace + 1 && exitNode === '' && !exitNoFallback && protectionSelect.value === 'runtime';
    exitNode = 'measured-peer';
    await waitFor(() => select.value === 'measured-peer', 200);

    // Save failure on strict -> error toast, no new success toast, no partial state.
    rejectExitSave = true;
    const beforeFail = exitWrites.length;
    const okToastsBeforeFail = root.querySelectorAll('.toast-item:not(.err)').length;
    protectionSelect.value = 'strict';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    const failDialog = await waitFor(() => root.querySelector('dialog[open] .nf-dialog'));
    failDialog.requestSubmit();
    await waitFor(() => exitWrites.length === beforeFail + 1 && !protectionSelect.disabled);
    await waitFor(() => [...root.querySelectorAll('.toast-item.err')].some(el => el.textContent.includes('test exit protection failure')));
    result.saveFailureClean = protectionSelect.value === 'runtime'
      && blockDirectBypass === true && exitNoFallback === false
      && root.querySelectorAll('.toast-item:not(.err)').length <= okToastsBeforeFail;
    rejectExitSave = false;

    // Confirm strict save succeeds (single call with both booleans true).
    const beforeStrict = exitWrites.length;
    protectionSelect.value = 'strict';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    const okDialog = await waitFor(() => root.querySelector('dialog[open] .nf-dialog'));
    okDialog.requestSubmit();
    await waitFor(() => exitWrites.length === beforeStrict + 1 && !protectionSelect.disabled && protectionSelect.value === 'strict');

    // Switch strict -> off (single call with both booleans false).
    const beforeOff = exitWrites.length;
    protectionSelect.value = 'off';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => exitWrites.length === beforeOff + 1 && !protectionSelect.disabled && protectionSelect.value === 'off');

    // Re-enable strict, then clear exit node -> exitNoFallback cleared persistently across simulated reload.
    protectionSelect.value = 'strict';
    protectionSelect.dispatchEvent(new Event('change', { bubbles: true }));
    const reloadDialog = await waitFor(() => root.querySelector('dialog[open] .nf-dialog'));
    reloadDialog.requestSubmit();
    await waitFor(() => !protectionSelect.disabled && protectionSelect.value === 'strict');
    const beforeClear = exitWrites.length;
    select.value = '';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => exitWrites.length === beforeClear + 1
      && !select.disabled
      && select.value === ''
      && protectionSelect.value === 'runtime');
    result.clearExitDisarmed = exitNoFallback === false
      && blockDirectBypass === true
      && protectionSelect.value === 'runtime'
      && protectionSelect.querySelector('option[value="strict"]').disabled;

    // Simulated daemon reload/restart keeps exitNoFallback cleared.
    running = false;
    await waitFor(() => root.textContent.includes('Offline'), 200);
    running = true;
    await waitFor(() => root.textContent.includes('Connected') && protectionSelect.value === 'runtime', 200);
    result.reloadPreservedClear = exitNoFallback === false && protectionSelect.value === 'runtime';

    // Re-select exit node to verify offline/missing exit label preservation.
    select.value = 'measured-peer';
    select.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => !select.disabled && select.value === 'measured-peer');
    exitAvailability = 'offline';
    await waitFor(() => root.querySelector('.exit-warn-banner'));
    result.offlineExitLabel = select.selectedOptions[0]?.textContent.trim();
    exitAvailability = 'missing';
    await waitFor(() => ![...select.options].some(option => option.textContent.includes('100.64.0.2')));
    result.missingExitValue = select.value;

    // Self-exit-node mutual exclusion: auto-cleared dialog, locked select, inline banner, and 0 extra RPCs on attempt.
    exitAvailability = 'online';
    selfIsExitNode = true;
    exitConflictPending = 'measured-peer';
    exitNode = '';
    exitNoFallback = false;
    await waitFor(() => root.querySelector('.self-exit-banner')?.textContent.includes('not yet confirmed'), 200);
    result.noPrematureSuccess = !root.querySelector('dialog.self-exit-conflict-dialog[open]');
    exitConflictPending = '';
    exitConflictCleared = 'measured-peer';
    const conflictDialog = await waitFor(() => root.querySelector('dialog.self-exit-conflict-dialog[open]'), 200);
    result.selfExitLocked = select.disabled === true
      && select.value === ''
      && Boolean(root.querySelector('.self-exit-banner'))
      && conflictDialog.textContent.includes('measured-peer');
    conflictDialog.querySelector('form').requestSubmit();
    await waitFor(() => !root.querySelector('dialog.self-exit-conflict-dialog[open]'));
    root.querySelector('.self-exit-banner-btn').click();
    const bannerDialog = await waitFor(() => root.querySelector('dialog.self-exit-conflict-dialog[open]'));
    result.selfExitBannerDialog = bannerDialog.textContent.includes('measured-peer');
    bannerDialog.querySelector('form').requestSubmit();
    await waitFor(() => !root.querySelector('dialog.self-exit-conflict-dialog[open]'));
    const beforeBlockedExit = exitWrites.length;
    (await button('Peers')).click();
    const ping = await waitFor(() => root.querySelector('.icmp-settings'));
    ping.querySelector('summary').click();
    result.icmpHint = ping.querySelector('p').textContent;
    const togglePing = ping.querySelector('input[type=checkbox]');
    const applyPing = ping.querySelector('button');
    await waitFor(() => !togglePing.disabled);
    togglePing.click();
    const [low, high] = ping.querySelectorAll('input[type=number]');
    await waitFor(() => !low.disabled);
    low.value = '30';
    low.dispatchEvent(new Event('input'));
    await waitFor(() => applyPing.disabled && ping.querySelector('[role=alert]'));
    high.value = '42';
    high.dispatchEvent(new Event('input'));
    await waitFor(() => !applyPing.disabled);
    applyPing.click();
    await waitFor(() => !togglePing.disabled && ping.querySelector('summary').textContent.includes('30–42 ms'));
    togglePing.click();
    await waitFor(() => low.disabled);
    applyPing.click();
    await waitFor(() => !applyPing.disabled && !ping.querySelector('summary .num'));
    const peerExitBtn = await waitFor(() => [...root.querySelectorAll('table button.act-pill')]
      .find((candidate) => candidate.textContent.trim() === 'Use as exit node' && !candidate.disabled));
    peerExitBtn.click();
    const blockedDialog = await waitFor(() => root.querySelector('dialog.self-exit-conflict-dialog[open]'));
    result.selfExitBlockedAttempt = exitWrites.length === beforeBlockedExit
      && blockedDialog.textContent.includes('measured-peer');
    blockedDialog.querySelector('form').requestSubmit();
    await waitFor(() => !root.querySelector('dialog.self-exit-conflict-dialog[open]'));
    selfIsExitNode = false;
    exitConflictCleared = '';
    exitNode = 'measured-peer';

    (await button('Settings')).click();
    const configForm = await waitFor(() => root.querySelector('form.cfg-studio'));
    const upstreamPanel = await waitFor(() => root.querySelector('.eu-meta-grid')?.closest('section, article'));
    await waitFor(() => upstreamPanel.textContent.includes('192.0.2.42'));
    result.singleUpstreamCannotRotate = [...upstreamPanel.querySelectorAll('button')]
      .find(el => el.textContent.includes('Random switch'))?.disabled;
    upstream = { enabled: true, mode: 'per-flow', poolSize: 3 };
    await waitFor(() => upstreamPanel.textContent.includes('no fixed IP'), 200);
    upstream = undefined;
    await waitFor(() => !upstreamPanel.querySelector('.eu-meta-grid'), 200);
    result.externalUpstreamClear = upstreamPanel.textContent.includes('Disabled')
      && !upstreamPanel.textContent.includes('192.0.2.42');
    const cfgStudio = configForm.parentElement;
    const configText = cfgStudio.textContent.toLowerCase();
    result.configNoDuplicateExitProtection = !configText.includes('bypass') && !configText.includes('fallback');
    const saveBtn = cfgStudio.querySelector('.cfg-actions .btn-primary');
    const hostname = configForm.querySelector('input[id$="-hostname"]');
    let exported;
    const makeURL = URL.createObjectURL;
    const clickLink = HTMLAnchorElement.prototype.click;
    URL.createObjectURL = (blob) => { exported = blob; return makeURL.call(URL, blob); };
    HTMLAnchorElement.prototype.click = function () {
      if (!this.download) clickLink.call(this);
    };
    try {
      (await button('Export config JSON')).click();
      const backup = JSON.parse(await exported.text());
      result.backupFlags = [backup.block_direct_bypass, backup.exit_no_fallback];
      running = false;
      await waitFor(() => root.querySelector('.cfg-studio .run-pill.off'), 200);
      Object.assign(savedConfig, { block_direct_bypass: true, exit_no_fallback: false });
      exported = null;
      (await button('Export config JSON')).click();
      const offlineBackup = JSON.parse(await (await waitFor(() => exported)).text());
      result.offlineBackupFlags = [offlineBackup.block_direct_bypass, offlineBackup.exit_no_fallback];
      running = true;
      await waitFor(() => root.querySelector('.cfg-studio .run-pill:not(.off)'), 200);
    } finally {
      URL.createObjectURL = makeURL;
      HTMLAnchorElement.prototype.click = clickLink;
    }
    const files = new DataTransfer();
    files.items.add(new File([JSON.stringify({
      hostname: 'test-router', block_direct_bypass: true, exit_no_fallback: true,
    })], 'previous-config.json', { type: 'application/json' }));
    const importInput = cfgStudio.querySelector('input[type=file]');
    importInput.files = files.files;
    importInput.dispatchEvent(new Event('change', { bubbles: true }));
    await waitFor(() => hostname.value === 'test-router' &&
      [...root.querySelectorAll('.toast-item')].some(el => el.textContent.includes('Exit protection was not changed')));
    result.importPreservedExit = exitNode === 'measured-peer' && blockDirectBypass && !exitNoFallback &&
      exitBypass.join(',') === '192.168.50.0/24';
    configForm.requestSubmit();
    await waitFor(() => configWrites.length === 1 && saveBtn.disabled);
    result.configWrites = configWrites;
    document.documentElement.lang = 'zh-cn';
    (await button('配置')).click();
    (await button('删除本机组网配置')).click();
    const deleteDialog = await waitFor(() => root.querySelector('dialog[open]'));
    result.deleteWarnsAboutSigner = deleteDialog.textContent.includes('可信签发密钥');
    deleteDialog.querySelector('form').requestSubmit();
    await waitFor(() => !root.textContent.includes('策略与 ACL') && root.textContent.includes('服务未运行'));
    result.setupCalls = calls;
  } catch (error) {
    result.errors.push(String(error));
  }
  document.querySelector('pre').textContent = JSON.stringify(result);
}

const [chrome] = process.argv.slice(2);
assert.ok(chrome, 'Usage: node scripts/check-openwrt-browser.mjs <Chrome/Chromium executable>');
const resources = new URL('../apps/openwrt/luci-app-acktier/htdocs/luci-static/resources/', import.meta.url);
const source = await readFile(new URL('view/acktier/index.js', resources), 'utf8');
const manifest = JSON.parse(await readFile(new URL('acktier/manifest.json', resources), 'utf8'));
const entry = manifest['src/main.js'].file;
const stylesheet = manifest['style.css'].file;
assert.match(entry, /^app-[\w-]+\.js$/);
assert.match(stylesheet, /^app-[\w-]+\.css$/);

const profile = await mkdtemp(join(process.env.ACKTIER_TEST_TMPDIR || tmpdir(), 'acktier-luci-'));
const prefix = '/luci-static/resources/';
const requests = [];
const server = createServer(async (request, response) => {
  if (request.url === '/') {
    const input = JSON.stringify(source).replaceAll('<', '\\u003c');
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.end(`<!doctype html><meta charset="utf-8"><pre></pre><script type="module">(${checkView})(${input})</script>`);
    return;
  }
  const path = new URL(request.url, 'http://localhost').pathname;
  const relative = path.slice(prefix.length);
  if (!path.startsWith(prefix) || !/^acktier\/(?:chunks\/)?[\w.-]+\.(?:css|js|json)$/.test(relative)) {
    response.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(new URL(relative, resources));
    const type = path.endsWith('.css') ? 'text/css' : path.endsWith('.json') ? 'application/json' : 'text/javascript';
    requests.push(request.url);
    response.setHeader('Content-Type', type);
    response.end(body);
  } catch {
    response.writeHead(404).end();
  }
});

try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { stdout } = await promisify(execFile)(resolve(chrome), [
    '--headless', '--disable-background-networking', '--no-first-run', '--no-default-browser-check',
    `--user-data-dir=${profile}`, '--dump-dom', '--virtual-time-budget=90000', '--window-size=1440,1000',
    `http://127.0.0.1:${server.address().port}/`,
  ], { timeout: 60000 });
  const result = JSON.parse(stdout.match(/<pre>([^<]+)<\/pre>/)?.[1] || 'null');
  assert.ok(result, 'Chrome did not produce a LuCI test result');
  assert.deepEqual(result.errors, [], JSON.stringify(result));
  assert.equal(result.manifestCache, 'no-store');
  assert.equal(result.initialTheme, 'dark');
  assert.equal(result.wideBypass, true);
  assert.equal(result.wideProtection, true);
  assert.equal(result.mediumLayout, true);
  assert.equal(result.narrowBypass, true);
  assert.equal(result.wideLayout, true);
  assert.equal(result.narrowLayout, true);
  assert.equal(result.localLanguageControl, false);
  assert.equal(result.localThemeControl, false);
  assert.equal(result.followedSystem, true);
  assert.equal(result.strictDisabledWithoutExit, true);
  assert.equal(result.bypassDomainCollapsedByDefault, true);
  assert.equal(result.domainInIpHintShown, true);
  assert.equal(result.noCnToggleInAdvBody, true);
  assert.equal(result.bypassButtonCountWithDomains, true);
  assert.equal(result.reopenedCollapsedWithBadge, true);
  assert.equal(result.prematureExitSuccess, false);
  assert.deepEqual(result.internetExitWrite,['nodekey:center','','custom:office']);
  assert.equal(result.runtimeSavedInactive, true);
  assert.deepEqual(result.legacyCombinations, [
    [true, false, 'runtime'],
    [false, true, 'strict'],
    [false, false, 'off'],
    [true, true, 'strict'],
    [false, false, 'off'],
  ]);
  assert.equal(result.strictDialogDetails, true);
  assert.equal(result.controlledDuringDialog, true);
  assert.equal(result.cancelSentZero, true);
  assert.equal(result.raceAborted, true);
  assert.equal(result.saveFailureClean, true);
  assert.equal(result.clearExitDisarmed, true);
  assert.equal(result.reloadPreservedClear, true);
  assert.equal(result.configNoDuplicateExitProtection, true);
  assert.match(result.offlineExitLabel, /^measured-peer \(100\.64\.0\.2\)/);
  assert.equal(result.missingExitValue, 'measured-peer');
  assert.equal(result.selfExitLocked, true);
  assert.equal(result.selfExitBannerDialog, true);
  assert.equal(result.selfExitBlockedAttempt, true);
  assert.equal(result.ipExitInTopology, true);
  assert.equal(result.keyExitInTopology, true);
  assert.deepEqual(result.exitWrites, [
    ['measured-peer', true, null, null, null],
    [null, false, null, null, null],
    [null, false, null, null, null],
    [null, false, ['192.168.50.0/24'], null, null, ['baidu.com', '.cn'], ['223.5.5.5']],
    [null, false, ['192.168.50.0/24'], null, null, [], []],
    ['measured-peer', true, false],
    ['measured-peer', true, true],
    ['measured-peer', true, true],
    ['measured-peer', true, true],
    ['measured-peer', false, false],
    ['measured-peer', true, true],
    ['', false, null, null, false],
    ['measured-peer', false, null, null, null],
  ]);
  assert.deepEqual(result.configWrites, [
    { hostname: 'test-router' },
  ]);
  assert.deepEqual(result.backupFlags, [true, false]);
  assert.deepEqual(result.offlineBackupFlags, [true, false]);
  assert.equal(result.noPrematureSuccess, true);
  assert.match(result.icmpHint, /public IPs via an exit node/);
  assert.match(result.icmpHint, /Pings to mesh and subnet IPs use the real path/);
  assert.deepEqual(result.icmpWrites, [[true, 30, 42], [false, 30, 42]]);
  assert.equal(result.importPreservedExit, true);
  assert.equal(result.pairStatus, true);
  assert.equal(result.deleteWarnsAboutSigner, true);
  assert.deepEqual(result.setupCalls, ['trusted_pair', 'delete_enrollment']);
  assert.equal(result.emptyTraffic, true);
  assert.equal(result.emptyKpi, true);
  assert.equal(result.measuredTraffic, true);
  assert.equal(result.wideChartAxes, true);
  assert.equal(result.narrowChartAxes, true);
  assert.equal(result.singleUpstreamCannotRotate, true);
  assert.equal(result.externalUpstreamClear, true);
  assert.deepEqual(result.analyticsTitles, ['本机实时流量', '最新事件 (实时)']);
  assert.equal(result.mergedCenter, true);
  assert.equal(result.narrowMerged, true);
  assert.deepEqual(result.directLinks, ['peer:measured-peer']);
  assert.deepEqual(result.fallbackLinks, ['center-control:self']);
  assert.match(result.fallbackLabel, /5\.1 ms$/);
  assert.equal(result.diagnosticsGrid, true);
  assert.ok(result.tabs['诊断'] > 0);
  assert.ok(result.tabs['配置'] > 0);
  assert.ok(result.tabs['日志'] > 0);
  assert.equal(result.offline, true);
  assert.deepEqual(requests.filter((url) => url.includes(`/${entry}`)), [`${prefix}acktier/${entry}`]);
  assert.ok(requests.includes(`${prefix}acktier/${stylesheet}`));
  console.log('LuCI: follows page language and colors; offline tabs render with one content-addressed entry.');
} finally {
  await new Promise((done) => server.close(done));
  await rm(profile, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 });
}
