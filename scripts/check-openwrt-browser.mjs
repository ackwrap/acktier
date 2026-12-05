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

  async function waitFor(find) {
    for (let attempt = 0; attempt < 100; attempt++) {
      const element = find();
      if (element) return element;
      await new Promise((done) => setTimeout(done, 40));
    }
    throw new Error('Expected the tab to render');
  }

  try {
    const luCIView = { extend: (view) => view };
    const offline = { overview: { daemonRunning: false }, get_config: { enabled: false }, logs: { logs: '' } };
    const rpc = { declare: ({ method }) => async () => offline[method] ?? {} };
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
    const bypass = root.querySelector('.cmd-bypass');
    const bypassLabel = bypass.querySelector('.field-label');
    const bypassInput = bypass.querySelector('.field-input');
    const wideLabel = bypassLabel.getBoundingClientRect();
    const wideInput = bypassInput.getBoundingClientRect();
    result.wideBypass = wideLabel.right <= wideInput.left
      && Math.abs(wideLabel.y + wideLabel.height / 2 - wideInput.y - wideInput.height / 2) < 1
      && wideInput.width >= 160;
    result.wideLayout = cockpit().clientWidth > 1360
      && workspace.clientWidth === cockpit().clientWidth
      && header.clientWidth === workspace.clientWidth;
    surface.style.width = '390px';
    result.narrowBypass = bypassLabel.getBoundingClientRect().bottom <= bypassInput.getBoundingClientRect().top;
    result.narrowLayout = workspace.clientWidth === 390
      && workspace.scrollWidth <= workspace.clientWidth
      && header.scrollWidth <= header.clientWidth;
    surface.style.removeProperty('width');
    document.documentElement.lang = 'zh-cn';
    surface.style.backgroundColor = 'color(srgb 0.97 0.98 1)';
    await waitFor(() => cockpit()?.dataset.theme === 'light' && root.textContent.includes('诊断'));
    const tabs = [['诊断', '.dk-spark'], ['配置', '.cfg-studio'], ['日志', '.logs-page']];
    for (const [name, selector] of tabs) {
      const button = await waitFor(() => [...root.querySelectorAll('button')]
        .find((candidate) => candidate.textContent.trim() === name));
      button.click();
      const panel = await waitFor(() => root.querySelector(selector));
      result.tabs[name] = panel.getBoundingClientRect().width;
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
    `--user-data-dir=${profile}`, '--dump-dom', '--virtual-time-budget=20000', '--window-size=1440,1000',
    `http://127.0.0.1:${server.address().port}/`,
  ], { timeout: 35000 });
  const result = JSON.parse(stdout.match(/<pre>([^<]+)<\/pre>/)?.[1] || 'null');
  assert.ok(result, 'Chrome did not produce a LuCI test result');
  assert.deepEqual(result.errors, []);
  assert.equal(result.manifestCache, 'no-store');
  assert.equal(result.initialTheme, 'dark');
  assert.equal(result.wideBypass, true);
  assert.equal(result.narrowBypass, true);
  assert.equal(result.wideLayout, true);
  assert.equal(result.narrowLayout, true);
  assert.equal(result.localLanguageControl, false);
  assert.equal(result.localThemeControl, false);
  assert.equal(result.followedSystem, true);
  assert.equal(result.tabs['诊断'], 72);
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
