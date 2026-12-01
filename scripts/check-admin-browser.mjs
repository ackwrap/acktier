// Usage: node scripts/check-admin-browser.mjs <bin-dir> <Chrome/Chromium executable>
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';

const [bin, chrome] = process.argv.slice(2);
assert.ok(bin && chrome, 'Usage: node scripts/check-admin-browser.mjs <bin-dir> <Chrome/Chromium executable>');
const dir = await mkdtemp(join(process.env.ACKTIER_TEST_TMPDIR || tmpdir(), 'acktier-browser-'));
const exe = (name) => resolve(bin, name + (process.platform === 'win32' ? '.exe' : ''));
const run = promisify(execFile);
const cli = (args) => run(exe('acktier'), args, { cwd: dir, timeout: 8000, windowsHide: true });

async function waitFor(label, check) {
  const end = Date.now() + 10000;
  while (Date.now() < end) {
    const result = await check();
    if (result) return result;
    await delay(40);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function localAddr() {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  await new Promise((done) => server.close(done));
  return `127.0.0.1:${port}`;
}

async function connect(url, onEvent) {
  const socket = new WebSocket(url);
  await new Promise((done, fail) => {
    socket.addEventListener('open', done, { once: true });
    socket.addEventListener('error', fail, { once: true });
  });
  let seq = 0;
  const pending = new Map();
  socket.addEventListener('message', (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id) pending.get(msg.id)?.(msg);
    else onEvent(msg);
  });
  return {
    close: () => socket.close(),
    send: (method, params = {}) => new Promise((done, fail) => {
      const id = ++seq;
      const timer = setTimeout(() => {
        pending.delete(id);
        fail(new Error(`Browser command timed out: ${method}`));
      }, 5000);
      pending.set(id, ({ result, error }) => {
        clearTimeout(timer);
        pending.delete(id);
        error ? fail(new Error(error.message)) : done(result);
      });
      socket.send(JSON.stringify({ id, method, params }));
    }),
  };
}

const processes = [];
function launch(command, args, onOutput, env = process.env) {
  const child = spawn(command, args, { cwd: dir, env, stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
  let failure;
  const ended = new Promise((done) => {
    child.once('exit', done);
    child.once('error', (err) => { failure = err; done(); });
  });
  processes.push({ child, ended });
  child.stderr.on('data', onOutput);
  return () => {
    if (failure) throw failure;
    assert.equal(child.exitCode, null, `${command} exited prematurely`);
  };
}

let cdp;
try {
  const [adminAddr, nodeAddr] = await Promise.all([localAddr(), localAddr()]);
  const adminURL = `http://${adminAddr}`;
  const ownerDir = join(dir, 'owner');
  const trustPath = join(ownerDir, 'trust.json');
  const signerPath = join(ownerDir, 'signer.json');
  const password = 'browser-test-password';
  await cli(['owner', 'init', '--dir', ownerDir]);
  let serverError = '';
  const checkCenter = launch(exe('acktier-server'), [
    '-listen', nodeAddr, '-admin-listen', adminAddr, '-stun=', '-stun-alt=',
    '-data', join(dir, 'center', 'server.sqlite'), '-credentials-file', join(dir, 'credentials.json'),
  ], (chunk) => { serverError = (serverError + chunk).slice(-4096); }, { ...process.env, ACKTIER_ADMIN_PASSWORD: password });
  await waitFor('the center', async () => {
    try { checkCenter(); } catch (err) { throw new Error(`${err.message}: ${serverError}`); }
    return (await fetch(`${adminURL}/healthz`, { signal: AbortSignal.timeout(300) }).catch(() => null))?.ok;
  });
  assert.equal((await fetch(`http://${nodeAddr}/admin/`)).status, 404);

  let browserLogs = '';
  const checkBrowser = launch(resolve(chrome), [
    '--headless', '--disable-background-networking', '--no-first-run', '--no-default-browser-check',
    `--user-data-dir=${join(dir, 'profile')}`, '--remote-debugging-port=0', 'about:blank',
  ], (chunk) => { browserLogs = (browserLogs + chunk).slice(-4096); });
  const browserURL = await waitFor('Chrome', () => {
    checkBrowser();
    return browserLogs.match(/DevTools listening on (ws:\S+)/)?.[1];
  });
  const pages = await (await fetch(`http://${new URL(browserURL).host}/json/list`)).json();
  const uploads = [];
  cdp = await connect(pages.find((p) => p.type === 'page').webSocketDebuggerUrl, ({ method, params }) => {
    if (method !== 'Network.requestWillBeSent' || params.request.method !== 'POST') return;
    const path = new URL(params.request.url).pathname;
    if (path.startsWith('/admin/api/setup') || path.startsWith('/admin/api/authorization')) {
      uploads.push({ path, body: params.request.postData });
    }
  });
  await cdp.send('Network.enable', { maxPostDataSize: 1 << 20 });
  const js = async (expression, awaitPromise = false) => {
    const { result, exceptionDetails } = await cdp.send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || 'Browser evaluation failed');
    return result.value;
  };
  const web = (path, opts = {}) => js(`import('/admin/assets/api.js').then(({api}) =>
    api(${JSON.stringify(path)}, ${JSON.stringify(opts)}))`, true);
  const selectFile = async (selector, file) => {
    const { root } = await cdp.send('DOM.getDocument');
    const { nodeId } = await cdp.send('DOM.querySelector', { nodeId: root.nodeId, selector });
    assert.ok(nodeId, `Missing file picker ${selector}`);
    await cdp.send('DOM.setFileInputFiles', { files: [file], nodeId });
  };
  const view = async (hash, heading) => {
    await js(`location.hash = ${JSON.stringify(hash)}`);
    await waitFor(heading, () => js(`document.querySelector('#main-content h1')?.textContent.includes(${JSON.stringify(heading)})`));
  };
  const noVersionLabel = async (selector) => {
    const text = await js(`document.querySelector(${JSON.stringify(selector)}).innerText`);
    assert.doesNotMatch(text, /\bv\d+\b/, `unexpected version label in ${selector}`);
  };

  // Reject a private file without POSTing it, even if an earlier valid preview
  // response comes back after the newer selection.
  const checkPicker = async ({ selector, path, validFile, ready, disabled }) => {
    const rejected = () => js(`document.querySelector('${selector}').getAttribute('aria-invalid') === 'true' && (${disabled})`);
    const before = uploads.length;
    await selectFile(selector, signerPath);
    await waitFor('local rejection of the signer file', rejected);
    assert.equal(uploads.length, before, 'private file selection sent an upload request');
    await js(`(() => {
      const fetch = window.fetch;
      window.fetch = async (...args) => {
        const response = await fetch(...args);
        if (args[0] !== ${JSON.stringify(path)}) return response;
        window.fetch = fetch;
        const data = await response.json();
        response.json = () => new Promise((done) => { window.releasePreview = () => done(data); });
        return response;
      };
    })()`);
    await selectFile(selector, validFile);
    await waitFor('paused valid preview response', () => js(`typeof window.releasePreview === 'function'`));
    await selectFile(selector, signerPath);
    await waitFor('replacement file rejection', rejected);
    await js(`(async () => {
      window.releasePreview();
      delete window.releasePreview;
      await new Promise(requestAnimationFrame);
      return true;
    })()`, true);
    assert.equal(uploads.length, before + 1, 'replacement private file sent an upload request');
    assert.ok(await js(disabled), 'stale preview enabled a submit for the rejected selection');
    await selectFile(selector, validFile);
    await waitFor('preview for the current file', () => js(ready));
  };

  const selectLanguage = (selector, value) => js(`(() => {
    const select = document.querySelector(${JSON.stringify(selector)});
    select.value = ${JSON.stringify(value)};
    select.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  const waitForLanguage = (lang, shell, content) => waitFor(`${lang} ${shell}`, () =>
    js(`document.documentElement?.lang === ${JSON.stringify(lang)}
      && document.querySelector(${JSON.stringify(shell)})?.hidden === false
      && (${content})`).catch((err) => {
      if (/context.*(destroyed|specified|found)/i.test(err.message)) return false;
      throw err;
    }));

  await cdp.send('Page.navigate', { url: `${adminURL}/admin/` });
  await waitForLanguage('en', '#auth-shell', `document.querySelector('#login-title')?.textContent === 'Administrator sign-in'`);
  await js(`document.querySelector('#current-password').value = 'incorrect-browser-test-password';
    document.querySelector('#login-form').requestSubmit()`);
  await waitFor('English sign-in error', () => js(`document.querySelector('#login-alert').textContent === 'Incorrect administrator password.'`));
  await selectLanguage('#auth-language', 'zh-CN');
  await waitForLanguage('zh-CN', '#auth-shell', `document.querySelector('#login-title')?.textContent === '管理员登录'`);
  await cdp.send('Page.navigate', { url: `${adminURL}/admin/` });
  await waitForLanguage('zh-CN', '#auth-shell', `!new URL(location.href).searchParams.has('lang')`);
  await js(`document.querySelector('#current-password').value = ${JSON.stringify(password)};
    document.querySelector('#login-form').requestSubmit()`);
  await waitForLanguage('zh-CN', '#setup-shell', `document.querySelector('#setup-heading')?.textContent === '绑定所选的所有者客户端公钥'`);
  await selectLanguage('#setup-language', 'en');
  await waitForLanguage('en', '#setup-shell', `document.querySelector('#setup-heading')?.textContent === 'Bind the owner public key'`);
  await checkPicker({
    selector: '#trust-file-input', path: '/admin/api/setup/preview', validFile: trustPath,
    ready: `!document.querySelector('#setup-confirm-check').disabled`,
    disabled: `document.querySelector('#setup-submit-btn').disabled && document.querySelector('#setup-confirm-check').disabled`,
  });
  await noVersionLabel('#trust-preview-box');
  await js(`document.querySelector('#setup-confirm-check').click(); document.querySelector('#setup-form').requestSubmit()`);
  await waitFor('unsigned dashboard', () => js(`document.querySelector('.overview-authorization')?.innerText.includes('No signed authorization published.')`));
  assert.equal(await js(`getComputedStyle(document.querySelector('.overview-brief')).display`), 'grid');

  const acl = { acls: [{ action: 'accept', proto: 'tcp', src: ['*'], dst: ['*:8443'] }] };
  const member = {
    id: 7, name: 'browser-node', ipv4: '10.77.77.7', nodeKey: `nodekey:${'07'.repeat(32)}`,
    routes: ['192.0.2.0/24', '0.0.0.0/0'], tags: ['tag:browser'],
  };
  const draft = await web('drafts', { method: 'POST', body: { name: 'Valid draft', policy: { members: [member], acl } } });
  assert.ok(draft.analysis.valid, JSON.stringify(draft.analysis.issues));
  const invalid = await web('drafts', { method: 'POST', body: { name: 'Invalid draft', policy: {
    members: [], acl: { groups: { 'group:cycle': ['group:cycle'] }, acls: [{ src: ['group:cycle'], dst: ['*:443'] }] },
  } } });
  assert.equal(invalid.analysis.valid, false);
  await view(`policy/${draft.draft.id}`, 'Access controls');
  const heading = (name) => `document.querySelector('.draft-layout section h2')?.textContent === ${JSON.stringify(name)}`;
  await waitFor('valid draft workspace', () => js(heading('Valid draft')));
  assert.equal(await js(`document.querySelectorAll('.draft-list button').length`), 2);
  const selectDraft = (id) => js(`document.querySelector('.draft-item[data-draft-id="${id}"]').click()`);
  await selectDraft(invalid.draft.id);
  await waitFor('readable invalid draft', () => js(`${heading('Invalid draft')} && !!document.querySelector('.draft-layout .callout.error')`));
  await selectDraft(draft.draft.id);
  await waitFor('valid draft reopened', () => js(heading('Valid draft')));

  const policyPath = join(ownerDir, 'policy.json');
  const exported = await js(`fetch('/admin/api/drafts/${draft.draft.id}/export').then(async (response) => {
    const text = await response.text();
    if (!response.ok) throw new Error(text);
    return text;
  })`, true);
  await writeFile(policyPath, exported);
  await cli(['owner', 'sign', '--dir', ownerDir, '--policy', policyPath, '--valid-for', '1h']);
  const authPath = join(ownerDir, 'authorization.json');
  const envelope = JSON.parse(await readFile(authPath, 'utf8'));
  await view('publish', 'Publish authorization');
  const publishBtn = `[...document.querySelectorAll('#main-content button')].find(b => b.textContent.includes('Verify and publish'))`;
  await checkPicker({
    selector: '#auth-upload-input', path: '/admin/api/authorization/preview', validFile: authPath,
    ready: `(${publishBtn})?.disabled === false`,
    disabled: `(${publishBtn})?.disabled === true`,
  });
  await js(`(${publishBtn}).click()`);
  await waitFor('signed publication', () => js(`document.querySelector('#main-content').textContent.includes('Saved the signed authorization')`));
  const posted = uploads.filter(({ path }) => path.startsWith('/admin/api/authorization'));
  assert.equal(posted.length, 3, 'expected two valid previews and one signed publication');
  for (const req of posted) assert.deepEqual(JSON.parse(req.body), envelope, 'browser changed the signed envelope');

  const history = await web('authorization/history');
  assert.ok(history[0].version > 0, 'API must retain the signed snapshot version');
  await waitFor('publication record', () => js(`!!document.querySelector('.tbl-history tbody th time')`));
  await noVersionLabel('#main-content');
  await js(`document.querySelector('.tbl-history tbody tr td:last-child button').click()`);
  await waitFor('publication details', () => js(`document.querySelector('#modal-dialog').open`));
  await noVersionLabel('#modal-dialog');
  await js(`document.querySelector('#modal-dialog').close()`);

  await view('overview', 'Overview and coordination');
  await waitFor('signed dashboard', () => js(`document.querySelector('.authorization-state time')?.dateTime`));
  await noVersionLabel('.topbar');
  await noVersionLabel('#main-content');
  await js(`document.querySelector('.overview-metrics a[href="#nodes/status:member"]').click()`);
  const memberRow = `document.querySelector('.node-table tbody tr')`;
  await waitFor('signed node row', () => js(`${memberRow}?.innerText.includes('browser-node')`));
  assert.equal(await js(`document.querySelector('.node-inventory .seg-btn[aria-pressed="true"]').textContent`), 'Signed members');
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor('mobile device details fit the screen', () => js(`(() => {
    const wrapper = document.querySelector('.node-table-scroll');
    const address = wrapper.querySelector('.code-pill');
    return address && getComputedStyle(document.querySelector('.node-table tbody tr')).display === 'grid'
      && address.getBoundingClientRect().right <= wrapper.getBoundingClientRect().right
      && document.documentElement.scrollWidth <= 390;
  })()`));
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 350, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor('device inventory needs no inner scrolling', () => js(`(() => {
    const wrapper = document.querySelector('.node-table-scroll');
    return wrapper.scrollWidth <= wrapper.clientWidth && wrapper.scrollHeight <= wrapper.clientHeight
      && document.documentElement.scrollWidth <= 350;
  })()`));
  await cdp.send('Emulation.clearDeviceMetricsOverride');
  const searchNodes = (query) => js(`(() => {
    const input = document.querySelector('.node-inventory input[type=search]');
    input.value = ${JSON.stringify(query)};
    input.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await searchNodes('no-matching-browser-node');
  await waitFor('node search empty state', () => js(`document.querySelector('.node-inventory .empty-state')?.textContent.includes('No nodes or keys')`));
  await searchNodes(member.ipv4);
  await waitFor('node search by overlay address', () => js(`${memberRow}?.innerText.includes(${JSON.stringify(member.ipv4)})`));
  await js(`(${memberRow}).querySelector('a').click()`);
  await waitFor('node capability details', () => js(`document.querySelector('.nodes-view h2')?.textContent.includes('browser-node')
    && document.querySelector('.nodes-view code[data-full-text="${member.nodeKey}"]')`));
  await js(`[...document.querySelectorAll('.nodes-view button')].find(b => b.textContent === 'Upload inventory').click()`);
  await waitFor('inventory dialog', () => js(`document.querySelector('#modal-dialog').open && document.querySelector('#inv-json-editor')`));
  await js(`document.querySelector('#modal-dialog form').requestSubmit()`);
  await waitFor('updated inventory detail and row', () => js(`document.querySelector('.nodes-view .source-card.inventory')?.innerText.includes('Update inventory')
    && ${memberRow}?.innerText.includes('Imported inventory')`));
  await view(`policy/${draft.draft.id}`, 'Access controls');
  await waitFor('stale draft warning', () => js(`document.querySelector('.draft-layout section')?.innerText.includes('The active policy has changed')`));
  await noVersionLabel('#main-content');

  const cloned = await web('drafts', { method: 'POST', body: { name: 'Clone of active', fromActive: true } });
  assert.deepEqual(cloned.draft.policy.acl, acl);
  await view(`policy/${cloned.draft.id}`, 'Access controls');
  await waitFor('cloned draft workspace', () => js(heading('Clone of active')));
  const clonePath = `drafts/${cloned.draft.id}`;
  const openDraftDelete = async () => {
    assert.ok(await js(`(() => {
      const dlg = document.querySelector('#modal-dialog');
      [...document.querySelectorAll('.draft-layout section button')].find(b => b.textContent === 'Delete draft').click();
      window.draftDeleteClosed = new Promise(resolve => dlg.addEventListener('close', () => resolve(true), { once: true }));
      return dlg.open && document.activeElement.value === 'cancel';
    })()`), 'draft deletion must open a dialog focused on Cancel');
  };
  for (const selector of ['#modal-dialog button[value="cancel"]', '#modal-close-btn', null]) {
    await openDraftDelete();
    if (selector) {
      await js(`document.querySelector(${JSON.stringify(selector)}).click()`);
    } else {
      const esc = { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 };
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', ...esc });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...esc });
    }
    await js('window.draftDeleteClosed', true);
    assert.equal((await web(clonePath)).draft.id, cloned.draft.id, 'dismissing the dialog must not delete the draft');
  }
  await openDraftDelete();
  await js(`document.querySelector('#modal-dialog button[value="confirm"]').click()`);
  await js('window.draftDeleteClosed', true);
  await waitFor('confirmed deletion of the cloned draft', async () =>
    !(await web('drafts')).some((item) => item.id === cloned.draft.id));
  await web(`drafts/${draft.draft.id}`, { method: 'DELETE' });
  await assert.rejects(web('drafts', { method: 'POST', body: { fromActive: true } }), /Import the complete policy\.json/);

  // Use a new unsigned draft to prove that rule editing/JSON import cannot change the active authorization.
  const activeBefore = await web('policy/active');
  const visual = await web('drafts', { method: 'POST', body: { name: 'Visual ACL', policy: {
    members: [{
      id: 19, name: 'test-node', ipv4: '10.77.77.19', nodeKey: `nodekey:${'19'.repeat(32)}`,
      tags: ['tag:dev'], routes: ['192.168.20.0/24'],
    }],
    dns: { enableMagicDNS: true, magicDNSSuffix: 'test.internal' },
    stunAddr: '192.0.2.19:3478',
    acl: {
      groups: { 'group:office': ['tag:dev'] }, hosts: { 'office-lan': '192.168.20.0/24' },
      acls: [
        { action: 'accept', proto: 'TCP', src: ['group:office'], dst: ['2001:db8::443'] },
        { action: 'drop', proto: 'tcp', src: ['node:19'], dst: ['office-lan:443'] },
      ],
    },
  } } });
  assert.equal(visual.analysis.valid, true);
  const visualPath = `drafts/${visual.draft.id}`;
  const visualRoute = `policy/${visual.draft.id}`;
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 960, deviceScaleFactor: 1, mobile: false });
  await view(visualRoute, 'Access controls');

  const one = (selector) => `document.querySelector(${JSON.stringify(selector)})`;
  const click = (selector) => js(`${one(selector)}.click()`);
  const byText = (scope, tag, label) =>
    `[...document.querySelectorAll(${JSON.stringify(`${scope} ${tag}`)})].find(b => b.textContent.trim() === ${JSON.stringify(label)})`;
  const clickText = (scope, tag, label) => js(`${byText(scope, tag, label)}.click()`);
  const enter = (selector, value, event = 'input') => js(`(() => {
    const field = ${one(selector)};
    field.value = ${JSON.stringify(value)};
    field.dispatchEvent(new Event(${JSON.stringify(event)}, {bubbles: true}));
  })()`);
  const editor = '.acl-editor';
  const rows = '.acl-rule-table .acl-rule-row';
  const visibleRows = `${rows}:not([hidden])`;
  const modal = '#modal-dialog';
  const ruleForm = '.acl-rule-form';
  const searchRules = `${editor} input[type=search]`;
  const livePreview = '#acl-rule-form-preview';
  const actions = (n) => `button[aria-label="Rule ${n} actions"]`;
  const openActions = async (n) => {
    await click(actions(n));
    await waitFor('rule actions menu', () => js(`${one(actions(n))}.getAttribute('aria-expanded') === 'true'`));
  };
  const ruleAction = async (label, n) => {
    await openActions(n);
    await click(`button[aria-label="${label} rule ${n}"]`);
  };
  const press = async (key, windowsVirtualKeyCode) => {
    const params = { key, code: key, windowsVirtualKeyCode };
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', ...params });
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...params });
  };
  const save = byText(editor, 'button', 'Validate and save draft');
  const chooseManual = (selector) => js(`(() => {
    const field = ${one(selector)};
    field.value = field.options[field.options.length - 1].value;
    field.dispatchEvent(new Event('change'));
  })()`);
  const waitClean = () => waitFor('ACL saved and reloaded', () => js(`!${one(editor)}?.hasAttribute('data-acl-dirty') && !!${one(editor)}`));
  await waitFor('visual rules default tab', () => js(`${one('.tablist [aria-selected=true]')}?.innerText === 'Visual rules' && !!${one(rows)}`));
  assert.match(await js(`${one(rows)}.innerText`), /2001:db8::443[\s\S]*All ports/);

  await enter(searchRules, 'office-lan 443 tcp');
  await waitFor('search by destination, port, and protocol', () => js(`
    document.querySelectorAll(${JSON.stringify(visibleRows)}).length === 1
      && ${one(`${visibleRows} .acl-order`)}.textContent === '2'`));
  await openActions(2);
  assert.ok(await js(`${one('button[aria-label="Move up rule 2"]')}.disabled`), 'reordering while filtered must be blocked');
  await press('Escape', 27);
  await click(`${visibleRows} .acl-rule-heading`);
  assert.deepEqual(await js(`JSON.parse(${one('.acl-rule-detail:not([hidden]) pre code')}.textContent)`), visual.draft.policy.acl.acls[1]);
  await enter(searchRules, 'no-matching-rule');
  await waitFor('no matching access rules', () => js(`${one(`${editor} .empty-state:not([hidden])`)}?.innerText.includes('No matching rules')`));
  await enter(searchRules, '');
  await waitFor('complete rule order restored', () => js(`document.querySelectorAll(${JSON.stringify(visibleRows)}).length === 2`));
  assert.ok(await js(`!!${one('.acl-rule-detail:not([hidden])')}`), 'filtering discarded disclosure state');

  await js(`${one(actions(1))}.focus()`);
  await press('ArrowDown', 40);
  await waitFor('keyboard focus enters rule menu', () => js(`document.activeElement.getAttribute('aria-label') === 'Edit rule 1'`));
  await press('ArrowDown', 40);
  assert.equal(await js(`document.activeElement.getAttribute('aria-label')`), 'Move down rule 1');
  await press('Escape', 27);
  await waitFor('menu closes and restores focus', () => js(`document.activeElement === ${one(actions(1))}
    && ${one(actions(1))}.getAttribute('aria-expanded') === 'false'`));

  await ruleAction('Edit', 1);
  assert.equal(await js(`${one(modal)}.open && document.activeElement.name`), 'action');
  assert.equal(await js(`getComputedStyle(${one('.acl-rule-form-layout')}).gridTemplateColumns.split(' ').length`), 2);
  await click(`${ruleForm} input[value=drop]`);
  assert.deepEqual(await js(`JSON.parse(${one(livePreview)}.textContent)`), { ...visual.draft.policy.acl.acls[0], action: 'drop' });
  await js(`${one(ruleForm)}.requestSubmit()`);
  assert.equal(await js(`${one(modal)}.open`), false);
  await clickText(editor, 'button', 'Add rule');
  await click(`${ruleForm} input[value=accept]`);
  await enter('#acl-rule-proto', 'tcp', 'change');
  await enter('#acl-src-1-selector', 'node:19', 'change');
  await chooseManual('#acl-dst-1-selector');
  await enter('#acl-dst-1-selector-manual', '2001:db8:19::/64');
  await enter('#acl-dst-1-ports', '0');
  await js(`${one(ruleForm)}.requestSubmit()`);
  assert.ok(await js(`${one(modal)}.open && ${one('#acl-dst-1-ports')}.getAttribute('aria-invalid') === 'true'`));
  assert.ok(await js(`${one(`${ruleForm} [aria-label="Copy rule JSON"]`)}.disabled`), 'invalid ports produced copyable preview JSON');
  await enter('#acl-dst-1-ports', '443, 8000-8010');
  await clickText(ruleForm, 'button', 'Add Destination');
  await enter('#acl-dst-2-selector', 'office-lan', 'change');
  await enter('#acl-dst-2-ports', '*');
  const addedRule = await js(`JSON.parse(${one(livePreview)}.textContent)`);
  await js(`${one(ruleForm)}.requestSubmit()`);
  assert.equal(await js(`${one(modal)}.open`), false);
  assert.equal(await js(`document.querySelectorAll(${JSON.stringify(rows)}).length`), 3);

  // Moving a rule must keep its open details, row identity, and keyboard focus.
  await click(`${rows}:nth-last-child(2) .acl-rule-heading`);
  const move = async (n, fallback) => {
    await openActions(n);
    return js(`(() => {
      const trigger = ${one(actions(n))};
      const row = trigger.closest('tr');
      const details = row.nextElementSibling;
      const button = ${one(`button[aria-label="Move up rule ${n}"]`)};
      if (${fallback}) row.parentElement.moveBefore = undefined;
      button.click();
      return document.activeElement === trigger && row === document.querySelectorAll(${JSON.stringify(rows)})[${n - 2}]
        && details === row.nextElementSibling && !details.hidden;
    })()`);
  };
  assert.ok(await move(3, false), 'moving a rule lost focus or row identity');
  assert.ok(await move(2, true), 'the fallback move lost focus or row identity');
  await ruleAction('Delete', 3);
  assert.equal(await js(`document.querySelectorAll(${JSON.stringify(rows)}).length`), 2);
  assert.deepEqual((await web(visualPath)).draft.policy, visual.draft.policy, 'staged edits saved before confirmation');
  await clickText('.tablist', 'button', 'Policy JSON');
  assert.match(await js(`${one('[role=tabpanel]:not([hidden])')}.innerText`), /This tab shows the saved draft/);
  assert.deepEqual(await js(`JSON.parse(${one('#policy-json-editor')}.value)`), visual.draft.policy);
  await clickText('.tablist', 'button', 'Review and export');
  assert.ok(await js(`${byText('#main-content', 'button', 'Export policy.json for signing')}.disabled`));
  await clickText('.tablist', 'button', 'Visual rules');
  await js(`window.confirmDraftOriginal = window.confirm; window.confirm = () => false; location.hash = '#overview';`);
  await waitFor('declined navigation preserves ACL', () => js(`location.hash === ${JSON.stringify(`#${visualRoute}`)}`));
  await selectLanguage('#console-language', 'zh-CN');
  assert.equal(await js(`document.documentElement.lang`), 'en');
  assert.equal(await js(`document.querySelector('#console-language').value`), 'en');
  assert.ok(await js(`${one(editor)}.hasAttribute('data-acl-dirty')`));
  await js(`window.confirm = window.confirmDraftOriginal; delete window.confirmDraftOriginal;`);
  await js(`${save}.click()`);
  await waitClean();

  let savedVisual = await web(visualPath);
  const expectedPolicy = {
    ...visual.draft.policy, acl: { ...visual.draft.policy.acl, acls: [
      { action: 'accept', proto: 'tcp', src: ['node:19'], dst: ['[2001:db8:19::/64]:443, 8000-8010', 'office-lan:*'] },
      { ...visual.draft.policy.acl.acls[0], action: 'drop' },
    ] },
  };
  assert.deepEqual(savedVisual.draft.policy, expectedPolicy);
  assert.deepEqual(savedVisual.draft.policy.acl.acls[0], addedRule, 'live preview differs from the saved rule');
  await clickText('.tablist', 'button', 'Review and export');
  assert.equal(await js(`${byText('#main-content', 'button', 'Export policy.json for signing')}.disabled`), false);
  await clickText('.tablist', 'button', 'Visual rules');
  assert.equal(savedVisual.analysis.rules[0].action, 'accept');
  assert.equal(savedVisual.analysis.rules[0].ports, '443');
  assert.deepEqual(savedVisual.analysis.rules[0].dst, ['2001:db8:19::/64']);
  assert.deepEqual(await web('policy/active'), activeBefore);

  await ruleAction('Edit', 1);
  await chooseManual('#acl-src-1-selector');
  await enter('#acl-src-1-selector-manual', 'untrusted-hostname');
  await js(`${one(ruleForm)}.requestSubmit()`);
  await js(`${save}.click()`);
  await waitFor('server rejects an untrusted selector', () => js(`${one('#acl-editor-error')}.hidden === false`));
  assert.ok(await js(`${one(editor)}.hasAttribute('data-acl-dirty')`), 'a rejected save discarded local edits');
  assert.deepEqual((await web(visualPath)).draft.policy, expectedPolicy);
  await js(`window.confirmDraftOriginal = window.confirm; window.confirm = () => true;`);
  await clickText(editor, 'button', 'Discard changes');
  await waitClean();
  await js(`window.confirm = window.confirmDraftOriginal; delete window.confirmDraftOriginal;`);
  assert.doesNotMatch(await js(`${one(rows)}.innerText`), /untrusted-hostname/);

  const importedPath = join(dir, 'acl.json');
  const importedACL = { ...expectedPolicy.acl, acls: [
    { action: 'drop', proto: 'icmp', src: ['group:office'], dst: ['office-lan'] },
  ] };
  await writeFile(importedPath, JSON.stringify(importedACL));
  const advanced = `${editor} details:first-of-type`;
  await click(`${advanced} summary`);
  await selectFile('#draft-acl-file', signerPath);
  await waitFor('private file rejected by ACL import', () => js(`${one('#draft-acl-file')}.getAttribute('aria-invalid') === 'true'`));
  assert.ok(await js(`${save}.disabled`));
  await selectFile('#draft-acl-file', importedPath);
  const load = byText(advanced, 'button', 'Load rule table');
  await waitFor('JSON loaded in local editor', () => js(`!${load}.disabled`));
  await js(`${load}.click()`);
  await waitFor('loaded JSON rendered as editable rules', () => js(`${one(rows)}.innerText.includes('ICMP')`));
  assert.deepEqual((await web(visualPath)).draft.policy, expectedPolicy);
  await js(`${save}.click()`);
  await waitClean();
  savedVisual = await web(visualPath);
  assert.deepEqual(savedVisual.draft.policy, { ...expectedPolicy, acl: importedACL });
  assert.deepEqual(await web('policy/active'), activeBefore);

  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor('compact ACL layout', () => js(`getComputedStyle(${one(rows)}).display === 'block' && innerWidth === 390`));
  assert.ok(await js('document.documentElement.scrollWidth <= innerWidth'), 'ACL overflows at mobile width');
  await ruleAction('Edit', 1);
  assert.ok(await js(`${one(modal)}.open && ${one('#acl-dst-1-ports')}.disabled`), 'ICMP should not have an editable port');
  assert.equal(await js(`getComputedStyle(${one('.acl-rule-form-layout')}).gridTemplateColumns.split(' ').length`), 1);
  await clickText(ruleForm, 'button', 'Cancel');
  assert.equal(await js(`${one(modal)}.open`), false);
  await selectLanguage('#console-language', 'zh-CN');
  await waitForLanguage('zh-CN', '#app-shell', `location.hash === ${JSON.stringify(`#${visualRoute}`)}
    && document.querySelector('.tablist [aria-selected=true]')?.innerText === '可视化规则'`);
  await waitFor('Chinese ACL layout', () => js(`getComputedStyle(${one('.acl-rule-table tbody tr td')}, '::before').content.includes('来源')`));
  assert.ok(await js('document.documentElement.scrollWidth <= innerWidth'), 'Chinese ACL overflows at mobile width');
  assert.deepEqual((await web(visualPath)).draft.policy, savedVisual.draft.policy);

  await view('dns', 'DNS');
  await waitFor('Chinese DNS panels', () => js(`${one('main h2')}?.textContent === '已发布的 DNS 设置' && !!${one('#draft-dns-nameservers')}`));
  assert.ok(await js('document.documentElement.scrollWidth <= innerWidth'), 'DNS overflows at mobile width');
  await cdp.send('Emulation.clearDeviceMetricsOverride');
  await selectLanguage('#console-language', 'en');
  await waitForLanguage('en', '#app-shell', `${one('main h2')}?.textContent === 'Published DNS settings'`);

  await view('security/keys', 'Settings');
  await clickText('main', 'button', 'Generate enrollment key');
  await enter('#new-key-label', 'browser-workflow-enrollment');
  await click('#new-key-reuse');
  await js(`${one(`${modal} form`)}.requestSubmit()`);
  const keySelector = `${modal} code[data-full-text]`;
  const enrollmentKey = await waitFor('one-time key reveal', () => js(`${one(keySelector)}?.dataset.fullText`));
  const overview = await web('overview');
  const pendingKey = `nodekey:${'18'.repeat(32)}`;
  const newSubnet = '198.51.100.0/24';
  for (const [key, hostname, machine, advertisedRoutes] of [
    [member.nodeKey, member.name, '08', [newSubnet]],
    [pendingKey, 'browser-pending', '17', ['203.0.113.0/24']],
  ]) {
    const res = await fetch(`http://${nodeAddr}/api/v1/node/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        authKey: enrollmentKey, ownerNetworkId: overview.networkId, machineKey: `nodekey:${machine.repeat(32)}`,
        nodeKey: key, hostname, os: 'linux', advertisedRoutes,
      }),
    });
    assert.equal(res.status, 200, `register ${hostname}`);
    await res.json();
  }
  await press('Escape', 27);
  await waitFor('key reveal removed on close', () => js(`!${one(modal)}.open && !${one(keySelector)}`));
  assert.ok(!JSON.stringify(await web('keys')).includes(enrollmentKey), 'key inventory returned the plaintext');
  await enter('.tabs-block input[type=search]', 'browser-workflow-enrollment');
  await enter('select[aria-label="Filter key status"]', 'active', 'change');
  await clickText('.tbl-keys', 'button', 'Revoke');
  await click(`${modal} button[value=confirm]`);
  await waitFor('revoked key leaves the active filter', () => js(`${one('.tabs-block .empty-state')}?.textContent.includes('No enrollment keys match')`));
  await enter('select[aria-label="Filter key status"]', 'revoked', 'change');
  await waitFor('revoked key is listed', () => js(`${one('.tbl-keys tbody')}?.innerText.includes('browser-workflow-enrollment')`));
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor('mobile enrollment table title spans the table', () => js(`
    innerWidth === 390 && document.documentElement.scrollWidth <= innerWidth
    && ${one('.tbl-keys caption')}.offsetWidth === ${one('.tbl-keys')}.clientWidth
    && ${one('.tbl-keys caption')}.offsetWidth >= 240`));
  await cdp.send('Emulation.clearDeviceMetricsOverride');
  await clickText('.tablist', 'button', 'Controller API delegation');
  assert.equal(await js(`${one('[role=tabpanel]:not([hidden]) h2')}.textContent`), 'Controller API delegation');
  await clickText('.tablist', 'button', 'Administrator password');
  assert.ok(await js(`!!${one('[role=tabpanel]:not([hidden]) input[autocomplete=new-password]')}`));

  const workflow = (await web('drafts', { method: 'POST', body: {
    name: 'Workflow review', note: 'Keep this note', policy: { members: [member], acl },
  } })).draft;
  const workflowPath = `drafts/${workflow.id}`;
  const reviewHash = `#policy/${workflow.id}/review`;
  await view('nodes', 'Devices');
  await waitFor('pending devices appear first', () => js(`${one('.node-table tbody tr')}?.innerText.includes('browser-pending')`));
  assert.match(await js(`${one('.node-table tbody')}.innerText`), /Routes need review/);
  await view('requests', 'Review join requests');
  const reviewRequest = 'button[aria-label="Review enrollment for browser-pending"]';
  await waitFor('enrollment in request queue', () => js(`!!${one(reviewRequest)}`));
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor('mobile request details and review action fit', () => js(`(() => {
    const review = ${one(reviewRequest)};
    const wrapper = review.closest('.table-wrapper');
    return getComputedStyle(review.closest('tr')).display === 'grid'
      && review.getBoundingClientRect().right <= wrapper.getBoundingClientRect().right
      && wrapper.scrollHeight <= wrapper.clientHeight && document.documentElement.scrollWidth <= 390;
  })()`));
  await click(reviewRequest);
  await waitFor('public-key verification dialog', () => js(`${one(modal)}.open && !!${one('#add-member-verified')}`));
  await cdp.send('Emulation.clearDeviceMetricsOverride');
  await enter('#add-draft-id', workflow.id, 'change');
  await js(`${one(`${modal} form`)}.requestSubmit()`);
  assert.ok(await js(`${one(modal)}.open && ${one('#add-member-verified')}.validity.valueMissing`));
  await click('#add-member-verified');
  await js(`${one(`${modal} form`)}.requestSubmit()`);
  const inReview = `location.hash === ${JSON.stringify(reviewHash)} && ${one('.tablist [aria-selected=true]')}?.textContent === 'Review and export'`;
  await waitFor('enrollment opened draft review', () => js(inReview));
  assert.ok((await web(workflowPath)).draft.policy.members.some((item) => item.nodeKey === pendingKey));
  assert.ok((await web('requests')).items.some((item) => item.nodeKey === pendingKey));

  await view(`nodes/${encodeURIComponent(member.nodeKey)}`, 'Devices');
  await waitFor('published and advertised routes', () => js(`${one('.device-routes')}?.innerText.includes(${JSON.stringify(newSubnet)})`));
  await clickText('.device-routes', 'button', 'Edit route settings');
  await waitFor('route draft choices', () => js(`${one('#route-draft-id')}?.disabled === false`));
  await enter('#route-draft-id', workflow.id, 'change');
  const checkRoute = (prefix) => `${modal} input[name=routes][value="${prefix}"]`;
  await waitFor('draft routes are preselected', () => js(`${one(checkRoute(member.routes[0]))}?.checked === true`));
  assert.ok(await js(`${one(checkRoute(member.routes[1]))}.checked`), 'signed exit route did not appear in the route editor');
  await click(checkRoute(member.routes[0]));
  await click(checkRoute(newSubnet));
  await js(`${one(`${modal} form`)}.requestSubmit()`);
  await waitFor('route changes opened draft review', () => js(inReview));
  const updatedRoutes = ['0.0.0.0/0', newSubnet];
  assert.deepEqual((await web(workflowPath)).draft.policy.members.find((item) => item.nodeKey === member.nodeKey).routes, updatedRoutes);

  await view(`dns/${workflow.id}`, 'DNS');
  await waitFor('draft DNS controls', () => js(`!!${one('#draft-dns-title')}`));
  await enter('#draft-dns-suffix', 'workflow.internal');
  await js(`window.confirmDraftOriginal = window.confirm; window.confirm = () => false; location.hash = '#overview';`);
  await waitFor('unsaved DNS navigation is guarded', () => js(`location.hash === '#dns/${workflow.id}' && ${one('[data-dns-dirty]')} != null`));
  await js(`window.confirm = window.confirmDraftOriginal; delete window.confirmDraftOriginal;`);
  await web(workflowPath, { method: 'PUT', body: { note: 'Concurrent note' } });
  await clickText('main', 'button', 'Save DNS / STUN to draft');
  const reload = byText('main', 'button', 'Reload latest draft');
  await waitFor('stale DNS draft is rejected', () => js(`${reload}?.hidden === false`));
  assert.equal(await js(`${one('#draft-dns-suffix')}.value`), 'workflow.internal', 'conflict discarded the user input');
  await js(`${reload}.click()`);
  await waitFor('latest draft loaded', () => js(`!!${one('#draft-dns-nameservers')} && !${one('[data-dns-dirty]')}`));
  await click('#draft-dns-enabled');
  await enter('#draft-dns-suffix', 'workflow.internal');
  await enter('#draft-dns-nameservers', '192.0.2.53\n[2001:db8::53]:5353');
  await enter('#draft-stun-primary', '192.0.2.10:3478');
  await clickText('main', 'button', 'Save DNS / STUN to draft');
  await waitFor('saved DNS draft', () => js(`${one('#draft-dns-suffix')}?.value === 'workflow.internal' && !${one('[data-dns-dirty]')}`));
  const savedWorkflow = (await web(workflowPath)).draft;
  assert.equal(savedWorkflow.note, 'Concurrent note');
  assert.deepEqual(savedWorkflow.policy.dns.nameservers, ['192.0.2.53', '[2001:db8::53]:5353']);
  assert.deepEqual(await web('policy/active'), activeBefore, 'draft changes altered the published authorization');

  await clickText('main', 'a', 'Review and export');
  await waitFor('DNS links to draft review', () => js(inReview));
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dir });
  const exportedPath = join(dir, `${workflow.id}-policy.json`);
  await clickText('main', 'button', 'Export policy.json for signing');
  const workflowExport = await waitFor('exported draft download', () => readFile(exportedPath, 'utf8').catch(() => ''));
  assert.deepEqual(JSON.parse(workflowExport), savedWorkflow.policy);
  await cli(['owner', 'sign', '--dir', ownerDir, '--policy', exportedPath, '--valid-for', '1h']);
  await clickText('main', 'a', 'Upload authorization.json');
  await waitFor('linked publication page', () => js(`${one(`a[href="${reviewHash}"]`)}?.textContent === 'Back to draft review'`));
  await selectFile('#auth-upload-input', authPath);
  await waitFor('signed preview ready', () => js(`(${publishBtn})?.disabled === false`));
  await js(`(${publishBtn}).click()`);
  await waitFor('workflow publication', () => js(`${one('#main-content')}.textContent.includes('Saved the signed authorization')`));
  const nowActive = await web('policy/active');
  assert.deepEqual(nowActive.snapshot.dns, savedWorkflow.policy.dns);
  assert.deepEqual(nowActive.snapshot.members.find((item) => item.nodeKey === member.nodeKey).routes, updatedRoutes);
  assert.ok(!(await web('requests')).items.some((item) => item.nodeKey === pendingKey));

  await view('audit', 'Audit logs');
  const resultFilter = 'select[aria-label="Filter audit results"]';
  await enter(resultFilter, 'failure', 'change');
  await enter('input[aria-label="Filter audit events"]', 'login');
  await waitFor('audit search and failed result both apply', () => js(`${one('.tbl-audit tbody')}?.innerText.includes('login') && ${one('.tbl-audit tbody')}?.innerText.includes('Failure')
    && !${one('.tbl-audit tbody')}?.innerText.includes('Success')`));
  await enter(resultFilter, 'success', 'change');
  await waitFor('audit result switch', () => js(`${one('.tbl-audit tbody')}?.innerText.includes('Success') && !${one('.tbl-audit tbody')}?.innerText.includes('Failure')`));
  const [login] = (await web('audit?action=login&result=success')).items;
  assert.ok(login);
  await clickText('.management-filters', 'summary', 'Audit filters');
  await enter('#audit-action', 'login', 'change');
  await enter('#audit-actor', login.actor, 'change');
  const day = await js(`(() => {
    const date = new Date(${JSON.stringify(login.at)});
    const pad = (part) => String(part).padStart(2, '0');
    return [date.getFullYear(), pad(date.getMonth() + 1), pad(date.getDate())].join('-');
  })()`);
  await enter('#audit-start', day, 'change');
  await enter('#audit-end', day, 'change');
  const auditExport = byText('#main-content', 'button', 'Export filtered JSON');
  await waitFor('audit filters and date range applied', () => js(`!${auditExport}?.disabled
    && ${one('.tbl-audit tbody tr')}?.innerText.includes(${JSON.stringify(login.actor)})`));
  await js(`${auditExport}.click()`);
  const auditFile = await waitFor('filtered audit downloaded', () => readFile(join(dir, 'acktier-audit.json'), 'utf8').catch(() => ''));
  assert.deepEqual(JSON.parse(auditFile), [login]);

  const p = (await web('drafts', { method: 'POST', body: {
    name: 'Access comparison', policy: { ...savedWorkflow.policy, acl: { acls: [
      { action: 'accept', proto: 'tcp', src: ['tag:empty'], dst: ['*:8443'] },
      { action: 'drop', proto: 'tcp', src: ['*'], dst: ['*:8443'] },
      { action: 'accept', proto: 'tcp', src: ['*'], dst: ['*:8443'] },
    ] } },
  } })).draft;
  await view(`policy/${p.id}/access`, 'Access controls');
  await waitFor('access preview tab open', () => js(`${one('.tablist [aria-selected=true]')}?.textContent === 'Preview access'`));
  await enter('#access-preview-source', member.ipv4);
  await enter('#access-preview-port', 8443);
  await clickText('#main-content', 'button', 'Run preview');
  const comparison = one('.tbl-access-preview tbody tr');
  await waitFor('compiled and source rules shown for each target', () => js(`${comparison}?.innerText.includes('browser-pending')
    && ${comparison}?.innerText.includes('Allow') && ${comparison}?.innerText.includes('Deny')
    && ${comparison}?.innerText.includes('Policy rule #2')`));
  await enter('#access-preview-port', 8444);
  await clickText('#main-content', 'button', 'Run preview');
  await waitFor('both policies default deny for unmatched port', () =>
    js(`(${comparison}?.innerText.match(/Default deny/g) || []).length === 2`));

  await view('nodes/status:member', 'Devices');
  await waitFor('device filters available', () => js(`!!${one('select[name=os] option[value=linux]')}`));
  await click('#node-filter-toggle');
  assert.equal(await js(`${one('#node-inventory-filters')}.hidden`), false);
  await enter('select[name=os]', 'linux', 'change');
  await enter('select[name=tag]', 'tag:browser', 'change');
  await enter('select[name=seen]', 'online', 'change');
  await enter('select[name=route]', 'exit', 'change');
  await waitFor('device filter combination results', () => js(`document.querySelectorAll('.node-table tbody tr').length === 1
    && ${one('.node-table tbody tr')}?.innerText.includes('browser-node') && ${one('#node-filter-toggle .badge')}?.textContent === '4'`));
  await click('#node-filter-toggle');
  assert.equal(await js(`${one('#node-inventory-filters')}.hidden`), true);
  await click('.node-row-link');
  const deviceDraft = byText('#main-content', 'a', 'Manage device in draft');
  await waitFor('signed device draft action', () => js(`!!${deviceDraft}`));
  await js(`${deviceDraft}.click()`);
  await waitFor('signed device shown in draft', () => js(`${one('.tablist [aria-selected=true]')}?.textContent.startsWith('Members and routes')
    && document.querySelectorAll('.tbl-members tbody tr').length === 1 && ${one('.tbl-members tbody tr')}?.innerText.includes('browser-node')`));
  assert.deepEqual(await web('policy/active'), nowActive, 'access preview and draft inspection changed the published policy');
  console.log('Browser check passed: per-source ACL decisions, combined device and audit filters, filtered export, device draft actions, signed publication, and mobile editing.');
} finally {
  if (cdp) {
    await Promise.race([cdp.send('Browser.close').catch(() => {}), delay(250)]);
    cdp.close();
  }
  for (const { child } of processes.reverse()) child.kill();
  await Promise.all(processes.map(({ ended }) => ended));
  await rm(dir, { recursive: true, force: true, maxRetries: 5 });
}
