import { translateMessage } from './i18n.js';
import {
  api, el, badge, buildTabs, callout, createSearchInput, makeDropzone, copyableCode, terminalSnippet, fmtTime, toast, openModal, closeModal, confirmModal, setSessionCSRF, runDialogSubmit,
} from './api.js';
import { readPublicArtifact } from './artifacts.js';

const keyStateMeta = {
  active: [translateMessage("Available"), 'ok'],
  used: [translateMessage("Used"), 'neutral'],
  expired: [translateMessage("Expired"), 'warn'],
  revoked: [translateMessage("Revoked"), 'err'],
};

const ttlPresets = [
  [1, translateMessage("1 hour")],
  [24, translateMessage("24 hours")],
  [168, translateMessage("7 days")],
  [720, translateMessage("30 days")],
];

export async function renderSecurity(container, refreshGlobal, initialTab = '') {
  const keysMount = el('div', {}, el('p', { class: 'muted', role: 'status' }, translateMessage("Loading enrollment keys…")));
  const delegMount = el('div', { class: 'form-stack' });
  let keys;
  let keyQuery = '';
  let keyLoad = 0;
  const keySearch = createSearchInput({
    placeholder: translateMessage("Search enrollment keys…"),
    ariaLabel: translateMessage("Search enrollment keys"),
    onSearch: (value) => { keyQuery = value.toLowerCase(); renderKeys(); },
  });
  const keyStatus = el('select', { 'aria-label': translateMessage("Filter key status"), onChange: renderKeys },
    el('option', { value: '' }, translateMessage("All statuses")),
    Object.entries(keyStateMeta).map(([value, [label]]) => el('option', { value }, label)),
  );

  function openCreateKeyModal() {
    const labelIn = el('input', { type: 'text', id: 'new-key-label', name: 'label', maxlength: 64, required: true, placeholder: translateMessage("For example, office NAS enrollment"), autofocus: true });
    const ttlIn = el('input', { type: 'number', id: 'new-key-ttl', name: 'ttlHours', min: 1, max: 720, value: 24, required: true });
    const reuseCheck = el('input', { type: 'checkbox', id: 'new-key-reuse', name: 'reusable' });
    const errBox = el('div', { class: 'callout error icon-start', role: 'alert', tabindex: '-1', hidden: true });
    const status = el('p', { role: 'status', class: 'field-hint' });
    const cancel = el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, translateMessage("Cancel"));
    const submit = el('button', { type: 'submit', class: 'btn primary btn-key icon-start' }, translateMessage("Generate key"));

    const presetBtns = ttlPresets.map(([hours, text]) => el('button', {
      type: 'button',
      class: 'preset-chip',
      'aria-pressed': hours === 24 ? 'true' : 'false',
      onClick: () => {
        ttlIn.value = String(hours);
        syncPresetHighlight();
      },
    }, text));
    const syncPresetHighlight = () => {
      const val = Number(ttlIn.value);
      presetBtns.forEach((btn, i) => btn.setAttribute('aria-pressed', ttlPresets[i][0] === val ? 'true' : 'false'));
    };
    ttlIn.addEventListener('input', syncPresetHighlight);

    const form = el('form', {
      class: 'form-stack', method: 'post',
      onSubmit: async (e) => {
        e.preventDefault();
        await runDialogSubmit(form, [submit, cancel, labelIn, ttlIn, reuseCheck, ...presetBtns], async () => {
          errBox.hidden = true;
          status.textContent = translateMessage("Generating key…");
          try {
            const created = await api('keys', {
              method: 'POST',
              body: { label: labelIn.value.trim(), ttlHours: Number(ttlIn.value), reusable: reuseCheck.checked },
            });
            const dialog = form.closest('dialog');
            if (dialog?.open) showCreatedKey(created.key, dialog);
            loadKeys();
            refreshGlobal();
          } catch (err) {
            errBox.textContent = err.message;
            errBox.hidden = false;
            errBox.focus();
          } finally {
            status.textContent = '';
          }
        });
      },
    },
      errBox,
      el('div', { class: 'field' }, el('label', { for: 'new-key-label' }, translateMessage("Note (required)")), labelIn),
      el('div', { class: 'field' },
        el('label', { for: 'new-key-ttl' }, translateMessage("Validity in hours (1–720)")),
        ttlIn,
        el('div', { class: 'preset-row' }, ...presetBtns),
        el('p', { class: 'field-hint' }, translateMessage("An enrollment key permits a join request. A signed authorization grants access to the data plane.")),
      ),
      el('label', { class: 'checkbox-row', for: 'new-key-reuse' },
        reuseCheck,
        el('span', {}, translateMessage("Allow reuse until expiry. Leave unchecked for a single-use key.")),
      ),
      status,
      el('div', { class: 'form-actions' }, cancel, submit),
    );
    openModal(translateMessage("Create enrollment key"), form, { closedBy: 'closerequest' });
  }

  function showCreatedKey(key, dialog) {
    const reveal = el('div', { class: 'form-stack' },
      callout('warn', translateMessage("Copy the key now. You cannot view it again after closing this dialog.")),
      el('div', { class: 'field' },
        el('strong', {}, translateMessage("Enrollment key")),
        copyableCode(key, translateMessage("Copy new enrollment key")),
      ),
      el('div', { class: 'field' },
        el('strong', {}, translateMessage("Node join command. Replace <CENTER_NODE_URL> with the center's node listener URL.")),
        terminalSnippet(`acktierd up --server "<CENTER_NODE_URL>" --auth-key "${key}"`, translateMessage("Copy node join command")),
      ),
      el('div', { class: 'form-actions' },
        el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, translateMessage("Close")),
      ),
    );
    dialog.addEventListener('close', () => reveal.replaceChildren(), { once: true });
    openModal(translateMessage("Enrollment key created"), reveal, { closedBy: 'closerequest' });
    reveal.querySelector('.copy-button').focus();
  }

  async function loadKeys() {
    const seq = ++keyLoad;
    keysMount.setAttribute('aria-busy', 'true');
    try {
      const fresh = await api('keys');
      if (seq !== keyLoad || !container.isConnected) return;
      keys = fresh;
      renderKeys();
    } catch (err) {
      if (seq === keyLoad && container.isConnected) keysMount.replaceChildren(callout('error', err.message));
    } finally {
      if (seq === keyLoad) keysMount.removeAttribute('aria-busy');
    }
  }

  function renderKeys() {
    if (!keys) return;
    if (keys.length === 0) {
      keysMount.replaceChildren(el('div', { class: 'empty-state' }, translateMessage("No enrollment keys yet. Create a time-limited key to start.")));
      return;
    }
    const items = keys.filter((key) => (!keyStatus.value || key.state === keyStatus.value)
      && `${key.label || ''} ${key.id}`.toLowerCase().includes(keyQuery));
    if (items.length === 0) {
      keysMount.replaceChildren(el('div', { class: 'empty-state' }, translateMessage("No enrollment keys match the filters.")));
      return;
    }
    keysMount.replaceChildren(
      el('div', { class: 'table-wrapper', tabindex: '0', role: 'region', 'aria-labelledby': 'keys-cap' },
        el('table', { class: 'tbl-keys' },
          el('caption', { id: 'keys-cap' }, translateMessage("Enrollment keys ({0}). Plaintext is shown only at creation.", items.length)),
          el('thead', {}, el('tr', {},
            el('th', { scope: 'col' }, translateMessage("Note and ID")),
            el('th', { scope: 'col' }, translateMessage("Status")),
            el('th', { scope: 'col' }, translateMessage("Type and uses")),
            el('th', { scope: 'col' }, translateMessage("Expires")),
            el('th', { scope: 'col' }, translateMessage("Actions")),
          )),
          el('tbody', {}, items.map((k) => {
            const [stText, stKind] = keyStateMeta[k.state] || [k.state, 'neutral'];
            return el('tr', {},
              el('th', { scope: 'row' },
                el('div', {}, k.label || translateMessage("Not provided")),
                el('code', { class: 'muted' }, k.id),
              ),
              el('td', {}, badge(stText, stKind)),
              el('td', {}, el('span', { class: 'chip' }, k.reusable ? translateMessage("Reusable") : translateMessage("Single use")), translateMessage(" · {0} use(s)", k.usedCount)),
              el('td', {}, fmtTime(k.expiresAt)),
              el('td', {}, k.state === 'active'
                ? el('button', {
                  type: 'button', class: 'btn danger sm btn-trash icon-start',
                   onClick: async (event) => {
                     const button = event.currentTarget;
                     const ok = await confirmModal({
                      title: translateMessage("Revoke enrollment key"),
                      message: translateMessage("Revoke enrollment key {0} now?", k.label || k.id),
                      detail: translateMessage("This key can no longer submit requests. Signed memberships stay active."),
                      confirmText: translateMessage("Confirm revocation"),
                     });
                     if (!ok || !container.isConnected) return;
                     button.disabled = true;
                     try {
                       await api(`keys/${encodeURIComponent(k.id)}/revoke`, { method: 'POST' });
                       toast(translateMessage("Enrollment key revoked"));
                       await loadKeys();
                       refreshGlobal();
                     } catch (err) {
                       toast(err.message);
                     } finally {
                       button.disabled = false;
                     }
                  },
                }, translateMessage("Revoke"))
                : '—'),
            );
          })),
        ),
      ),
    );
  }

  async function loadDelegation() {
    const d = await api('delegation');
    if (!container.isConnected) return;
    const fileIn = el('input', {
      type: 'file', id: 'controller-trust-file', accept: '.json,application/json',
      onChange: async () => {
        const f = fileIn.files?.[0];
        if (!f) return;
        fileIn.removeAttribute('aria-invalid');
        try {
          const ct = await readPublicArtifact(f, 'controller');
          if (fileIn.files?.[0] !== f) return;
          fileIn.disabled = true;
          await api('delegation', { method: 'PUT', body: ct });
          toast(translateMessage("Controller API delegation enabled"));
          await loadDelegation();
        } catch (err) {
          if (fileIn.files?.[0] === f) {
            fileIn.setAttribute('aria-invalid', 'true');
            toast(err.message);
          }
        } finally {
          if (fileIn.files?.[0] === f) {
            fileIn.value = '';
            fileIn.disabled = false;
          }
        }
      },
    });

    delegMount.replaceChildren(
      el('div', { class: 'toolbar-row between' },
        el('div', { class: 'toolbar-row' },
          el('h2', {}, translateMessage("Controller API delegation")),
          d.enabled ? badge(translateMessage("Delegated"), 'ok') : badge(translateMessage("Disabled"), 'neutral'),
        ),
        d.enabled
          ? el('button', {
            type: 'button', class: 'btn danger sm btn-trash icon-start',
            onClick: async () => {
              const ok = await confirmModal({
                title: translateMessage("Revoke controller delegation"),
                message: translateMessage("Revoke controller API delegation now?"),
                detail: translateMessage("The current controller credential expires immediately. Published policies and node connections stay active."),
                confirmText: translateMessage("Confirm delegation revocation"),
              });
               if (!ok || !container.isConnected) return;
               try {
                 await api('delegation', { method: 'DELETE' });
                 toast(translateMessage("Delegation revoked. The previous API credential is invalid."));
                 await loadDelegation();
               } catch (err) {
                 toast(err.message);
               }
            },
          }, translateMessage("Revoke delegation"))
          : null,
      ),
      el('p', { class: 'muted' },
        translateMessage("The management listener requires an Ed25519 challenge signature for each request. On the controller, run "),
        el('code', {}, 'acktierd owner controller-init --dir ./data/owner'),
        translateMessage(" to export the public "),
        el('code', {}, 'controller-trust.json'),
        translateMessage(". This credential is separate from the policy signing key."),
      ),
      d.enabled
        ? el('dl', { class: 'kv-grid' },
          el('div', {}, el('dt', {}, translateMessage("Pinned controller management public key")), el('dd', {}, copyableCode(d.publicKey, translateMessage("Copy controller management public key"), true))),
          el('div', {}, el('dt', {}, translateMessage("Delegation note")), el('dd', {}, d.label || '—')),
          el('div', {}, el('dt', {}, translateMessage("Updated")), el('dd', {}, fmtTime(d.updatedAt))),
        )
        : null,
      el('div', { class: 'field' },
        el('label', { for: 'controller-trust-file' }, d.enabled ? translateMessage("Rotate the controller key with controller-trust.json") : translateMessage("Upload controller-trust.json to enable delegation")),
        makeDropzone(fileIn, translateMessage("Select or drop controller-trust.json"), translateMessage("The browser validates the public delegation file and rejects private keys locally.")),
      ),
    );
  }

  // Password Change Card
  const curPw = el('input', { type: 'password', id: 'pw-current', name: 'current', autocomplete: 'current-password', required: true, placeholder: translateMessage("Enter current password") });
  const nextPw = el('input', { type: 'password', id: 'pw-next', name: 'next', autocomplete: 'new-password', minlength: 12, maxlength: 256, required: true, placeholder: translateMessage("At least 12 characters") });
  const pwMsg = el('div', { role: 'status', hidden: true });
  const updatePassword = el('button', { type: 'submit', class: 'btn secondary btn-check icon-start' }, translateMessage("Update password and revoke other sessions"));
  const pwForm = el('form', {
    class: 'form-stack', method: 'post', 'aria-labelledby': 'password-settings-heading',
    onSubmit: async (e) => {
      e.preventDefault();
      if (updatePassword.disabled) return;
      updatePassword.disabled = curPw.disabled = nextPw.disabled = true;
      pwMsg.hidden = true;
      try {
        const session = await api('password', {
          method: 'POST',
          body: { current: curPw.value, next: nextPw.value },
        });
        setSessionCSRF(session.csrf);
        curPw.value = '';
        nextPw.value = '';
        pwMsg.className = 'callout ok icon-start';
        pwMsg.textContent = translateMessage("Administrator password updated and stored as an Argon2id hash. Other sessions were revoked.");
        pwMsg.hidden = false;
      } catch (err) {
        pwMsg.className = 'callout error icon-start';
        pwMsg.textContent = err.message;
        pwMsg.hidden = false;
      } finally {
        updatePassword.disabled = curPw.disabled = nextPw.disabled = false;
      }
    },
  },
    pwMsg,
    el('div', { class: 'form-row' },
      el('div', { class: 'field' }, el('label', { for: 'pw-current' }, translateMessage("Current administrator password")), curPw),
      el('div', { class: 'field' }, el('label', { for: 'pw-next' }, translateMessage("New password (12–256 characters)")), nextPw),
    ),
    el('div', { class: 'form-actions' }, updatePassword),
  );

  const tabs = [
    { id: 'keys', title: translateMessage("Enrollment keys"), content: el('section', { class: 'card form-stack' },
      el('div', { class: 'toolbar-row between' },
        el('h2', {}, translateMessage("Enrollment keys")),
        el('button', { type: 'button', class: 'btn primary btn-key icon-start', onClick: openCreateKeyModal }, translateMessage("Generate enrollment key")),
      ),
      el('p', { class: 'muted' }, translateMessage("An enrollment key permits a join request. A signed authorization grants access to the data plane.")),
      el('search', { class: 'toolbar-row between', 'aria-label': translateMessage("Search enrollment keys") },
        keySearch, el('div', { class: 'toolbar-row' }, keyStatus)),
      keysMount,
    ) },
    { id: 'delegation', title: translateMessage("Controller API delegation"), content: el('section', { class: 'card form-stack' }, delegMount) },
    { id: 'password', title: translateMessage("Administrator password"), content: el('section', { class: 'card form-stack' },
      el('h2', { id: 'password-settings-heading' }, translateMessage("Change Web administrator password")),
      el('p', { class: 'muted' }, translateMessage("The Web password is separate from controller credentials and node tokens. The center stores a salted Argon2id hash.")),
      pwForm,
    ) },
  ];

  container.replaceChildren(
    el('header', { class: 'page-head' },
      el('div', {},
        el('h1', {}, translateMessage("Settings")),
        el('p', {}, translateMessage("Manage device enrollment, controller access, and the administrator password.")),
      ),
      el('a', { class: 'btn secondary', href: '#audit' }, translateMessage("View full audit log")),
    ),
    buildTabs(translateMessage("Settings"), tabs, tabs.find((tab) => tab.id === initialTab)?.id).root,
  );

  await Promise.all([loadKeys(), loadDelegation().catch((err) => delegMount.replaceChildren(callout('error', err.message)))]);
}
