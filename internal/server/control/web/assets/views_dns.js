import { api, badge, callout, draftRevisionPath, el } from './api.js';
import { translateCenterMessage } from './center_messages.js';
import { translateMessage } from './i18n.js';

export function renderPublishedDNS(active) {
  const snap = active.snapshot;
  if (!snap) {
    return el('section', { class: 'card form-stack' },
      el('h2', {}, translateMessage("Published DNS settings")),
      el('p', { class: 'muted' }, translateMessage("No signed DNS settings have been published.")),
    );
  }
  const dns = snap.dns || {};
  const addresses = (entries) => entries.length
    ? el('div', { class: 'chip-list' }, entries.map((value) => el('code', { class: 'chip breakable' }, value)))
    : translateMessage("None configured");
  const fact = (label, value) => el('div', {}, el('dt', {}, label), el('dd', {}, value || '—'));
  return el('section', { class: 'card form-stack' },
    el('div', { class: 'toolbar-row between' },
      el('h2', {}, translateMessage("Published DNS settings")),
      active.authorization?.expired ? badge(translateMessage("Expired"), 'err') : null,
    ),
    el('dl', { class: 'kv-grid' },
      fact('MagicDNS', badge(dns.enableMagicDNS ? translateMessage("Enabled") : translateMessage("Disabled"), dns.enableMagicDNS ? 'ok' : 'neutral')),
      fact(translateMessage("MagicDNS suffix"), dns.magicDNSSuffix || (dns.enableMagicDNS ? 'ack.internal' : '')),
      fact(translateMessage("Nameservers"), addresses(dns.nameservers || [])),
      fact(translateMessage("Signed STUN addresses"), addresses([snap.stunAddr, snap.stunAltAddr].filter(Boolean))),
    ),
  );
}

export function renderDNSDraft(draft, analysis, { onSaved, onReload }) {
  const policy = draft.policy;
  const initialDNS = policy.dns || {};
  const identifierAttrs = { autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false' };
  const enable = el('input', { type: 'checkbox', id: 'draft-dns-enabled', name: 'enableMagicDNS', checked: Boolean(initialDNS.enableMagicDNS) });
  const suffix = el('input', {
    ...identifierAttrs, id: 'draft-dns-suffix', type: 'text', name: 'magicDNSSuffix',
    value: initialDNS.magicDNSSuffix || '', placeholder: 'ack.internal',
  });
  const nameservers = el('textarea', {
    ...identifierAttrs, id: 'draft-dns-nameservers', class: 'dns-nameservers', name: 'nameservers', rows: 3,
    'aria-describedby': 'draft-dns-nameserver-hint',
  }, (initialDNS.nameservers || []).join('\n'));
  const primary = el('input', { ...identifierAttrs, id: 'draft-stun-primary', type: 'text', name: 'stunAddr', value: policy.stunAddr || '' });
  const secondary = el('input', { ...identifierAttrs, id: 'draft-stun-secondary', type: 'text', name: 'stunAltAddr', value: policy.stunAltAddr || '' });
  const controls = [enable, suffix, nameservers, primary, secondary];
  const submit = el('button', { type: 'submit', class: 'btn primary btn-check icon-start', disabled: true }, translateMessage("Save DNS / STUN to draft"));
  const status = el('p', { role: 'status', class: 'field-hint' });
  const error = el('div', { class: 'callout error icon-start', role: 'alert', hidden: true, tabindex: '-1' });
  const reload = el('button', { type: 'button', class: 'btn secondary sm', hidden: true, onClick: onReload }, translateMessage("Reload latest draft"));
  let saving = false;
  let stale = false;

  const nameserverList = () => nameservers.value.split(/[\n,]/).map((value) => value.trim()).filter(Boolean);
  const values = () => [enable.checked, suffix.value.trim(), nameserverList().join('\n'), primary.value.trim(), secondary.value.trim()];
  const original = values();
  const hasChanges = () => values().some((value, i) => value !== original[i]);
  const sync = () => {
    const dirty = hasChanges();
    form.toggleAttribute('data-dns-dirty', dirty);
    form.toggleAttribute('data-dns-saving', saving);
    submit.disabled = saving || stale || !dirty;
    status.textContent = saving ? translateMessage("Validating and saving…")
      : dirty ? translateMessage("Unsaved changes") : translateMessage("No changes to save");
  };
  const field = (label, input, hint) => el('div', { class: 'field' }, el('label', { for: input.id }, label), input, hint);
  const form = el('form', {
    class: 'card form-stack', method: 'post', 'aria-labelledby': 'draft-dns-title',
    onInput: () => {
      if (!stale) error.hidden = true;
      sync();
    },
    onSubmit: async (event) => {
      event.preventDefault();
      if (saving || stale || !hasChanges()) return;
      saving = true;
      error.hidden = true;
      sync();
      const [enableMagicDNS, magicDNSSuffix, , stunAddr, stunAltAddr] = values();
      const next = {
        ...policy,
        dns: { ...initialDNS, enableMagicDNS, magicDNSSuffix, nameservers: nameserverList() },
        stunAddr,
        stunAltAddr,
      };
      for (const input of controls) input.disabled = true;
      try {
        const saved = await api(draftRevisionPath(draft), {
          method: 'PUT', body: { note: draft.note || '', policy: next, requireValid: analysis.valid },
        });
        onSaved(saved);
      } catch (err) {
        stale = err.code === 'draft_changed';
        reload.hidden = !stale;
        error.textContent = err.message;
        error.hidden = false;
        error.focus();
      } finally {
        saving = false;
        for (const input of controls) input.disabled = false;
        sync();
      }
    },
  },
    el('div', { class: 'toolbar-row between' },
      el('h2', { id: 'draft-dns-title', tabindex: '-1' }, draft.name),
      badge(translateMessage("Unsigned draft"), 'neutral'),
    ),
    el('p', { class: 'muted' }, translateMessage("DNS changes take effect after the owner signs and publishes the draft.")),
    !analysis.valid ? callout('warn', translateCenterMessage(analysis.issues?.find((issue) => issue.level === 'error')?.message)
      || translateMessage("Errors found")) : null,
    el('fieldset', { class: 'settings-group' },
      el('legend', {}, 'MagicDNS'),
      el('label', { class: 'checkbox-row', for: enable.id }, enable, el('span', {}, translateMessage("Enable MagicDNS"))),
      field(translateMessage("MagicDNS suffix"), suffix),
    ),
    el('fieldset', { class: 'settings-group' },
      el('legend', {}, translateMessage("Nameservers")),
      field(translateMessage("Upstream DNS servers"), nameservers, el('p', { class: 'field-hint', id: 'draft-dns-nameserver-hint' },
        translateMessage("One IP address or hostname per line, optionally with a port. The default port is 53."))),
    ),
    el('fieldset', { class: 'settings-group' },
      el('legend', {}, translateMessage("Signed STUN addresses")),
      el('div', { class: 'form-row' },
        field(translateMessage("Primary STUN (literal IP:port)"), primary),
        field(translateMessage("Secondary STUN (literal IP:port)"), secondary),
      ),
    ),
    error,
    el('div', { class: 'toolbar-row between' },
      status,
      el('div', { class: 'toolbar-row' },
        reload,
        el('a', { class: 'btn secondary', href: `#policy/${encodeURIComponent(draft.id)}/review` }, translateMessage("Review and export")),
        submit,
      ),
    ),
  );
  sync();
  return form;
}
