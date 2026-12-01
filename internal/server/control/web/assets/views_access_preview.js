import { api, badge, callout, draftRevisionPath, el } from './api.js';
import { translateMessage as t } from './i18n.js';

function decisionCell(decision) {
  if (!decision) return el('td', {}, '—');
  const allowed = decision.action === 'accept';
  return el('td', {},
    badge(allowed ? t('Allow') : t('Deny'), allowed ? 'ok' : 'err'),
    el('div', { class: 'field-hint' }, decision.rule ? t('Policy rule #{0}', decision.rule)
      : decision.compiled ? t('Compiled rule #{0}', decision.compiled) : t('Default deny')),
  );
}

export function renderAccessPreview(published, draft) {
  if (!draft && !published) return callout('warn', t('No signed authorization published.'));
  const members = (draft ? draft.policy.members : published.members) || [];
  const addresses = new Map();
  for (const member of [...members, ...(draft ? published?.members || [] : [])]) {
    for (const ip of [member.ipv4, member.ipv6]) {
      if (ip && !addresses.has(ip)) addresses.set(ip, member.name);
    }
  }
  const endpoint = draft ? draftRevisionPath(draft, '/preview-access') : 'policy/preview-access';
  const addressAttrs = { type: 'text', list: 'access-preview-addresses', spellcheck: 'false', autocapitalize: 'none', autocorrect: 'off' };
  const source = el('input', {
    ...addressAttrs, id: 'access-preview-source', name: 'source', required: true,
    value: addresses.keys().next().value || '', placeholder: '10.77.77.10',
  });
  const destination = el('input', {
    ...addressAttrs, id: 'access-preview-destination', name: 'destination',
    placeholder: t('Leave blank to check other members'),
  });
  const protocol = el('select', { id: 'access-preview-protocol', name: 'protocol' },
    ['tcp', 'udp', 'icmp', 'gre'].map((name) => el('option', { value: name }, name.toUpperCase())),
  );
  const port = el('input', {
    id: 'access-preview-port', name: 'port', type: 'number', min: 1, max: 65535, required: true, value: 443,
  });
  const submit = el('button', { type: 'submit', class: 'btn primary' }, t('Run preview'));
  const output = el('div', { class: 'form-stack' });
  const status = el('p', { role: 'status', class: 'field-hint' });
  let request;
  let input;

  function reset() {
    request?.abort();
    request = null;
    submit.disabled = false;
    port.disabled = !['tcp', 'udp'].includes(protocol.value);
    port.required = !port.disabled;
    status.textContent = '';
    output.replaceChildren();
  }

  async function load(page) {
    request?.abort();
    request = new AbortController();
    const { signal } = request;
    submit.disabled = true;
    status.textContent = t('Checking access…');
    output.replaceChildren();
    try {
      const data = await api(endpoint, { method: 'POST', body: { ...input, page }, signal });
      if (!form.isConnected) return;
      const compare = data.hasPublished;
      status.textContent = t('{0} result(s) · Page {1} of {2}', data.total, data.page, data.pages);
      if (data.publishedExpired) output.append(callout('warn', t('Published authorization expired. The table shows its ACL rules.')));
      if (!data.items.length) {
        output.append(el('div', { class: 'empty-state' }, t('No other members use that address family. Enter a destination address to check it.')));
        return;
      }
      output.append(el('div', { class: 'table-wrapper', tabindex: '0', role: 'region', 'aria-labelledby': 'access-preview-caption' },
        el('table', { class: 'tbl-access-preview', 'data-published': compare ? 'true' : null },
          el('caption', { id: 'access-preview-caption' }, t('New connections from {0}', input.source)),
          el('thead', {}, el('tr', {},
            el('th', { scope: 'col' }, t('Destination')),
            compare ? el('th', { scope: 'col' }, t('Published policy')) : null,
            draft ? el('th', { scope: 'col' }, t('Draft policy')) : null,
          )),
          el('tbody', {}, data.items.map((item) => el('tr', {},
            el('th', { scope: 'row' }, item.name ? el('div', {}, item.name) : null, el('code', { class: 'breakable' }, item.ip)),
            compare ? decisionCell(item.published) : null,
            draft ? decisionCell(item.draft) : null,
          ))),
        ),
      ));
      if (data.pages > 1) output.append(el('div', { class: 'toolbar-row' },
        el('button', { type: 'button', class: 'btn secondary sm', disabled: data.page <= 1, onClick: () => load(data.page - 1) }, t('Previous')),
        el('button', { type: 'button', class: 'btn secondary sm', disabled: data.page >= data.pages, onClick: () => load(data.page + 1) }, t('Next')),
      ));
    } catch (err) {
      if (signal.aborted || !form.isConnected) return;
      status.textContent = '';
      output.append(el('div', { class: 'callout error icon-start', role: 'alert' }, err.message));
    } finally {
      if (!signal.aborted) submit.disabled = false;
    }
  }

  const field = (label, node) => el('div', { class: 'field' }, el('label', { for: node.id }, label), node);
  const quickPorts = el('div', { class: 'access-port-presets' },
    el('span', { class: 'muted' }, t('Quick ports')),
    [
      ['SSH · 22', 'tcp', 22],
      ['HTTP · 80', 'tcp', 80],
      ['HTTPS · 443', 'tcp', 443],
      ['8443', 'tcp', 8443],
      ['ICMP', 'icmp', 0],
    ].map(([label, protoValue, portValue]) => el('button', {
      type: 'button',
      class: 'port-preset-btn',
      onClick: () => {
        protocol.value = protoValue;
        if (portValue) port.value = String(portValue);
        reset();
      },
    }, label)),
  );
  const form = el('form', {
    class: 'form-stack', method: 'post', 'aria-labelledby': 'access-preview-title', onInput: reset, onChange: reset,
    onSubmit: (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      input = { source: source.value.trim(), destination: destination.value.trim(), protocol: protocol.value, port: port.disabled ? 0 : Number(port.value) };
      load(1);
    },
  },
    el('h3', { id: 'access-preview-title' }, t('Preview access')),
    el('p', { class: 'muted' }, t('Check the ACL for a new connection. No network traffic is sent. Device authorization, connectivity, and established return traffic are separate.')),
    el('p', { class: 'field-hint' }, t('Pick or enter a source IP. Leave the destination blank to check other members of the same address family.')),
    el('div', { class: 'management-filter-grid' },
      field(t('Source address'), source),
      field(t('Destination address'), destination),
      field(t('Protocol'), protocol),
      field(t('Destination port'), port),
    ),
    quickPorts,
    el('datalist', { id: 'access-preview-addresses' }, [...addresses].map(([ip, name]) => el('option', { value: ip, label: name }))),
    el('div', { class: 'toolbar-row' }, submit, status),
  );
  return el('section', { class: 'form-stack access-preview' }, form, output);
}
