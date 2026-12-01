import { translateMessage } from './i18n.js';
import { translateCenterMessage } from './center_messages.js';
import { api, badge, createSearchInput, downloadFile, el, fmtTime, toast } from './api.js';

function localDayBound(date, days = 0) {
  if (!date) return '';
  if (globalThis.Temporal) {
    return Temporal.PlainDate.from(date).add({ days }).toZonedDateTime(Temporal.Now.timeZoneId()).toInstant().toString();
  }
  const [year, month, day] = date.split('-').map(Number);
  const local = new Date(0);
  local.setHours(0, 0, 0, 0);
  local.setFullYear(year, month - 1, day + days);
  return local.toISOString();
}

export function renderAuditRow({ at, actor, action, target = '', result, detail = '' }) {
  // Leave the stored audit intact. Hide only the server-generated snapshot references.
  const subject = action === 'authorization.publish' && /^v\d+$/.test(target) ? translateMessage("Authorization snapshot") : target;
  const note = action.startsWith('draft.') ? detail.replace(/^base=v\d+(?: +|$)/, '') : detail;
  return el('tr', {},
    el('th', { scope: 'row', class: 'mono' }, el('time', { datetime: at }, fmtTime(at))),
    el('td', {}, actor || '—'),
    el('td', {}, el('code', { class: 'chip' }, action)),
    el('td', {}, subject ? el('code', { class: 'breakable' }, subject) : '—'),
    el('td', {}, badge(result === 'success' ? translateMessage("Success") : translateMessage("Failure"), result === 'success' ? 'ok' : 'err'), note ? ` ${translateCenterMessage(note)}` : ''),
  );
}

export async function renderAudit(container) {
  const size = 20;
  let page = 1;
  let query = '';
  let request;
  let displayedParams;
  const mount = el('div', {}, el('p', { role: 'status', class: 'muted' }, translateMessage("Loading audit events…")));
  const pagination = el('div', { class: 'toolbar-row between' });
  const exportButton = el('button', { type: 'button', class: 'btn secondary btn-download icon-start', disabled: true,
    onClick: async () => {
      if (!displayedParams) return;
      const params = new URLSearchParams(displayedParams);
      params.set('format', 'json');
      try {
        await downloadFile(`audit?${params}`, 'acktier-audit.json');
      } catch (err) {
        toast(err.message);
      }
    },
  }, translateMessage("Export filtered JSON"));
  const search = createSearchInput({
    placeholder: translateMessage("Filter by action, actor, or details…"),
    ariaLabel: translateMessage("Filter audit events"),
    onSearch: (value) => {
      query = value;
      page = 1;
      load();
    },
  });
  const result = el('select', {
    'aria-label': translateMessage("Filter audit results"),
    onChange: () => { page = 1; load(); },
  },
    el('option', { value: '' }, translateMessage("All results")),
    el('option', { value: 'success' }, translateMessage("Success")),
    el('option', { value: 'failure' }, translateMessage("Failure")),
  );
  const action = el('select', { id: 'audit-action', onChange: applyFilters });
  const actor = el('select', { id: 'audit-actor', onChange: applyFilters });
  const startDate = el('input', { id: 'audit-start', type: 'date', max: '9999-12-30', onChange: applyFilters });
  const endDate = el('input', { id: 'audit-end', type: 'date', max: '9999-12-30', onChange: applyFilters });

  function applyFilters() {
    page = 1;
    load();
  }

  function updateOptions(select, values, label) {
    const selected = select.value;
    const options = new Set(values || []);
    if (selected) options.add(selected);
    select.replaceChildren(el('option', { value: '' }, label),
      ...[...options].map((value) => el('option', { value }, value)));
    select.value = selected;
  }

  updateOptions(action, [], translateMessage("All actions"));
  updateOptions(actor, [], translateMessage("All actors"));

  async function load() {
    if (!container.isConnected) return;
    request?.abort();
    request = new AbortController();
    const { signal } = request;
    displayedParams = null;
    exportButton.disabled = true;
    mount.setAttribute('aria-busy', 'true');
    for (const button of pagination.querySelectorAll('button')) button.disabled = true;
    try {
      const from = localDayBound(startDate.value);
      const until = localDayBound(endDate.value, 1);
      if (!startDate.validity.valid || !endDate.validity.valid || (startDate.value && endDate.value && startDate.value > endDate.value)) {
        throw new Error(translateMessage("Choose a valid audit date range."));
      }
      const params = new URLSearchParams({ q: query, result: result.value, action: action.value, actor: actor.value, from, until });
      const pageParams = new URLSearchParams(params);
      pageParams.set('page', String(page));
      pageParams.set('size', String(size));
      const data = await api(`audit?${pageParams}`, { signal });
      if (!container.isConnected) return;
      displayedParams = params;
      exportButton.disabled = data.total === 0;
      updateOptions(action, data.filters?.actions, translateMessage("All actions"));
      updateOptions(actor, data.filters?.actors, translateMessage("All actors"));
      mount.replaceChildren((data.items || []).length
        ? el('div', { class: 'table-wrapper', tabindex: '0', role: 'region', 'aria-labelledby': 'audit-cap' },
          el('table', { class: 'tbl-audit' },
            el('caption', { id: 'audit-cap' }, translateMessage("Security audit events ({0})", data.total)),
            el('thead', {}, el('tr', {}, ["Time", "Actor", "Action", "Target", "Result and details"]
              .map((text) => el('th', { scope: 'col' }, translateMessage(text))))),
            el('tbody', {}, data.items.map(renderAuditRow)),
          ),
        )
        : el('div', { class: 'empty-state' }, translateMessage("No matching audit events.")));
      const lastPage = Math.max(1, Math.ceil(data.total / size));
      pagination.replaceChildren(
        el('span', { class: 'muted', role: 'status' }, translateMessage("{0} total · Page {1} of {2}", data.total, page, lastPage)),
        el('div', { class: 'toolbar-row' },
          el('button', { type: 'button', class: 'btn secondary sm', disabled: page <= 1,
            onClick: () => { page--; load(); } }, translateMessage("Previous")),
          el('button', { type: 'button', class: 'btn secondary sm', disabled: page >= lastPage,
            onClick: () => { page++; load(); } }, translateMessage("Next")),
        ),
      );
    } catch (err) {
      if (signal.aborted || !container.isConnected) return;
      mount.replaceChildren(el('div', { class: 'callout error icon-start', role: 'alert' }, err.message));
      pagination.replaceChildren();
    } finally {
      if (!signal.aborted) mount.removeAttribute('aria-busy');
    }
  }

  const field = (label, input) => el('div', { class: 'field' }, el('label', { for: input.id }, label), input);
  const clear = el('button', {
    type: 'button', class: 'btn ghost sm',
    onClick: () => {
      action.value = actor.value = startDate.value = endDate.value = '';
      applyFilters();
    },
  }, translateMessage("Clear advanced filters"));
  container.replaceChildren(
    el('header', { class: 'page-head' }, el('div', {},
      el('h1', {}, translateMessage("Audit logs")),
      el('p', {}, translateMessage("See who changed the network, what they changed, and when.")),
    ), exportButton),
    el('section', { class: 'card form-stack' },
      el('search', { class: 'toolbar-row between', 'aria-label': translateMessage("Filter audit events") },
        search, el('div', { class: 'toolbar-row' }, result)),
      el('details', { class: 'management-filters' },
        el('summary', {}, translateMessage("Audit filters")),
        el('div', { class: 'management-filter-grid' },
          field(translateMessage("Action"), action),
          field(translateMessage("Actor"), actor),
          field(translateMessage("From date"), startDate),
          field(translateMessage("Through date"), endDate),
        ),
        el('div', { class: 'toolbar-row between' },
          el('p', { class: 'field-hint' }, translateMessage("Dates include the full day in your local time zone.")),
          clear,
        ),
      ),
      mount,
      pagination,
    ),
  );
  await load();
}
