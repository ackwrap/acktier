import { api, badge, callout, closeModal, draftRevisionPath, el, openModal, runDialogSubmit, toast } from './api.js';
import { translateMessage as t } from './i18n.js';

const newDraft = '__new__';
const isExitRoute = (prefix) => prefix.endsWith('/0');

export function renderDeviceRoutes(detail, navTo) {
  const advertised = new Set(detail.reported?.advertisedRoutes);
  const published = new Set(detail.signed?.routes);
  const routes = [...new Set([...published, ...advertised])];
  const status = (route) => [
    advertised.has(route) ? badge(t('Reported by device'), 'neutral') : null,
    published.has(route) ? badge(t('Approved in published policy'), 'ok') : badge(t('Not approved'), 'warn'),
  ];
  function group(title, prefixes) {
    if (!prefixes.length) return null;
    return el('div', { class: 'form-stack' },
      el('h4', {}, title),
      el('ul', { class: 'device-route-list' }, prefixes.map((route) => el('li', { class: 'toolbar-row' },
        el('code', { class: 'chip' }, route), status(route),
      ))),
    );
  }
  return el('section', { class: 'device-routes form-stack' },
    el('div', { class: 'toolbar-row between' },
      el('h3', {}, t('Subnet and exit routes')),
      detail.signed && !detail.flags?.revoked ? el('button', {
        type: 'button', class: 'btn secondary sm',
        onClick: () => openRouteEditor(detail, navTo, { advertised, published }),
      }, t('Edit route settings')) : null,
    ),
    routes.length ? el('div', { class: 'split-grid' },
      group(t('Subnet routes'), routes.filter((route) => !isExitRoute(route))),
      group(t('Exit routes'), routes.filter(isExitRoute)),
    ) : el('p', { class: 'muted' }, t('This device has no published or reported routes.')),
    detail.flags?.unadvertisedRoutes?.length ? callout('warn', t('The active snapshot approves subnet {0}, but the node did not advertise it in its latest heartbeat.',
      detail.flags.unadvertisedRoutes.join(', '))) : null,
  );
}

export function openRouteEditor(detail, navTo, routesInfo) {
  const advertised = routesInfo?.advertised || new Set(detail.reported?.advertisedRoutes);
  const published = routesInfo?.published || new Set(detail.signed?.routes);
  const name = detail.signed.name;
  const select = el('select', { id: 'route-draft-id', name: 'draft', autofocus: true, disabled: true });
  const choices = el('div', { class: 'form-stack' });
  const status = el('p', { class: 'field-hint', role: 'status' });
  const error = el('div', { class: 'callout error icon-start', role: 'alert', tabindex: '-1', hidden: true });
  const reload = el('button', { type: 'button', class: 'btn secondary', hidden: true, onClick: () => loadDraft() }, t('Reload latest draft'));
  const cancel = el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, t('Cancel'));
  const save = el('button', { type: 'submit', class: 'btn primary btn-check icon-start', disabled: true }, t('Save to policy draft'));
  const open = () => form.closest('dialog')?.open;
  let draft;
  let original;
  let checks = [];
  let version = 0;
  let stale = false;

  function showError(err) {
    if (!open()) return;
    error.textContent = err.message;
    error.hidden = false;
    error.focus();
  }

  function sync() {
    const changed = checks.some((input) => input.checked !== original.has(input.value));
    save.disabled = stale || !changed;
    status.textContent = changed ? t('Unsaved changes') : '';
  }

  function showRoutes(member) {
    checks = [];
    choices.replaceChildren();
    if (!member) {
      choices.append(callout('warn', t('This device is not in the selected draft. Choose a draft that includes it.')));
      return;
    }
    original = new Set(member.routes);
    const prefixes = [...new Set([...advertised, ...published, ...original])];
    for (const [title, routes] of [[t('Subnet routes'), prefixes.filter((route) => !isExitRoute(route))],
      [t('Exit routes'), prefixes.filter(isExitRoute)]]) {
      if (!routes.length) continue;
      choices.append(el('fieldset', { class: 'settings-group' }, el('legend', {}, title), routes.map((route) => {
        const input = el('input', { type: 'checkbox', name: 'routes', value: route, checked: original.has(route), onChange: sync });
        checks.push(input);
        return el('label', { class: 'checkbox-row route-option' }, input, el('code', {}, route),
          el('span', { class: 'toolbar-row' },
            advertised.has(route) ? badge(t('Reported by device'), 'neutral') : null,
            published.has(route) ? badge(t('Approved in published policy'), 'ok') : null,
          ));
      })));
    }
    if (!checks.length) choices.append(el('p', { class: 'muted' }, t('This device has no published or reported routes.')));
    sync();
  }

  async function loadDraft() {
    const seq = ++version;
    stale = false;
    error.hidden = reload.hidden = true;
    save.disabled = true;
    status.textContent = t('Loading the draft…');
    choices.replaceChildren();
    try {
      const selected = select.value;
      const data = selected === newDraft ? null : await api(`drafts/${encodeURIComponent(selected)}`);
      if (seq !== version || !open()) return;
      draft = data?.draft;
      status.textContent = '';
      showRoutes(draft ? draft.policy.members.find((member) => member.nodeKey === detail.nodeKey) : detail.signed);
    } catch (err) {
      if (seq !== version) return;
      status.textContent = '';
      showError(err);
    }
  }

  function addDraftOption(item, label = item.name) {
    select.append(el('option', { value: item.id }, label));
  }

  const form = el('form', {
    class: 'form-stack', method: 'post',
    onSubmit: async (event) => {
      event.preventDefault();
      if (save.disabled) return;
      await runDialogSubmit(form, [select, save, cancel, ...checks], async () => {
        error.hidden = true;
        status.textContent = t('Validating and saving…');
        const selected = new Set(checks.filter((input) => input.checked).map((input) => input.value));
        try {
          if (!draft) {
            const created = await api('drafts', {
              method: 'POST', body: { name: t('Route approval draft ({0})', name), fromActive: true },
            });
            if (!open()) return;
            draft = created.draft;
            addDraftOption(draft);
            select.value = draft.id;
            const latest = draft.policy.members.find((member) => member.nodeKey === detail.nodeKey);
            const latestRoutes = latest?.routes || [];
            if (!latest || latestRoutes.length !== original.size || latestRoutes.some((route) => !original.has(route))) {
              showRoutes(latest);
              showError(new Error(t('The published routes changed. Review the latest draft before saving.')));
              return;
            }
          }
          const members = draft.policy.members.map((member) => {
            if (member.nodeKey !== detail.nodeKey) return member;
            const routes = (member.routes || []).filter((route) => selected.has(route));
            routes.push(...[...selected].filter((route) => !original.has(route)));
            return { ...member, routes };
          });
          const policy = { ...draft.policy, members };
          await api(draftRevisionPath(draft), { method: 'PUT', body: { policy, note: draft.note || '', requireValid: true } });
          if (!open()) return;
          closeModal();
          toast(t('Routes saved to the draft. A signed publication is required to apply them.'));
          navTo(`policy/${encodeURIComponent(draft.id)}/review`);
        } catch (err) {
          stale = err.code === 'draft_changed';
          reload.hidden = !stale;
          showError(err);
        }
      });
      if (open()) sync();
    },
  },
    el('p', { class: 'muted' }, t('Check a route to approve it in the draft. Uncheck it to remove approval. Devices use the published policy until a new signed authorization is published.')),
    el('div', { class: 'field' }, el('label', { for: select.id }, t('Target policy draft')), select),
    choices, error, status,
    el('div', { class: 'form-actions' }, reload, cancel, save),
  );
  select.addEventListener('change', loadDraft);
  openModal(t('Route settings for {0}', name), form, { closedBy: 'closerequest' });
  status.textContent = t('Loading the draft…');
  api('drafts').then((drafts) => {
    if (!open()) return;
    addDraftOption({ id: newDraft }, t('＋ Create a draft from the active snapshot'));
    for (const item of drafts) addDraftOption(item);
    if (drafts.length) select.value = drafts[0].id;
    select.disabled = false;
    select.focus();
    loadDraft();
  }).catch((err) => {
    status.textContent = '';
    showError(err);
  });
}
