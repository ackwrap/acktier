import { translateMessage } from './i18n.js';
import { badge, el, openModal, closeModal } from './api.js';
import { buildPresetRules } from './acl_values.js';

function selectorChoices(groups, includeAny, placeholder) {
  const choices = groups.filter(([, items]) => items.length);
  return [
    placeholder ? el('option', { value: '', disabled: true }, placeholder) : null,
    includeAny ? el('option', { value: '*' }, translateMessage("Any source · *")) : null,
    ...choices.map(([group, items]) => el('optgroup', { label: group }, items.map(([value, text]) => el('option', { value }, text)))),
  ];
}

function firstMemberOrTag(groups) {
  for (const [, items] of groups) {
    if (items.length) return items[0][0];
  }
  return '';
}

export function openACLQuickRuleModal(groups, names, onApply) {
  const presets = [
    ['oneway', translateMessage("One-way isolate node / exit"), translateMessage("Others can access it (and use it as an exit); it cannot initiate connections to other nodes.")],
    ['exit', translateMessage("Allow internet via exit"), translateMessage("Allow selected members to reach the internet through an approved exit node.")],
    ['mesh', translateMessage("Allow full mesh"), translateMessage("Allow all members to reach all members on all ports.")],
  ];

  const targetSelect = el('select', { id: 'acl-quick-target', name: 'target' },
    selectorChoices(groups, false, translateMessage("Select a node or tag")));
  targetSelect.value = firstMemberOrTag(groups);
  const targetField = el('div', { class: 'field' },
    el('label', { for: targetSelect.id }, translateMessage("Isolated node / exit")), targetSelect);

  const sourceSelect = el('select', { id: 'acl-quick-source', name: 'source' },
    selectorChoices(groups, true, null));
  sourceSelect.value = '*';
  const sourceField = el('div', { class: 'field' },
    el('label', { for: sourceSelect.id }, translateMessage("Allowed callers")), sourceSelect);

  const allowAccess = el('input', { type: 'checkbox', id: 'acl-quick-allow-access', name: 'allowAccess', checked: true });
  const allowInternet = el('input', { type: 'checkbox', id: 'acl-quick-allow-internet', name: 'allowInternet', checked: true });
  const optionsBox = el('fieldset', { class: 'acl-form-section acl-quick-checks' },
    el('legend', {}, translateMessage("Forward access")),
    el('label', { class: 'acl-check-row' }, allowAccess, el('span', {}, translateMessage("Allow callers to access this node"))),
    el('label', { class: 'acl-check-row' }, allowInternet, el('span', {}, translateMessage("Allow callers to reach the internet via exit"))),
  );

  const previewList = el('ul', { class: 'acl-quick-preview' });
  const previewBox = el('div', { class: 'acl-form-section' },
    el('strong', { class: 'acl-quick-preview-title' }, translateMessage("Rules to be added")),
    previewList,
  );

  let kind = 'oneway';
  const describe = (sel) => {
    if (sel === '*') return translateMessage("Any");
    if (sel === 'autogroup:internet') return translateMessage("Internet via exit node");
    return names.get(sel) || sel;
  };

  function currentPlan() {
    return buildPresetRules(kind, {
      target: targetSelect.value,
      source: sourceSelect.value,
      allowAccess: allowAccess.checked,
      allowInternet: allowInternet.checked,
    });
  }

  function sync() {
    const isOneway = kind === 'oneway';
    const isExit = kind === 'exit';
    targetField.hidden = !isOneway;
    targetSelect.disabled = !isOneway;
    targetSelect.required = isOneway;
    sourceField.hidden = !(isOneway || isExit);
    sourceSelect.disabled = !(isOneway || isExit);
    optionsBox.hidden = !isOneway;
    allowAccess.disabled = !isOneway;
    allowInternet.disabled = !isOneway;

    const { prepend, append } = currentPlan();
    const items = [];
    for (const r of prepend) {
      items.push(el('li', {}, badge(translateMessage("Top"), 'err'), badge(translateMessage("Deny"), 'err'),
        el('span', {}, `${describe(r.src[0])} → ${translateMessage("Any")} (*)`)));
    }
    for (const r of append) {
      const dstText = r.dst.map((d) => describe(d.replace(/:\*$/, ''))).join(', ');
      items.push(el('li', {}, badge(translateMessage("Allow"), 'ok'),
        el('span', {}, `${describe(r.src[0])} → ${dstText} (*)`)));
    }
    if (!items.length) {
      items.push(el('li', { class: 'field-hint' }, translateMessage("Select a node or tag above to preview rules.")));
    }
    previewList.replaceChildren(...items);
  }

  for (const ctrl of [targetSelect, sourceSelect, allowAccess, allowInternet]) {
    ctrl.addEventListener('change', sync);
  }

  const form = el('form', {
    class: 'form-stack acl-rule-form', 'aria-labelledby': 'modal-title',
    onSubmit: (event) => {
      event.preventDefault();
      const plan = currentPlan();
      if (!plan.prepend.length && !plan.append.length) {
        targetSelect.setCustomValidity(translateMessage("Select a node or tag to isolate."));
        targetSelect.reportValidity();
        return;
      }
      onApply(plan);
      closeModal();
    },
  },
    el('fieldset', { class: 'acl-form-section' },
      el('legend', {}, translateMessage("Choose a scenario")),
      el('div', { class: 'acl-preset-options' }, presets.map(([value, title, desc], i) => {
        const radio = el('input', {
          type: 'radio', name: 'preset', value, checked: i === 0, required: true,
          onChange: () => { kind = value; targetSelect.setCustomValidity(''); sync(); },
        });
        return el('label', { class: 'acl-preset-card' },
          radio,
          el('span', { class: 'acl-preset-copy' }, el('strong', {}, title), el('span', { class: 'field-hint' }, desc)),
        );
      })),
    ),
    targetField,
    sourceField,
    optionsBox,
    previewBox,
    el('div', { class: 'form-actions' },
      el('button', { type: 'submit', class: 'btn primary' }, translateMessage("Add to rule table")),
      el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, translateMessage("Cancel")),
    ),
  );

  sync();
  openModal(translateMessage("Quick ACL rule"), form, { closedBy: 'closerequest' });
}
