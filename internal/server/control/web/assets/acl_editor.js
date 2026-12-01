import { translateMessage } from './i18n.js';
import { api, badge, createSearchInput, el, makeDropzone, toast } from './api.js';
import { aclSelectorOptions, createACLRulePreview, openACLRuleForm } from './acl_rule_form.js';
import { createACLRuleActions } from './acl_rule_actions.js';
import { openACLQuickRuleModal } from './acl_presets.js';
import { aclAction, aclProtocol, splitACLTarget, usesBusinessPorts } from './acl_values.js';
import { parseACLSource } from './artifacts.js';

const maxACLBytes = 256 * 1024;
let ruleSerial = 0;

export function confirmDiscardACL(scope) {
  const has = (selector) => scope.matches(selector) || scope.querySelector(selector);
  if (has('[data-acl-saving], [data-dns-saving]')) {
    toast(translateMessage("Saving the draft. Please wait."));
    return false;
  }
  if (has('[data-dns-dirty]')) {
    return window.confirm(translateMessage("DNS settings have unsaved changes. Discard them?"));
  }
  return !has('[data-acl-dirty]') || window.confirm(translateMessage("The ACL has unsaved changes. Discard them?"));
}

function selectorLabel(value, names) {
  const selector = value.trim();
  if (selector === '*') return el('span', {}, translateMessage("Any"));
  const name = names.get(selector);
  return el('span', { class: 'acl-selector-label' }, name, el('code', { class: 'chip' }, selector));
}

export function renderACLEditor(draft, onSaved, onPendingChange) {
  const saved = { ...draft.policy.acl, acls: draft.policy.acl?.acls ?? [] };
  const savedText = JSON.stringify(saved, null, 2);
  let working, rows, selectors, appliedText;
  let saving = false;
  let reading = false;
  let fileSeq = 0;
  let rowsEditable;
  let rowsMovable;
  let searchTerms = [];

  const status = el('span', { role: 'status', class: 'acl-status' });
  const error = el('div', { id: 'acl-editor-error', class: 'callout error', role: 'alert', tabindex: '-1', hidden: true });
  const count = el('span', { class: 'acl-rule-count', role: 'status' });
  const search = createSearchInput({
    placeholder: translateMessage("Search by source, destination, port, or protocol…"),
    ariaLabel: translateMessage("Search access rules"),
    onSearch: (value) => {
      searchTerms = value ? value.toLowerCase().split(/\s+/) : [];
      filterRows();
      updateState();
    },
  });
  const searchInput = search.querySelector('input');
  const filterHint = el('p', { class: 'field-hint', hidden: true }, translateMessage("Clear the search to change rule order."));
  const tbody = el('tbody');
  const table = el('div', { class: 'table-wrapper acl-table-wrapper', tabindex: '0', role: 'region', 'aria-label': translateMessage("ACL draft rules") },
    el('table', { class: 'acl-rule-table' },
      el('thead', {}, el('tr', {}, [translateMessage("Rule"), translateMessage("Source"), translateMessage("Destination / port"), translateMessage("Protocol"), translateMessage("Actions")]
        .map((label) => el('th', { scope: 'col' }, label)))),
      tbody,
    ));
  const emptyTitle = el('strong');
  const emptyMessage = el('p');
  const empty = el('div', { class: 'empty-state' }, emptyTitle, emptyMessage);
  const quickAdd = el('button', {
    type: 'button', class: 'btn ghost', onClick: () => openQuickRule(),
  }, translateMessage("Quick rule"));
  const add = el('button', {
    type: 'button', class: 'btn primary btn-plus icon-start', onClick: () => editRow(),
  }, translateMessage("Add rule"));
  const save = el('button', {
    type: 'button', class: 'btn secondary btn-check icon-start', onClick: saveACL,
    'aria-describedby': 'acl-editor-error',
  }, translateMessage("Validate and save draft"));
  const discard = el('button', {
    type: 'button', class: 'btn ghost', onClick: () => {
      if (!confirmDiscardACL(root)) return;
      error.hidden = true;
      file.value = '';
      file.dispatchEvent(new Event('change'));
      replaceACL(saved);
      add.focus();
    },
  }, translateMessage("Discard changes"));
  const json = el('textarea', {
    id: 'acl-source-editor', class: 'code-editor', spellcheck: 'false',
    'aria-describedby': 'acl-editor-error',
    onInput: () => { error.hidden = true; updateState(); },
  });
  const file = el('input', {
    type: 'file', id: 'draft-acl-file', accept: '.json,application/json',
    'aria-describedby': 'acl-editor-error', onChange: readFile,
  });
  const loadJSON = el('button', { type: 'button', class: 'btn secondary', onClick: () => {
    try {
      const acl = parseACLSource(json.value);
      replaceACL(acl, translateMessage("JSON loaded into the rule table"));
      (save.disabled ? add : save).focus();
    } catch (err) {
      showError(err.message);
    }
  } }, translateMessage("Load rule table"));
  const resetJSON = el('button', { type: 'button', class: 'btn ghost', onClick: () => {
    error.hidden = true;
    json.value = appliedText;
    updateState();
    json.focus();
  } }, translateMessage("Restore from rule table"));
  const root = el('div', { class: 'form-stack acl-editor' },
    el('div', { class: 'acl-editor-head' },
      el('h3', { tabindex: '-1' }, translateMessage("Access rules"), count),
      el('p', { class: 'field-hint' }, translateMessage("Rules match from top to bottom. The first match applies. Unmatched traffic is denied.")),
    ),
    el('div', { class: 'acl-rule-toolbar' }, search,
      el('div', { class: 'acl-head-actions' }, quickAdd, add),
    ),
    filterHint,
    table, empty,
    el('div', { class: 'acl-savebar' },
      el('div', {}, status, el('p', { class: 'field-hint' }, translateMessage("Edits affect the draft. The owner must sign and publish it to apply the rules."))),
      el('div', { class: 'form-actions' }, discard, save),
    ),
    error,
    el('details', { class: 'acl-details' },
      el('summary', {}, translateMessage("Advanced ACL JSON")),
      el('div', { class: 'form-stack acl-details-body' },
        el('p', { class: 'field-hint' }, translateMessage("Use JSON to maintain groups and host aliases. Importing replaces the JSON below. Load the rule table before saving. Member, DNS, STUN, and route settings are preserved.")),
        el('div', { class: 'field' }, el('label', { for: file.id }, translateMessage("Import ACL JSON (optional)")),
          makeDropzone(file, translateMessage("Select or drop ACL JSON"), translateMessage("The browser reads files up to 256 KiB locally."))),
        el('div', { class: 'field' }, el('label', { for: json.id }, 'ACL JSON'),
          el('div', { class: 'editor-frame' },
            el('div', { class: 'editor-bar' }, el('span', { class: 'mono' }, 'acl.json'), el('span', {}, 'Groups · Hosts · Rules')),
            json,
          )),
        el('div', { class: 'form-actions' }, loadJSON, resetJSON),
      ),
    ),
  );

  function showError(message) {
    error.textContent = message;
    error.hidden = false;
    error.focus();
  }

  const unappliedJSON = () => json.value !== appliedText;
  const canEdit = () => !saving && !reading && !unappliedJSON();
  const lock = (button, locked) => button.setAttribute('aria-disabled', String(locked));

  function updateState(note = '', rowsChanged = false) {
    const jsonDirty = unappliedJSON();
    const changed = appliedText !== savedText;
    const editable = canEdit();
    const movable = editable && !searchTerms.length;
    root.toggleAttribute('data-acl-dirty', changed || jsonDirty);
    root.toggleAttribute('data-acl-saving', saving);
    lock(add, !editable);
    lock(quickAdd, !editable);
    save.disabled = !editable || !changed;
    save.classList.toggle('primary', !save.disabled);
    discard.hidden = !changed && !jsonDirty;
    discard.disabled = saving || reading;
    file.disabled = saving;
    json.readOnly = saving || reading;
    loadJSON.disabled = resetJSON.disabled = saving || reading || !jsonDirty;
    if (rowsChanged || editable !== rowsEditable || movable !== rowsMovable) {
      rowsEditable = editable;
      rowsMovable = movable;
      rows.forEach((r, i) => {
        const position = i + 1;
        r.order.textContent = String(position);
        r.toggle.setAttribute('aria-label', translateMessage("Details for rule {0}: {1}", position, r.action.textContent));
        r.actions.trigger.setAttribute('aria-label', translateMessage("Rule {0} actions", position));
        if (!editable) r.actions.close();
        r.actions.trigger.disabled = !editable;
        const disabled = [!editable, !movable || i === 0, !movable || i === rows.length - 1, !editable];
        r.actions.items.forEach((button, index) => {
          button.setAttribute('aria-label', translateMessage("{0} rule {1}", button.textContent, position));
          button.disabled = disabled[index];
        });
      });
    }
    const state = saving ? translateMessage("Validating and saving…") : reading ? translateMessage("Reading ACL file…") :
      jsonDirty ? translateMessage("The JSON has unapplied changes. Load the rule table or restore the previous JSON first.") : changed ? translateMessage("Unsaved changes") : translateMessage("No changes to save");
    const text = note ? `${note} · ${state}` : state;
    if (status.textContent !== text) status.textContent = text;
    onPendingChange(changed || jsonDirty || saving);
  }

  function filterRows() {
    let visible = 0;
    for (const row of rows) {
      const matches = searchTerms.every((term) => row.searchText.includes(term));
      if (matches) visible++;
      else row.actions.close();
      row.node.hidden = !matches;
      row.details.hidden = !matches || !row.expanded;
    }
    const filtered = searchTerms.length > 0;
    const label = filtered ? translateMessage("{0} of {1} rules", visible, rows.length) : translateMessage("{0} rule(s)", rows.length);
    if (count.textContent !== label) count.textContent = label;
    table.hidden = visible === 0;
    empty.hidden = visible > 0;
    filterHint.hidden = !filtered || rows.length < 2;
    emptyTitle.textContent = filtered ? translateMessage("No matching rules") : translateMessage("No ACL rules yet");
    emptyMessage.textContent = filtered ? translateMessage("Try a different source, destination, port, or protocol.")
      : translateMessage("An empty ACL denies traffic between members by default. Select Add rule to begin.");
  }

  function replaceACL(acl, note) {
    error.hidden = true;
    working = acl;
    selectors = aclSelectorOptions(draft.policy.members ?? [], working);
    rows = working.acls.map(makeRow);
    const fragment = document.createDocumentFragment();
    for (const row of rows) fragment.append(row.node, row.details);
    tbody.replaceChildren(fragment);
    syncJSON(note);
  }

  function syncJSON(note) {
    appliedText = JSON.stringify(working, null, 2);
    json.value = appliedText;
    filterRows();
    updateState(note, true);
  }

  function rulesChanged(note) {
    error.hidden = true;
    working = { ...working, acls: rows.map((r) => r.rule) };
    syncJSON(note);
  }

  function fillCells(row) {
    const { action: rawAction, proto: rawProto, src, dst } = row.rule ?? {};
    const action = aclAction(rawAction);
    const proto = aclProtocol(rawProto);
    const number = /^\d+$/.test(proto);
    row.action.replaceChildren(action ? badge(action === 'accept' ? translateMessage("Allow") : translateMessage("Deny"), action === 'accept' ? 'ok' : 'err') : badge(translateMessage("Invalid action"), 'err'));
    row.sources.replaceChildren(el('div', { class: 'acl-selector-list' },
      Array.isArray(src) && src.length ? src.map((s) => typeof s === 'string' ? selectorLabel(s, selectors.names) : translateMessage("Invalid source")) : translateMessage("Unset")));
    row.targets.replaceChildren(el('div', { class: 'acl-selector-list' },
      Array.isArray(dst) && dst.length ? dst.map((raw) => {
        if (typeof raw !== 'string') return el('span', {}, translateMessage("Invalid destination"));
        const { selector, ports } = splitACLTarget(raw);
        const portLabel = !usesBusinessPorts(proto) && proto ? translateMessage("No port match") :
          ports === '*' ? translateMessage("All ports") : ['any', '0'].includes(proto) ? translateMessage("{0} (TCP/UDP only)", ports) : ports;
        return el('div', { class: 'acl-target-label' }, selectorLabel(selector, selectors.names), el('span', { class: 'acl-port-label' }, portLabel));
      }) : translateMessage("Unset")));
    row.protocol.replaceChildren(proto
      ? el('code', { class: 'chip' }, number ? `IP ${proto}` : proto === 'any' ? translateMessage("Any") : proto.toUpperCase())
      : badge(translateMessage("Unsupported: {0}", rawProto), 'err'));
    row.preview.update(row.rule);
    row.searchText = [rawAction, row.action.textContent, row.sources.textContent, row.targets.textContent, row.protocol.textContent]
      .join(' ').toLowerCase();
  }

  function makeRow(rule) {
    const id = `acl-rule-${++ruleSerial}`;
    const row = { rule, expanded: false, order: el('span', { class: 'acl-order mono' }), action: el('span', {}),
      sources: el('td'), targets: el('td'), protocol: el('td') };
    row.preview = createACLRulePreview(`${id}-json`);
    row.details = el('tr', { class: 'acl-rule-detail', id: `${id}-details`, hidden: true },
      el('td', { colspan: 5 }, row.preview.root));
    row.toggle = el('button', {
      type: 'button', class: 'btn ghost sm acl-rule-heading', 'aria-controls': row.details.id, 'aria-expanded': 'false',
      onClick: () => {
        row.expanded = !row.expanded;
        row.toggle.setAttribute('aria-expanded', String(row.expanded));
        row.details.hidden = row.node.hidden || !row.expanded;
      },
    }, el('span', { class: 'acl-rule-chevron', 'aria-hidden': 'true' }), row.order, row.action);
    row.actions = createACLRuleActions(`${id}-actions`, [
      { label: translateMessage("Edit"), run: () => editRow(row) },
      { label: translateMessage("Move up"), run: () => moveRow(row, -1) },
      { label: translateMessage("Move down"), run: () => moveRow(row, 1) },
      { label: translateMessage("Delete"), danger: true, run: () => removeRow(row) },
    ]);
    row.node = el('tr', { class: 'acl-rule-row' }, el('th', { scope: 'row' }, row.toggle),
      row.sources, row.targets, row.protocol, el('td', {}, row.actions.root));
    fillCells(row);
    return row;
  }

  function removeRow(row) {
    if (!canEdit()) return;
    const i = rows.indexOf(row);
    rows.splice(i, 1);
    row.node.remove();
    row.details.remove();
    rulesChanged(translateMessage("Deleted rule {0}", i + 1));
    const closest = rows.slice(i).find((r) => !r.node.hidden) ?? rows.findLast((r) => !r.node.hidden);
    (closest?.actions.trigger ?? (searchTerms.length ? searchInput : add)).focus();
  }

  function openQuickRule() {
    if (!canEdit()) return;
    openACLQuickRuleModal(selectors.options, selectors.names, ({ prepend, append }) => {
      if (!root.isConnected) return;
      const topRows = prepend.map(makeRow);
      if (topRows.length) {
        rows.unshift(...topRows);
        tbody.prepend(...topRows.flatMap((r) => [r.node, r.details]));
      }
      const bottomRows = append.map(makeRow);
      if (bottomRows.length) {
        rows.push(...bottomRows);
        tbody.append(...bottomRows.flatMap((r) => [r.node, r.details]));
      }
      rulesChanged(translateMessage("Added {0} rule(s)", topRows.length + bottomRows.length));
    });
  }

  function editRow(row) {
    if (!canEdit()) return;
    openACLRuleForm(row ? row.rule ?? {} : null, rows.indexOf(row) + 1, selectors.options, (rule, opts) => {
      if (!root.isConnected) return;
      if (row) {
        row.rule = rule;
        fillCells(row);
      } else {
        const added = makeRow(rule);
        if (opts?.insertTop) {
          rows.unshift(added);
          tbody.prepend(added.node, added.details);
        } else {
          rows.push(added);
          tbody.append(added.node, added.details);
        }
      }
      rulesChanged(row ? translateMessage("Rule changes applied") : translateMessage("Rule added"));
    });
  }

  function moveRow(row, delta) {
    if (!canEdit() || searchTerms.length) return;
    const from = rows.indexOf(row);
    const to = from + delta;
    if (to < 0 || to >= rows.length) return;
    rows.splice(from, 1);
    rows.splice(to, 0, row);
    const before = rows[to + 1]?.node ?? null;
    if (tbody.moveBefore) {
      tbody.moveBefore(row.node, before);
      tbody.moveBefore(row.details, before);
    } else {
      const focused = document.activeElement;
      tbody.insertBefore(row.node, before);
      tbody.insertBefore(row.details, before);
      if (row.node.contains(focused) || row.details.contains(focused)) focused.focus({ preventScroll: true });
    }
    rulesChanged(translateMessage("Rule moved to position {0}", to + 1));
  }

  async function readFile() {
    const seq = ++fileSeq;
    const selected = file.files?.[0];
    error.hidden = true;
    file.removeAttribute('aria-invalid');
    reading = Boolean(selected);
    updateState();
    if (!selected) return;
    try {
      if (selected.size > maxACLBytes) throw new Error(translateMessage("The ACL file exceeds 256 KiB."));
      const text = await selected.text();
      if (seq !== fileSeq || !root.isConnected) return;
      parseACLSource(text);
      json.value = text;
    } catch (err) {
      if (seq !== fileSeq || !root.isConnected) return;
      file.setAttribute('aria-invalid', 'true');
      showError(err.message);
    } finally {
      if (seq === fileSeq && root.isConnected) {
        reading = false;
        updateState();
      }
    }
  }

  async function saveACL() {
    if (!canEdit() || appliedText === savedText) return;
    error.hidden = true;
    saving = true;
    updateState();
    let result;
    try {
      const size = new TextEncoder().encode(JSON.stringify(working)).length;
      if (size > maxACLBytes) throw new Error(translateMessage("Reduce the ACL to 256 KiB or less before saving."));
      result = await api(`drafts/${encodeURIComponent(draft.id)}/acl`, { method: 'POST', body: working });
    } catch (err) {
      saving = false;
      updateState();
      showError(err.message);
      return;
    }
    onSaved(result);
  }

  replaceACL(saved);
  return root;
}
