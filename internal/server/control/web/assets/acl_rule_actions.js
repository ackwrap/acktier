import { el } from './api.js';

const nativePopover = Object.hasOwn(HTMLElement.prototype, 'popover');
const commandInvoker = 'commandForElement' in HTMLButtonElement.prototype;
const anchored = CSS.supports('position-area: block-end');
const nativeFocusGroup = 'focusGroup' in HTMLElement.prototype;

export function createACLRuleActions(id, actions) {
  const trigger = el('button', {
    id: `${id}-trigger`, type: 'button', class: 'btn ghost sm acl-rule-more',
    'aria-controls': id, 'aria-haspopup': 'menu', 'aria-expanded': 'false',
    ...(nativePopover && (commandInvoker
      ? { command: 'toggle-popover', commandfor: id }
      : { popovertarget: id })),
  }, el('span', { 'aria-hidden': 'true' }, '⋯'));
  const items = actions.map(({ label, run, danger }) => el('button', {
    type: 'button', class: `btn ghost${danger ? ' acl-rule-delete' : ''}`,
    role: nativeFocusGroup ? null : 'menuitem', tabindex: nativeFocusGroup ? null : '-1',
    onClick: () => { close(true); run(); },
  }, label));
  const list = el('div', {
    class: 'acl-command-list', focusgroup: 'menu nomemory',
    role: nativeFocusGroup ? null : 'menu', 'aria-labelledby': trigger.id,
  }, items);
  const menu = el('div', {
    id, class: 'acl-rule-popover', popover: nativePopover ? 'auto' : null, hidden: !nativePopover,
  }, list);
  const root = el('div', { class: 'acl-row-actions' }, trigger, menu);
  const isOpen = () => nativePopover ? menu.matches(':popover-open') : !menu.hidden;
  const enabledItems = () => items.filter((item) => !item.disabled);
  let entry;

  function placeMenu() {
    if (!nativePopover || anchored) return;
    const anchor = trigger.getBoundingClientRect();
    const panel = menu.getBoundingClientRect();
    const below = anchor.bottom + 4;
    const above = anchor.top - panel.height - 4;
    menu.style.left = `${Math.max(8, Math.min(anchor.right - panel.width, document.documentElement.clientWidth - panel.width - 8))}px`;
    menu.style.top = `${Math.max(8, below + panel.height + 8 <= window.innerHeight ? below : above)}px`;
  }

  function focusEdge(edge) {
    enabledItems().at(edge === 'last' ? -1 : 0)?.focus({ preventScroll: true });
  }

  function syncMenu() {
    const open = isOpen();
    trigger.setAttribute('aria-expanded', String(open));
    if (open) {
      placeMenu();
      if (entry) focusEdge(entry);
    }
    entry = undefined;
  }

  function close(restoreFocus = false) {
    if (!isOpen()) return;
    if (restoreFocus) trigger.focus({ preventScroll: true });
    if (nativePopover) menu.hidePopover();
    else {
      menu.hidden = true;
      syncMenu();
    }
  }

  trigger.addEventListener('click', (event) => {
    if (!isOpen() && event.detail === 0) entry ??= 'first';
    if (!nativePopover) {
      menu.hidden = isOpen();
      syncMenu();
    }
  });
  menu.addEventListener('toggle', syncMenu);

  trigger.addEventListener('keydown', (event) => {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const edge = event.key === 'ArrowUp' ? 'last' : 'first';
    if (isOpen()) focusEdge(edge);
    else {
      entry = edge;
      trigger.click();
    }
  });
  root.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape' || !isOpen()) return;
    event.preventDefault();
    close(true);
  });
  list.addEventListener('keydown', (event) => {
    if (event.key === 'Home' || event.key === 'End') {
      event.preventDefault();
      focusEdge(event.key === 'End' ? 'last' : 'first');
    } else if (!nativeFocusGroup && ['ArrowUp', 'ArrowDown'].includes(event.key)) {
      const enabled = enabledItems();
      const delta = event.key === 'ArrowUp' ? -1 : 1;
      const next = (enabled.indexOf(document.activeElement) + delta + enabled.length) % enabled.length;
      event.preventDefault();
      enabled[next]?.focus({ preventScroll: true });
    }
  });
  root.addEventListener('focusout', (event) => {
    if (!root.contains(event.relatedTarget)) close();
  });
  return { root, trigger, items, close };
}
