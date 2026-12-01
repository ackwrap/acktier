import { translateMessage } from './i18n.js';
import {
  api, el, badge, callout, createSearchInput, copyableCode, draftRevisionPath, fmtTime, fmtRelative, toast, openModal, closeModal, runDialogSubmit,
} from './api.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(tag, attrs = {}) {
  const n = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) n.setAttribute(k, String(v));
  }
  return n;
}

export function buildTopologyCanvas(topo) {
  const nodes = topo?.nodes || [];
  const links = topo?.links || [];
  if (!nodes.length) {
    return el('div', { class: 'empty-state' }, translateMessage("Publish the first signed policy to see the member topology, RTT, and peer relays."));
  }

  const width = 780;
  const height = 340;
  const cx = width / 2;
  const cy = height / 2;
  const rx = Math.min(265, Math.max(115, nodes.length * 44));
  const ry = 88;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${width} ${height}`,
    class: 'topo-svg',
  });

  // Subtle dot-matrix background pattern + soft card drop-shadow
  const defs = svgEl('defs', {});
  const pattern = svgEl('pattern', { id: 'mesh-grid', width: 22, height: 22, patternUnits: 'userSpaceOnUse' });
  pattern.append(svgEl('circle', { cx: 2, cy: 2, r: 1, class: 'topo-grid-dot' }));
  const shadow = svgEl('filter', { id: 'plate-shadow', x: '-12%', y: '-12%', width: '124%', height: '132%' });
  shadow.append(svgEl('feDropShadow', { dx: '0', dy: '2', stdDeviation: '2.5', 'flood-opacity': '0.09' }));
  defs.append(pattern);
  defs.append(shadow);
  svg.append(defs);
  svg.append(svgEl('rect', { width, height, fill: 'url(#mesh-grid)' }));

  const pos = new Map();
  nodes.forEach((n, idx) => {
    const angle = nodes.length === 1 ? 0 : (2 * Math.PI * idx) / nodes.length - Math.PI / 2;
    const x = nodes.length === 1 ? cx : Math.round(cx + rx * Math.cos(angle));
    const y = nodes.length === 1 ? cy : Math.round(cy + ry * Math.sin(angle));
    pos.set(n.key, { x, y, node: n });
  });

  // Curved quadratic Bezier links + staggered collision-free pill RTT badges
  const placedPills = [];
  links.forEach((l, idx) => {
    const a = pos.get(l.a);
    const b = pos.get(l.b);
    if (!a || !b) return;
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const len = Math.hypot(dx, dy) || 1;
    const bend = (idx % 2 === 0 ? 1 : -1) * Math.min(26, len * 0.1);
    const pullX = Math.round(mx + (-dy / len) * bend);
    const pullY = Math.round(my + (dx / len) * bend);
    const protoKey = String(l.proto || 'p2p').toLowerCase();
    svg.append(svgEl('path', {
      d: `M ${a.x} ${a.y} Q ${pullX} ${pullY} ${b.x} ${b.y}`,
      class: `topo-link proto-${protoKey}`,
    }));

    const t = [0.5, 0.36, 0.64, 0.43][idx % 4];
    const omt = 1 - t;
    let lx = Math.round(omt * omt * a.x + 2 * omt * t * pullX + t * t * b.x);
    let ly = Math.round(omt * omt * a.y + 2 * omt * t * pullY + t * t * b.y);
    const textStr = `${protoKey.toUpperCase()} · ${Number(l.rttMs || 0).toFixed(1)} ms`;
    const pillW = Math.round(Math.max(80, textStr.length * 6.5));
    for (const prev of placedPills) {
      if (Math.abs(lx - prev.x) < (pillW + prev.w) / 2 + 4 && Math.abs(ly - prev.y) < 22) {
        ly = ly >= prev.y ? prev.y + 23 : prev.y - 23;
      }
    }
    placedPills.push({ x: lx, y: ly, w: pillW });
    svg.append(svgEl('rect', {
      x: Math.round(lx - pillW / 2), y: ly - 10, width: pillW, height: 19, rx: 9.5,
      class: 'topo-pill-bg', filter: 'url(#plate-shadow)',
    }));
    const label = svgEl('text', { x: lx, y: ly + 3.5, 'text-anchor': 'middle', class: 'topo-link-label' });
    label.textContent = textStr;
    svg.append(label);
  });

  // Interactive clickable node markers + structured node plates
  for (const { x, y, node } of pos.values()) {
    const link = svgEl('a', {
      href: `#nodes/${encodeURIComponent(node.key)}`,
      class: 'topo-node-link',
      'aria-label': translateMessage("View capability details for {0}", node.name),
    });
    if (node.online) {
      link.append(svgEl('circle', { cx: x, cy: y, r: 22, class: 'topo-halo' }));
    }
    if (node.canRelay) {
      link.append(svgEl('circle', { cx: x, cy: y, r: 17, class: 'topo-relay-ring' }));
    }
    link.append(svgEl('circle', {
      cx: x, cy: y, r: 11,
      class: node.online ? 'topo-node-online' : 'topo-node-offline',
    }));

    const titleText = `${node.name}${node.canRelay ? translateMessage(" · relay") : ''}`;
    const ipText = node.ip || '—';
    const plateW = Math.max(110, Math.max(titleText.length * 8.5, ipText.length * 7.2) + 20);
    const placeAbove = nodes.length > 1 && y < cy - 10;
    const plateY = placeAbove ? y - 57 : y + 20;
    link.append(svgEl('rect', {
      x: Math.round(x - plateW / 2), y: plateY, width: Math.round(plateW), height: 36, rx: 8,
      class: 'topo-plate', filter: 'url(#plate-shadow)',
    }));
    const nameEl = svgEl('text', { x, y: plateY + 15, 'text-anchor': 'middle', class: 'topo-node-name' });
    nameEl.textContent = titleText;
    const ipEl = svgEl('text', { x, y: plateY + 29, 'text-anchor': 'middle', class: 'topo-node-ip' });
    ipEl.textContent = ipText;
    link.append(nameEl);
    link.append(ipEl);
    svg.append(link);
  }

  return el('div', { class: 'topo-frame' },
    el('div', { class: 'topo-legend' },
      el('div', { class: 'topo-legend-items' },
        el('span', { class: 'legend-item' }, el('span', { class: 'status-dot online' }), translateMessage("Online member")),
        el('span', { class: 'legend-item' }, el('span', { class: 'status-dot warn' }), translateMessage("Peer relay capable (CanRelay)")),
        el('span', { class: 'legend-item' }, el('span', { class: 'status-dot' }), translateMessage("Offline member")),
      ),
      el('span', { class: 'muted' }, translateMessage("Select a node to compare its capabilities.")),
    ),
    el('div', {
      class: 'topo-scroll',
      tabindex: '0',
      role: 'region',
      'aria-label': translateMessage("Network members and observed link topology"),
    }, svg),
  );
}

export async function openAddMemberModal(reqRow, navTo, { signal, trigger } = {}) {
  const drafts = await api('drafts', { signal });
  if (trigger && !trigger.isConnected) return;
  const draftSelect = el('select', { id: 'add-draft-id', name: 'draft' },
    el('option', { value: '__new__' }, translateMessage("＋ Create a draft from the active snapshot")),
    ...drafts.map((d) => el('option', { value: d.id }, translateMessage("{0} ({1} member(s))", d.name, d.members))),
  );
  if (drafts.length > 0) draftSelect.value = drafts[0].id;

  const nameInput = el('input', {
    type: 'text', id: 'add-member-name', name: 'name', placeholder: translateMessage("Leave blank to derive a name from the request"),
    autocapitalize: 'none', spellcheck: 'false',
  });
  const ipInput = el('input', { type: 'text', id: 'add-member-ip', name: 'ipv4', placeholder: translateMessage("Leave blank to assign from the draft's IPv4 pool") });
  const tagsInput = el('input', { type: 'text', id: 'add-member-tags', name: 'tags', placeholder: translateMessage("Optional comma-separated tags, such as tag:dev, tag:server") });

  const routeChecks = [...new Set(reqRow.advertisedRoutes)].map((rt) => {
    const cb = el('input', { type: 'checkbox', name: 'advertisedRoutes', value: rt });
    return { cb, row: el('label', { class: 'checkbox-row' }, cb, el('code', {}, rt)) };
  });
  const extraRoutes = el('input', {
    type: 'text', id: 'add-member-routes', name: 'routes',
    placeholder: translateMessage("Additional approved CIDRs (optional, comma-separated)"),
  });
  const addExitChip = el('button', {
    type: 'button', class: 'preset-chip',
    onClick: () => {
      const parts = extraRoutes.value.split(',').map((s) => s.trim()).filter(Boolean);
      if (!parts.includes('0.0.0.0/0')) parts.push('0.0.0.0/0');
      extraRoutes.value = parts.join(', ');
    },
  }, translateMessage("＋ Add default exit route 0.0.0.0/0"));
  const verified = el('input', { type: 'checkbox', id: 'add-member-verified', name: 'verified', required: true, autofocus: true, 'aria-describedby': 'enrollment-verification-hint' });
  const errBox = el('div', { class: 'callout error icon-start', role: 'alert', hidden: true, tabindex: '-1' });
  const importLink = el('a', { class: 'btn secondary', href: '#policy', hidden: true }, translateMessage("Open policy drafts"));
  const reviewLink = el('a', { class: 'btn secondary', hidden: true }, translateMessage("Review and export"));
  const progress = el('div', { class: 'field-hint', role: 'status' });
  const cancel = el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, translateMessage("Cancel"));
  const submit = el('button', { type: 'submit', class: 'btn primary btn-plus icon-start' }, translateMessage("Add to policy draft"));
  const deviceName = reqRow.hostname || translateMessage("Unnamed node");
  const csv = (value) => value.split(',').map((part) => part.trim()).filter(Boolean);

  const form = el('form', {
    class: 'form-stack', method: 'post',
    onSubmit: async (e) => {
      e.preventDefault();
      if (!verified.checked) return;
      const controls = [draftSelect, nameInput, ipInput, tagsInput, extraRoutes, addExitChip, verified, cancel, submit, ...routeChecks.map(({ cb }) => cb)];
      await runDialogSubmit(form, controls, async () => {
        errBox.hidden = importLink.hidden = reviewLink.hidden = true;
        progress.textContent = translateMessage("Validating and saving…");
        const routes = [...new Set([...routeChecks.filter(({ cb }) => cb.checked).map(({ cb }) => cb.value), ...csv(extraRoutes.value)])];
        const member = { nodeKey: reqRow.nodeKey, name: nameInput.value.trim(), ipv4: ipInput.value.trim(), tags: csv(tagsInput.value), routes };
        try {
          let draft;
          if (draftSelect.value === '__new__') {
            ({ draft } = await api('drafts', {
              method: 'POST',
              body: { name: translateMessage("Enrollment draft ({0})", deviceName), fromActive: true },
            }));
            draftSelect.append(el('option', { value: draft.id }, draft.name));
            draftSelect.value = draft.id;
          } else {
            ({ draft } = await api(`drafts/${encodeURIComponent(draftSelect.value)}`));
          }
          if (!form.closest('dialog')?.open) return;
          const review = `policy/${encodeURIComponent(draft.id)}/review`;
          if (draft.policy.members.some(({ nodeKey }) => nodeKey === reqRow.nodeKey)) {
            reviewLink.href = `#${review}`;
            reviewLink.hidden = false;
            throw new Error(translateMessage("This device is already in the selected draft. Open the draft to review it."));
          }
          await api(draftRevisionPath(draft, '/members'), { method: 'POST', body: member });
          if (!form.closest('dialog')?.open) return;
          closeModal();
          toast(translateMessage("Node added to the draft. The owner must sign and publish it to grant access."));
          navTo(review);
        } catch (err) {
          importLink.hidden = err.code !== 'policy_source_required';
          errBox.textContent = err.message;
          errBox.hidden = false;
          errBox.focus();
        } finally {
          progress.textContent = '';
        }
      });
    },
  },
    el('div', { class: 'toolbar-row between' },
      el('p', {}, `${deviceName} · ${reqRow.os || translateMessage("Unknown OS")}`),
      badge(translateMessage("Awaiting approval"), 'warn'),
    ),
    el('p', { class: 'field-hint', id: 'enrollment-verification-hint' },
      translateMessage("Verify the public key before granting access. Run "),
      el('code', {}, 'acktierd owner node-key'),
      translateMessage(" on the node or use another trusted channel."),
    ),
    el('div', { class: 'field' },
      el('strong', {}, translateMessage("Node public key to verify")),
      copyableCode(reqRow.nodeKey, translateMessage("Copy requesting node's public key")),
    ),
    el('label', { class: 'checkbox-row', for: verified.id }, verified, translateMessage("I verified this public key through a trusted channel.")),
    el('div', { class: 'field' },
      el('label', { for: 'add-draft-id' }, translateMessage("Target policy draft")),
      draftSelect,
    ),
    routeChecks.length
      ? el('fieldset', { class: 'settings-group' },
        el('legend', {}, translateMessage("Advertised routes")),
        routeChecks.map(({ row }) => row),
      )
      : null,
    el('details', { class: 'acl-details' },
      el('summary', {}, translateMessage("Customize identity and routes")),
      el('div', { class: 'acl-details-body form-stack' },
        el('div', { class: 'form-row' },
          el('div', { class: 'field' }, el('label', { for: 'add-member-name' }, translateMessage("Signed DNS name")), nameInput),
          el('div', { class: 'field' }, el('label', { for: 'add-member-ip' }, translateMessage("Signed overlay IPv4")), ipInput),
        ),
        el('div', { class: 'field' }, el('label', { for: 'add-member-tags' }, translateMessage("Administrator-assigned ACL tags")), tagsInput),
        el('div', { class: 'field' },
          el('label', { for: 'add-member-routes' }, translateMessage("Additional approved subnets and exits")),
          extraRoutes,
          el('div', { class: 'preset-row' }, addExitChip),
        ),
      ),
    ),
    el('p', { class: 'muted' }, translateMessage("The device stays pending until the signed authorization is published.")),
    errBox, progress,
    el('div', { class: 'form-actions' },
      importLink, reviewLink, cancel, submit,
    ),
  );
  openModal(translateMessage("Review request and add to a draft"), form, { closedBy: 'closerequest' });
}

export async function renderRequests(container, navTo) {
  const state = { q: '', page: 1, size: 15 };
  let request;
  const tableMount = el('div', {}, el('p', { class: 'muted', role: 'status' }, translateMessage("Loading join requests…")));
  const resultCount = el('span', { class: 'request-result-count muted', role: 'status' });
  const pagerMount = el('div', { class: 'request-pager toolbar-row between', hidden: true });

  const searchWidget = createSearchInput({
    placeholder: translateMessage("Search by reported hostname, OS, or node public key…"),
    ariaLabel: translateMessage("Search join requests"),
    onSearch: (q) => {
      state.q = q;
      state.page = 1;
      load();
    },
  });

  async function load() {
    if (!container.isConnected) return;
    request?.abort();
    request = new AbortController();
    const { signal } = request;
    tableMount.setAttribute('aria-busy', 'true');
    for (const button of pagerMount.querySelectorAll('button')) button.disabled = true;
    let res;
    try {
      const params = new URLSearchParams(state);
      res = await api(`requests?${params}`, { signal });
    } catch (err) {
      if (signal.aborted || !container.isConnected) return;
      tableMount.replaceChildren(callout('error', err.message));
      resultCount.textContent = '';
      pagerMount.replaceChildren();
      pagerMount.hidden = true;
      return;
    } finally {
      if (!signal.aborted) tableMount.removeAttribute('aria-busy');
    }
    if (signal.aborted || !container.isConnected) return;
    resultCount.textContent = translateMessage("Requests: {0}", res.total);
    const items = res.items || [];
    if (!items.length) {
      tableMount.replaceChildren(el('div', { class: 'empty-state' },
        state.q ? translateMessage("No join requests match the filters.") : translateMessage("No pending join requests. Requests appear after a node runs acktierd up with an enrollment key.")));
    } else {
      const rows = items.map((r) => {
        const name = r.hostname || translateMessage("Unnamed node");
        const href = `#nodes/${encodeURIComponent(r.nodeKey)}`;
        let opening = false;
        return el('tr', { role: 'row' },
          el('th', { class: 'request-device', scope: 'row', role: 'rowheader' },
            el('div', { class: 'compact-table-heading' },
              el('a', { class: 'device-link', href }, name),
              el('span', { class: 'field-hint' }, `${r.os || translateMessage("Unknown OS")} · ${translateMessage("Unverified hostname")}`),
            ),
          ),
          el('td', { class: 'request-status', role: 'cell' },
            badge(translateMessage("Awaiting approval"), 'warn'),
          ),
          el('td', { class: 'request-seen', role: 'cell' }, r.lastSeen
            ? el('time', { datetime: r.lastSeen, title: fmtTime(r.lastSeen) }, fmtRelative(r.lastSeen))
            : translateMessage("Never reported"),
          ),
          el('td', { class: 'compact-table-actions', role: 'cell' },
            el('button', {
              type: 'button', class: 'btn ghost sm',
              'aria-label': translateMessage("Review enrollment for {0}", name),
              onClick: async (event) => {
                if (opening) return;
                opening = true;
                try {
                  await openAddMemberModal(r, navTo, { trigger: event.currentTarget });
                } catch (err) {
                  if (container.isConnected) toast(err.message);
                } finally {
                  opening = false;
                }
              },
            }, translateMessage("Review enrollment")),
          ),
        );
      });
      tableMount.replaceChildren(
        el('div', { class: 'table-wrapper compact-table-wrapper', tabindex: '0', role: 'region', 'aria-labelledby': 'req-cap' },
          el('table', { class: 'tbl-requests compact-table', role: 'table' },
            el('caption', { id: 'req-cap' }, translateMessage("Pending join requests")),
            el('thead', { role: 'rowgroup' }, el('tr', { role: 'row' },
              el('th', { class: 'request-device', scope: 'col', role: 'columnheader' }, translateMessage("Requesting node")),
              el('th', { scope: 'col', role: 'columnheader' }, translateMessage("Status")),
              el('th', { class: 'request-seen', scope: 'col', role: 'columnheader' }, translateMessage("Last heartbeat")),
              el('th', { class: 'compact-table-actions', scope: 'col', role: 'columnheader' }, translateMessage("Actions")),
            )),
            el('tbody', { role: 'rowgroup' }, rows),
          ),
        ),
      );
    }
    const maxPage = Math.max(1, Math.ceil((res.total || 0) / state.size));
    pagerMount.hidden = maxPage <= 1 && state.page === 1;
    if (pagerMount.hidden) {
      pagerMount.replaceChildren();
      return;
    }
    pagerMount.replaceChildren(
      el('span', { class: 'muted', role: 'status' }, translateMessage("Page {0} of {1}", res.page, maxPage)),
      el('div', { class: 'toolbar-row' },
        el('button', { type: 'button', class: 'btn secondary sm', disabled: state.page <= 1, onClick: () => { state.page--; load(); } }, translateMessage("Previous")),
        el('button', { type: 'button', class: 'btn secondary sm', disabled: state.page >= maxPage, onClick: () => { state.page++; load(); } }, translateMessage("Next")),
      ),
    );
  }

  container.replaceChildren(
    el('div', { class: 'page-head' },
      el('div', {},
        el('h1', {}, translateMessage("Review join requests")),
        el('p', {}, translateMessage("The center lists unverified requests submitted with enrollment keys. Verify each public key before adding a node to a draft for the owner to sign.")),
      ),
      el('div', { class: 'toolbar-row' },
        el('a', { class: 'btn secondary', href: '#nodes/status:request' }, translateMessage("View pending devices")),
        el('a', { class: 'btn secondary btn-key icon-start', href: '#security/keys' }, translateMessage("Manage enrollment keys")),
      ),
    ),
    el('section', { class: 'form-stack request-list' },
      el('search', { class: 'toolbar-row between request-list-toolbar', 'aria-label': translateMessage("Search join requests") },
        searchWidget,
        resultCount,
      ),
      tableMount,
      pagerMount,
    ),
  );
  await load();
}
