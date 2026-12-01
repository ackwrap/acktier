import { translateMessage } from './i18n.js';
import {
  api, el, badge, callout, makeDropzone, copyableCode, fmtTime, fmtRelative, fmtPortsMap, toast, openModal, closeModal, confirmModal,
} from './api.js';
import { parseInventorySource } from './artifacts.js';
import { openAddMemberModal } from './views_overview.js';
import { renderDeviceRoutes } from './views_routes.js';

function openInventoryModal(nodeKey, currentInv, onSaved) {
  const sample = currentInv
    ? {
      transports: currentInv.transports || [],
      endpoints: (currentInv.endpoints || []).map((e) => ({ proto: e.proto, addr: e.addr })),
      routes: currentInv.routes || [],
      note: currentInv.note || '',
    }
    : {
      transports: [{ proto: 'udp', port: 51820 }, { proto: 'hy2', port: 51821 }],
      endpoints: [{ proto: 'udp', addr: '203.0.113.15:51820' }],
      routes: ['192.168.10.0/24'],
      note: translateMessage("Datacenter inventory verification"),
    };

  const editor = el('textarea', {
    class: 'code-editor',
    id: 'inv-json-editor',
    spellcheck: 'false',
  }, JSON.stringify(sample, null, 2));

  const previewMount = el('div', { class: 'preview-card', hidden: true });
  const errBox = el('div', { id: 'inv-error', class: 'callout error icon-start', role: 'alert', hidden: true });
  const saveBtn = el('button', { type: 'submit', class: 'btn primary btn-check icon-start' }, translateMessage("Save imported inventory"));
  let parsedPayload = null;

  const invalidate = (message) => {
    parsedPayload = null;
    previewMount.hidden = true;
    saveBtn.disabled = true;
    errBox.textContent = message;
    errBox.hidden = false;
  };
  const parseAndPreview = (text) => {
    errBox.hidden = true;
    try {
      parsedPayload = parseInventorySource(text);
      saveBtn.disabled = false;
      previewMount.hidden = false;
      previewMount.replaceChildren(
        el('div', { class: 'preview-header' }, badge(translateMessage("Inventory preview (for review only)"), 'accent')),
        el('dl', { class: 'kv-grid' },
          el('div', {},
            el('dt', {}, translateMessage("Transport listeners")),
            el('dd', {}, parsedPayload.transports.length
              ? parsedPayload.transports.map((t) => `${String(t.proto).toUpperCase()}:${t.port}`).join(', ')
              : translateMessage("Not provided")),
          ),
          el('div', {},
            el('dt', {}, translateMessage("Candidate addresses")),
            el('dd', {}, translateMessage("{0} rule(s)", parsedPayload.endpoints.length)),
          ),
          el('div', {},
            el('dt', {}, translateMessage("Advertised subnets")),
            el('dd', {}, parsedPayload.routes.length ? parsedPayload.routes.join(', ') : translateMessage("None")),
          ),
          el('div', {},
            el('dt', {}, translateMessage("Note")),
            el('dd', {}, parsedPayload.note || '—'),
          ),
        ),
      );
    } catch (e) {
      invalidate(translateMessage("Invalid inventory. ") + e.message);
    }
  };

  const fileInput = el('input', {
    type: 'file', id: 'inv-file',
    accept: '.json,application/json', 'aria-describedby': 'inv-error',
    onChange: async () => {
      const f = fileInput.files?.[0];
      if (!f) return;
      saveBtn.disabled = true;
      editor.disabled = true;
      editor.value = '';
      fileInput.removeAttribute('aria-invalid');
      try {
        if (f.size > 64 * 1024) throw new Error(translateMessage("The inventory file exceeds 64 KiB."));
        const text = await f.text();
        if (fileInput.files?.[0] !== f) return;
        parseAndPreview(text);
        if (parsedPayload) editor.value = text;
        else fileInput.setAttribute('aria-invalid', 'true');
      } catch (err) {
        if (fileInput.files?.[0] === f) {
          fileInput.setAttribute('aria-invalid', 'true');
          invalidate(err.message);
        }
      } finally {
        if (fileInput.files?.[0] === f) editor.disabled = false;
      }
    },
  });
  editor.addEventListener('input', () => parseAndPreview(editor.value));
  parseAndPreview(editor.value);

  const form = el('form', {
    class: 'form-stack',
    onSubmit: async (e) => {
      e.preventDefault();
      if (saveBtn.disabled) return;
      parseAndPreview(editor.value);
      if (!parsedPayload) return;
      saveBtn.disabled = true;
      try {
        await api(`nodes/${encodeURIComponent(nodeKey)}/inventory`, {
          method: 'PUT',
          body: parsedPayload,
        });
        closeModal();
        toast(translateMessage("Node inventory saved for comparison. NetMap and ACL are unchanged."));
        onSaved();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
        saveBtn.disabled = false;
      }
    },
  },
    callout('',
      translateMessage("The imported inventory is tied to this node public key and appears alongside its reported capabilities. The center uses it for review only."),
    ),
    errBox,
    el('div', { class: 'field' },
      el('label', { for: 'inv-file' }, translateMessage("Import inventory JSON (optional)")),
      makeDropzone(fileInput, translateMessage("Select or drop inventory JSON"), translateMessage("Up to 64 KiB · transports, endpoints, routes, or note")),
    ),
    el('div', { class: 'field' },
      el('label', { for: 'inv-json-editor' }, translateMessage("Inventory JSON")),
      el('div', { class: 'editor-frame' },
        el('div', { class: 'editor-bar' }, el('span', { class: 'mono' }, 'inventory.json'), el('span', {}, 'Read-Only Comparison Metadata')),
        editor,
      ),
    ),
    previewMount,
    el('div', { class: 'form-actions' },
      el('button', { type: 'button', class: 'btn secondary', onClick: closeModal }, translateMessage("Cancel")),
      saveBtn,
    ),
  );
  openModal(translateMessage("Import node capability inventory"), form);
}

function reportedPeerLinks(links) {
  if (!links?.length) return null;
  return el('details', { class: 'acl-details' },
    el('summary', {}, translateMessage("Observed peer links ({0})", links.length)),
    el('div', { class: 'acl-details-body form-stack' },
      el('p', { class: 'field-hint' }, translateMessage("Measurements from the node's last report. They do not show the path currently carrying traffic.")),
      el('div', { class: 'table-wrapper', tabindex: '0', role: 'region', 'aria-labelledby': 'peer-links-caption' },
        el('table', { class: 'tbl-peer-links' },
          el('caption', { id: 'peer-links-caption' }, translateMessage("Reported peer measurements")),
          el('thead', {}, el('tr', {}, ['Peer', 'Transport', 'RTT', 'Jitter', 'Loss'].map((label) =>
            el('th', { scope: 'col' }, translateMessage(label))))),
          el('tbody', {}, links.map((link) => el('tr', {},
            el('th', { scope: 'row' }, el('a', { class: 'device-link', href: `#nodes/${encodeURIComponent(link.target)}` },
              link.targetName || `${link.target.slice(0, 18)}…`)),
            el('td', {}, link.proto ? link.proto.toUpperCase() : '—'),
            el('td', {}, `${Number(link.rttMs).toFixed(1)} ms`),
            el('td', {}, `${Number(link.jitterMs).toFixed(1)} ms`),
            el('td', {}, `${(Number(link.loss) * 100).toFixed(1)}%`),
          ))),
        ),
      ),
    ),
  );
}

export function buildNodeDetailCard(d, navTo, onRefresh) {
  const flags = d.flags || {};
  const signed = d.signed;
  const rep = d.reported;
  const inv = d.inventory;

  const statusBadges = [];
  if (signed) statusBadges.push(badge(translateMessage("Signed member #{0}", signed.id), 'ok'));
  else statusBadges.push(badge(translateMessage("Not in the active member list"), 'warn'));
  if (flags.authorizationExpired) statusBadges.push(badge(translateMessage("Signed authorization expired"), 'err'));
  if (flags.revoked) statusBadges.push(badge(translateMessage("Coordination key revoked"), 'err'));
  if (flags.missingReport) statusBadges.push(badge(translateMessage("Node reports unavailable"), 'warn'));
  else if (rep?.online) statusBadges.push(badge(translateMessage("Control stream online"), 'ok'));
  else statusBadges.push(badge(translateMessage("Control stream offline"), 'neutral'));
  if (inv) statusBadges.push(badge(translateMessage("Imported inventory available"), 'accent'));

  // Column 1: Owner-signed authoritative identity
  const signedCol = el('article', { class: 'card source-card signed form-stack' },
    el('div', { class: 'toolbar-row between' },
      el('h3', {}, translateMessage("1. Owner-signed identity")),
      signed ? badge(translateMessage(flags.authorizationExpired ? "Signed authorization expired" : "Signed and active"), flags.authorizationExpired ? 'err' : 'ok')
        : badge(translateMessage("No signed identity"), 'warn'),
    ),
    signed
      ? el('dl', { class: 'kv-grid' },
        el('div', {}, el('dt', {}, translateMessage("Unique name / ID")), el('dd', {}, `${signed.name} (#${signed.id})`)),
        el('div', {}, el('dt', {}, translateMessage("Overlay IPv4 / IPv6")), el('dd', {},
          el('code', {}, signed.ipv4),
          signed.ipv6 ? el('div', {}, el('code', {}, signed.ipv6)) : null,
        )),
        el('div', {}, el('dt', {}, translateMessage("Authorized ACL tags")), el('dd', {},
          (signed.tags || []).length
            ? el('div', { class: 'chip-list' }, ...signed.tags.map((t) => el('code', { class: 'chip' }, t)))
            : translateMessage("No tags"),
        )),
      )
      : el('div', { class: 'form-stack' },
        el('p', { class: 'muted' }, translateMessage("This public key needs an active signed authorization before it can carry data-plane traffic.")),
        rep && !flags.revoked
          ? el('button', {
            type: 'button', class: 'btn primary sm btn-plus icon-start',
             onClick: (event) => openAddMemberModal({ ...rep, nodeKey: d.nodeKey }, navTo, { trigger: event.currentTarget })
               .catch((err) => toast(err.message)),
           }, translateMessage("Review enrollment"))
          : null,
      ),
  );

  // Column 2: Node auto-reported hints
  const repPorts = fmtPortsMap(rep?.transportPorts);
  const reportedCol = el('article', { class: 'card source-card reported form-stack' },
    el('div', { class: 'toolbar-row between' },
      el('h3', {}, translateMessage("2. Node-reported connection hints")),
      rep ? badge(translateMessage("Heartbeat {0}", fmtRelative(rep.lastSeen)), rep.online ? 'ok' : 'neutral') : badge(translateMessage("Never reported"), 'warn'),
    ),
    rep
      ? el('dl', { class: 'kv-grid' },
        el('div', {}, el('dt', {}, translateMessage("Reported hostname / OS")), el('dd', {}, `${rep.hostname || translateMessage("Not provided")} (${rep.os || '—'})`)),
        el('div', {}, el('dt', {}, translateMessage("Local transport listeners")), el('dd', {},
          repPorts
            ? el('div', { class: 'chip-list' }, ...repPorts.map((p) => el('code', { class: 'chip' }, p)))
            : badge(translateMessage("No direct listeners reported"), 'neutral'),
        )),
        el('div', {}, el('dt', {}, translateMessage("External candidates (IP:port)")), el('dd', {},
          (rep.endpoints || []).length
            ? el('div', { class: 'chip-list' }, ...rep.endpoints.map((ep) => el('code', { class: 'chip' },
              `${ep.addr}/${String(ep.proto).toUpperCase()}${ep.isLan ? ' · LAN' : ''}`)))
            : translateMessage("No candidate addresses"),
        )),
        el('div', {}, el('dt', {}, translateMessage("Peer relay capability")), el('dd', {}, rep.canRelay ? translateMessage("Can act as a peer relay (CanRelay)") : translateMessage("Endpoint node"))),
      )
      : el('p', { class: 'muted' }, translateMessage("This key is signed, but the node has yet to register or send a heartbeat.")),
  );

  // Column 3: Operator-imported manual inventory (comparison only)
  const invCol = el('article', { class: 'card source-card inventory form-stack' },
    el('div', { class: 'toolbar-row between' },
      el('h3', {}, translateMessage("3. Imported inventory for comparison")),
      inv ? badge(translateMessage("Updated {0}", fmtTime(inv.importedAt)), 'accent') : badge(translateMessage("No inventory"), 'neutral'),
    ),
    inv
      ? el('dl', { class: 'kv-grid' },
        el('div', {}, el('dt', {}, translateMessage("Recorded transport listeners")), el('dd', {},
          (inv.transports || []).length
            ? el('div', { class: 'chip-list' }, ...inv.transports.map((t) => el('code', { class: 'chip' }, `${String(t.proto).toUpperCase()}:${t.port}`)))
            : '—',
        )),
        el('div', {}, el('dt', {}, translateMessage("Recorded candidate addresses")), el('dd', {},
          (inv.endpoints || []).length
            ? el('div', { class: 'chip-list' }, ...inv.endpoints.map((ep) => el('code', { class: 'chip' }, `${ep.addr}/${String(ep.proto).toUpperCase()}`)))
            : '—',
        )),
        el('div', {}, el('dt', {}, translateMessage("Recorded subnets")), el('dd', {},
          (inv.routes || []).length
            ? el('div', { class: 'chip-list' }, ...inv.routes.map((rt) => el('code', { class: 'chip' }, rt)))
            : '—',
        )),
        el('div', {}, el('dt', {}, translateMessage("Verification note")), el('dd', {}, inv.note || '—')),
      )
      : el('p', { class: 'muted' }, translateMessage("No inventory uploaded. Import expected listeners, public IPs, and subnets to compare with the node's reports.")),
    el('div', { class: 'toolbar-row' },
      el('button', { type: 'button', class: 'btn secondary sm btn-upload icon-start', onClick: () => openInventoryModal(d.nodeKey, inv, onRefresh) },
        inv ? translateMessage("Update inventory") : translateMessage("Upload inventory")),
      inv
        ? el('button', {
          type: 'button', class: 'btn danger sm btn-trash icon-start',
          onClick: async () => {
            const ok = await confirmModal({
              title: translateMessage("Remove imported inventory"),
              message: translateMessage("Remove imported inventory for {0}?", signed?.name || rep?.hostname || ''),
              detail: translateMessage("The node keeps its active authorization and reports."),
              confirmText: translateMessage("Confirm removal"),
            });
            if (!ok) return;
            await api(`nodes/${encodeURIComponent(d.nodeKey)}/inventory`, { method: 'DELETE' });
            toast(translateMessage("Imported inventory removed"));
            onRefresh();
          },
        }, translateMessage("Clear inventory"))
        : null,
    ),
  );

  const displayName = signed?.name || rep?.hostname || translateMessage("Unknown node");
  const presenceClass = !rep ? 'warn' : rep.online ? 'online' : '';

  return el('section', { class: 'card form-stack device-detail-card' },
    el('nav', { class: 'breadcrumb', 'aria-label': translateMessage('Breadcrumbs') },
      el('ol', {},
        el('li', {}, el('a', { href: '#nodes' }, translateMessage('Devices'))),
        el('li', {}, el('a', { href: `#nodes/${encodeURIComponent(d.nodeKey)}`, 'aria-current': 'page' }, displayName)),
      ),
    ),
    el('div', { class: 'device-detail-head' },
      el('div', { class: 'device-detail-title' },
        el('div', { class: 'toolbar-row' },
          el('span', { class: `status-dot ${presenceClass}`, 'aria-hidden': 'true' }),
          el('h2', {}, translateMessage("Node details for {0}", displayName)),
          ...statusBadges,
        ),
        el('div', { class: 'device-detail-meta' },
          signed?.ipv4 ? copyableCode(signed.ipv4, translateMessage("Copy overlay IPv4")) : null,
          copyableCode(d.nodeKey, translateMessage("Copy full node public key"), true),
        ),
      ),
      el('div', { class: 'toolbar-row device-detail-actions' },
        signed ? el('a', { class: 'btn secondary sm', href: `#policy/device/${encodeURIComponent(d.nodeKey)}` },
          translateMessage("Manage device in draft")) : null,
        el('button', { type: 'button', class: 'btn secondary sm btn-close icon-start', onClick: () => navTo('nodes') }, translateMessage("Close details")),
      ),
    ),
    renderDeviceRoutes(d, navTo),
    reportedPeerLinks(rep?.links),
    el('div', { class: 'three-col' }, signedCol, reportedCol, invCol),
    el('p', { class: 'field-hint' },
      translateMessage("UDP, TCP, HY2, and AnyTLS listeners show how the encrypted tunnel can be reached. Access to a service such as TCP 8443 requires a separate signed ACL rule.")),
  );
}
