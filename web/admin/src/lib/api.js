import { reactive, ref } from 'vue';
import { languageRef, translateMessage } from './i18n.js';
import { translateCenterMessage } from '../i18n/center_messages.js';

let csrfToken = '';
let onUnauthenticated = null;

const TENANT_STORAGE_KEY = 'acktier-console-tenant';
const GLOBAL_ADMIN_ROUTES = new Set(['login', 'logout', 'password', 'tenants', 'users', 'cftunnel']);

function readStoredTenantId() {
  if (typeof window === 'undefined') return '';
  try {
    return String(window.localStorage.getItem(TENANT_STORAGE_KEY) || '').trim();
  } catch {
    return '';
  }
}

export const activeTenantId = ref(readStoredTenantId());

export function getActiveTenantId() {
  return activeTenantId.value;
}

export function setActiveTenantId(id) {
  const next = String(id || '').trim();
  activeTenantId.value = next;
  if (typeof window === 'undefined') return;
  try {
    if (next) window.localStorage.setItem(TENANT_STORAGE_KEY, next);
    else window.localStorage.removeItem(TENANT_STORAGE_KEY);
  } catch {
    // ignore storage restriction
  }
}

function isGlobalAdminPath(path) {
  const clean = String(path || '').replace(/^\/+/, '').split('?')[0];
  const root = clean.split('/')[0];
  return GLOBAL_ADMIN_ROUTES.has(root);
}

export function setSessionCSRF(token) {
  csrfToken = token || '';
}

export function onSessionExpired(fn) {
  onUnauthenticated = fn;
}

// Reactive toast store
const toasts = ref([]);
let toastSeq = 0;

export function useToasts() {
  return toasts;
}

export function toast(text, err = false) {
  const id = ++toastSeq;
  toasts.value = [...toasts.value.slice(-3), { id, text: String(text || ''), err: Boolean(err) }];
  setTimeout(() => {
    toasts.value = toasts.value.filter((item) => item.id !== id);
  }, 3600);
}

// Reactive global confirm dialog store
export const confirmState = reactive({
  open: false,
  title: '',
  message: '',
  detail: '',
  confirmText: '',
  danger: true,
  resolve: null,
});

export function confirmAction({ title, message, detail = '', confirmText = '', danger = true }) {
  return new Promise((resolve) => {
    confirmState.title = title;
    confirmState.message = message;
    confirmState.detail = detail;
    confirmState.confirmText = confirmText || translateMessage('Confirm');
    confirmState.danger = danger;
    confirmState.resolve = resolve;
    confirmState.open = true;
  });
}

export function settleConfirm(result) {
  const fn = confirmState.resolve;
  confirmState.open = false;
  confirmState.resolve = null;
  if (fn) fn(Boolean(result));
}

export async function api(path, { method = 'GET', body, headers = {}, signal, tenantId } = {}) {
  const cleanPath = String(path || '').replace(/^\/+/, '');
  const reqHeaders = { ...headers };
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    reqHeaders['X-CSRF-Token'] = csrfToken;
  }
  const effectiveTenant = tenantId !== undefined ? String(tenantId || '').trim() : activeTenantId.value;
  if (effectiveTenant && !isGlobalAdminPath(cleanPath) && !reqHeaders['X-AckTier-Tenant-ID']) {
    reqHeaders['X-AckTier-Tenant-ID'] = effectiveTenant;
  }
  let payload;
  if (body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const resp = await fetch('/admin/api/' + cleanPath, {
    method,
    headers: reqHeaders,
    body: payload,
    credentials: 'same-origin',
    signal,
  });
  const isJSON = (resp.headers.get('content-type') || '').includes('application/json');
  const data = isJSON ? await resp.json().catch(() => null) : await resp.text();
  signal?.throwIfAborted();
  if (!resp.ok) {
    if (resp.status === 401 && cleanPath !== 'login' && onUnauthenticated) {
      onUnauthenticated();
    }
    const msg = data?.error?.message || (typeof data === 'string' && data) || translateMessage('Request failed (HTTP {0})', resp.status);
    const err = new Error(translateCenterMessage(msg));
    err.status = resp.status;
    err.code = data?.error?.code || '';
    throw err;
  }
  return data;
}

export async function downloadFile(path, fallbackName) {
  const cleanPath = String(path || '').replace(/^\/+/, '');
  let requestUrl = '/admin/api/' + cleanPath;
  const reqHeaders = {};
  const tid = activeTenantId.value;
  if (tid && !isGlobalAdminPath(cleanPath)) {
    reqHeaders['X-AckTier-Tenant-ID'] = tid;
    const sep = requestUrl.includes('?') ? '&' : '?';
    requestUrl += `${sep}tenantId=${encodeURIComponent(tid)}`;
  }
  const resp = await fetch(requestUrl, { credentials: 'same-origin', headers: reqHeaders });
  if (!resp.ok) {
    const data = await resp.json().catch(() => null);
    throw new Error(translateCenterMessage(data?.error?.message) || translateMessage('Export failed (HTTP {0})', resp.status));
  }
  const blob = await resp.blob();
  const cd = resp.headers.get('content-disposition') || '';
  const match = /filename="([^"]+)"/.exec(cd);
  const name = match ? match[1] : fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadText(content, filename, mime = 'application/json') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function draftRevisionPath(draft, suffix = '') {
  const params = new URLSearchParams({ revision: draft.updatedAt });
  return `drafts/${encodeURIComponent(draft.id)}${suffix}?${params}`;
}

export async function copyText(text, label = '') {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(String(text));
    toast(label ? translateMessage('{0} copied', label) : translateMessage('Copied'));
    return true;
  } catch {
    toast(translateMessage('Copy failed'), true);
    return false;
  }
}

export function fmtTime(iso) {
  if (!iso || String(iso).startsWith('0001-')) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(languageRef.value, { hour12: false });
}

export function fmtRelative(iso) {
  if (!iso || String(iso).startsWith('0001-')) return '—';
  const sec = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
  if (Number.isNaN(sec)) return '—';
  const rtf = new Intl.RelativeTimeFormat(languageRef.value);
  const abs = Math.abs(sec);
  if (abs < 60) return rtf.format(sec, 'second');
  if (abs < 3600) return rtf.format(Math.round(sec / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(sec / 3600), 'hour');
  return rtf.format(Math.round(sec / 86400), 'day');
}

export function fmtBytes(bytes) {
  const v = Number(bytes || 0);
  if (v < 1024) return `${v} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let n = v;
  let u = -1;
  while (n >= 1024 && u < units.length - 1) {
    n /= 1024;
    u += 1;
  }
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[u]}`;
}

export function fmtPortsMap(ports) {
  if (!ports || typeof ports !== 'object') return [];
  return Object.entries(ports)
    .filter(([, p]) => Number(p) > 0)
    .map(([proto, port]) => `${proto.toUpperCase()}:${port}`);
}
