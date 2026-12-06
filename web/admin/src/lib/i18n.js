import { ref } from 'vue';
import { chineseMessages } from '../i18n/messages_zh_cn.js';
import { aclChineseMessages } from '../i18n/acl_messages_zh_cn.js';
import { extraChineseMessages } from '../i18n/extra_messages_zh_cn.js';
import { tenantChineseMessages } from '../i18n/tenant_messages_zh_cn.js';

const allChineseMessages = {
  ...chineseMessages,
  ...aclChineseMessages,
  ...extraChineseMessages,
  ...tenantChineseMessages,
};

const STORAGE_KEY = 'acktier-console-language';
const SUPPORTED = new Set(['en', 'zh-CN']);

function detectInitialLanguage() {
  if (typeof window === 'undefined') return 'zh-CN';
  const requested = new URL(window.location.href).searchParams.get('lang');
  if (SUPPORTED.has(requested)) return requested;
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (SUPPORTED.has(saved)) return saved;
  } catch {
    // ignore storage restriction
  }
  const nav = (navigator.language || '').toLowerCase();
  return nav.startsWith('zh') ? 'zh-CN' : 'en';
}

export const languageRef = ref(detectInitialLanguage());

if (typeof document !== 'undefined') {
  document.documentElement.lang = languageRef.value;
}

export function setLanguage(next) {
  if (!SUPPORTED.has(next) || next === languageRef.value) return;
  languageRef.value = next;
  if (typeof document !== 'undefined') {
    document.documentElement.lang = next;
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // ignore
  }
  try {
    const url = new URL(window.location.href);
    if (url.searchParams.has('lang')) {
      url.searchParams.set('lang', next);
      window.history.replaceState(window.history.state, '', url.toString());
    }
  } catch {
    // ignore
  }
}

function localized(message) {
  return languageRef.value === 'zh-CN' && Object.hasOwn(allChineseMessages, message)
    ? allChineseMessages[message]
    : message;
}

export function translateMessage(message, ...values) {
  const base = localized(message);
  if (!values.length) return base;
  return base.replace(/\{(\d+)\}/g, (slot, index) => values[Number(index)] ?? slot);
}

export const t = translateMessage;
