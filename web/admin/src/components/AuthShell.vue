<script setup>
import { computed, ref } from 'vue';
import AckTierLogo from '../../../shared/AckTierLogo.vue';
import { api } from '../lib/api.js';
import { languageRef, setLanguage, t } from '../lib/i18n.js';

const props = defineProps({
  session: { type: Object, required: true },
  notice: { type: String, default: '' },
  theme: { type: String, default: 'light' },
});

const emit = defineEmits(['authenticated', 'toggle-theme']);

const username = ref('');
const password = ref('');
const showPassword = ref(false);
const busy = ref(false);
const errorText = ref('');

const statusBadge = computed(() => {
  if (!props.session?.passwordConfigured) return t('Administrator password setup required');
  if (props.session?.setupPending) return t('Sign in to complete setup');
  return props.session?.ownerMode === 'managed' ? t('Managed signing') : t('Trusted node · Read-only');
});

async function submitLogin() {
  if (busy.value || !password.value) return;
  busy.value = true;
  errorText.value = '';
  try {
    const next = await api('login', {
      method: 'POST',
      body: username.value.trim()
        ? { username: username.value.trim(), password: password.value }
        : { password: password.value },
    });
    password.value = '';
    emit('authenticated', next);
  } catch (err) {
    errorText.value = err.message;
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <main class="auth-wrap">
    <div class="auth-bar">
      <button type="button" class="theme-toggle-btn" @click="emit('toggle-theme')">
        <svg v-if="theme === 'dark'" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
        </svg>
        <svg v-else width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" />
        </svg>
        <span>{{ theme === 'dark' ? t('Light theme') : t('Dark theme') }}</span>
      </button>

      <div class="seg-control" role="group" :aria-label="t('Language')">
        <button type="button" class="seg-option" :class="{ active: languageRef === 'zh-CN' }" @click="setLanguage('zh-CN')">简体中文</button>
        <button type="button" class="seg-option" :class="{ active: languageRef === 'en' }" @click="setLanguage('en')">English</button>
      </div>
    </div>

    <div class="auth-center">
      <div class="auth-brand">
        <AckTierLogo :size="36" />
        <span class="auth-wordmark">AckTier</span>
      </div>

      <section class="sheet auth-card" aria-labelledby="login-title">
        <header class="auth-head">
          <h1 id="login-title" class="auth-title">{{ t('Administrator sign-in') }}</h1>
          <p class="sec-desc">{{ t('Center administrators only.') }}</p>
        </header>

        <div v-if="notice && !errorText" class="auth-callout warn" role="status">{{ notice }}</div>
        <div v-if="errorText" class="auth-callout err" role="alert">{{ errorText }}</div>

        <form class="auth-form" @submit.prevent="submitLogin">
          <div class="field-group">
            <label class="field-label" for="login-username">{{ t('Username') }}</label>
            <input
              id="login-username"
              v-model="username"
              type="text"
              name="username"
              autocomplete="username"
              maxlength="128"
              class="field-input"
              placeholder="admin"
            />
            <span class="field-hint">{{ t('Leave blank for the default admin account.') }}</span>
          </div>

          <div class="field-group">
            <label class="field-label" for="current-password">{{ t('Administrator password') }}</label>
            <div class="pw-row">
              <input
                id="current-password"
                v-model="password"
                :type="showPassword ? 'text' : 'password'"
                name="password"
                autocomplete="current-password"
                maxlength="256"
                class="field-input"
                required
                autofocus
              />
              <button type="button" class="btn btn-sm" @click="showPassword = !showPassword">
                {{ showPassword ? t('Hide') : t('Show') }}
              </button>
            </div>
          </div>

          <button type="submit" class="btn btn-primary auth-submit" :disabled="busy || !password">
            {{ t('Sign in') }}
          </button>
        </form>

        <details class="auth-help">
          <summary>{{ t('Need the administrator password?') }}</summary>
          <p class="sec-desc">
            {{ t('For the initial password, open server-credentials.json on the center host and find adminPassword.') }}
          </p>
          <p class="sec-desc">
            {{ t('To reset the password, stop the center and run acktier-server reset-password, then restart it.') }}
          </p>
        </details>
      </section>

      <span class="brand-badge auth-status">{{ statusBadge }}</span>
    </div>
  </main>
</template>

<style scoped>
.auth-wrap {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  padding: 20px;
}
.auth-bar {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 10px;
}
.auth-center {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 16px;
  padding-bottom: 40px;
}
.auth-brand { display: flex; align-items: center; gap: 10px; }
.auth-wordmark { font-size: 1.55rem; font-weight: 800; letter-spacing: -0.03em; color: var(--text-main); }
.auth-card { width: min(420px, 100%); padding: 24px 26px; display: flex; flex-direction: column; gap: 16px; }
.auth-head { display: flex; flex-direction: column; gap: 2px; }
.auth-title { margin: 0; font-size: 1.15rem; font-weight: 700; color: var(--text-main); }
.auth-form { display: flex; flex-direction: column; gap: 14px; }
.field-hint { font-size: 0.74rem; color: var(--text-dim); margin-top: 2px; }
.pw-row { display: flex; gap: 8px; }
.pw-row .field-input { flex: 1; min-width: 0; }
.auth-submit { width: 100%; height: 38px; }
.auth-callout {
  padding: 9px 12px; border-radius: 9px; font-size: 0.8rem; font-weight: 500; line-height: 1.45;
}
.auth-callout.err { background: color-mix(in srgb, var(--status-err) 12%, transparent); color: var(--status-err); }
.auth-callout.warn { background: color-mix(in srgb, var(--status-warn) 14%, transparent); color: var(--status-warn); }
.auth-help { border-top: 1px solid var(--border-hairline); padding-top: 12px; font-size: 0.8rem; color: var(--text-muted); }
.auth-help summary { cursor: pointer; font-weight: 600; color: var(--text-main); }
.auth-help p { margin: 6px 0 0; }
.auth-status { font-size: 0.74rem; }
</style>
