import { onBeforeUnmount, onMounted, ref, shallowRef } from 'vue';
import { api } from './lib/api.js';

export function useCenterOverview(updateChrome) {
  const data = shallowRef(null);
  const error = ref('');
  const controller = new AbortController();

  async function reload() {
    error.value = '';
    try {
      const overview = await api('overview', { signal: controller.signal });
      if (controller.signal.aborted) return;
      data.value = overview;
      updateChrome?.(overview);
    } catch (err) {
      if (!controller.signal.aborted) error.value = err.message;
    }
  }

  onMounted(reload);
  onBeforeUnmount(() => controller.abort());

  return { data, error, reload };
}
