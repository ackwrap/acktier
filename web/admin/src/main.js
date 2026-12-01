import { createApp } from 'vue';
import OverviewView from './OverviewView.vue';
import NodesView from './NodesView.vue';
import './views.css';

export function mountAdminView(container, page, { navTo, param, updateChrome }) {
  const app = page === 'nodes'
    ? createApp(NodesView, { navTo, selectedKey: param })
    : createApp(OverviewView, { updateChrome });
  app.mount(container);
  return () => app.unmount();
}
