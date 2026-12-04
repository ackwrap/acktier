import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const targets = [
  { name: 'Center Admin Web (acktier-server)', dir: resolve(root, 'web/admin'), args: [] },
  { name: 'OpenWrt LuCI Web (luci-app-acktier)', dir: resolve(root, 'apps/openwrt/frontend'), args: [] },
  { name: 'External Client Library (@ackwrap/acktier-client)', dir: resolve(root, 'apps/openwrt/frontend'), args: ['--config', 'vite.embed.config.js'] },
];

for (const target of targets) {
  console.log(`\n==> Building ${target.name}...`);
  const viteBin = resolve(target.dir, 'node_modules/vite/bin/vite.js');
  const res = spawnSync(process.execPath, [viteBin, 'build', ...target.args], {
    cwd: target.dir,
    stdio: 'inherit',
  });
  if (res.error) {
    console.error(res.error);
    process.exit(1);
  }
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

console.log('\nAll frontend bundles and external library built successfully.');
