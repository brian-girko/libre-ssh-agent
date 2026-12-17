// Removes the env snippet installed by scripts/setup.mjs. There is no helper
// binary. The shared native-client host and the encrypted Chrome vault are
// deliberately left alone.

import { existsSync, readdirSync, rmSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';

const platform = process.platform;
if (platform !== 'linux' && platform !== 'darwin') {
  console.error('This uninstall script supports Linux and macOS only.');
  process.exit(1);
}
const home = process.env.HOME || '';
if (!home) {
  console.error('HOME is not set.');
  process.exit(1);
}

const configRoot = process.env.XDG_CONFIG_HOME || join(home, '.config');
for (const dirName of ['libre-ssh-agent', 'chrome-ssh-agent']) {
  const envDir = join(configRoot, dirName);
  const envFile = join(envDir, 'env.sh');
  if (existsSync(envFile)) {
    rmSync(envFile, { force: true });
    console.log(`Removed ${envFile}`);
  }
  try {
    if (existsSync(envDir) && readdirSync(envDir).length === 0) rmdirSync(envDir);
  } catch {
    // Best effort only.
  }
}

console.log('');
console.log('The shared native-client host (com.add0n.node) was left installed.');
console.log('To remove it too, run native-client\'s installer with --uninstall.');
console.log('To remove the vault, remove the extension from chrome://extensions.');
