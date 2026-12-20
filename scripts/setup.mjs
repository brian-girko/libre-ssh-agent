// Per-user setup for Linux and macOS:
//   1. installs the stock native-client host for Chrome-family browsers
//
// Chrome assigns the unpacked extension ID. Add that ID to the native host's
// allowed_origins yourself (or pass it to native-client's installer with
// --chromium-ids=<id>).
//
// Each browser profile generates its own SSH_AUTH_SOCK path in the extension
// settings, so there is no fixed environment snippet to write.
//
// There is no helper binary to install: the SSH agent runs inside the stock
// native-client host process using its existing script session.
//
// Run `npm run build` first. Use --skip-native-client if you manage the
// com.add0n.node host installation yourself.

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = new Set(process.argv.slice(2));
if (args.has('--help')) {
  console.log('Usage: npm run setup [-- --skip-native-client]');
  process.exit(0);
}

const platform = process.platform;
if (platform !== 'linux' && platform !== 'darwin') {
  console.error('This setup script supports Linux and macOS only.');
  process.exit(1);
}
const home = process.env.HOME || '';
if (!home) {
  console.error('HOME is not set.');
  process.exit(1);
}
if (!existsSync(resolve(root, 'dist/extension/manifest.json'))) {
  console.error('Missing dist/extension. Run "npm run build" first.');
  process.exit(1);
}

if (!args.has('--skip-native-client')) {
  const cli = resolve(root, 'third_party/native-client/installer/cli.js');
  if (!existsSync(cli)) {
    console.error(`Missing native-client installer at ${cli}. Run "npm run fetch-native-client" first.`);
    process.exit(1);
  }
  console.log('Installing stock native-client host for Chrome-family browsers…');
  const result = spawnSync(
    process.execPath,
    [cli, '--browsers=chrome'],
    {
      cwd: dirname(cli),
      env: { ...process.env, HOME: home },
      stdio: 'inherit',
    },
  );
  if (result.status !== 0) {
    console.error('native-client installation failed. Fix the error above, or re-run with --skip-native-client if com.add0n.node is already installed.');
    process.exit(result.status || 1);
  }
} else {
  console.log('Skipped native-client installation (--skip-native-client).');
}

console.log('');
console.log('Setup complete.');
console.log(`  Extension dir: ${resolve(root, 'dist/extension')}`);
console.log('');
console.log('Next steps:');
console.log('  1. Open chrome://extensions, enable Developer mode, and click "Load unpacked".');
console.log(`  2. Select ${resolve(root, 'dist/extension')}`);
console.log('  3. Copy the extension ID Chrome assigns (32 letters a–p) and add it to');
console.log('     allowed_origins in the com.add0n.node native host manifest as');
console.log('     "chrome-extension://<id>/". If you reinstall the host with');
console.log('     native-client, pass that ID via --chromium-ids=<id>.');
console.log('     Moving the extension directory changes the unpacked ID; update the whitelist if you move it.');
console.log('  4. Open the extension side panel and create your vault.');
console.log('  5. Open the extension Settings page and copy the generated SSH agent socket path.');
console.log('     Export it as SSH_AUTH_SOCK in your shell profile (or use IdentityAgent in ~/.ssh/config),');
console.log('     then restart apps that use SSH. Each browser profile has its own unique path.');
console.log('  6. The socket only exists while Chrome is running with the extension connected.');
