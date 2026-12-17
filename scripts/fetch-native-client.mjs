// Downloads the pinned upstream native-client into third_party/native-client.
// third_party/ is not tracked in git; run this before "npm run setup" or the
// native-client agent tests.
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dest = resolve(root, 'third_party/native-client');
const UPSTREAM_COMMIT = '9138814987f69b3bef4be426bb2da74e9b9d307b';
const UPSTREAM_URL = `https://github.com/andy-portmen/native-client/archive/${UPSTREAM_COMMIT}.tar.gz`;

if (existsSync(join(dest, 'host.js')) && existsSync(join(dest, 'installer/cli.js'))) {
  console.log(`native-client already present at ${dest}`);
  process.exit(0);
}

const tmp = mkdtempSync(join(tmpdir(), 'native-client-fetch-'));
try {
  console.log(`Downloading native-client ${UPSTREAM_COMMIT}…`);
  let response = null;
  // codeload can briefly return 404 for a freshly requested commit; retry a few times.
  for (let attempt = 1; attempt <= 4; attempt++) {
    response = await fetch(UPSTREAM_URL);
    if (response.ok) break;
    if (attempt < 4) await new Promise((resolveDelay) => setTimeout(resolveDelay, 1000 * attempt));
  }
  if (!response || !response.ok) {
    throw new Error(`Download failed: HTTP ${response ? response.status : 'no response'} from ${UPSTREAM_URL}`);
  }
  const archive = join(tmp, 'native-client.tar.gz');
  writeFileSync(archive, Buffer.from(await response.arrayBuffer()));

  const tar = spawnSync('tar', ['-xzf', archive, '-C', tmp], { stdio: 'inherit' });
  if (tar.error) throw tar.error;
  if (tar.status !== 0) throw new Error(`tar exited with status ${tar.status}`);

  const extracted = join(tmp, `native-client-${UPSTREAM_COMMIT}`);
  if (!existsSync(join(extracted, 'host.js')) || !existsSync(join(extracted, 'installer/cli.js'))) {
    throw new Error('Downloaded archive does not contain the expected host.js and installer/cli.js');
  }

  rmSync(dest, { recursive: true, force: true });
  mkdirSync(dirname(dest), { recursive: true });
  cpSync(extracted, dest, { recursive: true });
  console.log(`Installed native-client into ${dest}`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
