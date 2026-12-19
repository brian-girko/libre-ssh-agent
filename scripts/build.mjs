// Builds the unpacked MV3 extension into dist/extension.
import { build } from 'esbuild';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dist = resolve(root, 'dist/extension');
const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));

const keyPath = resolve(root, '.keys/extension-key.pub.b64');
if (!existsSync(keyPath)) {
  console.error('Missing .keys/extension-key.pub.b64. This file pins the unpacked extension ID.');
  process.exit(1);
}
const manifestKey = readFileSync(keyPath, 'utf8').trim();

rmSync(dist, { recursive: true, force: true });
mkdirSync(resolve(dist, 'data/icons'), { recursive: true });

const uiPages = ['sidepanel', 'confirm', 'select', 'options'];

// Bundle TypeScript entry points. No eval, no remote code: only local bundles.
await build({
  entryPoints: {
    background: resolve(root, 'src/background/service-worker.ts'),
    ...Object.fromEntries(
      uiPages.map((ui) => [`data/${ui}/${ui}`, resolve(root, `src/ui/data/${ui}/${ui}.ts`)]),
    ),
  },
  outdir: dist,
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'chrome137',
  sourcemap: false,
  minify: false,
  legalComments: 'inline',
  logLevel: 'info',
});

// Static extension pages and styles.
for (const file of ['src/ui/theme.css']) {
  const target = resolve(dist, file.replace(/^src\/ui\//, ''));
  mkdirSync(dirname(target), { recursive: true });
  cpSync(resolve(root, file), target);
}

// Keep the license and provenance for the list-view fork alongside the bundle.
const listViewNoticeDir = resolve(dist, 'third_party/list-view');
mkdirSync(listViewNoticeDir, { recursive: true });
for (const file of ['LICENSE', 'UPSTREAM.md']) {
  cpSync(resolve(root, 'third_party/list-view', file), resolve(listViewNoticeDir, file));
}
for (const ui of uiPages) {
  for (const ext of ['html', 'css']) {
    const source = resolve(root, `src/ui/data/${ui}/${ui}.${ext}`);
    const target = resolve(dist, `data/${ui}/${ui}.${ext}`);
    mkdirSync(dirname(target), { recursive: true });
    cpSync(source, target);
  }
}

const iconSizes = [16, 32, 48, 64, 128, 256, 512];
for (const size of iconSizes) {
  const src = resolve(root, `src/ui/data/icons/icon-${size}.png`);
  const bytes = readFileSync(src);
  if (bytes.readUInt32BE(16) !== size || bytes.readUInt32BE(20) !== size) {
    throw new Error(`Icon ${src} is not ${size}x${size}`);
  }
  cpSync(src, resolve(dist, `data/icons/icon-${size}.png`));
}

// High-density UI assets are referenced from page markup, not the manifest.
const ui2xIcons = new Map([
  ['icon-32@2x.png', 64],
  ['icon-48@2x.png', 96],
]);
for (const [name, size] of ui2xIcons) {
  const src = resolve(root, `src/ui/data/icons/${name}`);
  const bytes = readFileSync(src);
  if (bytes.readUInt32BE(16) !== size || bytes.readUInt32BE(20) !== size) {
    throw new Error(`Icon ${src} is not ${size}x${size}`);
  }
  cpSync(src, resolve(dist, `data/icons/${name}`));
}

const icons = Object.fromEntries(iconSizes.map((size) => [String(size), `data/icons/icon-${size}.png`]));
const manifest = {
  manifest_version: 3,
  name: 'Libre SSH Agent',
  version: pkg.version,
  description: 'An SSH agent with an encrypted key vault that asks for approval before any application signs.',
  minimum_chrome_version: '137',
  key: manifestKey,
  permissions: ['nativeMessaging', 'storage', 'sidePanel', 'alarms'],
  background: {
    service_worker: 'background.js',
    type: 'module',
  },
  action: {
    default_title: 'Libre SSH Agent',
    default_icon: Object.fromEntries(iconSizes.filter((s) => s <= 48).map((size) => [String(size), `data/icons/icon-${size}.png`])),
  },
  side_panel: {
    default_path: 'data/sidepanel/sidepanel.html',
  },
  options_ui: {
    page: 'data/options/options.html',
    open_in_tab: true,
  },
  icons,
  content_security_policy: {
    extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
  },
};

writeFileSync(resolve(dist, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

// Verify every referenced file exists before declaring the build done.
const referenced = [
  manifest.background.service_worker,
  manifest.side_panel.default_path,
  manifest.options_ui.page,
  ...Object.values(manifest.icons),
  ...Object.values(manifest.action.default_icon),
  'theme.css',
  ...uiPages.flatMap((ui) => [
    `data/${ui}/${ui}.js`,
    `data/${ui}/${ui}.html`,
    `data/${ui}/${ui}.css`,
  ]),
];
for (const file of referenced) {
  if (!existsSync(resolve(dist, file))) throw new Error(`Build is missing referenced file: ${file}`);
}

console.log(`Built unpacked extension in ${dist}`);
