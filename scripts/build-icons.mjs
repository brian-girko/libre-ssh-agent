// Rasterizes the master icon.svg into PNG icons at every declared size.
import { Resvg } from '@resvg/resvg-js';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const iconSizes = [16, 32, 48, 64, 128, 256, 512];
// icon.svg clips the gem to a rounded 86x86 square rotated 45 degrees, which
// leaves transparent margin around it in the 128 viewBox. The two smallest
// icons crop that margin so the icon fills its whole canvas.
const fullBleedSizes = new Set([16, 32]);
const clipHalfSide = 86 / 2;
const clipCornerRadius = 10;
const gemHalfExtent = (clipHalfSide - clipCornerRadius) * Math.SQRT2 + clipCornerRadius;
const gemInset = 64 - gemHalfExtent;
const svg = readFileSync(resolve(root, 'icon.svg'), 'utf8');
const fullBleedSvg = svg.replace(
  'viewBox="0 0 128 128"',
  `viewBox="${gemInset} ${gemInset} ${gemHalfExtent * 2} ${gemHalfExtent * 2}"`,
);
const outDir = resolve(root, 'src/ui/data/icons');

// 2x variants keep the exact framing of the 1x UI icons. The side-panel icon
// uses the full-bleed crop, while the options-page icon keeps the margins.
const ui2xIcons = [
  { name: 'icon-32@2x.png', size: 64, source: fullBleedSvg },
  { name: 'icon-48@2x.png', size: 96, source: svg },
];

mkdirSync(outDir, { recursive: true });
for (const size of iconSizes) {
  const source = fullBleedSizes.has(size) ? fullBleedSvg : svg;
  const png = new Resvg(source, { fitTo: { mode: 'width', value: size } }).render().asPng();
  writeFileSync(resolve(outDir, `icon-${size}.png`), png);
  console.log(`wrote src/ui/data/icons/icon-${size}.png`);
}
for (const icon of ui2xIcons) {
  const png = new Resvg(icon.source, { fitTo: { mode: 'width', value: icon.size } }).render().asPng();
  writeFileSync(resolve(outDir, icon.name), png);
  console.log(`wrote src/ui/data/icons/${icon.name}`);
}
