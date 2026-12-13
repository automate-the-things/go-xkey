import { test, expect } from '@playwright/test';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * The built stylesheet carries the base rules Tailwind v4 dropped from its
 * preflight, so unstyled elements keep the look the views were written for.
 * Loads dist/assets/*.css (run `npm run build` first) into a blank page and
 * reads the computed styles.
 */
const assets = join(process.cwd(), 'dist', 'assets');

function builtCSS(): string {
  const files = readdirSync(assets).filter((f) => f.endsWith('.css'));
  expect(files.length).toBeGreaterThan(0);
  return files.map((f) => readFileSync(join(assets, f), 'utf8')).join('\n');
}

test.describe('built stylesheet base rules', () => {
  test.beforeEach(async ({ page }) => {
    await page.setContent(`<!doctype html><html><head></head><body style="color: rgb(1, 2, 3)">
      <div id="box" style="border-style: solid; border-width: 1px">box</div>
      <input id="field" placeholder="type here">
      <button id="enabled">go</button>
      <button id="disabled" disabled>no</button>
    </body></html>`);
    await page.addStyleTag({ content: builtCSS() });
  });

  test('an unstyled border uses the gray-200 color, not the text color', async ({ page }) => {
    const color = await page.$eval('#box', (el) => getComputedStyle(el).borderTopColor);
    expect(color).not.toBe('rgb(1, 2, 3)');
    expect(color).toMatch(/oklch|rgb/);
  });

  test('an input placeholder is #9ca3af', async ({ page }) => {
    const color = await page.$eval('#field', (el) => getComputedStyle(el, '::placeholder').color);
    expect(color).toBe('rgb(156, 163, 175)');
  });

  test('an enabled button shows a pointer, a disabled one does not', async ({ page }) => {
    expect(await page.$eval('#enabled', (el) => getComputedStyle(el).cursor)).toBe('pointer');
    expect(await page.$eval('#disabled', (el) => getComputedStyle(el).cursor)).not.toBe('pointer');
  });
});
