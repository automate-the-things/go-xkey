import { test, expect, type Locator, type Page } from '@playwright/test';
import { VIEW_LABELS, ensureSidebarExpanded, waitForAppReady } from './helpers';

/**
 * The window loads every part of itself from the program, so it works with no
 * network. Each test refuses every address outside the program and records
 * the ones that are asked for, and the parts that the content policy blocks.
 */

/** Every item of the sidebar; ACME has no entry in the shared labels. */
const SCREENS = [...Object.values(VIEW_LABELS), 'ACME'];

/** Refuses each request that leaves the program; returns the addresses asked for, as they come in. */
async function refuseOutside(page: Page, baseURL: string): Promise<string[]> {
  const program = new URL(baseURL).origin;
  const asked: string[] = [];
  await page.context().route(
    (url) => /^https?:$/.test(url.protocol) && url.origin !== program,
    (route) => {
      asked.push(route.request().url());
      return route.abort();
    },
  );
  return asked;
}

/** Records, in the page, each part that the content policy blocks. */
async function recordBlockedParts(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const blocked: string[] = [];
    (window as any).__blockedParts = blocked;
    document.addEventListener('securitypolicyviolation', (event) => {
      blocked.push(`${event.effectiveDirective} ${event.blockedURI}`);
    });
  });
}

/**
 * Installs a backend that answers null to each call, except for the ones that
 * make the sidebar show every screen. A real Wails bridge overwrites it.
 */
async function installBackend(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const answers: Record<string, unknown> = {
      'SetupWizardService.GetStartupState': { setup_complete: true, enterprise_mode: false },
      'AppLockService.GetStatus': { is_locked: false },
      'TPMService.GetStatus': { available: true, device_exists: true },
      'AppService.GetDeveloperTools': true,
    };
    const service = (name: string) =>
      new Proxy({}, { get: (_target, method) => async () => answers[`${name}.${String(method)}`] ?? null });
    (window as any).go = { main: {}, services: new Proxy({}, { get: (_target, name) => service(String(name)) }) };
  });
}

/**
 * Returns the fonts that the browser draws the text of an element with: the
 * family, without the weight that a font file has in its name, and whether it
 * comes from the page or is installed on this computer.
 */
async function fontsOf(page: Page, element: Locator): Promise<string[]> {
  await element.evaluate((node) => {
    document.querySelectorAll('[data-font-probe]').forEach((old) => old.removeAttribute('data-font-probe'));
    node.setAttribute('data-font-probe', '');
  });
  const session = await page.context().newCDPSession(page);
  try {
    await session.send('DOM.enable');
    await session.send('CSS.enable');
    const { root } = await session.send('DOM.getDocument');
    const { nodeId } = await session.send('DOM.querySelector', { nodeId: root.nodeId, selector: '[data-font-probe]' });
    const { fonts } = await session.send('CSS.getPlatformFontsForNode', { nodeId });
    return fonts.map((font) => `${font.familyName.replace(/ (Medium|SemiBold|Bold)$/, '')}, ${font.isCustomFont ? 'built in' : 'installed'}`);
  } finally {
    await session.detach();
  }
}

test.describe('No outside request', () => {
  let asked: string[];

  test.beforeEach(async ({ page, baseURL }) => {
    asked = await refuseOutside(page, baseURL!);
    await recordBlockedParts(page);
    await installBackend(page);
    await page.goto('/');
    await waitForAppReady(page);
    await ensureSidebarExpanded(page);
  });

  for (const label of SCREENS) {
    test(`${label} opens with no outside request and in the built-in font`, async ({ page }) => {
      await page.locator('nav.sidebar button.nav-item', { has: page.locator(`span.nav-label:text-is("${label}")`) }).click();
      await expect(page.locator('.view-container')).not.toBeEmpty();
      await page.evaluate(async () => {
        await document.fonts.ready;
      });

      const text = page.locator('.view-container').locator('h1, h2, h3, p, span, button').filter({ hasText: /[A-Za-z]/, visible: true }).first();
      await expect(text).toBeVisible();
      await expect
        .poll(() => fontsOf(page, text))
        .toEqual(['Inter, built in']);

      expect(asked).toEqual([]);
      expect(await page.evaluate(() => (window as any).__blockedParts)).toEqual([]);
    });
  }

  test('code text is in the built-in font', async ({ page }) => {
    await page.evaluate(() => {
      const code = document.createElement('code');
      code.className = 'font-mono';
      code.id = 'code-probe';
      code.textContent = 'ssh-ed25519';
      document.querySelector('.view-container')!.prepend(code);
    });
    await expect
      .poll(() => fontsOf(page, page.locator('#code-probe')))
      .toEqual(['JetBrains Mono, built in']);
    expect(asked).toEqual([]);
  });

  test('the preview of an answer loads nothing that the answer names', async ({ page }) => {
    await page.evaluate(() => {
      const outside = 'https://outside.example';
      const picture = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
      const body = `<!doctype html><html><head>
        <link rel="stylesheet" href="${outside}/a.css"><link rel="icon" href="${outside}/a.ico">
        <link rel="preload" as="image" href="${outside}/preload.png"><link rel="prefetch" href="${outside}/prefetch.html">
        <style>@import url("${outside}/b.css"); @font-face { font-family: F; src: url("${outside}/f.woff2"); }
          body { font-family: F; background: url("${outside}/background.png"); }</style>
        <script src="${outside}/a.js"><\/script></head>
        <body><p>The answer is shown</p><img id="own" alt="" src="${picture}">
        <img alt="" src="${outside}/a.png"><img alt="" srcset="${outside}/b.png 1x"><svg><image href="${outside}/c.png"/></svg>
        <iframe src="${outside}/frame.html"></iframe><object data="${outside}/o.bin"></object><embed src="${outside}/e.bin">
        <video autoplay poster="${outside}/v.png" src="${outside}/v.mp4"></video><audio autoplay src="${outside}/a.mp3"></audio>
        </body></html>`;
      const services = (window as any).go.services;
      const answer = { status_code: 200, status: '200 OK', headers: { 'Content-Type': 'text/html' }, body, duration_ms: 1, error: '' };
      const explorer = { Execute: async () => answer, GetHistory: async () => [], ListAvailableTokens: async () => [] };
      (window as any).go = { ...(window as any).go, services: new Proxy(services, { get: (target, name) => (name === 'APIExplorerService' ? explorer : target[name]) }) };
    });
    await page.locator('nav.sidebar button.nav-item', { has: page.locator('span.nav-label:text-is("API Explorer")') }).click();
    await page.getByPlaceholder('https://api.example.com/v1/resource').fill('https://outside.example/page');
    await page.getByRole('button', { name: 'Send', exact: true }).click();

    const preview = page.frameLocator('iframe.response-preview-iframe');
    await expect(preview.getByText('The answer is shown')).toBeVisible();
    await expect.poll(() => preview.locator('#own').evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(1);
    // A part that is not blocked is asked for while the preview settles.
    await page.waitForTimeout(1_000);
    expect(asked).toEqual([]);
  });
});
