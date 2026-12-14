import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// The entry is exercised with a probe in place of App: the test is about
// how main.ts starts the root component, not about what App renders.
// Svelte 5 components are functions, not classes, so an entry that goes
// back to `new App({ target })` throws here and fails this test.
vi.mock('./App.svelte', async () => ({
  default: (await import('./__fixtures__/AppProbe.svelte')).default,
}));

describe('main entry', () => {
  beforeEach(() => {
    vi.resetModules();
    document.body.innerHTML = '';
  });

  afterEach(() => {
    document.body.innerHTML = '';
  });

  it('mounts App into #app with mount()', async () => {
    const target = document.createElement('div');
    target.id = 'app';
    document.body.appendChild(target);

    await import('./main');

    expect(target.querySelector('[data-testid="app-probe"]')?.textContent).toBe('app mounted');
  });

  it('fails loudly when #app is missing', async () => {
    await expect(import('./main')).rejects.toThrow('mount target #app not found');
  });
});
