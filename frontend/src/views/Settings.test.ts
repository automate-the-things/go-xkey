import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup, within } from '@testing-library/svelte';
import Settings from './Settings.svelte';

// Every switch on the Settings page is named by the caption of its row, so a
// screen reader announces "Start with system, switch, off" rather than an
// unnamed switch. The captions are siblings of the switch, so the name comes
// from aria-labelledby; a switch that loses it has no accessible name and
// getByRole('switch', { name }) fails.
const switchesByCategory: Record<string, string[]> = {
  General: [
    'Start with system',
    'Start minimized',
    'Auto-connect to default device',
    'FIDO2 Virtual Authenticator',
    'Require touch (user presence)',
    'Multi-key intent check',
  ],
  Browser: [
    'Include CA trust bundle',
    'Let other apps use my keys while xKey is open',
    'Require FIDO2 authentication for autofill',
  ],
  'API Explorer': ['allow-same-origin', 'allow-scripts', 'allow-forms', 'allow-popups'],
  Server: ['TLS', 'Auto-connect'],
  Security: [
    'Lock on screen lock',
    'Auto-Unseal on Startup',
    'Require authentication for sensitive operations',
  ],
  Notifications: [
    'Enable desktop notifications',
    'Device connection events',
    'Authentication events',
    'Error events',
  ],
  Advanced: ['Debug mode', 'Developer Tools'],
};

async function openCategory(name: string): Promise<void> {
  const nav = document.querySelector('nav.settings-nav') as HTMLElement;
  await fireEvent.click(within(nav).getByRole('button', { name }));
}

describe('Settings switches', () => {
  afterEach(() => cleanup());

  for (const [category, names] of Object.entries(switchesByCategory)) {
    it(`names every ${category} switch by its row caption`, async () => {
      render(Settings);
      await openCategory(category);

      const switches = screen.getAllByRole('switch');
      for (const name of names) {
        expect(screen.getByRole('switch', { name })).toBeInTheDocument();
      }
      expect(switches).toHaveLength(names.length);
    });
  }

  it('names the Skip TLS verification switch once TLS is on', async () => {
    render(Settings);
    await openCategory('Server');

    await fireEvent.click(screen.getByRole('switch', { name: 'TLS' }));

    expect(screen.getByRole('switch', { name: 'Skip TLS verification' })).toBeInTheDocument();
  });

  it('gives no switch on the page an empty name', async () => {
    render(Settings);
    for (const category of Object.keys(switchesByCategory)) {
      await openCategory(category);
      for (const sw of screen.getAllByRole('switch')) {
        expect(sw).toHaveAccessibleName();
      }
    }
  });
});
