import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import { extensionPairingChanged } from '$lib/stores/events';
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

describe('Settings storage status', () => {
  const mounted = {
    volume_exists: true, is_luks: true, is_open: true, is_mounted: true, elevation_available: true,
  };

  function installMock() {
    const storage = { GetStatus: vi.fn(), LockVolume: vi.fn() };
    (window as any).go = {
      services: {
        AutoUnsealService: {
          GetStatus: vi.fn().mockResolvedValue({ available: true, configured: false, blob_id: '' }),
        },
        StorageService: storage,
      },
    };
    return storage;
  }

  async function openStorage(): Promise<HTMLElement> {
    render(Settings);
    await openCategory('Storage');
    return screen.getByRole('heading', { name: 'LUKS Encrypted Storage' }).closest('.settings-section') as HTMLElement;
  }

  // Longer than several failed loads take, so a load that repeats is seen.
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

  // A load that fails for ever would keep the test from ending, so the
  // failures are limited and a success follows them.
  function failTimes(storage: ReturnType<typeof installMock>, times: number): void {
    for (let i = 0; i < times; i++) {
      storage.GetStatus.mockRejectedValueOnce(new Error('storage fault'));
    }
    storage.GetStatus.mockResolvedValue(mounted);
  }

  beforeEach(() => clearAllNotifications());

  afterEach(() => {
    cleanup();
    clearAllNotifications();
    delete (window as any).go;
    vi.restoreAllMocks();
  });

  it('loads once, shows the error, and loads again only on retry', async () => {
    const storage = installMock();
    failTimes(storage, 2);
    const section = await openStorage();

    await settle();
    expect(storage.GetStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('storage fault');

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    await settle();
    expect(storage.GetStatus).toHaveBeenCalledTimes(2);
    expect(within(section).getByRole('alert')).toHaveTextContent('storage fault');

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    expect(await within(section).findByText('LUKS encrypted')).toBeInTheDocument();
    expect(storage.GetStatus).toHaveBeenCalledTimes(3);
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('loads once when the backend returns no status', async () => {
    const storage = installMock();
    storage.GetStatus.mockResolvedValueOnce(null).mockResolvedValue(mounted);
    const section = await openStorage();

    await settle();
    expect(storage.GetStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('the backend returned no status');
  });

  it('offers no volume action when the load after an action fails', async () => {
    const storage = installMock();
    storage.GetStatus
      .mockResolvedValueOnce(mounted)
      .mockRejectedValueOnce(new Error('storage fault'))
      .mockResolvedValue(mounted);
    storage.LockVolume.mockResolvedValue(undefined);
    const section = await openStorage();
    await within(section).findByText('LUKS encrypted');
    const actions = screen.getByRole('heading', { name: 'Actions' }).closest('.settings-section') as HTMLElement;
    await fireEvent.click(within(actions).getAllByRole('button', { name: /^Lock/ })[0]);

    expect(await within(section).findByRole('alert')).toHaveTextContent('storage fault');
    expect(screen.queryByRole('heading', { name: 'Actions' })).not.toBeInTheDocument();
    await settle();
    expect(storage.GetStatus).toHaveBeenCalledTimes(2);
  });
});

describe('Settings PIN status', () => {
  const pinSet = {
    strategy: 'software', so_pin_supported: true, so_pin_set: true, user_pin_set: true,
  };

  function installMock() {
    const pin = {
      GetPINStatus: vi.fn(),
      GetLockoutStatus: vi.fn().mockResolvedValue(null),
    };
    (window as any).go = { services: { PINService: pin } };
    return pin;
  }

  async function openPIN(): Promise<HTMLElement> {
    render(Settings);
    await openCategory('PIN Management');
    return screen.getByRole('heading', { name: 'PIN Management' }).closest('.settings-section') as HTMLElement;
  }

  // Longer than several failed loads take, so a load that repeats is seen.
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

  beforeEach(() => clearAllNotifications());

  afterEach(() => {
    cleanup();
    clearAllNotifications();
    delete (window as any).go;
    vi.restoreAllMocks();
  });

  it('loads once, shows the error, and loads again only on retry', async () => {
    const pin = installMock();
    // The failures are limited, so a load that repeats still ends.
    pin.GetPINStatus
      .mockRejectedValueOnce(new Error('pin fault'))
      .mockRejectedValueOnce(new Error('pin fault'))
      .mockResolvedValue(pinSet);
    const section = await openPIN();

    await settle();
    expect(pin.GetPINStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('pin fault');

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    await settle();
    expect(pin.GetPINStatus).toHaveBeenCalledTimes(2);
    expect(within(section).getByRole('alert')).toHaveTextContent('pin fault');

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    expect(await within(section).findByText('Strategy')).toBeInTheDocument();
    expect(pin.GetPINStatus).toHaveBeenCalledTimes(3);
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('loads once when the backend returns no status', async () => {
    const pin = installMock();
    pin.GetPINStatus.mockResolvedValueOnce(null).mockResolvedValue(pinSet);
    const section = await openPIN();

    await settle();
    expect(pin.GetPINStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('the backend returned no status');
  });
});

describe('Settings extension pairing status', () => {
  const paired = {
    ipc_running: true,
    ipc_socket_path: '/run/xkey.sock',
    paired_extensions: [{ paired: true, origin: 'chrome-extension://abc', paired_at: '' }],
    manifests: [],
  };

  function installMock() {
    const pairing = { GetExtensionFullStatus: vi.fn() };
    (window as any).go = { services: { PairingService: pairing } };
    return pairing;
  }

  async function openExtension(): Promise<HTMLElement> {
    render(Settings);
    await openCategory('Browser');
    return screen.getByRole('heading', { name: /Browser Extension/ }).closest('.settings-section') as HTMLElement;
  }

  // Longer than several failed loads take, so a load that repeats is seen.
  const settle = () => new Promise((resolve) => setTimeout(resolve, 50));

  beforeEach(() => {
    clearAllNotifications();
    extensionPairingChanged.set(0);
  });

  afterEach(() => {
    cleanup();
    clearAllNotifications();
    extensionPairingChanged.set(0);
    delete (window as any).go;
    vi.restoreAllMocks();
  });

  it('loads once, shows the error, and loads again only on retry', async () => {
    const pairing = installMock();
    // The failures are limited, so a load that repeats still ends.
    pairing.GetExtensionFullStatus
      .mockRejectedValueOnce(new Error('pairing fault'))
      .mockRejectedValueOnce(new Error('pairing fault'))
      .mockResolvedValue(paired);
    const section = await openExtension();

    await settle();
    expect(pairing.GetExtensionFullStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('pairing fault');
    expect(within(section).queryByText('Not paired')).not.toBeInTheDocument();

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    await settle();
    expect(pairing.GetExtensionFullStatus).toHaveBeenCalledTimes(2);
    expect(within(section).getByRole('alert')).toHaveTextContent('pairing fault');

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    expect(await within(section).findByText('Paired extension')).toBeInTheDocument();
    expect(pairing.GetExtensionFullStatus).toHaveBeenCalledTimes(3);
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('loads once when the backend returns no status', async () => {
    const pairing = installMock();
    pairing.GetExtensionFullStatus.mockResolvedValueOnce(null).mockResolvedValue(paired);
    const section = await openExtension();

    await settle();
    expect(pairing.GetExtensionFullStatus).toHaveBeenCalledTimes(1);
    expect(within(section).getByRole('alert')).toHaveTextContent('the backend returned no status');
  });

  it('loads once more when the pairing changes, also when that load fails', async () => {
    const pairing = installMock();
    pairing.GetExtensionFullStatus
      .mockResolvedValueOnce(paired)
      .mockRejectedValueOnce(new Error('pairing fault'))
      .mockResolvedValue(paired);
    const section = await openExtension();
    await within(section).findByText('Paired extension');

    extensionPairingChanged.set(1);
    await settle();
    expect(pairing.GetExtensionFullStatus).toHaveBeenCalledTimes(2);
    expect(within(section).getByRole('alert')).toHaveTextContent('pairing fault');
    expect(within(section).queryByText('Paired extension')).not.toBeInTheDocument();
  });
});

describe('Settings test notification', () => {
  const sent = 'Test notification sent';
  const failed = 'Failed to send test notification';

  async function sendTest(): Promise<string[]> {
    render(Settings);
    await openCategory('Notifications');
    await fireEvent.click(screen.getByRole('button', { name: 'Send Test' }));
    const messages = () => get(notifications).map((n) => n.message).filter((m) => m === sent || m === failed);
    await waitFor(() => expect(messages()).toHaveLength(1));
    return messages();
  }

  function installMock(SendNotification: ReturnType<typeof vi.fn>): void {
    (window as any).go = { services: { NotificationService: { SendNotification } } };
  }

  beforeEach(() => {
    clearAllNotifications();
    // The services this backend does not have are logged as failed calls.
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    cleanup();
    clearAllNotifications();
    delete (window as any).go;
    vi.restoreAllMocks();
  });

  it('shows success when the call gives null without an error', async () => {
    const send = vi.fn().mockResolvedValue(null);
    installMock(send);
    expect(await sendTest()).toEqual([sent]);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it('shows a failure when the call gives an error', async () => {
    installMock(vi.fn().mockRejectedValue(new Error('no notifier')));
    expect(await sendTest()).toEqual([failed]);
  });

  it('shows a failure without a backend', async () => {
    expect(await sendTest()).toEqual([failed]);
  });
});

describe('Settings auto-unseal', () => {
  const configured = { available: true, configured: true, blob_id: 'blob-1' };
  const notConfigured = { available: true, configured: false, blob_id: '' };

  function installMock() {
    const autoUnseal = { GetStatus: vi.fn(), Enable: vi.fn(), Disable: vi.fn() };
    (window as any).go = {
      services: {
        AutoUnsealService: autoUnseal,
        StorageService: {
          GetStatus: vi.fn().mockResolvedValue({
            volume_exists: true, is_luks: true, is_open: true, is_mounted: true, elevation_available: true,
          }),
        },
      },
    };
    return autoUnseal;
  }

  async function openAutoUnseal(): Promise<HTMLElement> {
    render(Settings);
    await openCategory('Storage');
    return screen.getByRole('heading', { name: 'Auto-Unseal with TPM' }).closest('.settings-section') as HTMLElement;
  }

  async function submitPassphrase(section: HTMLElement): Promise<HTMLElement> {
    await fireEvent.click(await within(section).findByRole('button', { name: 'Enable' }));
    const dialog = screen.getByRole('dialog');
    for (const input of dialog.querySelectorAll('input')) {
      await fireEvent.input(input, { target: { value: 'strongpassphrase' } });
    }
    const submit = within(dialog).getByRole('button', { name: 'Enable Auto-Unseal' });
    await fireEvent.click(submit);
    return submit;
  }

  beforeEach(() => clearAllNotifications());

  afterEach(() => {
    cleanup();
    clearAllNotifications();
    delete (window as any).go;
    vi.restoreAllMocks();
  });

  it('keeps the enable button disabled until the new status is there', async () => {
    const autoUnseal = installMock();
    let answer: (status: unknown) => void = () => {};
    autoUnseal.GetStatus
      .mockResolvedValueOnce(notConfigured)
      .mockImplementationOnce(() => new Promise((resolve) => { answer = resolve; }));
    autoUnseal.Enable.mockResolvedValue({ success: true, message: 'auto-unseal enabled' });
    const submit = await submitPassphrase(await openAutoUnseal());

    await waitFor(() => expect(autoUnseal.GetStatus).toHaveBeenCalledTimes(2));
    await tick();
    expect(submit).toBeInTheDocument();
    expect(submit).toBeDisabled();
    await fireEvent.click(submit);
    expect(autoUnseal.Enable).toHaveBeenCalledTimes(1);

    answer(configured);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(screen.getByText('blob-1')).toBeInTheDocument();
  });

  it('disables only once while a disable is running', async () => {
    const autoUnseal = installMock();
    autoUnseal.GetStatus.mockResolvedValueOnce(configured).mockResolvedValue(notConfigured);
    let finish: () => void = () => {};
    autoUnseal.Disable.mockImplementation(() => new Promise<void>((resolve) => { finish = () => resolve(); }));
    const section = await openAutoUnseal();
    await fireEvent.click(await within(section).findByRole('button', { name: 'Disable' }));
    const confirm = screen.getByRole('button', { name: 'Disable Auto-Unseal' });
    await fireEvent.click(confirm);
    expect(confirm).toBeDisabled();
    await fireEvent.click(confirm);
    expect(autoUnseal.Disable).toHaveBeenCalledTimes(1);

    finish();
    expect(await within(section).findByRole('button', { name: 'Enable' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows an unknown status with the error and a retry after a failed load', async () => {
    const autoUnseal = installMock();
    autoUnseal.GetStatus
      .mockResolvedValueOnce(configured)
      .mockRejectedValueOnce(new Error('status fault'))
      .mockResolvedValueOnce(notConfigured);
    autoUnseal.Disable.mockResolvedValue(undefined);
    const section = await openAutoUnseal();
    await fireEvent.click(await within(section).findByRole('button', { name: 'Disable' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Disable Auto-Unseal' }));

    const alert = await within(section).findByRole('alert');
    expect(alert).toHaveTextContent('Auto-unseal status unknown.');
    expect(alert).toHaveTextContent('status fault');
    expect(within(section).queryByText('blob-1')).not.toBeInTheDocument();
    expect(within(section).queryByRole('button', { name: 'Disable' })).not.toBeInTheDocument();
    // The page does not ask again by itself.
    await tick();
    expect(autoUnseal.GetStatus).toHaveBeenCalledTimes(2);

    await fireEvent.click(within(section).getByRole('button', { name: 'Retry' }));
    expect(await within(section).findByRole('button', { name: 'Enable' })).toBeInTheDocument();
    expect(within(section).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('closes the enable dialog when the status after it is unknown', async () => {
    const autoUnseal = installMock();
    autoUnseal.GetStatus.mockResolvedValueOnce(notConfigured).mockRejectedValue(new Error('status fault'));
    autoUnseal.Enable.mockRejectedValue(new Error('enable fault'));
    const section = await openAutoUnseal();
    await submitPassphrase(section);

    expect(await within(section).findByRole('alert')).toHaveTextContent('status fault');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(get(notifications).some((n) => n.message.includes('enable fault'))).toBe(true);
  });
});
