import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { setupEventListeners } from '$lib/stores/events';
import { pairedDevices, setDevices, updateDeviceBackend } from '$lib/stores/pairing';
import { notifications, notificationsState } from '$lib/stores/notifications';
import type { PairedDevice } from '$lib/stores/pairing';
import type { BackendPairedDevice } from '$lib/api/backend';
import { emitPhoneConnected, installBackend, removeBackend } from './pairingHarness';
import type { FakeServices } from './pairingHarness';

/**
 * The pairing store keeps one record per browser-extension origin:
 * extension:unpaired removes it and pairing the same origin again in the
 * session replaces it, so the Pairing table never sees one row key twice.
 */

type Handler = (data: unknown) => void;
let handlers: Record<string, Handler>;

function emit(event: string, origin: string): void {
  handlers[event]?.({ payload: { origin } });
}

beforeEach(async () => {
  handlers = {};
  (window as any).runtime = {
    EventsOn: (event: string, cb: Handler) => {
      handlers[event] = cb;
    },
  };
  setDevices([]);
  await setupEventListeners();
});

afterEach(() => {
  cleanup();
  setDevices([]);
  delete (window as any).runtime;
  vi.restoreAllMocks();
});

describe('Pairing view with a browser extension', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';

  it('lists the extension once after pair, unpair and pair again', async () => {
    const view = render(Pairing);

    emit('extension:paired', origin);
    await tick();
    expect(view.getAllByText(`Extension (${origin})`)).toHaveLength(1);

    emit('extension:unpaired', origin);
    await tick();
    expect(view.queryByText(`Extension (${origin})`)).not.toBeInTheDocument();

    emit('extension:paired', origin);
    await tick();
    expect(view.getAllByText(`Extension (${origin})`)).toHaveLength(1);
    expect(get(pairedDevices).filter((d) => d.address === origin)).toHaveLength(1);
  });

  it('replaces the record when the same origin pairs twice', () => {
    emit('extension:paired', origin);
    emit('extension:paired', origin);
    expect(get(pairedDevices)).toHaveLength(1);
  });

  it('removes every extension when the backend unpairs them all', () => {
    emit('extension:paired', origin);
    emit('extension:paired', 'moz-extension://other');
    emit('extension:unpaired', '');
    expect(get(pairedDevices)).toHaveLength(0);
  });
});

function phone(address: string): PairedDevice {
  return {
    name: 'Pixel',
    address,
    paired: '2026-01-01T00:00:00Z',
    securityLevel: 'TEE',
    attestationStatus: 'verified',
    lastAttestation: null,
    isDefault: false,
    isBackend: false,
    attestation: null,
    policy: { enabled: true, boot_hash: 'h', boot_key_hash: 'k', boot_state: 'Verified', device_locked: true, min_security_level: 'TEE', set_at: '' },
    type: 'phone',
  };
}

describe('Pairing view with a phone and an extension at one address', () => {
  const shared = 'AA:BB:CC:DD:EE:FF';

  it('keeps both records when an extension pairs from the phone address', () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);

    const devices = get(pairedDevices);
    expect(devices.map((d) => d.type).sort()).toEqual(['extension', 'phone']);
    expect(devices.find((d) => d.type === 'phone')?.policy?.enabled).toBe(true);
  });

  it('keeps the phone when that extension unpairs', () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);
    emit('extension:unpaired', shared);

    const devices = get(pairedDevices);
    expect(devices).toHaveLength(1);
    expect(devices[0].type).toBe('phone');
  });

  it('lists both as separate rows', async () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);
    const view = render(Pairing);
    await tick();
    expect(view.getByText('Pixel')).toBeInTheDocument();
    expect(view.getByText(`Extension (${shared})`)).toBeInTheDocument();
  });
});

describe('Pairing view opened in the desktop app', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const listed: BackendPairedDevice = {
    name: 'Pixel',
    address: 'AA:BB:CC:DD:EE:FF',
    security_level: 'TEE',
    paired_at: '2026-01-01T00:00:00Z',
    last_seen: '2026-01-02T00:00:00Z',
    connected: true,
    is_backend: false,
    type: 'phone',
  };

  beforeEach(() => {
    (window as any).go = {
      services: { PhoneService: { ListDevices: vi.fn(async () => [listed]) } },
    };
  });

  afterEach(() => {
    delete (window as any).go;
  });

  it('keeps an extension paired before the view opened', async () => {
    emit('extension:paired', origin);

    const view = render(Pairing);
    await vi.waitFor(() => expect(view.getByText('Pixel')).toBeInTheDocument());

    const devices = get(pairedDevices);
    expect(devices.map((d) => d.type).sort()).toEqual(['extension', 'phone']);
    expect(view.getByText(`Extension (${origin})`)).toBeInTheDocument();
  });
});

describe('Pairing view row actions and refresh in the desktop app', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const extName = `Extension (${origin})`;
  const listedPhone: BackendPairedDevice = {
    name: 'Pixel',
    address: 'AA:BB:CC:DD:EE:FF',
    security_level: 'TEE',
    paired_at: '2026-01-01T00:00:00Z',
    last_seen: '2026-01-02T00:00:00Z',
    connected: true,
    is_backend: false,
    type: 'phone',
  };

  function fullStatus(origins: string[]) {
    return {
      ipc_running: true,
      ipc_socket_path: '',
      manifests: [],
      paired_extensions: origins.map((o) => ({ paired: true, origin: o, paired_at: '2026-01-03T00:00:00Z' })),
    };
  }

  let svc: {
    PhoneService: Record<string, ReturnType<typeof vi.fn>>;
    PairingService: Record<string, ReturnType<typeof vi.fn>>;
  };

  beforeEach(() => {
    notificationsState.set({ items: [] });
    svc = {
      PhoneService: {
        ListDevices: vi.fn(async () => [listedPhone]),
        Connect: vi.fn(async () => null),
        Disconnect: vi.fn(async () => null),
        Unpair: vi.fn(async () => null),
      },
      PairingService: {
        GetExtensionFullStatus: vi.fn(async () => fullStatus([origin])),
        ListPairedExtensions: vi.fn(async () => fullStatus([origin]).paired_extensions),
        Unpair: vi.fn(async () => null),
      },
    };
    (window as any).go = { services: svc };
  });

  afterEach(() => {
    delete (window as any).go;
    notificationsState.set({ items: [] });
  });

  async function openMenu(view: { getByText: (text: string) => HTMLElement }, name: string): Promise<HTMLElement> {
    await vi.waitFor(() => expect(view.getByText(name)).toBeInTheDocument());
    const row = view.getByText(name).closest('tr') as HTMLElement;
    await fireEvent.click(within(row).getByLabelText('Actions'));
    return row;
  }

  it('offers no phone action on a connected extension', async () => {
    emit('extension:paired', origin);
    const view = render(Pairing);
    const row = await openMenu(view, extName);

    expect(within(row).queryByText('Disconnect')).not.toBeInTheDocument();
    expect(within(row).queryByText('Connect')).not.toBeInTheDocument();
    expect(within(row).queryByText('Attest')).not.toBeInTheDocument();
    expect(within(row).getByText('Unpair')).toBeInTheDocument();
  });

  it('still offers Disconnect on the connected phone', async () => {
    const view = render(Pairing);
    const row = await openMenu(view, 'Pixel');
    await fireEvent.click(within(row).getByText('Disconnect'));
    await vi.waitFor(() => expect(svc.PhoneService.Disconnect).toHaveBeenCalledWith('Pixel'));
  });

  it('unpairs an extension through the pairing service with its origin', async () => {
    emit('extension:paired', origin);
    const view = render(Pairing);
    const row = await openMenu(view, extName);
    await fireEvent.click(within(row).getByText('Unpair'));

    await vi.waitFor(() => expect(svc.PairingService.Unpair).toHaveBeenCalledWith(origin));
    expect(svc.PhoneService.Unpair).not.toHaveBeenCalled();
    expect(svc.PhoneService.Disconnect).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(view.queryByText(extName)).not.toBeInTheDocument());
  });

  it('drops an extension that was unpaired outside the GUI when the view refreshes', async () => {
    emit('extension:paired', origin);
    svc.PairingService.GetExtensionFullStatus = vi.fn(async () => fullStatus([]));
    svc.PairingService.ListPairedExtensions = vi.fn(async () => []);
    const view = render(Pairing);

    await vi.waitFor(() => expect(view.getByText('Pixel')).toBeInTheDocument());
    await vi.waitFor(() => expect(view.queryByText(extName)).not.toBeInTheDocument());
  });

  it('lists an extension paired before the GUI started', async () => {
    const view = render(Pairing);
    await vi.waitFor(() => expect(view.getByText(extName)).toBeInTheDocument());
    expect(get(pairedDevices).filter((d) => d.type === 'extension')).toHaveLength(1);
  });

  it('keeps the listed phones and reports the error when the device list cannot be read', async () => {
    setDevices([phone(listedPhone.address)]);
    svc.PhoneService.ListDevices = vi.fn(async () => {
      throw new Error('phone_service: paired devices could not be read');
    });
    const view = render(Pairing);

    await vi.waitFor(() => expect(get(notifications).some((n) => n.type === 'error')).toBe(true));
    expect(view.getByText('Pixel')).toBeInTheDocument();
  });

  it('clears the listed phones when the backend lists none', async () => {
    setDevices([phone(listedPhone.address)]);
    svc.PhoneService.ListDevices = vi.fn(async () => []);
    const view = render(Pairing);

    await vi.waitFor(() => expect(view.queryByText('Pixel')).not.toBeInTheDocument());
    expect(get(notifications).some((n) => n.type === 'error')).toBe(false);
  });
});

describe('Pairing view key backend switch', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const address = 'AA:BB:CC:DD:EE:FF';
  let stored: BackendPairedDevice[];
  let svc: FakeServices;

  function listed(name: string, addr: string, isBackend = false): BackendPairedDevice {
    return {
      name,
      address: addr,
      security_level: 'TEE',
      paired_at: '2026-01-01T00:00:00Z',
      last_seen: '2026-01-02T00:00:00Z',
      connected: false,
      is_backend: isBackend,
      type: 'phone',
    };
  }

  beforeEach(async () => {
    svc = await installBackend([origin]);
    stored = [listed('Pixel', address)];
    svc.PhoneService.ListDevices = vi.fn(async () => stored.map((d) => ({ ...d })));
    svc.PhoneService.SetDeviceAsBackend = vi.fn(async (name: string, enabled: boolean) => {
      stored = stored.map((d) => (d.name === name ? { ...d, is_backend: enabled } : d));
      return null;
    });
    svc.AgentService.ListAgents = vi.fn(async () => [{
      id: 'agent-1', name: 'Builder', address: 'builder:7443', enrolled_at: '', last_seen: '', status: 'active', connected: false,
    }]);
  });

  afterEach(() => {
    cleanup();
    removeBackend();
  });

  async function findSwitch(view: ReturnType<typeof render>, name = 'Pixel'): Promise<HTMLElement> {
    return view.findByRole('switch', { name: `Use ${name} as a key backend` });
  }

  function errors(): string[] {
    return get(notifications).filter((n) => n.type === 'error').map((n) => n.message);
  }

  it('makes the phone a key backend by its name and takes that back', async () => {
    const view = render(Pairing);
    const sw = await findSwitch(view);
    expect(sw).toHaveAttribute('aria-checked', 'false');

    await fireEvent.click(sw);
    expect(svc.PhoneService.SetDeviceAsBackend).toHaveBeenLastCalledWith('Pixel', true);
    await vi.waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'true'));

    await fireEvent.click(sw);
    expect(svc.PhoneService.SetDeviceAsBackend).toHaveBeenLastCalledWith('Pixel', false);
    await vi.waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'false'));
    expect(errors()).toEqual([]);
  });

  it('leaves the switch and shows the error when the service refuses', async () => {
    svc.PhoneService.SetDeviceAsBackend = vi.fn(async () => {
      throw new Error('config is read-only');
    });
    const view = render(Pairing);
    const sw = await findSwitch(view);
    await fireEvent.click(sw);

    await vi.waitFor(() => expect(errors()).toHaveLength(1));
    expect(errors()[0]).toContain('config is read-only');
    expect(sw).toHaveAttribute('aria-checked', 'false');
    expect(sw).toBeEnabled();
  });

  it('keeps the switch unchanged and unusable while the call runs', async () => {
    let finish: () => void = () => {};
    svc.PhoneService.SetDeviceAsBackend = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    const view = render(Pairing);
    const sw = await findSwitch(view);
    await fireEvent.click(sw);

    expect(sw).toBeDisabled();
    expect(sw).toHaveAttribute('aria-checked', 'false');
    await fireEvent.click(sw);
    expect(svc.PhoneService.SetDeviceAsBackend).toHaveBeenCalledTimes(1);

    finish();
    await vi.waitFor(() => expect(sw).toBeEnabled());
    expect(sw).toHaveAttribute('aria-checked', 'true');
  });

  it('gives an extension and an agent no switch', async () => {
    const view = render(Pairing);
    await findSwitch(view);
    await vi.waitFor(() => expect(view.getByText('Builder')).toBeInTheDocument());
    await vi.waitFor(() => expect(view.getByText(`Extension (${origin})`)).toBeInTheDocument());
    expect(view.getAllByRole('switch')).toHaveLength(1);
  });

  it('reads the list again when it was read before the change was stored', async () => {
    setDevices([phone(address)]);
    const old = stored.map((d) => ({ ...d }));
    let finishRead: () => void = () => {};
    svc.PhoneService.ListDevices = vi.fn(async () => stored.map((d) => ({ ...d })))
      .mockImplementationOnce(() => new Promise((resolve) => { finishRead = () => resolve(old); }));
    render(Pairing);
    await vi.waitFor(() => expect(svc.PhoneService.ListDevices).toHaveBeenCalledTimes(1));
    stored = [listed('Pixel', address, true)];
    updateDeviceBackend({ type: 'phone', address }, true);
    finishRead();

    await vi.waitFor(() => expect(svc.PhoneService.ListDevices).toHaveBeenCalledTimes(2));
    await vi.waitFor(() => expect(get(pairedDevices).find((d) => d.type === 'phone')?.lastAttestation).toBe('2026-01-02T00:00:00Z'));
    expect(get(pairedDevices).find((d) => d.type === 'phone')?.isBackend).toBe(true);
  });

  it('refuses the change when two phones have one name', async () => {
    stored = [listed('Pixel', address), listed('Pixel', '11:22:33:44:55:66')];
    const view = render(Pairing);
    const switches = await view.findAllByRole('switch');
    expect(switches).toHaveLength(2);
    await fireEvent.click(switches[1]);

    await vi.waitFor(() => expect(errors()).toHaveLength(1));
    expect(svc.PhoneService.SetDeviceAsBackend).not.toHaveBeenCalled();
  });

  it('keeps the stored value when the phone connects and when the view opens again', async () => {
    stored = [listed('Pixel', address, true)];
    const view = render(Pairing);
    expect(await findSwitch(view)).toHaveAttribute('aria-checked', 'true');

    emitPhoneConnected('Pixel', address);
    await tick();
    expect(await findSwitch(view)).toHaveAttribute('aria-checked', 'true');

    cleanup();
    const again = render(Pairing);
    expect(await findSwitch(again)).toHaveAttribute('aria-checked', 'true');
  });
});
