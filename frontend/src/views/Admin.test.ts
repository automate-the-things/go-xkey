import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, within, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { notifications, clearAllNotifications } from '$lib/stores/notifications';
import Admin from './Admin.svelte';

const slot = (slotId: number, label: string) => ({
  slot_id: slotId, label, serial: `SN-${slotId}`, manufacturer: 'Acme', model: 'A100',
  token_present: true, initialized: true, hardware_version: '1.0', firmware_version: '2.0',
});

const slotEntry = (moduleId: string, slotId: number, label: string, connected = false) => ({
  id: `${moduleId}-slot-${slotId}`, type: 'pkcs11', display_name: label, connected, key_count: 0,
  metadata: { source: 'local', module_id: moduleId, slot_id: String(slotId), library_path: `/mock/${moduleId}.so` },
});

const moduleEntry = (id: string, connected: boolean, metadata: Record<string, string> = {}) => ({
  id, type: 'pkcs11', display_name: id, connected, key_count: 0, metadata: { source: 'local', ...metadata } as Record<string, string>,
});

// The entries ListBackends returns; a test changes them to stand for what the
// services do.
let entries: ReturnType<typeof moduleEntry>[] = [];

function installMock(initial: typeof entries, modules = ['mod-1']) {
  entries = initial;
  const pkcs11 = {
    ListModules: vi.fn().mockResolvedValue(modules.map((id) => ({ id, display_name: `Module ${id}`, slots: [] }))),
    RefreshSlots: vi.fn().mockResolvedValue([]),
    ProbeSlots: vi.fn().mockResolvedValue(null),
    GetModule: vi.fn().mockResolvedValue({ id: 'mod-1', slots: [slot(0, 'Token A'), slot(3, 'Token B')] }),
    Connect: vi.fn().mockResolvedValue(undefined),
    Disconnect: vi.fn().mockResolvedValue(undefined),
    UnregisterModule: vi.fn().mockResolvedValue(undefined),
    ListTokens: vi.fn().mockResolvedValue([]),
    HasSlotModel: vi.fn().mockResolvedValue(false),
    GetSlotOccupancy: vi.fn().mockResolvedValue([]),
  };
  const admin = {
    ListBackends: vi.fn().mockImplementation(async () => entries),
    GetAvailableBackendTypes: vi.fn().mockResolvedValue([]),
    GetBackendInfo: vi.fn().mockImplementation(async (id: string) => entries.find((e) => e.id === id)),
  };
  (window as any).go = { services: { PKCS11Service: pkcs11, AdminService: admin } };
  return { pkcs11, admin };
}

async function card(name: string) {
  const heading = await waitFor(() => screen.getByRole('heading', { level: 3, name }));
  return within(heading.closest('.backend-card') as HTMLElement);
}

const errors = () => get(notifications).filter((n) => n.type === 'error').map((n) => n.message);

afterEach(() => {
  cleanup();
  clearAllNotifications();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('Admin PKCS#11 slot entries', () => {
  it('connects the slot of the entry', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 0, 'Token A'), slotEntry('mod-1', 3, 'Token B')]);
    render(Admin);
    await fireEvent.click((await card('Token B')).getByText('Connect'));

    const slotInput = await waitFor(() => {
      const input = document.getElementById('connect-slot-id') as HTMLInputElement;
      expect(input).toBeInTheDocument();
      return input;
    });
    expect(slotInput.value).toBe('3');
    const pin = document.getElementById('connect-user-pin') as HTMLInputElement;
    await fireEvent.input(pin, { target: { value: '1234' } });
    entries = [slotEntry('mod-1', 0, 'Token A'), slotEntry('mod-1', 3, 'Token B', true)];
    await fireEvent.keyDown(pin, { key: 'Enter' });

    await waitFor(() => expect(pkcs11.Connect).toHaveBeenCalledWith('mod-1', 3, '1234', ''));
    await waitFor(async () => expect((await card('Token B')).getByText('Disconnect')).toBeInTheDocument());
    expect((await card('Token A')).getByText('Connect')).toBeInTheDocument();
  });

  it('disconnects the slot of the entry', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B', true)]);
    render(Admin);
    const button = (await card('Token B')).getByText('Disconnect');
    entries = [slotEntry('mod-1', 3, 'Token B')];
    await fireEvent.click(button);

    await waitFor(() => expect(pkcs11.Disconnect).toHaveBeenCalledWith('mod-1', 3));
    await waitFor(async () => expect((await card('Token B')).getByText('Connect')).toBeInTheDocument());
    expect(errors()).toEqual([]);
  });

  it('disconnects the connected slot of a module entry', async () => {
    const { pkcs11 } = installMock([moduleEntry('mod-1', true, { connected_slot: '3' })]);
    render(Admin);
    await fireEvent.click((await card('mod-1')).getByText('Disconnect'));
    await waitFor(() => expect(pkcs11.Disconnect).toHaveBeenCalledWith('mod-1', 3));
  });

  it('disconnects the connected slot of a module added since the start', async () => {
    // The metadata AdminService makes for a module that has no registry entry.
    const { pkcs11 } = installMock([
      moduleEntry('mod-1', true, { library_path: '/mock/mod-1.so', slot_count: '2', connected_slot: '3' }),
    ]);
    render(Admin);
    await fireEvent.click((await card('mod-1')).getByText('Disconnect'));
    await waitFor(() => expect(pkcs11.Disconnect).toHaveBeenCalledWith('mod-1', 3));
  });

  it('shows a failed disconnect', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B', true)]);
    pkcs11.Disconnect.mockRejectedValue(new Error('token busy'));
    vi.spyOn(console, 'error').mockImplementation(() => {});
    render(Admin);
    await fireEvent.click((await card('Token B')).getByText('Disconnect'));

    await waitFor(() => expect(errors()).toEqual(['Failed to disconnect: token busy']));
    expect((await card('Token B')).getByText('Disconnect')).toBeInTheDocument();
  });

  it('configures the slot of the entry', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B')]);
    render(Admin);
    await fireEvent.click((await card('Token B')).getByText('Configure'));

    await waitFor(() => expect(screen.getByText('SN-3')).toBeInTheDocument());
    expect(pkcs11.GetModule).toHaveBeenCalledWith('mod-1');
    expect(screen.queryByText('SN-0')).not.toBeInTheDocument();
  });

  it('removes the module of the entry', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B')]);
    render(Admin);
    const button = (await card('Token B')).getByText('Remove');
    entries = [];
    await fireEvent.click(button);

    await waitFor(() => expect(pkcs11.UnregisterModule).toHaveBeenCalledWith('mod-1'));
    await waitFor(() => expect(screen.getByText('No Backends Configured')).toBeInTheDocument());
  });

  it('does not remove a local module for an entry of the connected server', async () => {
    const { pkcs11 } = installMock([{ ...moduleEntry('mod-1', false), metadata: {} }]);
    render(Admin);
    await fireEvent.click((await card('mod-1')).getByText('Remove'));

    await waitFor(() => expect(errors()).toEqual([
      'This backend belongs to the connected server and cannot be removed here',
    ]));
    expect(pkcs11.UnregisterModule).not.toHaveBeenCalled();
  });

  it('shows why a removal failed', async () => {
    const { pkcs11 } = installMock([moduleEntry('my-token', false)]);
    pkcs11.UnregisterModule.mockRejectedValue(new Error('disk full'));
    vi.spyOn(console, 'error').mockImplementation(() => {});
    render(Admin);
    await fireEvent.click((await card('my-token')).getByText('Remove'));

    expect(pkcs11.UnregisterModule).toHaveBeenCalledWith('my-token');
    await waitFor(() => expect(errors()).toEqual(['Failed to remove backend: disk full']));
  });
});

describe('Admin Configure dialog tokens', () => {
  const token = (moduleId: string, slotId: number, label: string, connected = false) => ({
    module_id: moduleId, module_name: moduleId, slot_id: slotId, label, manufacturer: `Maker ${label}`,
    model: `Model ${label}`, serial: `Serial ${label}`, initialized: true, connected,
  });
  const pivSlots = [
    { slot: '9a', name: 'Authentication', description: '', occupied: true, key_algorithm: 'ECDSA-P256', has_cert: true },
    { slot: '9c', name: 'Signature', description: '', occupied: false, has_cert: false },
  ];

  async function configure(name: string) {
    await fireEvent.click((await card(name)).getByText('Configure'));
  }

  it('shows the tokens of the module at their slots, and no others', async () => {
    const { pkcs11 } = installMock([moduleEntry('mod-1', true)]);
    pkcs11.ListTokens.mockResolvedValue([token('mod-1', 0, 'One'), token('mod-2', 0, 'Other'), token('mod-1', 3, 'Two')]);
    render(Admin);
    await configure('mod-1');

    for (const [slotId, label] of [[0, 'One'], [3, 'Two']] as const) {
      const entry = within(await screen.findByTestId(`configure-token-${slotId}`));
      for (const text of [String(slotId), label, `Maker ${label}`, `Model ${label}`, `Serial ${label}`]) {
        expect(entry.getByText(text)).toBeInTheDocument();
      }
    }
    expect(screen.queryByText('Other')).not.toBeInTheDocument();
  });

  it('finds the tokens of a module entry with a configured ID', async () => {
    const { pkcs11 } = installMock([moduleEntry('my-token', true)]);
    pkcs11.ListTokens.mockResolvedValue([token('mod-1', 3, 'Two')]);
    render(Admin);
    await configure('my-token');

    expect(await screen.findByText('Serial Two')).toBeInTheDocument();
    expect(pkcs11.GetModule).toHaveBeenCalledWith('my-token');
    await waitFor(() => expect(pkcs11.HasSlotModel).toHaveBeenCalledWith('mod-1', 3));
  });

  it('shows only the token of its slot for a slot entry', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B')]);
    pkcs11.ListTokens.mockResolvedValue([token('mod-1', 0, 'One'), token('mod-1', 3, 'Two')]);
    render(Admin);
    await configure('Token B');

    expect(await screen.findByText('Serial Two')).toBeInTheDocument();
    expect(screen.queryByText('Serial One')).not.toBeInTheDocument();
  });

  it('shows the PIV slots only where the slot has a slot model', async () => {
    const { pkcs11 } = installMock([moduleEntry('mod-1', true)]);
    pkcs11.HasSlotModel.mockImplementation(async (_id: string, slotId: number) => slotId === 3);
    pkcs11.GetSlotOccupancy.mockResolvedValue(pivSlots);
    render(Admin);
    await configure('mod-1');

    const piv = within(await screen.findByTestId('configure-piv-3'));
    expect(piv.getByText('9a Authentication').parentElement).toHaveTextContent('In use (ECDSA-P256, certificate)');
    expect(piv.getByText('9c Signature').parentElement).toHaveTextContent('Empty');
    expect(screen.queryByTestId('configure-piv-0')).not.toBeInTheDocument();
    expect(pkcs11.GetSlotOccupancy.mock.calls).toEqual([['mod-1', 3]]);
  });

  it.each([
    ['ListTokens', 'Failed to list the tokens: reader gone'],
    ['HasSlotModel', 'Failed to read the PIV slots: reader gone'],
    ['GetSlotOccupancy', 'Failed to read the PIV slots: reader gone'],
  ] as const)('shows an error of %s and keeps the rest of the dialog', async (method, message) => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 3, 'Token B', true)]);
    pkcs11.ListTokens.mockResolvedValue([token('mod-1', 3, 'Two', true)]);
    pkcs11.HasSlotModel.mockResolvedValue(true);
    pkcs11.GetSlotOccupancy.mockResolvedValue(pivSlots);
    pkcs11[method].mockRejectedValue(new Error('reader gone'));
    vi.spyOn(console, 'error').mockImplementation(() => {});
    render(Admin);
    await configure('Token B');

    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(screen.getByText('SN-3')).toBeInTheDocument();
    if (method === 'ListTokens') {
      expect(screen.queryByText('No token present')).not.toBeInTheDocument();
      expect(await screen.findByText('9a Authentication')).toBeInTheDocument();
    } else {
      expect(screen.queryByText('The token reports no PIV slots')).not.toBeInTheDocument();
      expect(await screen.findByText('Serial Two')).toBeInTheDocument();
    }
  });

  it('shows no missing answer as an empty list', async () => {
    const { pkcs11 } = installMock([moduleEntry('mod-1', true)]);
    pkcs11.ListTokens.mockResolvedValue(null);
    render(Admin);
    await configure('mod-1');

    expect(await screen.findByRole('alert')).toHaveTextContent('Failed to list the tokens');
    expect(screen.queryByText('No token present')).not.toBeInTheDocument();
  });

  it('drops late answers for a closed dialog and for another module', async () => {
    const { pkcs11 } = installMock([moduleEntry('mod-1', true), moduleEntry('mod-2', true)]);
    pkcs11.GetModule.mockImplementation(async (id: string) => ({ id, slots: [slot(3, `Slot of ${id}`)] }));
    const late: ((tokens: unknown) => void)[] = [];
    const lateModel: ((has: boolean) => void)[] = [];
    pkcs11.ListTokens.mockImplementation(() => new Promise((resolve) => late.push(resolve)));
    pkcs11.HasSlotModel.mockImplementation(() => new Promise((resolve) => lateModel.push(resolve)));
    pkcs11.GetSlotOccupancy.mockResolvedValue(pivSlots);
    render(Admin);

    await configure('mod-1');
    await waitFor(() => expect([late.length, lateModel.length]).toEqual([1, 1]));
    await fireEvent.click(screen.getByText('Close'));
    await configure('mod-2');
    await waitFor(() => expect([late.length, lateModel.length]).toEqual([2, 2]));

    late[0]([token('mod-1', 3, 'One')]);
    lateModel[0](true);
    await new Promise((resolve) => setTimeout(resolve));
    expect(screen.queryByTestId('configure-tokens')).not.toBeInTheDocument();
    expect(pkcs11.GetSlotOccupancy).not.toHaveBeenCalled();

    late[1]([token('mod-2', 3, 'Two')]);
    expect(await screen.findByText('Serial Two')).toBeInTheDocument();
    expect(screen.queryByText('Serial One')).not.toBeInTheDocument();
  });

  it('asks for no local token for an entry of the connected server', async () => {
    const { pkcs11 } = installMock([{ ...moduleEntry('mod-1', true), metadata: {} }]);
    render(Admin);
    await configure('mod-1');

    expect(await screen.findByText('SN-3')).toBeInTheDocument();
    expect(pkcs11.ListTokens).not.toHaveBeenCalled();
    expect(pkcs11.HasSlotModel).not.toHaveBeenCalled();
  });
});

describe('Admin refresh', () => {
  it('adds an inserted token and drops a removed one', async () => {
    const { pkcs11 } = installMock([slotEntry('mod-1', 0, 'Token A'), slotEntry('mod-1', 1, 'Token B', true)]);
    pkcs11.RefreshSlots.mockImplementation(async () => {
      entries = [slotEntry('mod-1', 1, 'Token B', true), slotEntry('mod-1', 2, 'Token C')];
      return [];
    });
    render(Admin);
    await card('Token A');
    await fireEvent.click(screen.getByText('Refresh'));

    await card('Token C');
    expect(screen.queryByRole('heading', { level: 3, name: 'Token A' })).not.toBeInTheDocument();
    expect((await card('Token B')).getByText('Disconnect')).toBeInTheDocument();
    expect(pkcs11.Connect).not.toHaveBeenCalled();
  });

  it('refreshes the other modules when one fails, and shows the error', async () => {
    const { pkcs11, admin } = installMock([slotEntry('mod-2', 1, 'Token B')], ['mod-1', 'mod-2']);
    pkcs11.RefreshSlots.mockImplementation(async (id: string) => {
      if (id === 'mod-1') throw new Error('library gone');
      return [];
    });
    vi.spyOn(console, 'error').mockImplementation(() => {});
    render(Admin);
    await card('Token B');
    admin.ListBackends.mockClear();
    await fireEvent.click(screen.getByText('Refresh'));

    await waitFor(() => expect(admin.ListBackends).toHaveBeenCalledTimes(1));
    expect(pkcs11.RefreshSlots.mock.calls).toEqual([['mod-1'], ['mod-2']]);
    expect(errors()).toEqual(['Failed to refresh Module mod-1: library gone']);
    await card('Token B');
  });
});
