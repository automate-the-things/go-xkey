import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import { fido2State } from '$lib/stores/fido2';
import FIDO2 from './FIDO2.svelte';

/**
 * The Bridge tab reports what the backend answered: a start or stop that
 * failed shows its error and never a success.
 */

const initialState = get(fido2State);

function installMock() {
  const fido2 = {
    ListCredentials: vi.fn().mockResolvedValue([]),
    SetDefaultBackend: vi.fn().mockResolvedValue(undefined),
    StartPhoneBridge: vi.fn().mockResolvedValue(undefined),
    StopPhoneBridge: vi.fn().mockResolvedValue(undefined),
  };
  (window as any).go = {
    services: {
      FIDO2Service: fido2,
      AdminService: { ListBackends: vi.fn().mockResolvedValue([]) },
      FIDO2DeviceService: { GetStatus: vi.fn().mockResolvedValue(null) },
    },
  };
  return fido2;
}

/** Opens the Bridge tab, uses its switch and returns the notifications. */
async function toggleBridge(): Promise<{ type: string; message: string }[]> {
  const view = render(FIDO2);
  await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
  await fireEvent.click(view.getByRole('switch'));
  await waitFor(() => expect(get(notifications)).not.toHaveLength(0));
  return get(notifications).map(({ type, message }) => ({ type, message }));
}

afterEach(() => {
  cleanup();
  clearAllNotifications();
  fido2State.set(initialState);
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('FIDO2 view phone bridge', () => {
  it('reports a start that succeeded', async () => {
    const fido2 = installMock();
    expect(await toggleBridge()).toEqual([{ type: 'success', message: 'Phone bridge started' }]);
    expect(fido2.StartPhoneBridge).toHaveBeenCalledTimes(1);
  });

  it('shows the error of a failed start and no success', async () => {
    const fido2 = installMock();
    fido2.StartPhoneBridge.mockRejectedValue('fido2_service: bridge is already running');
    expect(await toggleBridge()).toEqual([
      { type: 'error', message: 'Bridge error: fido2_service: bridge is already running' },
    ]);
  });

  it('asks for a server connection when the start has none', async () => {
    const fido2 = installMock();
    fido2.StartPhoneBridge.mockRejectedValue('fido2_service: no server connection for bridge');
    expect(await toggleBridge()).toEqual([
      { type: 'warning', message: 'Connect to an xkmsd server first' },
    ]);
  });

  it('shows an error without a text', async () => {
    const fido2 = installMock();
    fido2.StartPhoneBridge.mockRejectedValue('');
    expect(await toggleBridge()).toEqual([{ type: 'error', message: 'Bridge error: unknown error' }]);
  });

  it('reports a stop, and the error of a failed stop', async () => {
    const running = { ...initialState, bridgeStatus: { ...initialState.bridgeStatus, running: true } };
    const fido2 = installMock();
    fido2State.set(running);
    expect(await toggleBridge()).toEqual([{ type: 'info', message: 'Phone bridge stopped' }]);
    expect(fido2.StartPhoneBridge).not.toHaveBeenCalled();

    cleanup();
    clearAllNotifications();
    fido2State.set(running);
    fido2.StopPhoneBridge.mockRejectedValue('fido2_service: bridge is not running');
    expect(await toggleBridge()).toEqual([
      { type: 'error', message: 'Bridge error: fido2_service: bridge is not running' },
    ]);
  });
});
