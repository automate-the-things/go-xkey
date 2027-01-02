import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, screen, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import { fido2State } from '$lib/stores/fido2';
import { applyBridgeStatus, setupEventListeners } from '$lib/stores/events';
import type { BackendBridgeStatus, FIDO2DeviceStatus } from '$lib/api/backend';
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

describe('FIDO2 view passkey notice', () => {
  const tabNames = ['Credentials', 'Bridge', 'Relying Parties'];

  /** Opens the view with a device status and waits for its banner. */
  async function openWith(extra: Partial<FIDO2DeviceStatus>) {
    installMock();
    const status: FIDO2DeviceStatus = {
      running: true,
      device_name: 'xKey',
      vendor_id: '0x0001',
      product_id: '0x0002',
      has_pending_touch: false,
      authenticator_available: true,
      ...extra,
    };
    (window as any).go.services.FIDO2DeviceService.GetStatus.mockResolvedValue(status);
    const view = render(FIDO2);
    await view.findByTestId('fido2-status-banner');
    return view;
  }

  it('shows how long passkeys last', async () => {
    const text = 'Software and TPM passkeys last for this session only';
    const view = await openWith({ passkey_notice: text });
    for (const name of tabNames) {
      await fireEvent.click(view.getByRole('tab', { name }));
      const notice = view.getByTestId('fido2-passkey-notice');
      expect(notice).toHaveTextContent(text);
      expect(notice.querySelector('button')).toBeNull();
    }
  });

  it('shows no notice when passkeys are kept', async () => {
    const view = await openWith({});
    for (const name of tabNames) {
      await fireEvent.click(view.getByRole('tab', { name }));
      expect(view.queryByTestId('fido2-passkey-notice')).toBeNull();
    }
  });
});

describe('FIDO2 view bridge state', () => {
  const on = { running: true, started_at: '2026-01-01T00:00:00Z', uptime: '5s' };
  const off = { running: false, started_at: '0001-01-01T00:00:00Z', uptime: '' };

  /** Checks the switch and its label together. */
  const expectSwitch = (running: boolean) => waitFor(() => expect(
    screen.getByRole('switch', { name: running ? 'Active' : 'Inactive' }),
  ).toHaveAttribute('aria-checked', String(running)));

  it('shows the bridge active after a start', async () => {
    const fido2 = installMock();
    const status = vi.fn().mockResolvedValue(off);
    Object.assign(fido2, { GetBridgeStatus: status });
    fido2.StartPhoneBridge.mockImplementation(async () => { status.mockResolvedValue(on); });
    await toggleBridge();
    await expectSwitch(true);
    expect(get(fido2State).bridgeStatus.uptime).toBeGreaterThan(0);
  });

  it('shows a bridge that was started elsewhere when the view opens', async () => {
    Object.assign(installMock(), { GetBridgeStatus: vi.fn().mockResolvedValue(on) });
    const view = render(FIDO2);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    await expectSwitch(true);
  });

  it.each([
    { name: 'the backend reports the state', answer: () => Promise.resolve(off) },
    { name: 'the state cannot be read', answer: () => Promise.reject(new Error('no answer')) },
  ])('moves the switch back after a failed start: $name', async ({ answer }) => {
    const fido2 = installMock();
    Object.assign(fido2, { GetBridgeStatus: vi.fn(answer) });
    fido2.StartPhoneBridge.mockRejectedValue('fido2_service: start failed');
    await toggleBridge();
    await expectSwitch(false);
  });

  it('reads the state again on each visit of the tab', async () => {
    const status = vi.fn().mockResolvedValue(off);
    Object.assign(installMock(), { GetBridgeStatus: status });
    const view = render(FIDO2);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    await expectSwitch(false);

    await fireEvent.click(view.getByRole('tab', { name: 'Credentials' }));
    status.mockResolvedValue(on);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    await expectSwitch(true);
  });

  it('keeps a newer answer when an older one arrives late', async () => {
    const answers: ((status: unknown) => void)[] = [];
    const status = vi.fn(() => new Promise((resolve) => { answers.push(resolve); }));
    Object.assign(installMock(), { GetBridgeStatus: status });
    const view = render(FIDO2);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    await waitFor(() => expect(answers).toHaveLength(2));

    answers[1](on);
    await expectSwitch(true);
    answers[0](off);
    await new Promise((resolve) => setTimeout(resolve, 0));
    await expectSwitch(true);
    expect(status).toHaveBeenCalledTimes(2);
  });

  it('reads again when an event reported a state during the read', async () => {
    const answers: ((status: unknown) => void)[] = [];
    Object.assign(installMock(), {
      GetBridgeStatus: vi.fn(() => new Promise((resolve) => { answers.push(resolve); })),
    });
    const view = render(FIDO2);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    await waitFor(() => expect(answers).toHaveLength(2));

    applyBridgeStatus(on as BackendBridgeStatus);
    answers[1](off);
    await waitFor(() => expect(answers).toHaveLength(3));
    await expectSwitch(true);
    answers[2](on);
    await new Promise((resolve) => setTimeout(resolve, 0));
    await expectSwitch(true);
  });

  it('follows the started and stopped events', async () => {
    installMock();
    const handlers: Record<string, (data: unknown) => void> = {};
    (window as any).runtime = {
      EventsOn: (event: string, cb: (data: unknown) => void) => { handlers[event] = cb; },
    };
    try {
      await setupEventListeners();
    } finally {
      delete (window as any).runtime;
    }
    const view = render(FIDO2);
    await fireEvent.click(view.getByRole('tab', { name: 'Bridge' }));
    handlers['fido2:bridge_started'](on);
    await expectSwitch(true);
    handlers['fido2:bridge_stopped'](off);
    await expectSwitch(false);
    expect(get(notifications)).toHaveLength(0);
  });
});
