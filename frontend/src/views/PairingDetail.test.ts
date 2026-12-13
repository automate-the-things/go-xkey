import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import { tick } from 'svelte';
import PairingDetail from './PairingDetail.svelte';
import { appState } from '$lib/stores/app';
import { deviceKey, removeDevice, setDevices } from '$lib/stores/pairing';
import type { PairedDevice } from '$lib/stores/pairing';

/**
 * The detail view shows the device its key names, or "Device not found":
 * it never substitutes another device, so an open Unpair confirmation can
 * only act on the device it was opened for.
 */

const origin = 'chrome-extension://abcdefghijklmnop';

function device(type: PairedDevice['type'], name: string, address: string): PairedDevice {
  return {
    name,
    address,
    paired: '2026-01-01T00:00:00Z',
    securityLevel: type === 'extension' ? 'browser' : 'TEE',
    attestationStatus: 'connected',
    lastAttestation: null,
    isDefault: false,
    isBackend: false,
    attestation: null,
    policy: null,
    type,
  };
}

const phone = device('phone', 'Pixel', 'AA:BB:CC:DD:EE:FF');
const extension = device('extension', `Extension (${origin})`, origin);

function open(key: string): void {
  appState.update((s) => ({ ...s, currentView: 'pairing-detail', modalProps: { deviceKey: key } }));
}

beforeEach(() => {
  setDevices([phone, extension]);
});

afterEach(() => {
  cleanup();
  setDevices([]);
  appState.update((s) => ({ ...s, modalProps: {} }));
  delete (window as any).go;
});

describe('PairingDetail', () => {
  it('shows "Device not found" for a key no device carries', () => {
    open('extension:chrome-extension://gone');
    const view = render(PairingDetail);

    expect(view.getByText(/Device not found/)).toBeInTheDocument();
    expect(view.queryByText('Pixel')).not.toBeInTheDocument();
  });

  it('does not retarget to another device when its device is removed', async () => {
    open(deviceKey(extension));
    const view = render(PairingDetail);
    expect(view.getByRole('heading', { name: extension.name })).toBeInTheDocument();

    removeDevice(extension);
    await tick();

    expect(view.getByText(/Device not found/)).toBeInTheDocument();
    expect(view.queryByText('Pixel')).not.toBeInTheDocument();
  });

  it('closes an open Unpair confirmation when its device disappears', async () => {
    open(deviceKey(extension));
    const view = render(PairingDetail);
    await fireEvent.click(view.getByText('Unpair Device'));
    expect(view.getByText(/Are you sure you want to unpair/)).toBeInTheDocument();

    removeDevice(extension);
    await tick();

    expect(view.queryByText(/Are you sure you want to unpair/)).not.toBeInTheDocument();
  });

  it('unpairs an extension through the pairing service with its origin', async () => {
    const services = {
      PhoneService: { Unpair: vi.fn(async () => null) },
      PairingService: { Unpair: vi.fn(async () => null) },
    };
    (window as any).go = { services };
    open(deviceKey(extension));
    const view = render(PairingDetail);

    await fireEvent.click(view.getByText('Unpair Device'));
    await fireEvent.click(view.getByRole('button', { name: 'Unpair' }));

    await vi.waitFor(() => expect(services.PairingService.Unpair).toHaveBeenCalledWith(origin));
    expect(services.PhoneService.Unpair).not.toHaveBeenCalled();
  });
});
