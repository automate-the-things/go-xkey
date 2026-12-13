import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { pairedDevices } from '$lib/stores/pairing';
import { notifications } from '$lib/stores/notifications';
import { installBackend, removeBackend, emitExtension, fullStatus, type FakeServices } from './pairingHarness';

/**
 * A failed read of the paired extensions keeps the rows the view shows: the
 * pairing service's status call returns its cached list, or none at all,
 * when the pairing file cannot be read, so the view reads the list through
 * a call that reports the failure.
 */
describe('Pairing view when the paired extensions cannot be read', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const extName = `Extension (${origin})`;
  let svc: FakeServices;

  beforeEach(async () => {
    svc = await installBackend();
  });

  afterEach(() => {
    cleanup();
    removeBackend();
  });

  it('keeps an extension the native host just reported and reports the error', async () => {
    emitExtension('extension:paired', origin);
    svc.PairingService.GetExtensionFullStatus = vi.fn(async () => fullStatus(null));
    svc.PairingService.ListPairedExtensions = vi.fn(async () => {
      throw new Error('pairing: failed to read the pairing state');
    });
    const view = render(Pairing);

    await vi.waitFor(() => expect(get(notifications).some((n) => n.type === 'error')).toBe(true));
    expect(view.getByText(extName)).toBeInTheDocument();
  });

  it('does not restore an obsolete extension from a cached list', async () => {
    svc.PairingService.GetExtensionFullStatus = vi.fn(async () => fullStatus([origin]));
    svc.PairingService.ListPairedExtensions = vi.fn(async () => {
      throw new Error('pairing: failed to read the pairing state');
    });
    render(Pairing);

    await vi.waitFor(() => expect(get(notifications).some((n) => n.type === 'error')).toBe(true));
    expect(get(pairedDevices).filter((d) => d.type === 'extension')).toHaveLength(0);
  });

  it('clears the extensions after a successful empty read', async () => {
    emitExtension('extension:paired', origin);
    svc.PairingService.ListPairedExtensions = vi.fn(async () => []);
    const view = render(Pairing);

    await vi.waitFor(() => expect(view.queryByText(extName)).not.toBeInTheDocument());
    expect(get(notifications).some((n) => n.type === 'error')).toBe(false);
  });
});
