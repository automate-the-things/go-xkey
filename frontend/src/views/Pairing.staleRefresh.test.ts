import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { pairedDevices } from '$lib/stores/pairing';
import { installBackend, removeBackend, emitExtension, pairings, type FakeServices } from './pairingHarness';

/**
 * The extension list is a snapshot taken when the backend read the pairing
 * file. A pairing event that arrives while that read is in flight is newer
 * than the snapshot, so the snapshot must not undo it.
 */
describe('Pairing view refresh racing a pairing event', () => {
  const oldOrigin = 'chrome-extension://old';
  const newOrigin = 'chrome-extension://new';
  let svc: FakeServices;

  beforeEach(async () => {
    svc = await installBackend();
  });

  afterEach(() => {
    cleanup();
    removeBackend();
  });

  function holdFirstRead(snapshot: string[], current: string[]): () => void {
    let release!: () => void;
    const held = new Promise<ReturnType<typeof pairings>>((resolve) => {
      release = () => resolve(pairings(snapshot));
    });
    let calls = 0;
    const read = vi.fn(async () => (calls++ === 0 ? held : pairings(current)));
    svc.PairingService.ListPairedExtensions = read;
    // The status call is the read on the head this test guards against;
    // hold it the same way so either call is the in-flight one.
    let statusCalls = 0;
    svc.PairingService.GetExtensionFullStatus = vi.fn(async () => {
      const first = statusCalls++ === 0;
      const list = first ? await held : pairings(current);
      return { ipc_running: false, ipc_socket_path: '', manifests: [], paired_extensions: list };
    });
    return release;
  }

  function extensionOrigins(): string[] {
    return get(pairedDevices).filter((d) => d.type === 'extension').map((d) => d.address).sort();
  }

  it('keeps an extension paired while the read was in flight', async () => {
    const release = holdFirstRead([], [newOrigin]);
    render(Pairing);
    await vi.waitFor(() => expect(
      svc.PairingService.ListPairedExtensions.mock.calls.length +
      svc.PairingService.GetExtensionFullStatus.mock.calls.length,
    ).toBeGreaterThan(0));

    emitExtension('extension:paired', newOrigin);
    release();

    await new Promise((r) => setTimeout(r, 50));
    expect(extensionOrigins()).toEqual([newOrigin]);
  });

  it('does not bring back an extension unpaired while the read was in flight', async () => {
    emitExtension('extension:paired', oldOrigin);
    const release = holdFirstRead([oldOrigin], []);
    render(Pairing);
    await vi.waitFor(() => expect(
      svc.PairingService.ListPairedExtensions.mock.calls.length +
      svc.PairingService.GetExtensionFullStatus.mock.calls.length,
    ).toBeGreaterThan(0));

    emitExtension('extension:unpaired', oldOrigin);
    release();

    await new Promise((r) => setTimeout(r, 50));
    expect(extensionOrigins()).toEqual([]);
  });
});
