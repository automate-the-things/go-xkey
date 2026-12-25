import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { pivBackend, setPIVBackend } from '$lib/stores/app';
import PIV from './PIV.svelte';

/**
 * PIVService takes the token that is connected when SetBackend is called as the
 * chosen one. The page calls it when the user chooses a backend, and not when
 * the page opens.
 */

const backend = (id: string) => ({
  id, type: 'pkcs11', display_name: id, enabled: true, connected: true, capabilities: { piv: true },
});

/** The service keeps its choice while the page is closed. */
function installMock(chosen: string, ids: string[]) {
  const state = { ids };
  const piv = {
    GetBackend: vi.fn().mockImplementation(() => Promise.resolve(chosen)),
    SetBackend: vi.fn().mockImplementation((id: string) => {
      chosen = id;
      return Promise.resolve();
    }),
    GetSlots: vi.fn().mockResolvedValue([]),
  };
  (window as any).go = {
    services: {
      PIVService: piv,
      AdminService: { ListBackends: vi.fn().mockImplementation(() => Promise.resolve(state.ids.map(backend))) },
    },
  };
  return { piv, state };
}

/** Opens the page and waits until it shows the backends and has the slots. */
async function openPage(piv: ReturnType<typeof installMock>['piv'], shown: string) {
  piv.GetSlots.mockClear();
  const view = render(PIV);
  await waitFor(() => expect(view.getByRole('button', { name: shown })).toBeInTheDocument());
  await waitFor(() => expect(piv.GetSlots).toHaveBeenCalled());
  return view;
}

beforeEach(() => setPIVBackend(''));

afterEach(() => {
  cleanup();
  setPIVBackend('');
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('PIV view backend choice', () => {
  it('shows the choice of the service and does not choose on the first open', async () => {
    const { piv } = installMock('software', ['another', 'software']);
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByRole('button', { name: 'software' })).toHaveClass('active'));
    expect(view.getByRole('button', { name: 'another' })).not.toHaveClass('active');
    expect(piv.SetBackend).not.toHaveBeenCalled();
  });

  it('does not choose a token again when the page opens after a token swap', async () => {
    const { piv } = installMock('software', ['software', 'module-slot-0']);
    let view = await openPage(piv, 'module-slot-0');
    await fireEvent.click(view.getByRole('button', { name: 'module-slot-0' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(1));
    view.unmount();

    // Another token is in the slot, under the same ID.
    view = await openPage(piv, 'module-slot-0');
    expect(view.getByRole('button', { name: 'module-slot-0' })).toHaveClass('active');
    expect(piv.SetBackend).toHaveBeenCalledTimes(1);

    // The user can choose the same ID again, which takes the new token.
    await fireEvent.click(view.getByRole('button', { name: 'module-slot-0' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(2));
    expect(piv.SetBackend).toHaveBeenLastCalledWith('module-slot-0');
  });

  it('does not choose another backend when the page opens after a disconnect', async () => {
    const { piv, state } = installMock('software', ['on-server']);
    let view = await openPage(piv, 'on-server');
    await fireEvent.click(view.getByRole('button', { name: 'on-server' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(1));
    view.unmount();

    state.ids = ['software'];
    view = await openPage(piv, 'software');
    expect(piv.SetBackend).toHaveBeenCalledTimes(1);
    expect(view.getByRole('button', { name: 'software' })).not.toHaveClass('active');
    expect(get(pivBackend)).toBe('on-server');

    await fireEvent.click(view.getByRole('button', { name: 'software' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenLastCalledWith('software'));
  });
});
