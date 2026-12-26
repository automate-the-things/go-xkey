import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { pivBackend, setPIVBackend } from '$lib/stores/app';
import { notifications } from '$lib/stores/notifications';
import PIV from './PIV.svelte';

/**
 * PIVService takes the token that is connected when SetBackend is called as the
 * chosen one. The page calls it when the user chooses a backend, and not when
 * the page opens.
 */

/** A backend of this computer that can hold PIV slots. */
const backend = (id: string) => ({
  id, type: 'pkcs11', display_name: id, enabled: true, connected: true, capabilities: { piv: true },
});

/**
 * A backend of a connected server, as AdminService.ListBackends returns it: the
 * server does not say whether a backend has PIV slots. The Go test
 * TestNewApp_ServerBackendHasNoPIVCapability checks the same JSON.
 */
const serverBackend = (id: string, type: string) => ({
  id, type, enabled: true, connected: false, key_count: 0, algorithms: null, description: '',
  capabilities: {
    signing: false, encryption: false, decryption: false, key_encapsulation: false, sealing: false,
    attestation: false, hardware_backed: false, quantum_signing: false, fido2: false, piv: false,
    oath: false, passwords: false,
  },
});

/** A promise that the test settles. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((ok, fail) => {
    resolve = ok;
    reject = fail;
  });
  return { promise, resolve, reject };
}

/** Lets the page handle the answers that are there already. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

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
    const { piv, state } = installMock('software', ['module-slot-0']);
    let view = await openPage(piv, 'module-slot-0');
    await fireEvent.click(view.getByRole('button', { name: 'module-slot-0' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(1));
    view.unmount();

    state.ids = ['software'];
    view = await openPage(piv, 'software');
    expect(piv.SetBackend).toHaveBeenCalledTimes(1);
    expect(view.getByRole('button', { name: 'software' })).not.toHaveClass('active');
    expect(get(pivBackend)).toBe('module-slot-0');

    await fireEvent.click(view.getByRole('button', { name: 'software' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenLastCalledWith('software'));
  });

  it('keeps the choice of the service when a new choice fails', async () => {
    const { piv } = installMock('token-a', ['token-a', 'token-b']);
    let view = await openPage(piv, 'token-b');
    await waitFor(() => expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active'));

    const call = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => call.promise);
    await fireEvent.click(view.getByRole('button', { name: 'token-b' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(1));
    expect(view.getByRole('button', { name: 'token-b' })).not.toHaveClass('active');

    piv.GetSlots.mockClear();
    call.reject(new Error('no answer'));
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalled());
    expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active');
    expect(view.getByRole('button', { name: 'token-b' })).not.toHaveClass('active');
    expect(get(notifications).some((n) => n.type === 'error')).toBe(true);
    view.unmount();

    view = await openPage(piv, 'token-b');
    expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active');
    expect(view.getByRole('button', { name: 'token-b' })).not.toHaveClass('active');
  });

  it('compares a choice that it shows already with the service when the page opens', async () => {
    const { piv } = installMock('token-a', ['token-a', 'token-b']);
    setPIVBackend('token-b');
    const view = await openPage(piv, 'token-a');
    expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active');
    expect(view.getByRole('button', { name: 'token-b' })).not.toHaveClass('active');
    expect(piv.SetBackend).not.toHaveBeenCalled();
  });

  it('does not replace a newer choice with a late answer of the service', async () => {
    const { piv } = installMock('token-a', ['token-a', 'token-b']);
    const answer = deferred<string>();
    piv.GetBackend.mockImplementationOnce(() => answer.promise);
    const view = render(PIV);
    await waitFor(() => expect(view.getByRole('button', { name: 'token-b' })).toBeInTheDocument());
    await waitFor(() => expect(piv.GetBackend).toHaveBeenCalledTimes(1));

    await fireEvent.click(view.getByRole('button', { name: 'token-b' }));
    await waitFor(() => expect(view.getByRole('button', { name: 'token-b' })).toHaveClass('active'));

    answer.resolve('token-a');
    await settle();
    expect(get(pivBackend)).toBe('token-b');
    expect(view.getByRole('button', { name: 'token-b' })).toHaveClass('active');
  });

  it('shows what the service holds when an older choice ends after a newer one', async () => {
    const { piv } = installMock('token-a', ['token-a', 'token-b', 'token-c']);
    const view = await openPage(piv, 'token-c');
    const older = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => older.promise);
    await fireEvent.click(view.getByRole('button', { name: 'token-b' }));
    await fireEvent.click(view.getByRole('button', { name: 'token-c' }));
    await waitFor(() => expect(view.getByRole('button', { name: 'token-c' })).toHaveClass('active'));

    piv.GetSlots.mockClear();
    older.resolve();
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalled());
    expect(view.getByRole('button', { name: 'token-c' })).toHaveClass('active');
    expect(view.getByRole('button', { name: 'token-b' })).not.toHaveClass('active');
  });

  it('does not offer a backend of a server, which does not say that it has PIV slots', async () => {
    const { piv } = installMock('software', []);
    const listed = vi.fn().mockResolvedValue([serverBackend('hsm-1', 'pkcs11'), backend('software')]);
    (window as any).go.services.AdminService.ListBackends = listed;
    const view = await openPage(piv, 'software');
    expect(listed).toHaveBeenCalled();
    expect(view.queryByRole('button', { name: 'hsm-1' })).not.toBeInTheDocument();
  });
});

/** A slot as PIVService.GetSlots returns it. */
const slot = (id: string, hasKey: boolean) => ({
  slot: id, name: `Slot ${id}`, description: '', has_cert: false, has_key: hasKey, backend: 'software',
});

describe('PIV view slots that cannot be read', () => {
  /** Nothing that writes a key or a certificate to a slot is on the page. */
  function expectNothingOffered(view: Awaited<ReturnType<typeof openPage>>) {
    expect(view.queryByText('Generate Key')).not.toBeInTheDocument();
    expect(view.queryByText('Import Certificate')).not.toBeInTheDocument();
    expect(view.queryByTestId('action-menu-kebab')).not.toBeInTheDocument();
    expect(view.queryByText('Empty slot')).not.toBeInTheDocument();
  }

  it('shows the error and offers no key generation and no import', async () => {
    const { piv } = installMock('software', ['software']);
    piv.GetSlots.mockRejectedValue(new Error('storage is locked'));
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('storage is locked'));
    expectNothingOffered(view);
  });

  it('shows an error that has no text', async () => {
    const { piv } = installMock('software', ['software']);
    piv.GetSlots.mockRejectedValue('');
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('unknown error'));
    expectNothingOffered(view);
  });

  it('offers both again after a reload that works', async () => {
    const { piv } = installMock('software', ['software']);
    piv.GetSlots.mockRejectedValueOnce(new Error('storage is locked'));
    piv.GetSlots.mockResolvedValue([slot('9a', true), slot('9c', false)]);
    const view = render(PIV);
    await waitFor(() => expect(view.getByRole('alert')).toBeInTheDocument());
    expectNothingOffered(view);

    await fireEvent.click(view.getByTestId('piv-slots-reload'));
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9C')).toHaveTextContent('Generate Key'));
    expect(view.getByTestId('piv-slot-action-F9')).toHaveTextContent('Import Certificate');
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
    // The slot that holds a key is not offered as an empty one.
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();
  });

  it('offers nothing while the slots are being read', async () => {
    const { piv } = installMock('software', ['software']);
    const answer = deferred<unknown[]>();
    piv.GetSlots.mockImplementation(() => answer.promise);
    const view = await openPage(piv, 'software');
    expect(view.getByTestId('piv-slots-loading')).toBeInTheDocument();
    expectNothingOffered(view);

    answer.resolve([]);
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
  });

  it('does not show a late answer over the error of a newer load', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const older = deferred<unknown[]>();
    piv.GetSlots.mockImplementationOnce(() => older.promise);
    piv.GetSlots.mockRejectedValue(new Error('storage is locked'));
    const view = render(PIV);
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalledTimes(1));

    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await waitFor(() => expect(view.getByRole('alert')).toBeInTheDocument());
    older.resolve([slot('9a', false)]);
    await settle();
    expect(view.getByRole('alert')).toBeInTheDocument();
    expectNothingOffered(view);
  });

  it('closes the dialog of a slot when a new load fails', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
    await fireEvent.click(view.getByTestId('piv-slot-action-9A'));
    await waitFor(() => expect(view.getByRole('dialog')).toBeInTheDocument());

    piv.GetSlots.mockRejectedValue(new Error('storage is locked'));
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await waitFor(() => expect(view.getByRole('alert')).toBeInTheDocument());
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
  });
});
