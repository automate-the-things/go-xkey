import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { pivBackend, setPIVBackend } from '$lib/stores/app';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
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

/** A slot as PIVService.GetSlots returns it. */
const slot = (id: string, hasKey: boolean, of = 'software') => ({
  slot: id, name: `Slot ${id}`, description: '', has_cert: false, has_key: hasKey, backend: of,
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
    GetSlots: vi.fn().mockImplementation(() => Promise.resolve([slot('9a', false, chosen)])),
    GenerateKeyAdvanced: vi.fn().mockResolvedValue({ message: 'Key generated' }),
    DeleteCertificate: vi.fn().mockResolvedValue(undefined),
    ImportCertificate: vi.fn().mockResolvedValue(undefined),
    GenerateCSR: vi.fn().mockResolvedValue('csr-of-the-slot'),
  };
  const app = { SavePEMFile: vi.fn().mockResolvedValue('') };
  (window as any).go = {
    services: {
      PIVService: piv,
      AppService: app,
      AdminService: { ListBackends: vi.fn().mockImplementation(() => Promise.resolve(state.ids.map(backend))) },
    },
  };
  return { piv, app, state };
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
    expect(view.queryByTestId('piv-slot-action-F9')).not.toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
    // The slot that holds a key is not offered as an empty one, but takes a certificate.
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();
    await fireEvent.click(view.getByTestId('action-menu-kebab'));
    await waitFor(() => expect(view.getByTestId('piv-action-import-cert')).toBeInTheDocument());
    await fireEvent.click(view.getByTestId('piv-action-import-cert'));
    await fireEvent.input(await view.findByLabelText('Certificate PEM'), { target: { value: 'pem-text' } });
    await fireEvent.click(view.getByRole('button', { name: 'Import' }));
    expect(piv.ImportCertificate).toHaveBeenCalledWith('9A', 'pem-text');
  });

  it('offers a generation and an import on a reported empty slot F9', async () => {
    const { piv } = installMock('software', ['software']);
    piv.GetSlots.mockResolvedValue([slot('9a', false), slot('f9', false)]);
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByTestId('piv-slot-action-F9')).toHaveTextContent('Generate Key'));
    expect(view.queryByTestId('piv-slot-import-9A')).not.toBeInTheDocument();

    await fireEvent.click(view.getByTestId('piv-slot-import-F9'));
    await fireEvent.input(await view.findByLabelText('Certificate PEM'), { target: { value: 'pem-text' } });
    expect(view.queryByTestId('piv-generate-dialog')).not.toBeInTheDocument();
    await fireEvent.click(view.getByRole('button', { name: 'Import' }));
    expect(piv.ImportCertificate).toHaveBeenCalledWith('F9', 'pem-text');
  });

  it('offers nothing while the slots are being read', async () => {
    const { piv } = installMock('software', ['software']);
    const answer = deferred<unknown[]>();
    piv.GetSlots.mockImplementation(() => answer.promise);
    const view = await openPage(piv, 'software');
    expect(view.getByTestId('piv-slots-loading')).toBeInTheDocument();
    expectNothingOffered(view);

    answer.resolve([slot('9a', false)]);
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

  it.each([['an empty list', []], ['no list', null]])('shows an error when the backend returns %s', async (_name, answer) => {
    const { piv } = installMock('software', ['software']);
    piv.GetSlots.mockResolvedValue(answer);
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('the backend returned no slots'));
    expectNothingOffered(view);
  });
});

describe('PIV view slots that the selected backend did not report', () => {
  it.each([
    ['of another backend', [slot('9a', false, 'software'), slot('9c', true, 'software')]],
    ['of no backend', [slot('9a', false, ''), slot('9c', true, '')]],
  ])('offers no write when the reply holds only slots %s', async (_name, reply) => {
    const { piv } = installMock('token-a', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue(reply);
    const view = await openPage(piv, 'token-a');
    await waitFor(() => expect(view.getByTestId('piv-slot-unknown-9A')).toBeInTheDocument());
    for (const id of ['9A', '9C', '9D', '9E', 'F9']) {
      expect(view.getByTestId(`piv-slot-card-${id}`)).toBeInTheDocument();
      expect(view.queryByTestId(`piv-slot-action-${id}`)).not.toBeInTheDocument();
      expect(view.queryByTestId(`piv-slot-import-${id}`)).not.toBeInTheDocument();
    }
    expect(view.queryByText('Empty slot')).not.toBeInTheDocument();
    expect(view.queryByTestId('action-menu-kebab')).not.toBeInTheDocument();
  });

  it('offers a write only on the slots that the reply holds', async () => {
    const { piv } = installMock('token-a', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue([slot('9a', false, 'token-a'), slot('9c', false, 'software')]);
    const view = await openPage(piv, 'token-a');
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toHaveTextContent('Generate Key'));
    for (const id of ['9C', '9D', '9E', 'F9']) {
      expect(view.queryByTestId(`piv-slot-action-${id}`)).not.toBeInTheDocument();
    }
  });

  it('offers no write while the choice of the service is not known, and offers it after a choice', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    piv.GetBackend.mockRejectedValue(new Error('no answer'));
    piv.GetSlots.mockResolvedValue([slot('9a', false), slot('9c', true), slot('f9', false)]);
    const view = await openPage(piv, 'software');
    await waitFor(() => expect(view.getByTestId('piv-slot-card-9A')).toBeInTheDocument());
    expect(get(pivBackend)).toBe('');
    for (const id of ['9A', '9C', '9D', '9E', 'F9']) {
      expect(view.getByTestId(`piv-slot-card-${id}`)).toBeInTheDocument();
      expect(view.queryByTestId(`piv-slot-action-${id}`)).not.toBeInTheDocument();
      expect(view.queryByTestId(`piv-slot-import-${id}`)).not.toBeInTheDocument();
    }
    expect(view.queryByText('Empty slot')).not.toBeInTheDocument();
    expect(view.queryByTestId('action-menu-kebab')).not.toBeInTheDocument();

    await fireEvent.click(view.getByRole('button', { name: 'software' }));
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toHaveTextContent('Generate Key'));
    expect(piv.SetBackend).toHaveBeenCalledWith('software');
    expect(view.getByTestId('piv-slot-action-F9')).toHaveTextContent('Generate Key');
    expect(view.getByTestId('piv-slot-import-F9')).toBeInTheDocument();
    expect(view.getByTestId('action-menu-kebab')).toBeInTheDocument();
  });

  /** The slots of the page are shown, and none of them offers a write. */
  async function expectNoWrite(view: Awaited<ReturnType<typeof openPage>>) {
    await waitFor(() => expect(view.getByTestId('piv-slot-unknown-9A')).toBeInTheDocument());
    expect(view.queryByText('Generate Key')).not.toBeInTheDocument();
    expect(view.queryByText('Import Certificate')).not.toBeInTheDocument();
    expect(view.queryByText('Empty slot')).not.toBeInTheDocument();
    expect(view.queryByTestId('action-menu-kebab')).not.toBeInTheDocument();
  }

  /** The empty slot 9A offers a key generation. */
  const expectWrite = (view: Awaited<ReturnType<typeof openPage>>) =>
    waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toHaveTextContent('Generate Key'));

  it.each([
    ['an error', new Error('no answer')],
    ['an error that has no text', ''],
  ])('offers no write for a kept choice when the newest lookup fails with %s', async (_name, reason) => {
    const { piv } = installMock('software', ['software']);
    setPIVBackend('software');
    piv.GetBackend.mockRejectedValueOnce(reason);
    piv.GetSlots.mockResolvedValue([slot('9a', false), slot('9c', true), slot('f9', false)]);
    let view = await openPage(piv, 'software');
    await expectNoWrite(view);
    expect(view.getByRole('button', { name: 'software' })).not.toHaveClass('active');
    view.unmount();

    // The lookup of the page that is opened next works.
    view = await openPage(piv, 'software');
    await expectWrite(view);
    expect(view.getByTestId('piv-slot-import-F9')).toBeInTheDocument();
    expect(view.getByTestId('action-menu-kebab')).toBeInTheDocument();
    expect(piv.SetBackend).not.toHaveBeenCalled();
  });

  it('offers a write again when the user chooses after a lookup that failed', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    setPIVBackend('software');
    piv.GetBackend.mockRejectedValue(new Error('no answer'));
    const view = await openPage(piv, 'token-a');
    await expectNoWrite(view);

    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await expectWrite(view);
    expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active');
  });

  it('offers no write when a choice fails and the lookup after it fails too', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await expectWrite(view);

    piv.SetBackend.mockRejectedValueOnce(new Error('no answer'));
    piv.GetBackend.mockRejectedValueOnce(new Error('no answer'));
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await expectNoWrite(view);
    expect(get(pivBackend)).toBe('');

    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await expectWrite(view);
  });

  it.each([
    ['works after the newest one failed', true],
    ['fails after the newest one worked', false],
  ])('changes nothing when an older lookup %s', async (_name, olderWorks) => {
    const { piv } = installMock('software', ['software']);
    setPIVBackend('software');
    const older = deferred<string>();
    piv.GetBackend.mockImplementationOnce(() => older.promise);
    const first = render(PIV);
    await waitFor(() => expect(piv.GetBackend).toHaveBeenCalledTimes(1));
    first.unmount();

    if (olderWorks) piv.GetBackend.mockRejectedValueOnce(new Error('no answer'));
    const view = await openPage(piv, 'software');
    await (olderWorks ? expectNoWrite(view) : expectWrite(view));

    if (olderWorks) older.resolve('software');
    else older.reject(new Error('no answer'));
    await settle();
    await (olderWorks ? expectNoWrite(view) : expectWrite(view));
    expect(get(pivBackend)).toBe(olderWorks ? '' : 'software');
  });
});

describe('PIV view dialogs over a new load of the slots', () => {
  type Page = Awaited<ReturnType<typeof openPage>>;

  /** Opens the generate dialog of the empty slot 9A. */
  async function openGenerate(view: Page) {
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
    await fireEvent.click(view.getByTestId('piv-slot-action-9A'));
    await waitFor(() => expect(view.getByRole('dialog')).toBeInTheDocument());
  }

  /** Opens the dialog of a menu entry of slot 9A, which holds a key. */
  async function openFromMenu(view: Page, entry: string) {
    await waitFor(() => expect(view.getByTestId('action-menu-kebab')).toBeInTheDocument());
    await fireEvent.click(view.getByTestId('action-menu-kebab'));
    await waitFor(() => expect(view.getByTestId(entry)).toBeInTheDocument());
    await fireEvent.click(view.getByTestId(entry));
    await waitFor(() => expect(view.getByRole('dialog')).toBeInTheDocument());
  }

  /** Chooses token-a and waits until its slots were asked for. */
  async function switchBackend(view: Page, piv: ReturnType<typeof installMock>['piv']) {
    piv.GetSlots.mockClear();
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalledTimes(1));
  }

  /** The page shows its slots again. */
  const slotsShown = (view: Page) =>
    waitFor(() => expect(view.getByTestId('piv-slot-card-9A')).toBeInTheDocument());

  const messages = () => get(notifications).map((n) => n.message);

  beforeEach(() => clearAllNotifications());

  it('closes the generate dialog when the slots of another backend are read', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);

    await switchBackend(view, piv);
    await slotsShown(view);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(view.getByRole('button', { name: 'token-a' })).toHaveClass('active');
    expect(piv.GenerateKeyAdvanced).not.toHaveBeenCalled();
  });

  it.each([
    ['delete', 'piv-action-delete'],
    ['import', 'piv-action-import-cert'],
    ['CSR', 'piv-action-gen-csr'],
  ])('closes the %s dialog when the slots of another backend are read', async (_name, entry) => {
    const { piv } = installMock('software', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const view = await openPage(piv, 'token-a');
    await openFromMenu(view, entry);

    await switchBackend(view, piv);
    await slotsShown(view);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(piv.DeleteCertificate).not.toHaveBeenCalled();
    expect(piv.ImportCertificate).not.toHaveBeenCalled();
    expect(piv.GenerateCSR).not.toHaveBeenCalled();
  });

  it('closes the dialog while the new load still runs', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);

    const answer = deferred<unknown[]>();
    piv.GetSlots.mockImplementation(() => answer.promise);
    await switchBackend(view, piv);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(view.getByTestId('piv-slots-loading')).toBeInTheDocument();

    answer.resolve([slot('9a', false)]);
    await slotsShown(view);
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it.each([
    ['works', true, 'token-a'],
    ['fails', false, 'software'],
  ])('offers nothing until the choice of a backend is answered, and shows the slots after it %s', async (_name, works, active) => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);

    const call = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => call.promise);
    piv.GetSlots.mockClear();
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await waitFor(() => expect(piv.SetBackend).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();
    expect(view.getByTestId('piv-slots-loading')).toBeInTheDocument();
    expect(piv.GetSlots).not.toHaveBeenCalled();

    // The mock of this call does not keep the choice, so the service says it.
    piv.GetBackend.mockResolvedValue(active);
    piv.GetSlots.mockResolvedValue([slot('9a', false, active)]);
    if (works) call.resolve();
    else call.reject(new Error('no answer'));
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
    expect(view.getByRole('button', { name: active })).toHaveClass('active');
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
    expect(piv.GenerateKeyAdvanced).not.toHaveBeenCalled();
  });

  it('does not show the answer of an older load while a choice is not answered', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const answer = deferred<unknown[]>();
    piv.GetSlots.mockImplementationOnce(() => answer.promise);
    const view = render(PIV);
    await waitFor(() => expect(view.getByRole('button', { name: 'token-a' })).toBeInTheDocument());
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalledTimes(1));

    const call = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => call.promise);
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    answer.resolve([slot('9a', false)]);
    await settle();
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();

    piv.GetSlots.mockResolvedValue([slot('9a', false, 'token-a')]);
    call.resolve();
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
  });

  it('does not read the slots before the last of two choices is answered', async () => {
    const { piv } = installMock('software', ['software', 'token-a', 'token-b']);
    const view = await openPage(piv, 'token-b');
    await slotsShown(view);
    const first = deferred<void>();
    const last = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => first.promise).mockImplementationOnce(() => last.promise);
    piv.GetSlots.mockClear();
    piv.GetSlots.mockResolvedValue([slot('9a', false, 'token-b')]);
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    await fireEvent.click(view.getByRole('button', { name: 'token-b' }));

    first.resolve();
    await settle();
    expect(piv.GetSlots).not.toHaveBeenCalled();
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();

    // The mock of these calls does not keep the choice, so the service says it.
    piv.GetBackend.mockResolvedValue('token-b');
    last.resolve();
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
    expect(view.getByRole('button', { name: 'token-b' })).toHaveClass('active');
    expect(piv.GetSlots).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['works', true, 'token-a'],
    ['fails', false, 'software'],
  ])('waits on a page opened again for the choice of the page before it, which %s', async (_name, works, active) => {
    const { piv } = installMock('software', ['software', 'token-a']);
    let view = await openPage(piv, 'token-a');
    await slotsShown(view);
    let held = 'software';
    const call = deferred<void>();
    piv.SetBackend.mockImplementationOnce(() => call.promise);
    piv.GetBackend.mockImplementation(() => Promise.resolve(held));
    piv.GetSlots.mockImplementation(() => Promise.resolve([slot('9a', false, held)]));
    await fireEvent.click(view.getByRole('button', { name: 'token-a' }));
    view.unmount();

    piv.GetSlots.mockClear();
    piv.GetBackend.mockClear();
    view = render(PIV);
    await waitFor(() => expect(piv.GetBackend).toHaveBeenCalledTimes(1));
    await settle();
    expect(piv.GetSlots).not.toHaveBeenCalled();
    expect(view.getByTestId('piv-slots-loading')).toBeInTheDocument();
    expect(view.queryByTestId('piv-slot-action-9A')).not.toBeInTheDocument();

    held = active;
    if (works) call.resolve();
    else call.reject(new Error('no answer'));
    await waitFor(() => expect(view.getByTestId('piv-slot-action-9A')).toBeInTheDocument());
    expect(piv.GetSlots).toHaveBeenCalledTimes(1);
    expect(get(pivBackend)).toBe(active);
    expect(view.getByRole('button', { name: active })).toHaveClass('active');
  });

  it.each([
    ['success', true, 'Slot 9A cleared'],
    ['failure', false, 'Failed to delete key from slot 9A'],
  ])('reports the %s of a delete that ends after a new load', async (_name, works, message) => {
    const { piv } = installMock('software', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const call = deferred<void>();
    piv.DeleteCertificate.mockImplementation(() => call.promise);
    const view = await openPage(piv, 'token-a');
    await openFromMenu(view, 'piv-action-delete');
    await fireEvent.click(view.getByRole('button', { name: 'Delete' }));
    expect(piv.DeleteCertificate).toHaveBeenCalledWith('9A');

    await switchBackend(view, piv);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    if (works) call.resolve();
    else call.reject(new Error('no answer'));
    await waitFor(() => expect(messages()).toContain(message));
  });

  it.each([
    ['success', true, 'Certificate imported into slot 9A'],
    ['failure', false, 'Failed to import certificate into slot 9A'],
  ])('reports the %s of an import that ends after a new load', async (_name, works, message) => {
    const { piv } = installMock('software', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const call = deferred<void>();
    piv.ImportCertificate.mockImplementation(() => call.promise);
    const view = await openPage(piv, 'token-a');
    await openFromMenu(view, 'piv-action-import-cert');
    await fireEvent.input(view.getByLabelText('Certificate PEM'), { target: { value: 'pem-text' } });
    await fireEvent.click(view.getByRole('button', { name: 'Import' }));
    expect(piv.ImportCertificate).toHaveBeenCalledWith('9A', 'pem-text');

    await switchBackend(view, piv);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    if (works) call.resolve();
    else call.reject(new Error('no answer'));
    await waitFor(() => expect(messages()).toContain(message));
  });

  /** Starts a generation in the open dialog; the test settles the returned call. */
  async function startGeneration(view: Page, piv: ReturnType<typeof installMock>['piv'], format: string) {
    const call = deferred<Record<string, string>>();
    piv.GenerateKeyAdvanced.mockImplementation(() => call.promise);
    // The form is reset just after it opens.
    await settle();
    await fireEvent.change(view.getByTestId('piv-output-format-select'), { target: { value: format } });
    await fireEvent.click(within(view.getByRole('dialog')).getByRole('button', { name: 'Generate Key' }));
    await waitFor(() => expect(piv.GenerateKeyAdvanced).toHaveBeenCalledTimes(1));
    expect(piv.GenerateKeyAdvanced.mock.calls[0][0]).toMatchObject({ slot: '9A', output_format: format });
    return call;
  }

  it.each([
    ['csr', { csr_pem: 'pem-of-9a' }, 'slot-9a-csr.pem'],
    ['public-key', { public_key_pem: 'pem-of-9a' }, 'slot-9a-public.pem'],
  ])('reads the slots when a %s generation succeeds, and keeps its PEM until Done', async (format, pem, file) => {
    const { piv, app } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);
    const call = await startGeneration(view, piv, format);

    piv.GetSlots.mockClear();
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    call.resolve({ message: 'Key generated', ...pem });
    await waitFor(() => expect(view.getByTestId('piv-slot-key-only-9A')).toBeInTheDocument());
    expect(piv.GetSlots).toHaveBeenCalledTimes(1);
    expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a');

    // The result stays, with its slot and backend, over the slots of another backend.
    await switchBackend(view, piv);
    await settle();
    expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a');
    expect(view.getByTestId('piv-generate-slot-info')).toHaveTextContent('9A -- Slot 9a');
    expect(view.getByTestId('piv-generate-backend-info')).toHaveTextContent('software');
    await fireEvent.click(view.getByRole('button', { name: 'Save...' }));
    await waitFor(() => expect(app.SavePEMFile).toHaveBeenCalledWith(file, 'pem-of-9a'));

    await fireEvent.click(view.getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('shows the PEM of a generation that ends after a new load', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);
    const call = await startGeneration(view, piv, 'csr');
    await switchBackend(view, piv);
    await slotsShown(view);
    expect(view.getByRole('dialog')).toHaveTextContent('Generating...');

    call.resolve({ message: 'Key generated', csr_pem: 'pem-of-9a' });
    await waitFor(() => expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a'));
    expect(view.getByTestId('piv-generate-slot-info')).toHaveTextContent('9A -- Slot 9a');
    expect(view.getByTestId('piv-generate-backend-info')).toHaveTextContent('software');
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalledTimes(2));
  });

  it('shows the PEM of a generation whose dialog was closed', async () => {
    const { piv } = installMock('software', ['software']);
    const view = await openPage(piv, 'software');
    await openGenerate(view);
    const call = await startGeneration(view, piv, 'csr');
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());

    call.resolve({ message: 'Key generated', csr_pem: 'pem-of-9a' });
    await waitFor(() => expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a'));
    await settle();
    expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a');
    expect(view.getByTestId('piv-generate-slot-info')).toHaveTextContent('9A -- Slot 9a');
  });

  it('closes the dialog of a generation that fails after a new load', async () => {
    const { piv } = installMock('software', ['software', 'token-a']);
    const view = await openPage(piv, 'token-a');
    await openGenerate(view);
    const call = await startGeneration(view, piv, 'csr');
    await switchBackend(view, piv);
    await slotsShown(view);
    expect(view.getByRole('dialog')).toBeInTheDocument();

    // The form names a slot that was read before: a retry could hit a key.
    call.reject(new Error('token removed'));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(get(notifications).some((n) => n.type === 'error')).toBe(true);
  });

  it('shows the CSR of its slot when the request ends after a new load, and keeps it', async () => {
    const { piv, app } = installMock('software', ['software', 'token-a']);
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const call = deferred<string>();
    piv.GenerateCSR.mockImplementation(() => call.promise);
    const view = await openPage(piv, 'token-a');
    await openFromMenu(view, 'piv-action-gen-csr');
    await fireEvent.input(view.getByPlaceholderText('e.g., John Doe'), { target: { value: 'user' } });
    await fireEvent.click(view.getByRole('button', { name: 'Generate CSR' }));
    await waitFor(() => expect(piv.GenerateCSR).toHaveBeenCalledTimes(1));

    await switchBackend(view, piv);
    call.resolve('csr-of-the-slot');
    await waitFor(() => expect(view.getByRole('dialog')).toHaveTextContent('CSR generated for slot 9A'));

    // A result stays over a further load, and can still be saved.
    piv.GetSlots.mockClear();
    await fireEvent.click(view.getByRole('button', { name: 'software' }));
    await waitFor(() => expect(piv.GetSlots).toHaveBeenCalledTimes(1));
    await slotsShown(view);
    expect(view.getByRole('dialog')).toHaveTextContent('csr-of-the-slot');
    await fireEvent.click(view.getByRole('button', { name: 'Save...' }));
    await waitFor(() => expect(app.SavePEMFile).toHaveBeenCalledWith('slot-9a-csr.pem', 'csr-of-the-slot'));
  });
});
