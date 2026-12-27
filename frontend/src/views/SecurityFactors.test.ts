import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { factorState, type AuthFactor, type AuthFactorType } from '$lib/stores/auth-factors';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import SecurityFactors from './SecurityFactors.svelte';

function factor(id: string, type: AuthFactorType, label: string): AuthFactor {
  return {
    id,
    user_id: 'u-1',
    type,
    label,
    metadata: {},
    registered_at: '2026-01-01T00:00:00Z',
    last_used_at: null,
    revoked_at: null,
    created_by: 'self',
  };
}

const laptop = factor('f-1', 'mtls', 'Laptop');
const yubikey = factor('f-2', 'fido2', 'YubiKey');
const badge = factor('f-3', 'piv', 'Badge');

function installMock() {
  const svc = {
    ListFactors: vi.fn().mockResolvedValue({ factors: [laptop, yubikey, badge], total: 3 }),
    RemoveFactor: vi.fn().mockResolvedValue(null),
    RelabelFactor: vi.fn().mockResolvedValue(null),
    RotateFactor: vi.fn(),
    ReadPIVCertPEM: vi.fn().mockResolvedValue('test certificate'),
  };
  (window as any).go = { services: { SecurityFactorService: svc } };
  return svc;
}

/** A promise the test settles by hand. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const messages = () => get(notifications).map((n) => n.message);
const labels = () => Array.from(document.querySelectorAll('.factor-label')).map((e) => e.textContent);

async function renderView() {
  const view = render(SecurityFactors, { props: { userId: 'u-1' } });
  await view.findByText('Laptop');
  return view;
}

type View = Awaited<ReturnType<typeof renderView>>;

/** Opens the label editor of the first row that is not being edited. */
async function editFirstLabel(view: View, label: string) {
  await fireEvent.click(view.getAllByRole('button', { name: 'Edit label' })[0]);
  await fireEvent.input(view.getByRole('textbox'), { target: { value: label } });
}

const closeDialog = (view: View) => fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));

beforeEach(() => {
  factorState.set({ factors: [], loading: false, error: null });
  clearAllNotifications();
});

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('SecurityFactors wizard', () => {
  it('opens again after it is closed with X', async () => {
    installMock();
    const view = await renderView();
    const add = view.getByRole('button', { name: 'Add authentication factor' });
    await fireEvent.click(add);
    expect(await view.findByRole('dialog')).toBeInTheDocument();

    await closeDialog(view);
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());

    await fireEvent.click(add);
    expect(await view.findByRole('dialog')).toBeInTheDocument();
  });

  it('shows the new list when a rotation ends after the wizard closed', async () => {
    const svc = installMock();
    const rotation = deferred<{ factor: AuthFactor }>();
    svc.RotateFactor.mockReturnValue(rotation.promise);
    const view = await renderView();

    await fireEvent.click(view.getByRole('button', { name: 'Rotate Laptop' }));
    await fireEvent.click(await view.findByRole('button', { name: 'Generate certificate' }));
    await waitFor(() => expect(view.getByRole('button', { name: 'Next' })).toBeEnabled());
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.input(await view.findByRole('textbox'), { target: { value: 'New laptop' } });
    await fireEvent.click(view.getByRole('button', { name: 'Add factor' }));
    expect(svc.RotateFactor).toHaveBeenCalledWith('u-1', expect.objectContaining({ factor_id: 'f-1' }));
    await closeDialog(view);

    const replacement = factor('f-4', 'mtls', 'New laptop');
    svc.ListFactors.mockResolvedValue({ factors: [replacement, yubikey, badge], total: 3 });
    rotation.resolve({ factor: replacement });

    await waitFor(() => expect(labels()).toEqual(['New laptop', 'YubiKey', 'Badge']));
  });
});

describe('SecurityFactors relabel', () => {
  it('relabel updates the row it was started for', async () => {
    const svc = installMock();
    const call = deferred<null>();
    svc.RelabelFactor.mockReturnValue(call.promise);
    const view = await renderView();
    await editFirstLabel(view, 'Work laptop');
    await fireEvent.click(view.getByRole('button', { name: 'Save label' }));
    expect(svc.RelabelFactor).toHaveBeenCalledWith('u-1', 'f-1', 'Work laptop');

    // Laptop is in the editor, so the first row left to edit is YubiKey.
    await editFirstLabel(view, 'Draft');
    call.resolve(null);

    expect(await view.findByText('Work laptop')).toBeInTheDocument();
    expect(view.getByRole('textbox')).toHaveValue('Draft');
    await fireEvent.click(view.getByRole('button', { name: 'Cancel' }));
    expect(labels()).toEqual(['Work laptop', 'YubiKey', 'Badge']);
  });

  it('closes the editor after the save', async () => {
    installMock();
    const view = await renderView();
    await editFirstLabel(view, 'Work laptop');
    await fireEvent.click(view.getByRole('button', { name: 'Save label' }));
    await waitFor(() => expect(labels()).toEqual(['Work laptop', 'YubiKey', 'Badge']));
    expect(view.queryByRole('textbox')).not.toBeInTheDocument();
  });

  it('makes no call for a label that did not change', async () => {
    const svc = installMock();
    const view = await renderView();
    await editFirstLabel(view, ' Laptop ');
    await fireEvent.click(view.getByRole('button', { name: 'Save label' }));
    await waitFor(() => expect(view.queryByRole('textbox')).not.toBeInTheDocument());
    expect(svc.RelabelFactor).not.toHaveBeenCalled();
  });

  it('keeps the old label when the call fails', async () => {
    const svc = installMock();
    svc.RelabelFactor.mockRejectedValue(new Error('refused'));
    const view = await renderView();
    await editFirstLabel(view, 'Work laptop');
    await fireEvent.click(view.getByRole('button', { name: 'Save label' }));
    await waitFor(() => expect(messages()).toContain('Failed to update label'));
    await waitFor(() => expect(labels()).toEqual(['Laptop', 'YubiKey', 'Badge']));
  });
});

describe('SecurityFactors remove', () => {
  async function startRemove(view: View, label: string) {
    await fireEvent.click(view.getByRole('button', { name: `Remove ${label}` }));
    return within(await view.findByRole('dialog'));
  }

  it('removes the factor it was started for when the target changes', async () => {
    const svc = installMock();
    const call = deferred<null>();
    svc.RemoveFactor.mockReturnValue(call.promise);
    const view = await renderView();
    const dialog = await startRemove(view, 'Laptop');
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove' }));
    await closeDialog(view);
    await startRemove(view, 'YubiKey');
    call.resolve(null);

    await waitFor(() => expect(labels()).toEqual(['YubiKey', 'Badge']));
    expect(svc.RemoveFactor).toHaveBeenCalledWith('u-1', 'f-1');
    expect(messages()).toContain('Factor "Laptop" removed');
    // The question about the second factor is still open.
    expect(view.getByRole('dialog')).toHaveTextContent('YubiKey');
  });

  it('closes the dialog and keeps the factor when the call fails', async () => {
    const svc = installMock();
    svc.RemoveFactor.mockRejectedValue(new Error('refused'));
    const view = await renderView();
    const dialog = await startRemove(view, 'Laptop');
    await fireEvent.click(dialog.getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(messages()).toContain('Failed to remove factor');
    expect(labels()).toEqual(['Laptop', 'YubiKey', 'Badge']);
  });
});
