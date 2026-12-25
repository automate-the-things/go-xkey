import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import Seal from './Seal.svelte';
import { appLocked } from '$lib/stores/events';

/**
 * The Seal view seals under a TPM policy chosen with SealPolicyPicker, and
 * unseals a blob bound to a policy through the policy first, falling back to
 * its password when the platform state changed.
 */

const blob = {
  id: 'b1', label: 'api-token', size_bytes: 5, tpm_policy: 'boot', password_protected: true,
  created_at: '2026-01-01T00:00:00Z', category: 'user', backend_id: 'tpm2', storage_type: 'disk',
};

function installMock() {
  const seal = {
    ListBlobs: vi.fn().mockResolvedValue([blob]),
    CanSeal: vi.fn().mockResolvedValue(true),
    AvailableSealers: vi.fn().mockResolvedValue([{ id: 'tpm2', available: true, hardware_backed: true, security_level: 3, label: 'TPM 2.0', description: '', is_default: true }]),
    SealData: vi.fn().mockImplementation((req: any) => Promise.resolve({ ...blob, id: 'b2', label: req.label })),
    UnsealData: vi.fn(),
    DeleteBlob: vi.fn().mockResolvedValue(undefined),
  };
  (window as any).go = {
    services: {
      AppService: { GetConfig: vi.fn().mockResolvedValue({ clipboard_timeout: 30 }) },
      SealService: seal,
      TPMPolicyService: {
        ListPolicies: vi.fn().mockResolvedValue([
          { name: 'platform', builtin: true, approved: true, auto_unseal: false, object_count: 0 },
          { name: 'boot', builtin: false, branches: [{ conditions: [{ type: 'pcr', bank: 'sha256', pcrs: [0, 7] }] }], approved: true, auto_unseal: false, object_count: 1 },
        ]),
      },
      ClipboardService: { ClearClipboard: vi.fn().mockResolvedValue(undefined), CopyWithClear: vi.fn().mockResolvedValue(undefined) },
    },
  };
  return seal;
}

afterEach(() => {
  cleanup();
  appLocked.set(false);
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('Seal view', () => {
  it('seals under the chosen named TPM policy', async () => {
    const seal = installMock();
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('Seal New Data')).not.toBeDisabled());
    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    const inputs = dialog.querySelectorAll('input');
    await fireEvent.input(inputs[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: 'hunter2' } });
    const select = within(dialog).getByLabelText('TPM policy') as HTMLSelectElement;
    await waitFor(() => expect(select.options.length).toBe(3));
    await fireEvent.change(select, { target: { value: 'boot' } });
    await fireEvent.click(within(dialog).getByText('Seal'));
    await waitFor(() => expect(seal.SealData).toHaveBeenCalled());
    const req = seal.SealData.mock.calls[0][0];
    expect(req.tpm_policy).toBe('boot');
    expect(req.password).toBe('');
    expect(req.label).toBe('db-password');
  });

  it('falls back to the password when the TPM policy is not satisfied', async () => {
    const seal = installMock();
    seal.UnsealData
      .mockRejectedValueOnce(new Error('tpm: policy check failed'))
      .mockResolvedValueOnce(btoa('secret'));
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('api-token')).toBeInTheDocument());
    await fireEvent.click(view.getByTitle('Unseal & Copy'));
    await waitFor(() => expect(seal.UnsealData).toHaveBeenCalledWith('b1', ''));
    const dialog = await waitFor(() => view.getByText(/The TPM policy is not satisfied/).closest('[role="dialog"]') as HTMLElement);
    const password = dialog.querySelector('input[type="password"]') as HTMLInputElement;
    await fireEvent.input(password, { target: { value: 'fallback' } });
    await fireEvent.click(within(dialog).getByText('Unseal'));
    await waitFor(() => expect(seal.UnsealData).toHaveBeenCalledWith('b1', 'fallback'));
  });
});

describe('Seal view load', () => {
  const listFailure = 'Failed to load sealed data: storage is not readable';

  it('lists the sealed data without an error', async () => {
    installMock();
    const view = render(Seal);
    expect(await view.findByText('api-token')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
    expect(view.queryByText('No sealed data')).toBeNull();
  });

  it.each([[[]], [null]])('shows the empty state when there are no records (%j)', async (records) => {
    const seal = installMock();
    seal.ListBlobs.mockResolvedValue(records);
    const view = render(Seal);
    expect(await view.findByText('No sealed data')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
    expect(view.queryByText('Try again')).toBeNull();
  });

  it('shows a list failure as an error, not as an empty list', async () => {
    const seal = installMock();
    seal.ListBlobs.mockRejectedValue(new Error('storage is not readable'));
    const view = render(Seal);
    expect(await view.findByText(listFailure)).toBeInTheDocument();
    expect(view.getByText('Try again')).toBeInTheDocument();
    expect(view.queryByText('No sealed data')).toBeNull();
    expect(view.queryByText('No matching sealed data')).toBeNull();
  });

  it('loads the list again with "Try again"', async () => {
    const seal = installMock();
    seal.ListBlobs.mockRejectedValue(new Error('storage is not readable'));
    const view = render(Seal);
    const retry = await view.findByText('Try again');
    seal.ListBlobs.mockResolvedValue([blob]);
    await fireEvent.click(retry);
    expect(await view.findByText('api-token')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
  });

  it('shows the error in place of the list when a reload fails', async () => {
    const seal = installMock();
    const view = render(Seal);
    await fireEvent.click(await view.findByText('api-token'));
    await waitFor(() => expect(view.getByText('Delete (1)')).toBeInTheDocument());
    seal.ListBlobs.mockRejectedValue(new Error('storage is not readable'));
    appLocked.set(true);
    appLocked.set(false);
    expect(await view.findByText(listFailure)).toBeInTheDocument();
    expect(view.queryByText('api-token')).toBeNull();
    expect(view.queryByText('No sealed data')).toBeNull();
    expect(view.getByText('Delete (0)')).toBeInTheDocument();
  });

  it('ignores a load that ends after a newer one', async () => {
    const seal = installMock();
    const view = render(Seal);
    await view.findByText('api-token');
    let failOld: (err: Error) => void = () => {};
    seal.ListBlobs.mockReturnValueOnce(new Promise((_, reject) => { failOld = reject; }));
    appLocked.set(true);
    appLocked.set(false);
    appLocked.set(true);
    appLocked.set(false);
    await view.findByText('api-token');
    failOld(new Error('storage is not readable'));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(view.getByText('api-token')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
  });

  it('keeps the new blob when a load that began before the seal ends after it', async () => {
    const seal = installMock();
    seal.ListBlobs.mockRejectedValue(new Error('storage is not readable'));
    const view = render(Seal);
    const retry = await view.findByText('Try again');

    // "Try again" reads the old list at once, but its capability answer is late.
    seal.ListBlobs.mockResolvedValue([blob]);
    let answerOld: (canSeal: boolean) => void = () => {};
    seal.CanSeal.mockReturnValueOnce(new Promise((resolve) => { answerOld = resolve; }));
    await fireEvent.click(retry);

    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    await fireEvent.input(dialog.querySelectorAll('input')[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: 'hunter2' } });
    seal.ListBlobs.mockResolvedValue([{ ...blob, id: 'b2', label: 'db-password' }, blob]);
    await fireEvent.click(within(dialog).getByText('Seal'));
    expect(await view.findByText('db-password')).toBeInTheDocument();

    answerOld(true);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(view.getByText('db-password')).toBeInTheDocument();
    expect(view.getByText('api-token')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
  });

  it.each(['bulk', 'single'])('keeps a deleted row away when an older load ends later (%s)', async (kind) => {
    const seal = installMock();
    const other = { ...blob, id: 'b2', label: 'db-password' };
    seal.ListBlobs.mockResolvedValue([blob, other]);
    const view = render(Seal);
    const row = await view.findByText('api-token');
    if (kind === 'bulk') {
      await fireEvent.click(row);
      await view.findByText('Delete (1)');
    } else {
      await fireEvent.click(view.getAllByTitle('Delete')[0]);
    }

    // The reload reads the list before the deletion; its capability answer is late.
    let answerOld: (canSeal: boolean) => void = () => {};
    seal.CanSeal.mockReturnValueOnce(new Promise((resolve) => { answerOld = resolve; }));
    appLocked.set(true);
    appLocked.set(false);
    await waitFor(() => expect(seal.ListBlobs).toHaveBeenCalledTimes(3));

    seal.DeleteBlob.mockImplementation(async () => { seal.ListBlobs.mockResolvedValue([other]); });
    const button = kind === 'bulk'
      ? view.getByText('Delete (1)')
      : within(view.getByRole('dialog')).getByText('Delete');
    await fireEvent.click(button);
    await waitFor(() => expect(seal.DeleteBlob).toHaveBeenCalledWith('b1'));

    answerOld(true);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await view.findByText('db-password')).toBeInTheDocument();
    expect(view.queryByText('api-token')).toBeNull();
  });

  it('keeps a row whose deletion failed', async () => {
    const seal = installMock();
    seal.ListBlobs.mockResolvedValue([blob, { ...blob, id: 'b2', label: 'db-password' }]);
    seal.DeleteBlob.mockImplementation((id: string) =>
      id === 'b1' ? Promise.reject(new Error('storage is not writable')) : Promise.resolve());
    const view = render(Seal);
    await fireEvent.click(await view.findByText('api-token'));
    await fireEvent.click(view.getByText('db-password'));
    await fireEvent.click(await view.findByText('Delete (2)'));
    await waitFor(() => expect(view.queryByText('db-password')).toBeNull());
    expect(view.getByText('api-token')).toBeInTheDocument();
  });

  it.each([
    ['CanSeal', 'Failed to check whether sealing is available: no connection'],
    ['AvailableSealers', 'Failed to load the sealing backends: no connection'],
  ] as const)('shows a failed %s beside the list', async (method, message) => {
    const seal = installMock();
    seal[method].mockRejectedValue(new Error('no connection'));
    const view = render(Seal);
    expect(await view.findByText(message)).toBeInTheDocument();
    expect(view.getByText('api-token')).toBeInTheDocument();
    expect(view.getAllByRole('alert')).toHaveLength(1);
    expect(view.queryByText('No Sealing Backends Available')).toBeNull();
    expect(view.queryByText('Try again')).toBeNull();
  });

  it('keeps the TPM choice when the check of the software backend failed', async () => {
    const seal = installMock();
    const [tpm] = await seal.AvailableSealers();
    seal.AvailableSealers.mockResolvedValue([
      { ...tpm, id: 'software', label: 'Software', available: false, is_default: false, error: 'no connection' },
      tpm,
    ]);
    const view = render(Seal);
    expect(await view.findByText('Failed to check the sealing backend Software: no connection')).toBeInTheDocument();
    expect(view.queryByRole('button', { name: 'Software' })).toBeNull();

    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    const backend = within(dialog).getByLabelText('Backend') as HTMLSelectElement;
    expect([...backend.options].map((o) => o.value)).toEqual(['tpm2']);
    const policy = within(dialog).getByLabelText('TPM policy') as HTMLSelectElement;
    await waitFor(() => expect(policy.options.length).toBe(3));
    await fireEvent.change(policy, { target: { value: 'boot' } });
    await fireEvent.input(dialog.querySelectorAll('input')[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: 'hunter2' } });
    await fireEvent.click(within(dialog).getByText('Seal'));
    await waitFor(() => expect(seal.SealData).toHaveBeenCalled());
    expect(seal.SealData.mock.calls[0][0]).toMatchObject({ backend: 'tpm2', tpm_policy: 'boot' });
  });

  it('does not say that there is no backend when the discovery failed or found one', async () => {
    const seal = installMock();
    const [tpm] = await seal.AvailableSealers();
    seal.CanSeal.mockResolvedValue(false);
    const software = { ...tpm, id: 'software', label: 'Software', is_default: false };

    // The default backend is not registered and the check of the other failed.
    seal.AvailableSealers.mockResolvedValue([{ ...software, available: false, error: 'no connection' }]);
    let view = render(Seal);
    expect(await view.findByText('Failed to check the sealing backend Software: no connection')).toBeInTheDocument();
    expect(view.getByText('Default Sealing Backend Not Available')).toBeInTheDocument();
    expect(view.queryByText('No Sealing Backends Available')).toBeNull();
    cleanup();

    seal.AvailableSealers.mockRejectedValue(new Error('no connection'));
    view = render(Seal);
    expect(await view.findByText('Failed to load the sealing backends: no connection')).toBeInTheDocument();
    expect(view.queryByText('No Sealing Backends Available')).toBeNull();
    cleanup();

    seal.AvailableSealers.mockResolvedValue([software]);
    view = render(Seal);
    expect(await view.findByText('Default Sealing Backend Not Available')).toBeInTheDocument();
    expect(view.queryByText('No Sealing Backends Available')).toBeNull();
    expect(view.queryByRole('alert')).toBeNull();
  });

  it('does not offer to seal while no backend is known', async () => {
    const seal = installMock();
    seal.AvailableSealers.mockRejectedValue(new Error('no connection'));
    const view = render(Seal);
    await view.findByText('Failed to load the sealing backends: no connection');
    expect(view.getByRole('button', { name: 'Seal New Data' })).toBeDisabled();
  });

  it.each([[[]], [null]])('reports no backend without an error when the check finds none (%j)', async (sealers) => {
    const seal = installMock();
    seal.CanSeal.mockResolvedValue(false);
    seal.AvailableSealers.mockResolvedValue(sealers);
    const view = render(Seal);
    expect(await view.findByText('No Sealing Backends Available')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
  });
});
