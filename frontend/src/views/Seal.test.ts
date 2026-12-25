import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import Seal from './Seal.svelte';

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

  /** The queries of a rendered view that submitSeal needs. */
  interface SealFormQueries {
    getByText(text: string): HTMLElement;
    getByRole(role: string): HTMLElement;
  }

  async function submitSeal(view: SealFormQueries): Promise<void> {
    await waitFor(() => expect(view.getByText('Seal New Data')).not.toBeDisabled());
    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    await fireEvent.input(dialog.querySelectorAll('input')[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: 'hunter2' } });
    await fireEvent.click(within(dialog).getByText('Seal'));
  }

  it('shows why sealing failed and reads the list again', async () => {
    clearAllNotifications();
    const seal = installMock();
    seal.SealData.mockRejectedValue(new Error('object may remain on the TPM: xkey-seal-b3'));
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('api-token')).toBeInTheDocument());
    seal.ListBlobs.mockResolvedValue([blob, { ...blob, id: 'b3', label: 'stored-anyway' }]);
    await submitSeal(view);

    await waitFor(() => expect(view.getByText('stored-anyway')).toBeInTheDocument());
    expect(get(notifications).map((n) => n.message)).toContain(
      'Failed to seal data: object may remain on the TPM: xkey-seal-b3',
    );
    expect(view.getByRole('dialog')).toBeInTheDocument();
  });

  it('keeps the list when it cannot be read again after a failed seal', async () => {
    clearAllNotifications();
    const seal = installMock();
    seal.SealData.mockRejectedValue(new Error('seal fault'));
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('api-token')).toBeInTheDocument());
    seal.ListBlobs.mockRejectedValue(new Error('list fault'));
    await submitSeal(view);

    await waitFor(() => expect(get(notifications).map((n) => n.message)).toEqual([
      'Failed to seal data: seal fault',
      'Failed to read the sealed data again: list fault',
    ]));
    expect(view.getByText('api-token')).toBeInTheDocument();
  });

  /**
   * Selects three blobs and deletes them. The first deletion succeeds, the
   * second removes the record but reports an error, the third fails. After
   * them the list is read with listBlobs.
   */
  async function deleteThreeBlobs(listBlobs: () => Promise<unknown>) {
    clearAllNotifications();
    const seal = installMock();
    seal.ListBlobs.mockResolvedValue([
      { ...blob, id: 'b1', label: 'deleted' },
      { ...blob, id: 'b2', label: 'object-left' },
      { ...blob, id: 'b3', label: 'refused' },
    ]);
    seal.DeleteBlob.mockImplementation((id: string) => {
      if (id === 'b2') return Promise.reject(new Error('object fault'));
      if (id === 'b3') return Promise.reject(new Error('storage fault'));
      return Promise.resolve();
    });
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('refused')).toBeInTheDocument());
    await fireEvent.click(within(view.getByRole('table')).getAllByRole('checkbox')[0]);
    const button = await waitFor(() => view.getByText('Delete (3)'));
    seal.ListBlobs.mockImplementation(listBlobs);
    await fireEvent.click(button);
    await waitFor(() => expect(view.getByText('Delete (0)')).toBeInTheDocument());
    expect(seal.DeleteBlob.mock.calls.map(([id]) => id)).toEqual(['b1', 'b2', 'b3']);
    return view;
  }

  const mixedDeleteError = 'Deleting sealed data reported an error: '
    + '"object-left" (b2): object fault; "refused" (b3): storage fault';

  it('shows the blobs that are left after a bulk delete with a mixed result', async () => {
    const view = await deleteThreeBlobs(() => Promise.resolve([{ ...blob, id: 'b3', label: 'refused' }]));

    expect(view.queryByText('deleted')).not.toBeInTheDocument();
    // The list does not have it, but its removal is not confirmed.
    expect(view.getByText('object-left')).toBeInTheDocument();
    expect(view.getByText('refused')).toBeInTheDocument();
    const messages = get(notifications).map((n) => n.message);
    expect(messages).toHaveLength(2);
    expect(messages).toContain(mixedDeleteError);
    expect(messages).toContain('Deleted 1 sealed blob(s)');
  });

  it('hides only the deleted blobs when the list cannot be read after a bulk delete', async () => {
    const view = await deleteThreeBlobs(() => Promise.reject(new Error('list fault')));

    expect(view.queryByText('deleted')).not.toBeInTheDocument();
    expect(view.getByText('object-left')).toBeInTheDocument();
    expect(view.getByText('refused')).toBeInTheDocument();
    const messages = get(notifications).map((n) => n.message);
    expect(messages).toHaveLength(3);
    expect(messages).toContain(mixedDeleteError);
    expect(messages).toContain('Failed to read the sealed data again: list fault');
    expect(messages).toContain('Deleted 1 sealed blob(s)');
  });

  /**
   * Shows two blobs, and deletes the first of them. Its record cannot be read,
   * so the deletion fails and the new list skips it.
   */
  async function deleteUnreadableBlob() {
    clearAllNotifications();
    const seal = installMock();
    const other = { ...blob, id: 'b2', label: 'other' };
    seal.ListBlobs.mockResolvedValue([{ ...blob, label: 'unreadable' }, other]);
    const view = render(Seal);
    await waitFor(() => expect(view.getByText('unreadable')).toBeInTheDocument());
    seal.ListBlobs.mockClear();
    seal.ListBlobs.mockResolvedValue([other]);
    seal.DeleteBlob.mockRejectedValue(new Error('read fault'));

    const deleteRow = async (listReads: number): Promise<void> => {
      const row = view.getByText('unreadable').closest('tr') as HTMLElement;
      await fireEvent.click(within(row).getByTitle('Delete'));
      const dialog = await waitFor(() => view.getByRole('dialog'));
      await fireEvent.click(within(dialog).getByText('Delete'));
      await waitFor(() => expect(seal.ListBlobs).toHaveBeenCalledTimes(listReads));
    };
    await deleteRow(1);
    await waitFor(() => expect(get(notifications).map((n) => n.message)).toEqual([
      'Deleting sealed data reported an error: "unreadable" (b1): read fault',
    ]));
    return { view, seal, deleteRow };
  }

  it('keeps the row of a blob that could not be deleted and is not in the list', async () => {
    const { view, seal, deleteRow } = await deleteUnreadableBlob();
    expect(view.getByText('unreadable')).toBeInTheDocument();
    expect(view.getByText('other')).toBeInTheDocument();

    seal.DeleteBlob.mockResolvedValue(undefined);
    await deleteRow(2);
    await waitFor(() => expect(view.queryByText('unreadable')).not.toBeInTheDocument());
    expect(seal.DeleteBlob.mock.calls).toEqual([['b1'], ['b1']]);
    expect(view.getByText('other')).toBeInTheDocument();
  });

  it('removes the row once there is nothing left to delete', async () => {
    const { view, seal, deleteRow } = await deleteUnreadableBlob();
    seal.DeleteBlob.mockRejectedValue(new Error('seal_service: sealed blob not found'));
    await deleteRow(2);
    await waitFor(() => expect(view.queryByText('unreadable')).not.toBeInTheDocument());
    expect(view.getByText('other')).toBeInTheDocument();
  });

  it('keeps the row of an unconfirmed deletion after a failed seal', async () => {
    const { view, seal } = await deleteUnreadableBlob();
    seal.SealData.mockRejectedValue(new Error('seal fault'));
    await submitSeal(view);
    await waitFor(() => expect(seal.ListBlobs).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(get(notifications).map((n) => n.message)).toContain('Failed to seal data: seal fault'));
    expect(view.getByText('unreadable')).toBeInTheDocument();
    expect(view.getByText('other')).toBeInTheDocument();
  });
});
