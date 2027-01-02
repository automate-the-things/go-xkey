import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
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

const renderSeal = () => render(Seal);
type View = ReturnType<typeof renderSeal>;

/** Opens the question of the bulk delete for count entries and returns it. */
async function askBulkDelete(view: View, count: number): Promise<HTMLElement> {
  await fireEvent.click(await view.findByRole('button', { name: `Delete (${count})` }));
  const dialog = await view.findByRole('dialog');
  expect(dialog).toHaveTextContent(`delete the selected entries (${count})?`);
  return dialog;
}

/** Deletes the count selected entries and answers the question with Delete. */
async function bulkDelete(view: View, count: number): Promise<void> {
  const dialog = await askBulkDelete(view, count);
  await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
}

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

  it('offers no storage choice and seals to disk', async () => {
    const seal = installMock();
    // A failed seal keeps the dialog open.
    seal.SealData.mockRejectedValue(new Error('seal fault'));
    const view = render(Seal);
    await submitSeal(view);
    await waitFor(() => expect(seal.SealData).toHaveBeenCalled());
    expect(seal.SealData.mock.calls[0][0]).toMatchObject({ backend: 'tpm2', storage_type: 'disk' });
    expect(within(view.getByRole('dialog')).queryByText('NV RAM')).toBeNull();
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

  async function submitSeal(view: SealFormQueries, text = 'hunter2'): Promise<void> {
    await waitFor(() => expect(view.getByText('Seal New Data')).not.toBeDisabled());
    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    await fireEvent.input(dialog.querySelectorAll('input')[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: text } });
    await fireEvent.click(within(dialog).getByText('Seal'));
  }

  it('seals text outside Latin-1 as UTF-8 and enables the buttons again', async () => {
    const seal = installMock();
    seal.SealData.mockRejectedValue(new Error('seal fault'));
    const view = render(Seal);
    await submitSeal(view, 'päss €');
    await waitFor(() => expect(seal.SealData).toHaveBeenCalled());
    expect(seal.SealData.mock.calls[0][0].data).toBe('cMOkc3Mg4oKs');
    const dialog = view.getByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Cancel' })).not.toBeDisabled());
    expect(within(dialog).getByRole('button', { name: 'Seal' })).not.toBeDisabled();
  });

  it.each([
    ['UTF-8', 'cMOkc3Mg4oKs', 'päss €'],
    ['Latin-1 from an older version', btoa('päss'), 'päss'],
  ])('shows unsealed %s text as it was sealed', async (_name, encoded, text) => {
    const seal = installMock();
    seal.UnsealData.mockResolvedValue(encoded);
    const view = render(Seal);
    await fireEvent.click(await view.findByTitle('Unseal & Copy'));
    expect(await view.findByText(text)).toBeInTheDocument();
  });

  describe('text that has an older reading', () => {
    // The bytes C3 A9: one character as UTF-8, two as sealed by an older version.
    const encoded = 'w6k=';
    const first = '\u00e9';
    const older = '\u00c3\u00a9';
    const showOlder = { name: 'Show older reading' };
    const showFirst = { name: 'Show current reading' };

    const shownText = (view: View) => view.getByRole('dialog').querySelector('pre')?.textContent;

    /** Unseals the blob of row index and waits until its text is shown. */
    async function unseal(view: View, text: string, index = 0): Promise<void> {
      await fireEvent.click((await view.findAllByTitle('Unseal & Copy'))[index]);
      await waitFor(() => expect(shownText(view)).toBe(text));
    }

    it('switches to the older reading and back, and copies the one shown', async () => {
      const seal = installMock();
      seal.UnsealData.mockResolvedValue(encoded);
      const copy = (window as any).go.services.ClipboardService.CopyWithClear;
      const view = renderSeal();
      await unseal(view, first);
      expect(view.getByText(/was sealed by an older version and looks wrong/)).toBeInTheDocument();

      await fireEvent.click(view.getByRole('button', showOlder));
      expect(shownText(view)).toBe(older);
      await fireEvent.click(view.getByRole('button', { name: 'Copy' }));
      await waitFor(() => expect(copy).toHaveBeenLastCalledWith(older));

      await fireEvent.click(view.getByRole('button', showFirst));
      expect(shownText(view)).toBe(first);
      await fireEvent.click(view.getByRole('button', { name: 'Copy' }));
      await waitFor(() => expect(copy).toHaveBeenLastCalledWith(first));
    });

    it.each([
      ['plain ASCII', btoa('secret'), 'secret'],
      ['bytes that are not UTF-8', btoa('p\u00e4ss'), 'p\u00e4ss'],
    ])('offers no other reading for %s', async (_name, data, text) => {
      const seal = installMock();
      seal.UnsealData.mockResolvedValue(data);
      const view = renderSeal();
      await unseal(view, text);
      expect(view.queryByRole('button', { name: /reading/ })).toBeNull();
      expect(view.queryByText(/sealed by an older version/)).toBeNull();
    });

    it.each(['Close', 'Close dialog'])('forgets the choice after "%s"', async (name) => {
      const seal = installMock();
      seal.UnsealData.mockResolvedValue(encoded);
      const view = renderSeal();
      await unseal(view, first);
      await fireEvent.click(view.getByRole('button', showOlder));
      await fireEvent.click(view.getByRole('button', { name }));
      await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());

      await unseal(view, first);
      expect(view.getByRole('button', showOlder)).toBeInTheDocument();
    });

    it('forgets the choice when another blob is opened', async () => {
      const seal = installMock();
      seal.ListBlobs.mockResolvedValue([blob, { ...blob, id: 'b2', label: 'other' }]);
      seal.UnsealData.mockResolvedValueOnce(encoded).mockResolvedValueOnce('w7w=').mockResolvedValueOnce(btoa('plain'));
      const view = renderSeal();
      await unseal(view, first);
      await fireEvent.click(view.getByRole('button', showOlder));

      await unseal(view, '\u00fc', 1);
      await fireEvent.click(view.getByRole('button', showOlder));
      expect(shownText(view)).toBe('\u00c3\u00bc');

      await unseal(view, 'plain', 0);
      expect(view.queryByRole('button', { name: /reading/ })).toBeNull();
    });

    it('leaves neither reading on the page after the clear timer', async () => {
      const seal = installMock();
      seal.UnsealData.mockResolvedValue(encoded);
      const view = renderSeal();
      const open = await view.findByTitle('Unseal & Copy');
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      try {
        await fireEvent.click(open);
        await vi.advanceTimersByTimeAsync(0);
        expect(shownText(view)).toBe(first);
        await fireEvent.click(view.getByRole('button', showOlder));
        expect(shownText(view)).toBe(older);
        await vi.advanceTimersByTimeAsync(30_000);
        expect(view.queryByRole('dialog')).toBeNull();
        expect(document.body.textContent).not.toContain(first);
        expect(document.body.textContent).not.toContain(older);
      } finally {
        vi.useRealTimers();
      }
      await unseal(view, first);
    });
  });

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
    await view.findByText('Delete (3)');
    seal.ListBlobs.mockImplementation(listBlobs);
    await bulkDelete(view, 3);
    await waitFor(() => expect(get(notifications).map((n) => n.message)).toContain('Deleted 1 sealed blob(s)'));
    expect(seal.DeleteBlob.mock.calls.map(([id]) => id)).toEqual(['b1', 'b2', 'b3']);
    // The two that failed stay selected.
    expect(await view.findByRole('button', { name: 'Delete (2)' })).toBeInTheDocument();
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
      await askBulkDelete(view, 1);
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
    await fireEvent.click(within(view.getByRole('dialog')).getByText('Delete'));
    await waitFor(() => expect(seal.DeleteBlob).toHaveBeenCalledWith('b1'));

    answerOld(true);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(await view.findByText('db-password')).toBeInTheDocument();
    expect(view.queryByText('api-token')).toBeNull();
  });

  /** Shows an entry of the TPM and one of the software backend, both selected. */
  async function selectInTwoBackends() {
    const seal = installMock();
    const [tpm2] = await seal.AvailableSealers();
    seal.AvailableSealers.mockResolvedValue([tpm2, { ...tpm2, id: 'software', label: 'Software keys', is_default: false }]);
    seal.ListBlobs.mockResolvedValue([blob, { ...blob, id: 'b2', label: 'db-password', backend_id: 'software' }]);
    const view = render(Seal);
    await fireEvent.click(await view.findByText('api-token'));
    await fireEvent.click(view.getByText('db-password'));
    await view.findByText('Delete (2)');
    return { view, seal };
  }

  it('selects only entries that the backend filter shows', async () => {
    const { view, seal } = await selectInTwoBackends();
    await fireEvent.click(view.getByRole('button', { name: 'Software keys' }));
    expect(await view.findByText('Delete (1)')).toBeInTheDocument();
    expect(view.queryByText('api-token')).toBeNull();

    await fireEvent.click(view.getByRole('button', { name: 'TPM 2.0' }));
    const bulk = await view.findByRole('button', { name: 'Delete (0)' });
    expect(bulk).toBeDisabled();
    await fireEvent.click(bulk);
    expect(seal.DeleteBlob).not.toHaveBeenCalled();

    // An entry that comes back on the screen is not selected again.
    await fireEvent.click(view.getByRole('button', { name: 'All' }));
    expect(await view.findByText('db-password')).toBeInTheDocument();
    expect(view.getByText('Delete (0)')).toBeInTheDocument();
  });

  it('deletes only the entry that the backend filter shows', async () => {
    const { view, seal } = await selectInTwoBackends();
    await fireEvent.click(view.getByRole('button', { name: 'Software keys' }));
    await bulkDelete(view, 1);
    await waitFor(() => expect(view.getByText('Delete (0)')).toBeInTheDocument());
    expect(seal.DeleteBlob.mock.calls).toEqual([['b2']]);
  });

  it('deletes nothing and keeps the selection when the bulk delete is cancelled', async () => {
    const { view, seal } = await selectInTwoBackends();
    const dialog = await askBulkDelete(view, 2);
    expect(seal.DeleteBlob).not.toHaveBeenCalled();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(seal.DeleteBlob).not.toHaveBeenCalled();
    expect(view.getByRole('button', { name: 'Delete (2)' })).not.toBeDisabled();
  });

  it('offers no deletion when a reload removes the entries it asked about', async () => {
    const { view, seal } = await selectInTwoBackends();
    const dialog = await askBulkDelete(view, 2);
    seal.ListBlobs.mockResolvedValue([]);
    appLocked.set(true);
    appLocked.set(false);
    await waitFor(() => expect(dialog).toHaveTextContent('delete the selected entries (0)?'));
    const confirm = within(dialog).getByRole('button', { name: 'Delete' });
    expect(confirm).toBeDisabled();
    await fireEvent.click(confirm);
    expect(seal.DeleteBlob).not.toHaveBeenCalled();
  });

  it('keeps a row whose deletion failed', async () => {
    const seal = installMock();
    seal.ListBlobs.mockResolvedValue([blob, { ...blob, id: 'b2', label: 'db-password' }]);
    seal.DeleteBlob.mockImplementation(async (id: string) => {
      if (id === 'b1') throw new Error('storage is not writable');
      seal.ListBlobs.mockResolvedValue([blob]);
    });
    const view = render(Seal);
    await fireEvent.click(await view.findByText('api-token'));
    await fireEvent.click(view.getByText('db-password'));
    await bulkDelete(view, 2);
    await waitFor(() => expect(view.queryByText('db-password')).toBeNull());
    expect(view.getByText('api-token')).toBeInTheDocument();

    // It is still selected, so the next bulk delete tries only this one again.
    await waitFor(() => expect(view.getByRole('button', { name: 'Delete (1)' })).not.toBeDisabled());
    seal.DeleteBlob.mockClear();
    await bulkDelete(view, 1);
    await waitFor(() => expect(seal.DeleteBlob.mock.calls).toEqual([['b1']]));
  });

  it('starts no second deletion while one runs', async () => {
    const seal = installMock();
    const other = { ...blob, id: 'b2', label: 'db-password' };
    seal.ListBlobs.mockResolvedValue([blob, other]);
    let endDelete: () => void = () => {};
    seal.DeleteBlob.mockReturnValueOnce(new Promise<void>((resolve) => { endDelete = resolve; }));
    const view = render(Seal);
    await fireEvent.click(await view.findByText('api-token'));
    const bulk = await view.findByRole('button', { name: 'Delete (1)' });
    const bulkConfirm = within(await askBulkDelete(view, 1)).getByRole('button', { name: 'Delete' });
    // Both clicks come before the view can close the dialog.
    bulkConfirm.click();
    bulkConfirm.click();
    await waitFor(() => expect(bulk).toBeDisabled());

    await fireEvent.click(view.getAllByTitle('Delete')[1]);
    const confirm = within(view.getByRole('dialog')).getByRole('button', { name: 'Delete' });
    expect(confirm).toBeDisabled();
    expect(seal.DeleteBlob.mock.calls).toEqual([['b1']]);

    seal.ListBlobs.mockResolvedValue([other]);
    endDelete();
    await waitFor(() => expect(confirm).not.toBeDisabled());
    await fireEvent.click(confirm);
    await waitFor(() => expect(seal.DeleteBlob.mock.calls).toEqual([['b1'], ['b2']]));
  });

  it('keeps the list and the new blob when the list cannot be read after a seal', async () => {
    clearAllNotifications();
    const seal = installMock();
    const view = render(Seal);
    await view.findByText('api-token');
    await fireEvent.click(view.getByText('Seal New Data'));
    const dialog = view.getByRole('dialog');
    await fireEvent.input(dialog.querySelectorAll('input')[0], { target: { value: 'db-password' } });
    await fireEvent.input(dialog.querySelector('textarea') as HTMLTextAreaElement, { target: { value: 'hunter2' } });
    seal.ListBlobs.mockRejectedValue(new Error('list fault'));
    await fireEvent.click(within(dialog).getByText('Seal'));

    await waitFor(() => expect(get(notifications).map((n) => n.message)).toContain(
      'Failed to read the sealed data again: list fault',
    ));
    expect(view.getByText('db-password')).toBeInTheDocument();
    expect(view.getByText('api-token')).toBeInTheDocument();
    expect(view.queryByRole('alert')).toBeNull();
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

  it('shows one reason once when the check and the discovery both failed', async () => {
    const seal = installMock();
    const [tpm] = await seal.AvailableSealers();
    const message = 'Failed to check whether sealing is available: no connection';
    seal.CanSeal.mockRejectedValue(new Error('no connection'));

    // Without a client the discovery gives an empty list and no reason.
    seal.AvailableSealers.mockResolvedValue([]);
    let view = render(Seal);
    expect(await view.findByText(message)).toBeInTheDocument();
    expect(view.getAllByRole('alert')).toHaveLength(1);
    expect(view.queryByText('No Sealing Backends Available')).toBeNull();
    cleanup();

    seal.AvailableSealers.mockRejectedValue(new Error('no connection'));
    view = render(Seal);
    expect(await view.findByText(message)).toBeInTheDocument();
    expect(view.getAllByRole('alert')).toHaveLength(1);
    cleanup();

    // A backend that failed for another reason keeps its own row.
    seal.AvailableSealers.mockResolvedValue([
      { ...tpm, available: false, error: 'no connection' },
      { ...tpm, id: 'software', label: 'Software', available: false, is_default: false, error: 'key file damaged' },
    ]);
    view = render(Seal);
    expect(await view.findByText(message)).toBeInTheDocument();
    expect(view.getByText('Failed to check the sealing backend Software: key file damaged')).toBeInTheDocument();
    expect(view.getAllByRole('alert')).toHaveLength(2);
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
