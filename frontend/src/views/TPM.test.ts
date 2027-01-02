import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications, notificationsState } from '$lib/stores/notifications';
import TPM from './TPM.svelte';

/**
 * The TPM view loads each category once, when it is first opened. An empty or
 * failed answer is still an answer: only Retry asks the TPM again.
 */

const handle = { handle: '0x81000001', algorithm: 'RSA', type: 'persistent', description: 'storage root' };
const lockout = { counter: 3, max_fail: 32, interval: 600, recovery: 86400, is_locked: false };

function installMock(overrides: Record<string, unknown> = {}) {
  const tpm = {
    GetStatus: vi.fn().mockResolvedValue(null),
    GetInfo: vi.fn().mockResolvedValue(null),
    GetEKInfo: vi.fn().mockResolvedValue(null),
    GetEKECCInfo: vi.fn().mockResolvedValue(null),
    GetIAKInfo: vi.fn().mockResolvedValue(null),
    GetIDevIDInfo: vi.fn().mockResolvedValue(null),
    GetSharedSRKInfo: vi.fn().mockResolvedValue(null),
    ListPersistentHandles: vi.fn().mockResolvedValue([]),
    ListTransientHandles: vi.fn().mockResolvedValue([]),
    SetHandleDescription: vi.fn().mockResolvedValue(null),
    GetNVSummary: vi.fn().mockResolvedValue(null),
    GetLockoutInfo: vi.fn().mockResolvedValue(null),
    ...overrides,
  };
  (window as any).go = { services: { TPMService: tpm } };
  return tpm;
}

/** Gives a load that repeats itself the time to do so. */
async function severalTicks(): Promise<void> {
  for (let i = 0; i < 10; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    await tick();
  }
}

async function openCategory(label: string) {
  const view = render(TPM);
  const item = await waitFor(() => {
    const found = [...view.container.querySelectorAll('.tpm-nav-item')]
      .find((el) => el.textContent?.trim() === label);
    expect(found).toBeDefined();
    return found as HTMLElement;
  });
  await fireEvent.click(item);
  return view;
}

afterEach(() => {
  cleanup();
  clearAllNotifications();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('TPM view, key handles', () => {
  it('lists the handles once when the TPM has none', async () => {
    const tpm = installMock();
    const view = await openCategory('Key Handles');
    await severalTicks();
    expect(tpm.ListPersistentHandles).toHaveBeenCalledTimes(1);
    expect(tpm.ListTransientHandles).toHaveBeenCalledTimes(1);
    expect(view.getByText('No persistent handles found.')).toBeInTheDocument();
    expect(view.queryByText('Retry')).toBeNull();
  });

  it('lists the handles once when the call fails, and again on Retry', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const ListPersistentHandles = vi.fn()
      .mockRejectedValueOnce(new Error('tpm busy'))
      .mockResolvedValue([handle]);
    installMock({ ListPersistentHandles });
    const view = await openCategory('Key Handles');
    await severalTicks();
    expect(ListPersistentHandles).toHaveBeenCalledTimes(1);
    expect(view.getByText('Unable to load all key handles.')).toBeInTheDocument();
    expect(view.queryByText('No persistent handles found.')).toBeNull();

    await fireEvent.click(view.getByText('Retry'));
    await waitFor(() => expect(view.getByText('0x81000001')).toBeInTheDocument());
    expect(ListPersistentHandles).toHaveBeenCalledTimes(2);
    expect(view.queryByText('Retry')).toBeNull();
  });
});

describe('TPM view, handle description', () => {
  async function editDescription(view: Awaited<ReturnType<typeof openCategory>>, text: string) {
    await fireEvent.click(await waitFor(() => view.getByText('Edit')));
    const input = view.container.querySelector('.inline-edit-input') as HTMLInputElement;
    await fireEvent.input(input, { target: { value: text } });
    await fireEvent.click(view.getByText('Save'));
  }

  it('shows an error and keeps the editor open when the save fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const tpm = installMock({
      ListPersistentHandles: vi.fn().mockResolvedValue([handle]),
      SetHandleDescription: vi.fn().mockRejectedValue(new Error('disk full')),
    });
    const view = await openCategory('Key Handles');
    await editDescription(view, 'my key');
    await waitFor(() => expect(get(notifications).map((n) => [n.type, n.message]))
      .toEqual([['error', 'Failed to update handle description']]));
    expect(tpm.SetHandleDescription).toHaveBeenCalledWith('0x81000001', 'my key');
    expect((view.container.querySelector('.inline-edit-input') as HTMLInputElement).value).toBe('my key');
    expect(tpm.ListPersistentHandles).toHaveBeenCalledTimes(1);
  });

  it('closes the editor and reads the handles again when the save succeeds', async () => {
    const tpm = installMock({ ListPersistentHandles: vi.fn().mockResolvedValue([handle]) });
    const view = await openCategory('Key Handles');
    await editDescription(view, 'my key');
    await waitFor(() => expect(tpm.ListPersistentHandles).toHaveBeenCalledTimes(2));
    expect(view.container.querySelector('.inline-edit-input')).toBeNull();
    expect(get(notifications).map((n) => n.type)).toEqual(['success']);
  });
});

describe('TPM view, NV storage and lockout', () => {
  it('reads the NV summary once when the call fails, and again on Retry', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const GetNVSummary = vi.fn()
      .mockRejectedValueOnce(new Error('tpm busy'))
      .mockResolvedValue({ indexes_defined: 0, indexes_max: 0, indexes: [] });
    installMock({ GetNVSummary });
    const view = await openCategory('NV Storage');
    await severalTicks();
    expect(GetNVSummary).toHaveBeenCalledTimes(1);

    await fireEvent.click(view.getByText('Retry'));
    await waitFor(() => expect(view.getByText('No NV indexes defined.')).toBeInTheDocument());
    expect(GetNVSummary).toHaveBeenCalledTimes(2);
  });

  it('reads the NV summary once when the answer is empty', async () => {
    const tpm = installMock();
    const view = await openCategory('NV Storage');
    await severalTicks();
    expect(tpm.GetNVSummary).toHaveBeenCalledTimes(1);
    expect(view.getByText('Retry')).toBeInTheDocument();
  });

  it('reads the lockout state once when the call fails, and again on Retry', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const GetLockoutInfo = vi.fn()
      .mockRejectedValueOnce(new Error('tpm busy'))
      .mockResolvedValue(lockout);
    installMock({ GetLockoutInfo });
    const view = await openCategory('Lockout');
    await severalTicks();
    expect(GetLockoutInfo).toHaveBeenCalledTimes(1);

    await fireEvent.click(view.getByText('Retry'));
    await waitFor(() => expect(view.getByText('86400s')).toBeInTheDocument());
    expect(GetLockoutInfo).toHaveBeenCalledTimes(2);
  });

  it('reads the lockout state once when the answer is empty', async () => {
    const tpm = installMock();
    const view = await openCategory('Lockout');
    await severalTicks();
    expect(tpm.GetLockoutInfo).toHaveBeenCalledTimes(1);
    expect(view.getByText('Retry')).toBeInTheDocument();
  });
});

describe('TPM PCR descriptions', () => {
  beforeEach(() => {
    notificationsState.set({ items: [] });
    installMock({
      GetInfo: vi.fn().mockResolvedValue({ manufacturer: 'Test', pcr_banks: ['sha256'] }),
      GetPCRs: vi.fn().mockResolvedValue([
        { index: 2, digest: 'aa' }, { index: 3, digest: 'bb' }, { index: 4, digest: 'cc' },
      ]),
    });
  });

  it('registers 2, 3 and 4 read as in the help of xkey tpm pcrs', async () => {
    const view = render(TPM);
    await fireEvent.click(await waitFor(() => view.getByRole('button', { name: 'Measurements' })));
    await waitFor(() => view.getByTitle('aa'));
    const words = (digest: string) => view.getByTitle(digest).nextElementSibling?.textContent;
    expect(words('aa')).toBe('UEFI drivers and applications: their code');
    expect(words('bb')).toBe('UEFI drivers and applications: their configuration and data');
    expect(words('cc')).toBe("the UEFI boot manager's code and the boot attempts");
  });
});
