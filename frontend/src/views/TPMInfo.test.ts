import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import TPMInfo from './TPMInfo.svelte';
import { notificationsState } from '$lib/stores/notifications';

function setClipboard(value: unknown): void {
  Object.defineProperty(navigator, 'clipboard', { value, configurable: true });
}

function toasts() {
  return get(notificationsState).items.map(({ type, message }) => ({ type, message }));
}

async function exportPCRs(): Promise<void> {
  const view = render(TPMInfo);
  await fireEvent.click(await waitFor(() => view.getByText('Export')));
  await waitFor(() => expect(toasts()).toHaveLength(1));
}

beforeEach(() => {
  notificationsState.set({ items: [] });
  (window as any).go = {
    services: {
      TPMService: {
        GetInfo: vi.fn().mockResolvedValue({ manufacturer: 'Test', pcr_banks: ['sha256'] }),
        GetPCRs: vi.fn().mockResolvedValue([{ index: 7, digest: 'aa' }]),
      },
    },
  };
});

afterEach(() => {
  cleanup();
  notificationsState.set({ items: [] });
  delete (navigator as any).clipboard;
  delete (window as any).go;
});

describe('TPMInfo PCR bank', () => {
  it('no second bank can be chosen while a bank loads', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    setClipboard({ writeText });
    let reply: (pcrs: unknown[]) => void = () => {};
    const held = new Promise<unknown[]>((resolve) => { reply = resolve; });
    const getPCRs = vi.fn((bank: string) =>
      bank === 'sha1' ? held : Promise.resolve([{ index: 7, digest: 'aa' }]));
    (window as any).go.services.TPMService.GetPCRs = getPCRs;

    const view = render(TPMInfo);
    await fireEvent.change(await waitFor(() => view.getByRole('combobox')), { target: { value: 'sha1' } });
    await waitFor(() => expect(getPCRs).toHaveBeenLastCalledWith('sha1'));

    // The view shows a spinner in place of the selector and the button.
    expect(view.getByText('Loading PCR values...')).toBeTruthy();
    expect(view.queryByRole('combobox')).toBeNull();
    expect(view.queryByText('Export')).toBeNull();

    reply([{ index: 7, digest: 'bb' }]);
    const bank = await waitFor(() => view.getByRole('combobox') as HTMLSelectElement);
    expect(bank.value).toBe('sha1');
    await fireEvent.click(view.getByText('Export'));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(JSON.parse(writeText.mock.calls[0][0])).toEqual([
      { index: 7, bank: 'sha1', digest: 'bb', description: 'the Secure Boot policy' },
    ]);
  });
});

describe('TPMInfo PCR descriptions', () => {
  it('registers 2, 3 and 4 read as in the help of xkey tpm pcrs', async () => {
    (window as any).go.services.TPMService.GetPCRs = vi.fn().mockResolvedValue([
      { index: 2, digest: 'aa' }, { index: 3, digest: 'bb' }, { index: 4, digest: 'cc' },
    ]);
    const view = render(TPMInfo);
    await waitFor(() => view.getByTitle('aa'));
    const words = (digest: string) => view.getByTitle(digest).nextElementSibling?.textContent;
    expect(words('aa')).toBe('UEFI drivers and applications: their code');
    expect(words('bb')).toBe('UEFI drivers and applications: their configuration and data');
    expect(words('cc')).toBe("the UEFI boot manager's code and the boot attempts");
  });

  it('registers 8, 9 and 15 are marked as a common use on Linux, and 16 is debug', async () => {
    (window as any).go.services.TPMService.GetPCRs = vi.fn().mockResolvedValue([
      { index: 8, digest: 'aa' }, { index: 9, digest: 'bb' },
      { index: 15, digest: 'cc' }, { index: 16, digest: 'dd' },
    ]);
    const view = render(TPMInfo);
    await waitFor(() => view.getByTitle('aa'));
    const words = (digest: string) => view.getByTitle(digest).nextElementSibling?.textContent;
    const mark = 'defined by the operating system; common use on Linux, depending on the boot loader: ';
    expect(words('aa')).toBe(mark + "GRUB: its commands and the kernel's command line");
    expect(words('bb')).toBe(
      mark + "GRUB: the files it loads; the kernel's own EFI stub: the initrd and the stub's load options");
    expect(words('cc')).toBe(mark + 'systemd: the identity of the machine and its volumes');
    expect(words('dd')).toBe('debug');
  });
});

describe('TPMInfo PCR export', () => {
  it('copies the digests with the name of their bank', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    setClipboard({ writeText });
    await exportPCRs();
    expect(JSON.parse(writeText.mock.calls[0][0])).toEqual([
      { index: 7, bank: 'sha256', digest: 'aa', description: 'the Secure Boot policy' },
    ]);
    expect(toasts()).toEqual([{ type: 'success', message: 'PCR values (SHA256) copied to clipboard' }]);
  });

  it.each([
    ['no clipboard', () => undefined],
    ['a refused write', () => ({ writeText: vi.fn().mockRejectedValue(new Error('refused')) })],
  ])('copy failure shows an error: %s', async (_name, clipboard) => {
    setClipboard(clipboard());
    await exportPCRs();
    expect(toasts()).toEqual([{ type: 'error', message: 'Failed to copy PCR values (SHA256)' }]);
  });
});
