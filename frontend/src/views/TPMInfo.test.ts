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
      { index: 7, bank: 'sha1', digest: 'bb', description: 'Secure Boot State' },
    ]);
  });
});

describe('TPMInfo PCR export', () => {
  it('copies the digests with the name of their bank', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    setClipboard({ writeText });
    await exportPCRs();
    expect(JSON.parse(writeText.mock.calls[0][0])).toEqual([
      { index: 7, bank: 'sha256', digest: 'aa', description: 'Secure Boot State' },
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
