import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import TPM from './TPM.svelte';
import { notificationsState } from '$lib/stores/notifications';

beforeEach(() => {
  notificationsState.set({ items: [] });
  const none = () => vi.fn().mockResolvedValue(null);
  (window as any).go = {
    services: {
      TPMService: {
        GetStatus: none(),
        GetInfo: vi.fn().mockResolvedValue({ manufacturer: 'Test', pcr_banks: ['sha256'] }),
        GetEKInfo: none(),
        GetEKECCInfo: none(),
        GetIAKInfo: none(),
        GetIDevIDInfo: none(),
        GetSharedSRKInfo: none(),
        GetPCRs: vi.fn().mockResolvedValue([
          { index: 2, digest: 'aa' }, { index: 3, digest: 'bb' }, { index: 4, digest: 'cc' },
        ]),
      },
    },
  };
});

afterEach(() => {
  cleanup();
  notificationsState.set({ items: [] });
  delete (window as any).go;
});

describe('TPM PCR descriptions', () => {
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
