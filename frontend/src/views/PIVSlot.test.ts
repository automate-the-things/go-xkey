import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { appState } from '$lib/stores/app';
import PIVSlot from './PIVSlot.svelte';

/** A slot without a certificate, as PIVService.GetSlots returns it. */
const slot = (id: string, hasKey: boolean) => ({
  slot: id, name: `Slot ${id}`, description: '', has_cert: false, has_key: hasKey, backend: 'software',
});

/** The service has no certificate for the slot, so the page asks for the slots. */
function installMock() {
  const piv = {
    GetCertificate: vi.fn().mockRejectedValue(new Error('no certificate in slot')),
    GetSlots: vi.fn().mockResolvedValue([]),
  };
  (window as any).go = { services: { PIVService: piv } };
  return piv;
}

beforeEach(() => appState.update((s) => ({ ...s, modalProps: { slotId: '9A' } })));

afterEach(() => {
  cleanup();
  appState.update((s) => ({ ...s, modalProps: {} }));
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('PIV slot view', () => {
  it('shows the error and not an empty slot when the slots cannot be read', async () => {
    installMock().GetSlots.mockRejectedValue(new Error('storage is locked'));
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('storage is locked'));
    expect(view.queryByTestId('piv-slot-empty')).not.toBeInTheDocument();
    expect(view.queryByTestId('piv-slot-key-only')).not.toBeInTheDocument();
  });

  it('shows an error that has no text', async () => {
    installMock().GetSlots.mockRejectedValue('');
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('unknown error'));
    expect(view.queryByTestId('piv-slot-empty')).not.toBeInTheDocument();
  });

  it.each([['an empty list', []], ['no list', null]])('shows an error when the backend returns %s', async (_name, answer) => {
    installMock().GetSlots.mockResolvedValue(answer);
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent('the backend returned no slots'));
    expect(view.queryByTestId('piv-slot-empty')).not.toBeInTheDocument();
    expect(view.queryByRole('button', { name: /generate|import/i })).not.toBeInTheDocument();
  });

  it('shows the key of the slot after a reload that works', async () => {
    const piv = installMock();
    piv.GetSlots.mockRejectedValueOnce(new Error('storage is locked'));
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toBeInTheDocument());

    await fireEvent.click(view.getByTestId('piv-slot-reload'));
    await waitFor(() => expect(view.getByTestId('piv-slot-key-only')).toBeInTheDocument());
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows a slot that was read and holds no key as empty', async () => {
    installMock().GetSlots.mockResolvedValue([slot('9a', false)]);
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByTestId('piv-slot-empty')).toBeInTheDocument());
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });
});
