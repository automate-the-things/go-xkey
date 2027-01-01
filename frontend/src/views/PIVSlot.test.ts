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

  it.each([
    ['its text', new Error('piv_service: cannot read the certificate of slot 9A: bad PEM'), 'cannot read the certificate of slot'],
    ['"unknown error" when it has no text', '', 'unknown error'],
  ])('shows a certificate that cannot be read as an error with %s', async (_name, failure, text) => {
    const piv = installMock();
    piv.GetCertificate.mockRejectedValue(failure);
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toHaveTextContent(text));
    expect(view.queryByTestId('piv-slot-key-only')).not.toBeInTheDocument();
    expect(view.queryByTestId('piv-slot-empty')).not.toBeInTheDocument();
  });

  it('reads the certificate again on a reload and shows it', async () => {
    const piv = installMock();
    piv.GetSlots.mockResolvedValue([slot('9a', true)]);
    piv.GetCertificate.mockRejectedValueOnce(new Error('piv_service: cannot read the certificate of slot 9A: bad PEM'));
    piv.GetCertificate.mockResolvedValue({
      slot: '9A', algorithm: 'ECCP256', subject: 'CN=reloaded', issuer: 'CN=test-ca', serial_number: '01', key_size: 256,
      not_before: '2026-01-01T00:00:00Z', not_after: '2036-01-01T00:00:00Z', fingerprint: 'aabb', pem: 'PEM',
    });
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByRole('alert')).toBeInTheDocument());

    await fireEvent.click(view.getByTestId('piv-slot-reload'));
    await waitFor(() => expect(view.getByTestId('piv-cert-details')).toHaveTextContent('CN=reloaded'));
    expect(piv.GetCertificate).toHaveBeenCalledTimes(2);
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it.each([
    ['a missing certificate', () => Promise.reject(new Error('piv_service: no certificate in slot'))],
    ['a null result', () => Promise.resolve(null)],
  ])('shows key-only or empty after %s', async (_name, answer) => {
    for (const [hasKey, shown, hidden] of [
      [true, 'piv-slot-key-only', 'piv-slot-empty'],
      [false, 'piv-slot-empty', 'piv-slot-key-only'],
    ] as const) {
      const piv = installMock();
      piv.GetCertificate.mockImplementation(answer);
      piv.GetSlots.mockResolvedValue([slot('9a', hasKey)]);
      const view = render(PIVSlot);
      await waitFor(() => expect(view.getByTestId(shown)).toBeInTheDocument());
      expect(view.queryByTestId(hidden)).not.toBeInTheDocument();
      expect(view.queryByRole('alert')).not.toBeInTheDocument();
      cleanup();
    }
  });

  it('shows a slot that was read and holds no key as empty', async () => {
    installMock().GetSlots.mockResolvedValue([slot('9a', false)]);
    const view = render(PIVSlot);
    await waitFor(() => expect(view.getByTestId('piv-slot-empty')).toBeInTheDocument());
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });
});
