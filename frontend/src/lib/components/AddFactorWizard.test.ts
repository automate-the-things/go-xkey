import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import AddFactorWizard from './AddFactorWizard.svelte';

const card = { reader_name: 'Reader 0', card_vendor: 'Yubico' };

function installMock() {
  const svc = {
    EnumeratePIVCards: vi.fn().mockResolvedValue([card]),
  };
  (window as any).go = { services: { SecurityFactorService: svc } };
  return svc;
}

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

const types = [
  { type: 'mtls', title: 'mTLS Certificate', credential: 'Generate certificate' },
  { type: 'fido2', title: 'FIDO2 / Passkey', credential: 'Register security key' },
  { type: 'piv', title: 'PIV Smartcard', credential: 'Read certificate from card' },
];

describe('AddFactorWizard type selection', () => {
  it.each(types)('keeps $type selected and goes on to its credential step', async ({ title, credential }) => {
    installMock();
    const view = render(AddFactorWizard, { props: { open: false, userId: 'u-1' } });
    await view.rerender({ open: true });
    expect(view.getByRole('button', { name: 'Next' })).toBeDisabled();

    await fireEvent.click(view.getByRole('radio', { name: title }));

    expect(view.getByRole('radio', { name: title })).toBeChecked();
    expect(view.getByRole('button', { name: 'Next' })).toBeEnabled();

    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    expect(await view.findByRole('button', { name: credential })).toBeInTheDocument();
  });

  it('starts again without a type when it is reopened', async () => {
    installMock();
    const view = render(AddFactorWizard, { props: { open: true, userId: 'u-1' } });
    await fireEvent.click(view.getByRole('radio', { name: 'mTLS Certificate' }));
    await waitFor(() => expect(view.getByRole('button', { name: 'Next' })).toBeEnabled());

    await view.rerender({ open: false });
    await view.rerender({ open: true });

    expect(view.getByRole('radio', { name: 'mTLS Certificate' })).not.toBeChecked();
    expect(view.getByRole('button', { name: 'Next' })).toBeDisabled();
  });
});

describe('AddFactorWizard PIV cards', () => {
  it('loads the cards once when a PIV factor is added', async () => {
    const svc = installMock();
    let resolveCards!: (cards: (typeof card)[]) => void;
    svc.EnumeratePIVCards.mockReturnValue(new Promise((resolve) => { resolveCards = resolve; }));
    const view = render(AddFactorWizard, { props: { open: false, userId: 'u-1' } });
    await view.rerender({ open: true });
    await fireEvent.click(view.getByRole('radio', { name: 'PIV Smartcard' }));
    expect(svc.EnumeratePIVCards).not.toHaveBeenCalled();

    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    expect(view.getByLabelText('Step 2 of 4')).toBeInTheDocument();
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    resolveCards([card]);

    expect(await view.findByRole('button', { name: 'Read certificate from card' })).toBeInTheDocument();
    expect(view.getByLabelText('Step 2 of 4')).toBeInTheDocument();
    expect(svc.EnumeratePIVCards).toHaveBeenCalledTimes(1);
  });

  it('loads the cards once when a PIV factor is replaced', async () => {
    const svc = installMock();
    const view = render(AddFactorWizard, { props: { open: false, userId: 'u-1' } });
    await view.rerender({ open: true, rotateFactorId: 'f-1', rotateFactorType: 'piv' });

    expect(await view.findByRole('button', { name: 'Read certificate from card' })).toBeInTheDocument();
    expect(view.getByLabelText('Step 2 of 4')).toBeInTheDocument();
    expect(svc.EnumeratePIVCards).toHaveBeenCalledTimes(1);
  });
});
