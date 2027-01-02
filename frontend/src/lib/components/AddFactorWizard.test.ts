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
  vi.restoreAllMocks();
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

  const replacePIV = { open: true, userId: 'u-1', rotateFactorId: 'f-1', rotateFactorType: 'piv' as const };
  const noCards = 'No PIV cards detected.';
  const readError = 'read PIV slots: reader is gone';

  interface HeldLoad {
    reply: (cards: (typeof card)[]) => void;
    fail: () => void;
  }

  /** Holds each load of the cards until the test answers it. */
  function holdLoads(): HeldLoad[] {
    const loads: HeldLoad[] = [];
    installMock().EnumeratePIVCards.mockImplementation(() => new Promise((resolve, reject) => {
      loads.push({ reply: resolve, fail: () => reject(readError) });
    }));
    return loads;
  }

  /** Lets the wizard handle an answer that must change nothing. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

  it('shows the read error and not an empty list', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    installMock().EnumeratePIVCards.mockRejectedValue(readError);
    const view = render(AddFactorWizard, { props: replacePIV });

    expect(await view.findByRole('alert')).toHaveTextContent(readError);
    expect(view.queryByText(noCards)).not.toBeInTheDocument();
    expect(view.getByRole('button', { name: 'Refresh' })).toBeEnabled();
  });

  it('shows the card and no error after a successful refresh', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    installMock().EnumeratePIVCards.mockRejectedValueOnce(readError);
    const view = render(AddFactorWizard, { props: replacePIV });

    await fireEvent.click(await view.findByRole('button', { name: 'Refresh' }));

    expect(await view.findByRole('button', { name: 'Read certificate from card' })).toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows that there are no cards when the list is empty', async () => {
    installMock().EnumeratePIVCards.mockResolvedValue([]);
    const view = render(AddFactorWizard, { props: replacePIV });

    expect(await view.findByText(noCards)).toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('drops the late error of a load from before the wizard was reopened', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const loads = holdLoads();
    const view = render(AddFactorWizard, { props: replacePIV });
    await view.rerender({ open: false });
    await view.rerender({ open: true });
    expect(loads).toHaveLength(2);

    loads[0].fail();
    await settle();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
    expect(view.queryByText(noCards)).not.toBeInTheDocument();

    loads[1].reply([card]);
    expect(await view.findByRole('button', { name: 'Read certificate from card' })).toBeInTheDocument();
  });

  it('drops the late cards of a load that a newer load has overtaken', async () => {
    const loads = holdLoads();
    const view = render(AddFactorWizard, { props: { open: true, userId: 'u-1' } });
    await fireEvent.click(view.getByRole('radio', { name: 'PIV Smartcard' }));
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Back' }));
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    expect(loads).toHaveLength(2);

    loads[1].reply([]);
    expect(await view.findByText(noCards)).toBeInTheDocument();
    loads[0].reply([card]);
    await settle();
    expect(view.getByText(noCards)).toBeInTheDocument();
  });

  it('drops the late error of a load from before the wizard was closed', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const loads = holdLoads();
    const view = render(AddFactorWizard, { props: replacePIV });
    await view.rerender({ open: false });
    loads[0].fail();
    await settle();

    // The wizard now adds a factor: the old error must not be there.
    await view.rerender({ open: true, rotateFactorId: undefined, rotateFactorType: undefined });
    await fireEvent.click(view.getByRole('radio', { name: 'PIV Smartcard' }));
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    expect(loads).toHaveLength(2);
    loads[1].reply([]);
    expect(await view.findByText(noCards)).toBeInTheDocument();
    expect(view.queryByRole('alert')).not.toBeInTheDocument();
  });
});
