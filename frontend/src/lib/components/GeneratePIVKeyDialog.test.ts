import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import GeneratePIVKeyDialog from './GeneratePIVKeyDialog.svelte';

type Result = Record<string, string>;

/** Opens the dialog and starts a generation; the test settles the call. */
async function startGeneration(format: string) {
  let resolve!: (result: Result) => void;
  let reject!: (error: Error) => void;
  const call = new Promise<Result>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  const generate = vi.fn(() => call);
  const availability = vi.fn().mockResolvedValue({ local: true, remote: false });
  (window as any).go = {
    services: {
      AppService: { GetIdentity: vi.fn().mockResolvedValue(null) },
      PIVService: { GetCAAvailability: availability, GenerateKeyAdvanced: generate },
    },
  };
  const onGenerated = vi.fn();
  const view = render(GeneratePIVKeyDialog, {
    props: { open: true, slotId: '9A', slotLabel: 'Authentication', onGenerated },
  });
  // The form is reset just after it opens.
  await waitFor(() => expect(availability).toHaveBeenCalledTimes(1));
  await fireEvent.change(view.getByTestId('piv-output-format-select'), { target: { value: format } });
  await fireEvent.click(view.getByRole('button', { name: 'Generate Key' }));
  await waitFor(() => expect(generate).toHaveBeenCalledTimes(1));
  return { view, onGenerated, resolve, reject };
}

const pressEsc = () => fireEvent.keyDown(window, { key: 'Escape' });
const clickOutside = () => fireEvent.click(document.querySelector('.modal-backdrop') as Element);

const dismissals = [
  { name: 'Esc', dismiss: pressEsc },
  { name: 'a click outside', dismiss: clickOutside },
];

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('GeneratePIVKeyDialog dismissal', () => {
  it.each(dismissals)('stays open on $name during a generation', async ({ dismiss }) => {
    const { view, onGenerated } = await startGeneration('self-signed');

    await dismiss();

    expect(view.getByTestId('piv-generate-dialog')).toBeInTheDocument();
    expect(onGenerated).not.toHaveBeenCalled();
  });

  it.each(dismissals)('reports the key once and keeps its CSR on $name', async ({ dismiss }) => {
    const { view, onGenerated, resolve } = await startGeneration('csr');
    resolve({ message: 'Key generated', csr_pem: 'pem-of-9a' });
    await waitFor(() => expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a'));

    await dismiss();

    expect(view.getByLabelText('PEM output')).toHaveValue('pem-of-9a');
    expect(onGenerated).toHaveBeenCalledTimes(1);

    await fireEvent.click(view.getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onGenerated).toHaveBeenCalledTimes(1);
  });

  it.each(dismissals)('closes on $name after a generation failed', async ({ dismiss }) => {
    const { view, onGenerated, reject } = await startGeneration('csr');
    reject(new Error('token removed'));
    await waitFor(() => expect(view.getByRole('button', { name: 'Cancel' })).toBeEnabled());

    await dismiss();

    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onGenerated).not.toHaveBeenCalled();
  });
});
