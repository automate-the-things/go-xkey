import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import GenerateKeyDialog from './GenerateKeyDialog.svelte';
import Modal from './Modal.svelte';

const backends = [{ id: 'software', type: 'software' }] as any;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  delete (window as any).go;
});

function installMock(generate: () => Promise<unknown>, algorithms?: string[]) {
  const GenerateKey = vi.fn(generate);
  const types = algorithms ? { algorithms, purposes: [], curves: ['P-256'], key_sizes: [] } : null;
  (window as any).go = {
    services: {
      KeyService: { GenerateKey, GetSupportedKeyTypes: vi.fn().mockResolvedValue(types) },
    },
  };
  return GenerateKey;
}

function renderDialog(open = true) {
  const onClose = vi.fn();
  const onGenerated = vi.fn();
  const view = render(GenerateKeyDialog, {
    props: { open, backends },
    events: { close: onClose, generated: onGenerated },
  });
  return { view, onClose, onGenerated };
}

type View = ReturnType<typeof renderDialog>['view'];

const isOpen = (view: View) => view.queryByRole('heading', { name: 'Generate Key' }) !== null;

async function fillIn(view: View) {
  await fireEvent.input(view.getByLabelText('Key ID'), { target: { value: 'signing' } });
  await fireEvent.change(view.getByLabelText('Backend'), { target: { value: 'software' } });
}

describe('GenerateKeyDialog', () => {
  it('gets Escape before a dialog that was opened earlier', async () => {
    const earlierClose = vi.fn();
    const earlier = render(Modal, { props: { open: true, title: 'Earlier dialog' }, events: { close: earlierClose } });
    const { view, onClose } = renderDialog(false);
    await view.rerender({ open: true });

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
    expect(earlierClose).not.toHaveBeenCalled();
    expect(earlier.getByText('Earlier dialog')).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(earlierClose).toHaveBeenCalledOnce();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each([
    { name: 'Escape', act: () => fireEvent.keyDown(window, { key: 'Escape' }) },
    { name: 'the backdrop', act: () => fireEvent.click(document.querySelector('.modal-backdrop') as HTMLElement) },
    { name: 'the X button', act: (view: View) => fireEvent.click(view.getByRole('button', { name: 'Close dialog' })) },
    { name: 'Cancel', act: (view: View) => fireEvent.click(view.getByRole('button', { name: 'Cancel' })) },
  ])('is closed once by $name and forgets what was typed', async ({ act }) => {
    const { view, onClose, onGenerated } = renderDialog();
    await fillIn(view);

    await act(view);

    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
    expect(onGenerated).not.toHaveBeenCalled();

    await view.rerender({ open: true });
    expect(view.getByLabelText('Key ID')).toHaveValue('');
  });

  it('generates one key and stays open until that is done', async () => {
    let finish: (value: unknown) => void = () => {};
    const GenerateKey = installMock(() => new Promise((resolve) => { finish = resolve; }));
    const { view, onClose, onGenerated } = renderDialog();
    await fillIn(view);

    await fireEvent.click(view.getByRole('button', { name: 'Generate' }));
    expect(view.getByRole('button', { name: 'Generating...' })).toBeDisabled();
    expect(view.getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(isOpen(view)).toBe(true);
    expect(onClose).not.toHaveBeenCalled();

    finish({ key_id: 'signing' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(GenerateKey).toHaveBeenCalledOnce();
    expect(GenerateKey).toHaveBeenCalledWith('local', expect.objectContaining({ key_id: 'signing', backend: 'software' }));
    expect(onGenerated).toHaveBeenCalledOnce();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-768', 'ML-KEM-1024'])(
    'asks for a %s key by the exact name that the server gives',
    async (name) => {
      const names = ['rsa', 'ecdsa', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-768', 'ML-KEM-1024'];
      const GenerateKey = installMock(() => Promise.resolve({ key_id: 'signing' }), names);
      const { view } = renderDialog();
      await fillIn(view);

      const keyType = view.getByLabelText('Key Type') as HTMLSelectElement;
      await waitFor(() => expect([...keyType.options].map((o) => o.value)).toEqual(names));
      await fireEvent.change(keyType, { target: { value: name } });
      expect(view.container.ownerDocument.body).not.toHaveTextContent('ML-KEM-512');

      await fireEvent.click(view.getByRole('button', { name: 'Generate' }));
      await waitFor(() => expect(GenerateKey).toHaveBeenCalledOnce());
      expect(GenerateKey).toHaveBeenCalledWith('local', {
        key_id: 'signing',
        backend: 'software',
        algorithm: name,
        exportable: false,
      });
    },
  );

  it('stays open and can be closed after a failure', async () => {
    installMock(() => Promise.reject(new Error('test failure')));
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const { view, onClose, onGenerated } = renderDialog();
    await fillIn(view);

    await fireEvent.click(view.getByRole('button', { name: 'Generate' }));
    await waitFor(() => expect(view.getByRole('button', { name: 'Generate' })).toBeEnabled());
    expect(isOpen(view)).toBe(true);
    expect(onGenerated).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
  });
});
