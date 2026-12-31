import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import KeyDetailModal from './KeyDetailModal.svelte';
import Modal from './Modal.svelte';

const key = { key_id: 'signing', key_type: 'signing', algorithm: 'ECDSA', backend: 'software' } as any;

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

function renderDialog(open = true) {
  const onClose = vi.fn();
  const onRefresh = vi.fn();
  const view = render(KeyDetailModal, { props: { open, key }, events: { close: onClose, refresh: onRefresh } });
  return { view, onClose, onRefresh };
}

type View = ReturnType<typeof renderDialog>['view'];

const isOpen = (view: View) => view.queryByRole('heading', { name: 'Key Details' }) !== null;

// A method of the key service that runs until the test ends it.
function installPending(method: string) {
  let finish: (value: unknown) => void = () => {};
  const call = vi.fn(() => new Promise((resolve) => { finish = resolve; }));
  (window as any).go = { services: { KeyService: { [method]: call } } };
  return { call, finish: (value?: unknown) => finish(value) };
}

describe('KeyDetailModal', () => {
  it('is not shown without a key', () => {
    const view = render(KeyDetailModal, { props: { open: true, key: null } });
    expect(isOpen(view)).toBe(false);
  });

  it('gets Escape before a dialog that was opened earlier', async () => {
    const earlierClose = vi.fn();
    render(Modal, { props: { open: true, title: 'Earlier dialog' }, events: { close: earlierClose } });
    const { view, onClose } = renderDialog(false);
    await view.rerender({ open: true });

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
    expect(earlierClose).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(earlierClose).toHaveBeenCalledOnce();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each([
    { name: 'Escape', act: () => fireEvent.keyDown(window, { key: 'Escape' }) },
    { name: 'the backdrop', act: () => fireEvent.click(document.querySelector('.modal-backdrop') as HTMLElement) },
    { name: 'the X button', act: (view: View) => fireEvent.click(view.getByRole('button', { name: 'Close dialog' })) },
  ])('is closed once by $name', async ({ act }) => {
    const { view, onClose, onRefresh } = renderDialog();
    await act(view);
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('deletes the key once, then closes', async () => {
    const { call, finish } = installPending('DeleteKey');
    const { view, onClose, onRefresh } = renderDialog();

    await fireEvent.click(view.getByRole('button', { name: 'Delete' }));
    expect(view.getByRole('button', { name: 'Delete' })).toBeDisabled();
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(isOpen(view)).toBe(true);
    expect(onClose).not.toHaveBeenCalled();

    finish();
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(call).toHaveBeenCalledOnce();
    expect(call).toHaveBeenCalledWith('local', 'software', 'signing');
    expect(onRefresh).toHaveBeenCalledOnce();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each([
    { button: 'Attest', method: 'AttestKey', refreshes: 0 },
    { button: 'Export', method: 'ExportKey', refreshes: 0 },
    { button: 'Rotate', method: 'RotateKey', refreshes: 1 },
  ])('$button runs once and leaves the dialog open', async ({ button, method, refreshes }) => {
    const { call, finish } = installPending(method);
    const { view, onClose, onRefresh } = renderDialog();

    await fireEvent.click(view.getByRole('button', { name: button }));
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(isOpen(view)).toBe(true);

    finish('result');
    await waitFor(() => expect(view.getByRole('button', { name: button })).toBeEnabled());
    expect(call).toHaveBeenCalledOnce();
    expect(onRefresh).toHaveBeenCalledTimes(refreshes);
    expect(onClose).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(view)).toBe(false));
    expect(onClose).toHaveBeenCalledOnce();
  });
});
