import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import Modal from './Modal.svelte';

afterEach(cleanup);

function renderModal(props: { open: boolean; persistent?: boolean; busy?: boolean }) {
  const onClose = vi.fn();
  const view = render(Modal, { props: { title: 'Test dialog', ...props }, events: { close: onClose } });
  return { view, onClose };
}

const backdrop = () => document.querySelector('.modal-backdrop') as HTMLElement;

const closers: { name: string; act: () => Promise<unknown> }[] = [
  { name: 'the X button', act: () => fireEvent.click(document.querySelector('.modal-close') as HTMLElement) },
  { name: 'Escape', act: () => fireEvent.keyDown(window, { key: 'Escape' }) },
  { name: 'the backdrop', act: () => fireEvent.click(backdrop()) },
];

describe('Modal close event', () => {
  it.each(closers)('is sent once by $name', async ({ act }) => {
    const { view, onClose } = renderModal({ open: true });

    await act();

    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('is not sent for Escape while the dialog is closed', async () => {
    const { onClose } = renderModal({ open: false });
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
  });

  it('is not sent for another key', async () => {
    const { view, onClose } = renderModal({ open: true });
    await fireEvent.keyDown(window, { key: 'a' });
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('is not sent when the parent closes the dialog', async () => {
    const { view, onClose } = renderModal({ open: true });
    await view.rerender({ open: false });
    expect(view.queryByRole('dialog')).not.toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });

  it.each(closers)('is not sent by $name while the dialog is busy', async ({ act }) => {
    const { view, onClose } = renderModal({ open: true, busy: true });
    await act();
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();

    await view.rerender({ busy: false });
    await act();
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('is sent only by the X button of a persistent dialog', async () => {
    const { view, onClose } = renderModal({ open: true, persistent: true });
    await fireEvent.keyDown(window, { key: 'Escape' });
    await fireEvent.click(backdrop());
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
