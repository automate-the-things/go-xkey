import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import Modal from './Modal.svelte';
import AppLockOverlay from './AppLockOverlay.svelte';
import { setSetupComplete } from '$lib/stores/app';
import { appLocked } from '$lib/stores/events';

afterEach(() => {
  cleanup();
  appLocked.set(false);
  setSetupComplete(true);
});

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

describe('Escape in a focused control of a dialog', () => {
  // Puts an input in the body of the open dialog, as a slot does.
  function focusInput(): HTMLInputElement {
    const input = document.createElement('input');
    (document.querySelector('.modal-body') as HTMLElement).append(input);
    input.focus();
    return input;
  }

  it('closes the dialog once', async () => {
    const { view, onClose } = renderModal({ open: true });
    await fireEvent.keyDown(focusInput(), { key: 'Escape' });
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it.each([{ persistent: true }, { busy: true }])('does not close a dialog with %o', async (props) => {
    const { view, onClose } = renderModal({ open: true, ...props });
    await fireEvent.keyDown(focusInput(), { key: 'Escape' });
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('does not close the dialog when the control used the key itself', async () => {
    const { view, onClose } = renderModal({ open: true });
    const input = focusInput();
    input.addEventListener('keydown', (e) => e.preventDefault());
    await fireEvent.keyDown(input, { key: 'Escape' });
    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe('Escape while the app is locked', () => {
  it('closes no dialog behind the lock screen, and closes it after the unlock', async () => {
    setSetupComplete(true);
    const { view, onClose } = renderModal({ open: true });
    render(AppLockOverlay);
    appLocked.set(true);
    const pin = await screen.findByPlaceholderText('Enter PIN');
    expect(pin).toHaveFocus();

    // fireEvent returns false when a listener called preventDefault.
    expect(await fireEvent.keyDown(pin, { key: 'Escape' })).toBe(true);
    expect(view.getByRole('dialog', { name: 'Test dialog' })).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();

    appLocked.set(false);
    await waitFor(() => expect(screen.queryByPlaceholderText('Enter PIN')).not.toBeInTheDocument());
    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(view.queryByRole('dialog')).not.toBeInTheDocument());
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('closes the dialog when the setup is not complete, as no lock screen is shown', async () => {
    setSetupComplete(false);
    const { onClose } = renderModal({ open: true });
    render(AppLockOverlay);
    appLocked.set(true);

    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe('Sibling dialogs', () => {
  // Two closed dialogs, `first` before `second` in the document.
  function renderSiblings() {
    const first = renderModal({ open: false });
    const second = renderModal({ open: false });
    return { first, second };
  }

  const layerOf = (view: { container: HTMLElement }): number =>
    Number((view.container.querySelector('.modal-backdrop') as HTMLElement).style.zIndex);
  const isOpen = (view: { container: HTMLElement }): boolean =>
    view.container.querySelector('.modal-backdrop') !== null;

  it('puts the one opened last on top and gives it Escape first', async () => {
    const { first, second } = renderSiblings();
    await second.view.rerender({ open: true });
    await first.view.rerender({ open: true });
    expect(layerOf(first.view)).toBeGreaterThan(layerOf(second.view));

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(first.view)).toBe(false));
    expect(first.onClose).toHaveBeenCalledTimes(1);
    expect(isOpen(second.view)).toBe(true);
    expect(second.onClose).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(second.view)).toBe(false));
    expect(first.onClose).toHaveBeenCalledTimes(1);
    expect(second.onClose).toHaveBeenCalledTimes(1);
  });

  it('puts a dialog that closes and opens again on top', async () => {
    const { first, second } = renderSiblings();
    await first.view.rerender({ open: true });
    await second.view.rerender({ open: true });
    expect(layerOf(second.view)).toBeGreaterThan(layerOf(first.view));

    await first.view.rerender({ open: false });
    await first.view.rerender({ open: true });
    expect(layerOf(first.view)).toBeGreaterThan(layerOf(second.view));

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(isOpen(first.view)).toBe(false));
    expect(isOpen(second.view)).toBe(true);
    expect(second.onClose).not.toHaveBeenCalled();
  });

  it('keeps every dialog below the toasts and at or above the first layer', async () => {
    const { first, second } = renderSiblings();
    await second.view.rerender({ open: true });
    await first.view.rerender({ open: true });
    expect(layerOf(second.view)).toBe(1000);
    expect(layerOf(first.view)).toBeLessThan(2000);
  });

  it('names each dialog by its own title', async () => {
    const { first, second } = renderSiblings();
    await first.view.rerender({ open: true, title: 'First title' });
    await second.view.rerender({ open: true, title: 'Second title' });

    const firstDialog = screen.getByRole('dialog', { name: 'First title' });
    const secondDialog = screen.getByRole('dialog', { name: 'Second title' });
    expect(first.view.container).toContainElement(firstDialog);
    expect(second.view.container).toContainElement(secondDialog);

    const firstId = screen.getByRole('heading', { name: 'First title' }).id;
    const secondId = screen.getByRole('heading', { name: 'Second title' }).id;
    expect(firstId).not.toBe(secondId);
    expect(firstDialog).toHaveAttribute('aria-labelledby', firstId);
    expect(secondDialog).toHaveAttribute('aria-labelledby', secondId);
  });
});

describe('Escape with a nested dialog', () => {
  function renderNested(innerProps: { persistent?: boolean } = {}) {
    const outer = renderModal({ open: true });
    const outerInput = document.createElement('input');
    const outerBody = document.querySelector('.modal-body') as HTMLElement;
    outerBody.append(outerInput);
    const innerClose = vi.fn();
    render(
      Modal,
      { target: outerBody, props: { open: true, title: 'Inner dialog', ...innerProps }, events: { close: innerClose } },
    );
    const innerButton = outerBody.querySelector('.modal-close') as HTMLElement;
    return { outerClose: outer.onClose, innerClose, outerInput, innerButton };
  }

  const targets = [
    { name: 'the window', pick: () => window },
    { name: 'the inner dialog', pick: (n: ReturnType<typeof renderNested>) => n.innerButton },
    { name: 'the outer dialog', pick: (n: ReturnType<typeof renderNested>) => n.outerInput },
  ];

  it.each(targets)('closes only the inner one from $name, then the outer one', async ({ pick }) => {
    const nested = renderNested();
    await fireEvent.keyDown(pick(nested), { key: 'Escape' });
    await waitFor(() => expect(document.querySelectorAll('.modal-surface')).toHaveLength(1));
    expect(nested.innerClose).toHaveBeenCalledTimes(1);
    expect(nested.outerClose).not.toHaveBeenCalled();

    await fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(document.querySelector('.modal-surface')).toBeNull());
    expect(nested.innerClose).toHaveBeenCalledTimes(1);
    expect(nested.outerClose).toHaveBeenCalledTimes(1);
  });

  it('closes no dialog when the inner one is persistent', async () => {
    const nested = renderNested({ persistent: true });
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(document.querySelectorAll('.modal-surface')).toHaveLength(2);
    expect(nested.innerClose).not.toHaveBeenCalled();
    expect(nested.outerClose).not.toHaveBeenCalled();
  });
});
