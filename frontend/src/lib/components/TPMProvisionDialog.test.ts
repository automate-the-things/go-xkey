import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import TPMProvisionDialog from './TPMProvisionDialog.svelte';

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('TPMProvisionDialog', () => {
  it('Escape does not close during provisioning', async () => {
    let finish: () => void = () => {};
    const call = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    (window as any).go = { services: { TPMService: { Provision: call } } };
    const onComplete = vi.fn();
    const view = render(TPMProvisionDialog, { props: { open: true, onComplete } });
    for (const input of view.container.querySelectorAll('input')) {
      await fireEvent.input(input, { target: { value: 'test-owner-auth' } });
    }
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Provision' }));
    await waitFor(() => expect(call).toHaveBeenCalledOnce());

    await fireEvent.keyDown(window, { key: 'Escape' });
    await fireEvent.click(view.container.querySelector('.modal-backdrop') as HTMLElement);
    expect(view.getByText(/Do not close this dialog/)).toBeInTheDocument();

    finish();
    await fireEvent.click(await waitFor(() => view.getByRole('button', { name: 'Done' })));
    expect(onComplete).toHaveBeenCalledOnce();
    expect(view.queryByRole('dialog')).toBeNull();
  });

  it('the X button closes only when no operation runs', async () => {
    let finish: () => void = () => {};
    const call = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    (window as any).go = { services: { TPMService: { Provision: call } } };
    const view = render(TPMProvisionDialog, { props: { open: true } });
    for (const input of view.container.querySelectorAll('input')) {
      await fireEvent.input(input, { target: { value: 'test-owner-auth' } });
    }
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Provision' }));
    await waitFor(() => expect(call).toHaveBeenCalledOnce());

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    expect(view.getByText(/Do not close this dialog/)).toBeInTheDocument();

    finish();
    await waitFor(() => view.getByRole('button', { name: 'Done' }));
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
  });
});

describe('TPMProvisionDialog closed with the X button', () => {
  async function run(call: () => Promise<void>) {
    (window as any).go = { services: { TPMService: { Provision: call } } };
    const onClose = vi.fn();
    const onComplete = vi.fn();
    const view = render(TPMProvisionDialog, { props: { open: true, onClose, onComplete } });
    for (const input of view.container.querySelectorAll('input')) {
      await fireEvent.input(input, { target: { value: 'test-owner-auth' } });
    }
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Provision' }));
    return { view, onClose, onComplete };
  }

  it('reports a successful operation once', async () => {
    const { view, onClose, onComplete } = await run(() => Promise.resolve());
    await waitFor(() => view.getByRole('button', { name: 'Done' }));
    expect(onComplete).not.toHaveBeenCalled();

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onClose).toHaveBeenCalledOnce();
    expect(onComplete).toHaveBeenCalledOnce();
  });

  it('is reported once by the Done button as well', async () => {
    const { view, onClose, onComplete } = await run(() => Promise.resolve());
    const done = await waitFor(() => view.getByRole('button', { name: 'Done' }));
    expect(onClose).not.toHaveBeenCalled();
    expect(onComplete).not.toHaveBeenCalled();

    await fireEvent.click(done);
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onClose).toHaveBeenCalledOnce();
    expect(onComplete).toHaveBeenCalledOnce();
  });

  it('does not report a failed operation', async () => {
    const { view, onClose, onComplete } = await run(() => Promise.reject(new Error('test failure')));
    await waitFor(() => view.getByText(/TPM provisioning failed/));

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onClose).toHaveBeenCalledOnce();
    expect(onComplete).not.toHaveBeenCalled();
  });

  it('does not report a cancelled operation', async () => {
    const onComplete = vi.fn();
    const view = render(TPMProvisionDialog, { props: { open: true, onComplete } });
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onComplete).not.toHaveBeenCalled();
  });
});
