import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import TPMFactoryResetDialog from './TPMFactoryResetDialog.svelte';

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('TPMFactoryResetDialog', () => {
  it('the X button closes only when no operation runs', async () => {
    let finish: () => void = () => {};
    const call = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    (window as any).go = { services: { TPMService: { FactoryReset: call } } };
    const view = render(TPMFactoryResetDialog, { props: { open: true } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('checkbox'));
    await fireEvent.click(view.getByRole('button', { name: 'Reset TPM' }));
    await waitFor(() => expect(call).toHaveBeenCalledOnce());

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    expect(view.getByText(/Do not close this dialog/)).toBeInTheDocument();

    finish();
    await waitFor(() => view.getByRole('button', { name: 'Done' }));
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
  });
});

describe('TPMFactoryResetDialog closed with the X button', () => {
  async function run(call: () => Promise<void>) {
    (window as any).go = { services: { TPMService: { FactoryReset: call } } };
    const onClose = vi.fn();
    const onComplete = vi.fn();
    const view = render(TPMFactoryResetDialog, { props: { open: true, onClose, onComplete } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('checkbox'));
    await fireEvent.click(view.getByRole('button', { name: 'Reset TPM' }));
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
    await waitFor(() => view.getByText(/Factory reset failed/));

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onClose).toHaveBeenCalledOnce();
    expect(onComplete).not.toHaveBeenCalled();
  });

  it('does not report a cancelled operation', async () => {
    const onComplete = vi.fn();
    const view = render(TPMFactoryResetDialog, { props: { open: true, onComplete } });
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
    expect(onComplete).not.toHaveBeenCalled();
  });
});
