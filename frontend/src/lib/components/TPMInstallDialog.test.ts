import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import TPMInstallDialog from './TPMInstallDialog.svelte';

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('TPMInstallDialog', () => {
  it('Escape does not close during install', async () => {
    let finish: () => void = () => {};
    const call = vi.fn(() => new Promise<void>((resolve) => { finish = resolve; }));
    (window as any).go = { services: { TPMService: { Install: call } } };
    const onComplete = vi.fn();
    const view = render(TPMInstallDialog, { props: { open: true, onComplete } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Install' }));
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
    (window as any).go = { services: { TPMService: { Install: call } } };
    const view = render(TPMInstallDialog, { props: { open: true } });
    await fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await fireEvent.click(view.getByRole('button', { name: 'Install' }));
    await waitFor(() => expect(call).toHaveBeenCalledOnce());

    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    expect(view.getByText(/Do not close this dialog/)).toBeInTheDocument();

    finish();
    await waitFor(() => view.getByRole('button', { name: 'Done' }));
    await fireEvent.click(view.getByRole('button', { name: 'Close dialog' }));
    await waitFor(() => expect(view.queryByRole('dialog')).toBeNull());
  });
});
