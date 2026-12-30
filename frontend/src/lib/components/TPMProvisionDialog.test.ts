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
