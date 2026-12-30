import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import OIDCScriptDialog from './OIDCScriptDialog.svelte';

const providers = [
  { name: 'first', type: 'generic' },
  { name: 'second', type: 'generic' },
] as any[];

function installMock() {
  const svc = { ListScripts: vi.fn().mockResolvedValue([]) };
  (window as any).go = { services: { OIDCService: svc } };
  return svc;
}

/** Opens the dialog, runs a script for the first provider and waits for its result. */
async function renderWithResult() {
  const svc = installMock();
  const onExecute = vi.fn().mockResolvedValue({ success: true, exit_code: 0, stdout: 'script output', stderr: '' });
  const view = render(OIDCScriptDialog, { props: { open: true, providers, onExecute } });
  await fireEvent.input(view.getByLabelText('Script'), { target: { value: 'echo hello' } });
  await waitFor(() => expect(view.getByRole('button', { name: 'Execute' })).toBeEnabled());
  await fireEvent.click(view.getByRole('button', { name: 'Execute' }));
  await view.findByText('script output');
  expect(onExecute).toHaveBeenCalledWith('first', 'echo hello');
  return { svc, view };
}

afterEach(() => {
  cleanup();
  delete (window as any).go;
});

describe('OIDCScriptDialog', () => {
  it('keeps the result when the provider changes', async () => {
    const { svc, view } = await renderWithResult();

    await fireEvent.change(view.getByLabelText('Provider'), { target: { value: 'second' } });

    await waitFor(() => expect(view.getByLabelText('Provider')).toHaveValue('second'));
    expect(view.getByText('script output')).toBeInTheDocument();
    expect(svc.ListScripts).toHaveBeenCalledTimes(1);
  });

  it('names the provider the result came from after another one is selected', async () => {
    const { view } = await renderWithResult();
    expect(view.getByText('Provider: first')).toBeInTheDocument();

    await fireEvent.change(view.getByLabelText('Provider'), { target: { value: 'second' } });

    await waitFor(() => expect(view.getByLabelText('Provider')).toHaveValue('second'));
    expect(view.getByText('Provider: first')).toBeInTheDocument();
    expect(view.queryByText('Provider: second')).not.toBeInTheDocument();
  });

  it('clears the result and loads the scripts again when it is reopened', async () => {
    const { svc, view } = await renderWithResult();

    await view.rerender({ open: false });
    await view.rerender({ open: true });

    expect(view.getByRole('dialog')).toBeInTheDocument();
    expect(view.queryByText('script output')).not.toBeInTheDocument();
    await waitFor(() => expect(svc.ListScripts).toHaveBeenCalledTimes(2));
  });

  it('runs a saved script for the provider that was selected when it started', async () => {
    let givePath: (path: string) => void = () => {};
    const svc = {
      ListScripts: vi.fn().mockResolvedValue([{ name: 'saved', file_name: 'saved.sh' }]),
      GetSavedScriptPath: vi.fn(() => new Promise<string>((resolve) => { givePath = resolve; })),
      ExecuteScriptFile: vi.fn().mockResolvedValue({ success: true, exit_code: 0, stdout: 'saved output', stderr: '' }),
    };
    (window as any).go = { services: { OIDCService: svc } };
    const view = render(OIDCScriptDialog, { props: { open: true, providers } });
    await fireEvent.click(await view.findByTitle('Run'));
    await waitFor(() => expect(svc.GetSavedScriptPath).toHaveBeenCalledWith('saved.sh'));

    await fireEvent.change(view.getByLabelText('Provider'), { target: { value: 'second' } });
    givePath('/scripts/saved.sh');

    await view.findByText('saved output');
    expect(svc.ExecuteScriptFile).toHaveBeenCalledWith('first', '/scripts/saved.sh');
    expect(view.getByText('Provider: first')).toBeInTheDocument();
  });

  it('selects the first provider when the providers arrive after it opened', async () => {
    const svc = installMock();
    const view = render(OIDCScriptDialog, { props: { open: true, providers: [] } });
    await view.rerender({ providers });
    await waitFor(() => expect(view.getByLabelText('Provider')).toHaveValue('first'));
    expect(svc.ListScripts).toHaveBeenCalledTimes(1);
  });
});
