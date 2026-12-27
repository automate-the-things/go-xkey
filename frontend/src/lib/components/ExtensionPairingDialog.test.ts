import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import ExtensionPairingDialog from './ExtensionPairingDialog.svelte';

const first = { open: true, code: '111111', origin: 'first', success: false };
const second = { open: true, code: '222222', origin: 'second', success: false };

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe('ExtensionPairingDialog', () => {
  it('closes two seconds after a pairing', async () => {
    const onClose = vi.fn();
    const { component } = render(ExtensionPairingDialog, { props: { ...first, onClose } });
    component.$set({ success: true });
    await tick();
    vi.advanceTimersByTime(1999);
    expect(onClose).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('a new request survives the old close timer', async () => {
    const onClose = vi.fn();
    const view = render(ExtensionPairingDialog, { props: { ...first, onClose } });
    view.component.$set({ success: true });
    await tick();
    vi.advanceTimersByTime(1000);
    view.component.$set(second);
    await tick();
    vi.advanceTimersByTime(5000);
    await tick();
    expect(onClose).not.toHaveBeenCalled();
    expect(view.getByText('second')).toBeInTheDocument();
  });

  it('a request after a manual close survives the old close timer', async () => {
    const onClose = vi.fn();
    const view = render(ExtensionPairingDialog, { props: { ...first, onClose } });
    view.component.$set({ success: true });
    await tick();
    view.getByText('Done').click();
    await tick();
    expect(onClose).toHaveBeenCalledTimes(1);
    view.component.$set(second);
    await tick();
    vi.advanceTimersByTime(5000);
    await tick();
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(view.getByText('second')).toBeInTheDocument();
  });

  it('removes the close timer with the dialog', async () => {
    const onClose = vi.fn();
    const view = render(ExtensionPairingDialog, { props: { ...first, onClose } });
    view.component.$set({ success: true });
    await tick();
    view.unmount();
    vi.advanceTimersByTime(5000);
    expect(onClose).not.toHaveBeenCalled();
  });
});
