import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import CertificateViewerDialog from './CertificateViewerDialog.svelte';
import { notificationsState } from '$lib/stores/notifications';

const pem = 'test certificate';

function setClipboard(value: unknown): void {
  Object.defineProperty(navigator, 'clipboard', { value, configurable: true });
}

function toasts() {
  return get(notificationsState).items.map(({ type, message }) => ({ type, message }));
}

async function copy(): Promise<void> {
  const view = render(CertificateViewerDialog, { props: { open: true, certPEM: pem } });
  await fireEvent.click(view.getByText('Copy PEM'));
  await waitFor(() => expect(toasts()).toHaveLength(1));
}

beforeEach(() => {
  notificationsState.set({ items: [] });
});

afterEach(() => {
  cleanup();
  notificationsState.set({ items: [] });
  delete (navigator as any).clipboard;
});

describe('CertificateViewerDialog', () => {
  it('copies the certificate', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    setClipboard({ writeText });
    await copy();
    expect(writeText).toHaveBeenCalledWith(pem);
    expect(toasts()).toEqual([{ type: 'success', message: 'Certificate PEM copied to clipboard' }]);
  });

  it('copy failure is shown', async () => {
    setClipboard({ writeText: vi.fn().mockRejectedValue(new Error('refused')) });
    await copy();
    expect(toasts()).toEqual([{ type: 'error', message: 'Failed to copy certificate PEM' }]);
  });

  it('a missing clipboard is shown', async () => {
    setClipboard(undefined);
    await copy();
    expect(toasts()).toEqual([{ type: 'error', message: 'Failed to copy certificate PEM' }]);
  });
});
