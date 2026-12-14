import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, within } from '@testing-library/svelte';
import Pairing from './Pairing.svelte';
import PairingDetail from './PairingDetail.svelte';
import { installBackend, removeBackend, emitExtension } from './pairingHarness';

/**
 * A paired extension is a persisted pairing, not a live session: the view
 * shows it as Paired, and keeps Connected for a confirmed live session.
 */
describe('Pairing view status of a paired extension', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const extName = `Extension (${origin})`;

  afterEach(() => {
    cleanup();
    removeBackend();
  });

  function rowStatus(view: { container: HTMLElement }): HTMLElement {
    const row = within(view.container).getByText(extName).closest('tr');
    expect(row).not.toBeNull();
    return within(row as HTMLElement).getByRole('status');
  }

  describe('read from the pairing file', () => {
    beforeEach(async () => {
      await installBackend([origin]);
    });

    it('shows Paired in the device table', async () => {
      const view = render(Pairing);

      await vi.waitFor(() => expect(view.getByText(extName)).toBeInTheDocument());
      const badge = rowStatus(view);
      expect(badge).toHaveAccessibleName('Paired');
      expect(badge).not.toHaveTextContent('Connected');
    });

    it('shows Paired in the detail view', async () => {
      const list = render(Pairing);
      await vi.waitFor(() => expect(list.getByText(extName)).toBeInTheDocument());
      cleanup();

      const detail = render(PairingDetail);
      const label = detail.getByText('Status', { selector: '.field-label' });
      const badge = within(label.parentElement as HTMLElement).getByRole('status');
      expect(badge).toHaveAccessibleName('Paired');
      expect(detail.queryByRole('status', { name: 'Connected' })).not.toBeInTheDocument();
    });
  });

  it('shows Paired for an extension the native host just paired', async () => {
    const svc = await installBackend([]);
    const view = render(Pairing);
    await vi.waitFor(() => expect(svc.PairingService.ListPairedExtensions).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));

    // The row is the one the event made after the file read finished.
    emitExtension('extension:paired', origin);
    await vi.waitFor(() => expect(view.getByText(extName)).toBeInTheDocument());
    expect(rowStatus(view)).toHaveAccessibleName('Paired');
  });
});
