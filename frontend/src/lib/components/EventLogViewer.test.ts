import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import EventLogViewer from './EventLogViewer.svelte';

/**
 * "Verify Event Log" replays the log against the TPM. A replay that could not
 * run is reported as an error, and leaves no earlier verdict on the screen.
 */

const entries = [{ pcr_index: 0, event_type: 'EV_POST_CODE', digest_hex: 'ab', event_data: 'firmware' }];
const verified = {
  success: true, total_pcrs: 1, match_count: 1, mismatch_count: 0, event_count: 1, banks: ['sha256'],
  entries: [{ pcr_index: 0, bank: 'sha256', expected: 'ab', actual: 'ab', match: true }],
};

function shown(): string[][] {
  return get(notifications).map((n) => [n.type, n.message]);
}

afterEach(() => {
  cleanup();
  clearAllNotifications();
});

describe('EventLogViewer, Verify Event Log', () => {
  it('shows the verdict of a replay that ran', async () => {
    const onReplay = vi.fn().mockResolvedValue(verified);
    const view = render(EventLogViewer, { props: { open: true, entries, onReplay } });
    await fireEvent.click(view.getByText('Verify Event Log'));
    await waitFor(() => expect(view.getByText('Replay Verified')).toBeInTheDocument());
    expect(shown()).toEqual([]);
  });

  it('shows an error when the replay gives no result, and drops the earlier verdict', async () => {
    const onReplay = vi.fn().mockResolvedValueOnce(verified).mockResolvedValueOnce(null);
    const view = render(EventLogViewer, { props: { open: true, entries, onReplay } });
    await fireEvent.click(view.getByText('Verify Event Log'));
    await waitFor(() => expect(view.getByText('Replay Verified')).toBeInTheDocument());

    await fireEvent.click(view.getByText('Verify Event Log'));
    await waitFor(() => expect(shown()).toEqual([['error', 'Event log replay failed']]));
    await waitFor(() => expect(view.queryByText('Replay Verified')).toBeNull());
  });
});

// Also passes on the old code, which already caught a replay that throws.
describe('unchanged behaviour', () => {
  it('shows an error when the replay throws', async () => {
    const onReplay = vi.fn().mockRejectedValue(new Error('tpm busy'));
    const view = render(EventLogViewer, { props: { open: true, entries, onReplay } });
    await fireEvent.click(view.getByText('Verify Event Log'));
    await waitFor(() => expect(shown()).toEqual([['error', 'Event log replay failed']]));
  });
});
