import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { clearAllNotifications, notifications } from '$lib/stores/notifications';
import { clearTouchPending, setTouchPending, touchRequest } from '$lib/stores/touch';
import TouchPrompt from './TouchPrompt.svelte';

const request = {
  request: 'request-a', operation: 'register', rp_id: 'example.com', rp_name: 'Example', user_name: 'alice',
};

/** Shows the prompt of a request on a backend with the given answers. */
function show(service: Record<string, unknown>, shown = request) {
  (window as any).go = { services: { FIDO2DeviceService: service } };
  setTouchPending(shown);
  return render(TouchPrompt, { request: shown });
}

const notes = () => get(notifications).map(({ type, message }) => ({ type, message }));

afterEach(() => {
  cleanup();
  clearAllNotifications();
  clearTouchPending();
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('TouchPrompt', () => {
  it('shows no details and no answer without a request', () => {
    const view = render(TouchPrompt);
    expect(view.getByTestId('touch-button')).toBeDisabled();
    expect(view.queryByTestId('touch-prompt')).toBeNull();
  });

  it.each([
    { rp_name: 'Example', user_name: 'alice', want: ['register', 'Example (example.com)', 'alice'] },
    { rp_name: 'example.com', user_name: 'alice', want: ['register', 'example.com', 'alice'] },
    { rp_name: '', user_name: '', want: ['register', 'example.com'] },
  ])('shows the details of the request: $want', ({ want, ...fields }) => {
    const view = show({}, { ...request, ...fields });
    const details = [...view.container.querySelectorAll('dd')].map((d) => d.textContent);
    expect(details).toEqual(want);
  });

  it('sends one answer only', async () => {
    const approve = vi.fn().mockResolvedValue(true);
    const deny = vi.fn().mockResolvedValue(true);
    const view = show({ ApproveTouchRequestByName: approve, DenyTouchRequestByName: deny });
    await fireEvent.click(view.getByRole('button', { name: 'Deny' }));
    expect(view.getByRole('button', { name: 'Approve' })).toBeDisabled();
    await fireEvent.click(view.getByTestId('touch-button'));
    expect(deny.mock.calls).toEqual([['request-a']]);
    expect(approve).not.toHaveBeenCalled();
    expect(notes()).toEqual([]);
  });

  it('says that an answer came too late, and closes the prompt', async () => {
    const view = show({ ApproveTouchRequestByName: vi.fn().mockResolvedValue(false) });
    await fireEvent.click(view.getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(notes()).toEqual([{
      type: 'warning',
      message: 'Your approval came too late: the request of Example (example.com) (register) is no longer open',
    }]));
    expect(get(touchRequest)).toBeNull();
  });

  it('shows the error of an answer that failed, and allows another', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const view = show({ DenyTouchRequestByName: vi.fn().mockRejectedValue('audit log is full') });
    await fireEvent.click(view.getByRole('button', { name: 'Deny' }));
    await waitFor(() => expect(notes()).toEqual([
      { type: 'error', message: 'Touch denial failed: audit log is full' },
    ]));
    expect(view.getByRole('button', { name: 'Deny' })).toBeEnabled();
  });
});
