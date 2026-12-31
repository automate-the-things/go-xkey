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

// The numbers never start again in one page, so each prompt takes a new one.
let order = 0;

/** Shows the prompt of a request on a backend with the given answers. */
function show(service: Record<string, unknown>, shown = request) {
  (window as any).go = { services: { FIDO2DeviceService: service } };
  const numbered = { ...shown, order: ++order };
  setTouchPending(numbered);
  expect(get(touchRequest)).toEqual(numbered);
  return render(TouchPrompt, { request: numbered });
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
    { rp_name: 'Example', user_name: 'alice', want: ['example.com', 'register', 'Example', 'alice'] },
    { rp_name: 'example.com', user_name: 'alice', want: ['example.com', 'register', 'example.com', 'alice'] },
    { rp_name: '', user_name: '', want: ['example.com', 'register'] },
    {
      rp_id: '', rp_name: 'example.com', user_name: 'alice',
      want: ['no relying party ID', 'register', 'example.com', 'alice'],
    },
    { rp_id: '', rp_name: '', user_name: '', want: ['no relying party ID', 'register'] },
  ])('shows the details of the request: $want', ({ want, ...fields }) => {
    const view = show({}, { ...request, ...fields });
    const details = [...view.container.querySelectorAll('dd')].map((d) => d.textContent?.trim());
    expect(details).toEqual(want);
    expect(view.getByTestId('touch-rp-id').previousElementSibling).toHaveTextContent(/^Relying party ID$/);
    // jsdom has no layout: nothing is cut, so there is nothing to expand.
    expect(view.queryByRole('button', { name: /^Show/ })).toBeNull();
  });

  it('says that the site chose its name', () => {
    const view = show({});
    const labels = [...view.container.querySelectorAll('dt')].map((d) => d.textContent?.trim());
    expect(labels).toEqual(['Relying party ID', 'Operation', 'Name given by the site', 'User']);
    expect(view.getByText('Name given by the site').nextElementSibling).toHaveTextContent(/^Example$/);
    expect(view.getByText('Relying party ID').nextElementSibling).toHaveTextContent(/^example\.com$/);
  });

  it('keeps the whole relying party ID and the buttons apart from long texts of the caller', async () => {
    // A layout in which each text needs more room than its lines give it.
    vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockReturnValue(200);
    const rp_id = `${'sub.'.repeat(60)}example.com`;
    const rp_name = 'N'.repeat(256);
    const user_name = 'U'.repeat(256);
    const view = show({}, { ...request, rp_id, rp_name, user_name });

    const id = view.getByTestId('touch-rp-id');
    expect(id.textContent).toBe(rp_id);
    expect(id.querySelector('.clamped, button')).toBeNull();
    expect(id.closest('.clamped')).toBeNull();

    // The buttons are outside the part that scrolls.
    const details = view.container.querySelector('.details');
    for (const name of ['Deny', 'Approve']) {
      const button = view.getByRole('button', { name });
      expect(button).toBeEnabled();
      expect(details).not.toContainElement(button);
    }

    for (const [label, text] of [
      ['Operation', 'register'], ['Name given by the site', rp_name], ['User', user_name],
    ]) {
      const value = view.getByText(text);
      expect(value).toHaveClass('clamped');
      const more = await view.findByRole('button', { name: `Show all: ${label}` });
      expect(more).toHaveAttribute('aria-expanded', 'false');
      await fireEvent.click(more);
      expect(value).not.toHaveClass('clamped');
      expect(more).toHaveAttribute('aria-expanded', 'true');
      await fireEvent.click(view.getByRole('button', { name: `Show less: ${label}` }));
      expect(value).toHaveClass('clamped');
    }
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
