import '@testing-library/jest-dom/vitest';
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, cleanup, fireEvent } from '@testing-library/svelte';
import TOTPCard from './TOTPCard.svelte';
import type { OATHAccount } from '$lib/stores/oath';

const account: OATHAccount = {
  id: 'Okta', issuer: 'Okta', accountName: 'me', algorithm: 'SHA1', digits: 6, period: 30, type: 'TOTP',
  currentCode: null, nextRotation: 0, backendId: 'software', created: '', lastUsed: null,
};

/** Shows a card whose copies end when the test answers them, in any order. */
function renderCard() {
  const answers: ((ok: boolean) => void)[] = [];
  const onCopy = vi.fn().mockImplementation(() => new Promise<boolean>((resolve) => { answers.push(resolve); }));
  const { rerender, unmount } = render(TOTPCard, { props: { account, code: '123456', onCopy } });
  return { answers, onCopy, rerender, unmount };
}

function copyButton(): HTMLElement {
  return screen.getByRole('button', { name: 'Copy code' });
}

/** Lets the card handle an answer, and moves the clock. */
async function pass(ms = 0): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
}

describe('TOTPCard: copy', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it('confirms a copy that worked, for two seconds', async () => {
    const { answers, onCopy } = renderCard();
    await fireEvent.click(copyButton());
    await pass();
    expect(onCopy.mock.calls).toEqual([['123456']]);
    expect(copyButton()).not.toHaveTextContent('Copied');

    answers[0](true);
    await pass();
    expect(copyButton()).toHaveTextContent('Copied');

    await pass(2000);
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('does not confirm a copy that failed', async () => {
    const { answers } = renderCard();
    await fireEvent.click(copyButton());
    answers[0](false);
    await pass();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('takes back the confirmation when the next copy fails', async () => {
    const { answers } = renderCard();
    await fireEvent.click(copyButton());
    answers[0](true);
    await pass();
    expect(copyButton()).toHaveTextContent('Copied');

    await fireEvent.click(copyButton());
    answers[1](false);
    await pass();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('drops the late answer of an older copy', async () => {
    const { answers } = renderCard();
    await fireEvent.click(copyButton());
    await fireEvent.click(copyButton());
    answers[1](false);
    await pass();
    answers[0](true);
    await pass();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('drops the answer of a copy when the code changed meanwhile', async () => {
    const { answers, rerender } = renderCard();
    await fireEvent.click(copyButton());
    await rerender({ code: '654321' });
    answers[0](true);
    await pass();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('takes back the confirmation when the code changes', async () => {
    const { answers, rerender } = renderCard();
    await fireEvent.click(copyButton());
    answers[0](true);
    await pass();
    expect(copyButton()).toHaveTextContent('Copied');

    await rerender({ code: '654321' });
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('keeps the confirmation when only the remaining time changes', async () => {
    const { answers, rerender } = renderCard();
    await fireEvent.click(copyButton());
    answers[0](true);
    await pass();
    await rerender({ timeRemaining: 29 });
    expect(copyButton()).toHaveTextContent('Copied');
  });

  it('starts no timer when the answer comes after the card is gone', async () => {
    const { answers, unmount } = renderCard();
    await fireEvent.click(copyButton());
    // The short timer that rendering or clicking left ends before the count.
    await pass();
    unmount();
    const before = vi.getTimerCount();
    answers[0](true);
    await pass();
    expect(vi.getTimerCount()).toBe(before);
  });

  it('stops the timer of the confirmation when the card goes away', async () => {
    const { answers, unmount } = renderCard();
    await fireEvent.click(copyButton());
    // The short timer that rendering or clicking left ends before the count.
    await pass();
    const before = vi.getTimerCount();
    answers[0](true);
    await pass();
    expect(vi.getTimerCount()).toBe(before + 1);
    unmount();
    expect(vi.getTimerCount()).toBe(before);
  });

  it('copies and confirms nothing without a code', async () => {
    const onCopy = vi.fn().mockResolvedValue(true);
    render(TOTPCard, { props: { account, code: '', onCopy } });
    await fireEvent.click(copyButton());
    await pass();
    expect(onCopy).not.toHaveBeenCalled();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });

  it('confirms nothing when no one copies', async () => {
    render(TOTPCard, { props: { account, code: '123456' } });
    await fireEvent.click(copyButton());
    await pass();
    expect(copyButton()).not.toHaveTextContent('Copied');
  });
});
