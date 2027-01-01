import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { get } from 'svelte/store';
import {
  SecurityFactorService, activeFactors, factorState, loadFactors, markFactorRevoked, updateFactorLabel,
  type AuthFactor, type ListFactorsResponse,
} from './auth-factors';

function factor(id: string, over: Partial<AuthFactor> = {}): AuthFactor {
  return {
    id,
    user_id: 'alice',
    type: 'fido2',
    label: `label ${id}`,
    metadata: {},
    registered_at: '2026-01-01T00:00:00Z',
    last_used_at: null,
    revoked_at: null,
    created_by: 'self',
    ...over,
  };
}

interface HeldCall {
  user: string;
  reply: (factors: AuthFactor[]) => void;
  fail: () => void;
}

/** The ListFactors calls in order; each waits until the test answers it. */
let calls: HeldCall[];

beforeEach(() => {
  calls = [];
  const ListFactors = vi.fn((user: string) => new Promise<ListFactorsResponse>((resolve, reject) => {
    calls.push({
      user,
      reply: (factors) => resolve({ factors, total: factors.length }),
      fail: () => reject(new Error('not available')),
    });
  }));
  (window as any).go = { services: { SecurityFactorService: { ListFactors } } };
  factorState.set({ factors: [factor('a'), factor('b')], loading: false, error: null });
});

afterEach(() => {
  delete (window as any).go;
  vi.restoreAllMocks();
});

const activeIDs = () => get(activeFactors).map((f) => f.id);

describe('enumeratePIVCards', () => {
  function answerWith(EnumeratePIVCards: () => Promise<unknown>): void {
    (window as any).go = { services: { SecurityFactorService: { EnumeratePIVCards } } };
  }

  it('passes the error of the call to the caller', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    answerWith(() => Promise.reject('read PIV slots: reader is gone'));
    await expect(SecurityFactorService.enumeratePIVCards()).rejects.toThrow('read PIV slots: reader is gone');
  });

  it.each([{ answer: null }, { answer: [] }])('gives an empty list for the answer $answer', async ({ answer }) => {
    answerWith(() => Promise.resolve(answer));
    await expect(SecurityFactorService.enumeratePIVCards()).resolves.toEqual([]);
  });

  it('gives the cards of the answer', async () => {
    const card = { reader_name: 'Reader 0', card_vendor: 'Yubico', has_piv_applet: true };
    answerWith(() => Promise.resolve([card]));
    await expect(SecurityFactorService.enumeratePIVCards()).resolves.toEqual([card]);
  });
});

describe('loadFactors', () => {
  it('shows the reply and ends the loading state', async () => {
    const load = loadFactors('alice');
    expect(get(factorState).loading).toBe(true);
    calls[0].reply([factor('c')]);
    await load;
    expect(activeIDs()).toEqual(['c']);
    expect(get(factorState).loading).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it('keeps the list and reports an error when the load fails', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const load = loadFactors('alice');
    calls[0].fail();
    await load;
    expect(activeIDs()).toEqual(['a', 'b']);
    expect(get(factorState)).toMatchObject({ loading: false, error: 'Failed to load authentication factors' });
  });

  it('does not bring back a factor revoked during the load', async () => {
    const load = loadFactors('alice');
    markFactorRevoked('a');
    calls[0].reply([factor('a'), factor('b')]);
    await vi.waitFor(() => expect(calls).toHaveLength(2));
    expect(activeIDs()).toEqual(['b']);

    calls[1].reply([factor('a', { revoked_at: '2026-01-02T00:00:00Z' }), factor('b')]);
    await load;
    expect(activeIDs()).toEqual(['b']);
    expect(get(factorState).loading).toBe(false);
  });

  it('does not bring back the old label of a factor renamed during the load', async () => {
    const labels = () => get(factorState).factors.map((f) => f.label);
    const load = loadFactors('alice');
    updateFactorLabel('a', 'new label');
    calls[0].reply([factor('a'), factor('b')]);
    await vi.waitFor(() => expect(calls).toHaveLength(2));
    expect(labels()).toEqual(['new label', 'label b']);

    calls[1].reply([factor('a', { label: 'new label' }), factor('b')]);
    await load;
    expect(labels()).toEqual(['new label', 'label b']);
    expect(get(factorState).loading).toBe(false);
  });

  it('drops the late reply for another user', async () => {
    const first = loadFactors('alice');
    const second = loadFactors('bob');
    expect(calls.map((c) => c.user)).toEqual(['alice', 'bob']);

    calls[1].reply([factor('bob-1', { user_id: 'bob' })]);
    await second;
    calls[0].reply([factor('a')]);
    await first;
    expect(activeIDs()).toEqual(['bob-1']);
    expect(get(factorState).loading).toBe(false);
  });

  it('stays in the loading state until the newest load ends', async () => {
    const first = loadFactors('alice');
    const second = loadFactors('bob');
    calls[0].reply([factor('a')]);
    await first;
    expect(get(factorState).loading).toBe(true);

    calls[1].reply([factor('bob-1', { user_id: 'bob' })]);
    await second;
    expect(activeIDs()).toEqual(['bob-1']);
    expect(get(factorState).loading).toBe(false);
  });
});
