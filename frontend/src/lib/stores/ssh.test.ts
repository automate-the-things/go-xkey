import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { get } from 'svelte/store';
import { createSSHAuthorizedKeys, createSSHHostKeys, type SSHHostKeyEntry } from './ssh';

const pin: SSHHostKeyEntry = {
  host: 'bastion.example.com',
  fingerprint: 'SHA256:pin',
  algorithm: 'ssh-ed25519',
  source: 'tofu',
  added_at: '2026-01-01T00:00:00Z',
};

function installMock() {
  const services = {
    SSHHostKeyService: { ListHostKeys: vi.fn() },
    SSHAuthorizedKeyService: { AddAuthorizedKey: vi.fn() },
  };
  (window as any).go = { services };
  return services;
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  delete (window as any).go;
  vi.restoreAllMocks();
});

describe('SSH store lists', () => {
  it('a failed load keeps the entries and sets the error until a load succeeds', async () => {
    const { ListHostKeys } = installMock().SSHHostKeyService;
    const list = createSSHHostKeys();
    expect(get(list)).toEqual({ entries: [], loaded: false });

    ListHostKeys.mockResolvedValueOnce([pin]);
    await list.load();
    ListHostKeys.mockRejectedValueOnce('store locked');
    await list.load();
    expect(get(list)).toEqual({ entries: [pin], loaded: true, error: 'store locked' });

    ListHostKeys.mockResolvedValueOnce([]);
    await list.load();
    expect(get(list)).toEqual({ entries: [], loaded: true });
  });

  it('an older load that ends last does not replace the newer list', async () => {
    const { ListHostKeys } = installMock().SSHHostKeyService;
    const list = createSSHHostKeys();
    let endFirst!: (pins: SSHHostKeyEntry[]) => void;
    ListHostKeys.mockReturnValueOnce(new Promise((resolve) => (endFirst = resolve)));
    const first = list.load();
    ListHostKeys.mockResolvedValueOnce([]);
    await list.load();

    endFirst([pin]);
    await first;
    expect(get(list).entries).toEqual([]);
  });

  it('a refused authorized key gives the reason and does not log it', async () => {
    const { AddAuthorizedKey } = installMock().SSHAuthorizedKeyService;
    AddAuthorizedKey.mockRejectedValueOnce(new Error('refused: ssh-ed25519 AAAA'));
    await expect(createSSHAuthorizedKeys().add('ci', 'ssh-ed25519 AAAA'))
      .resolves.toEqual({ ok: false, error: 'refused: ssh-ed25519 AAAA' });
    expect(console.error).not.toHaveBeenCalled();
  });
});
