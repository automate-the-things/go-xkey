import { describe, it, expect } from 'vitest';
import {
  AAGUID_ENTRIES,
  resolveVendorBadge,
  vendorFromAAGUID,
  type AuthFactor,
} from './vendor-badge';

// The table is read as pairs, not object keys, so that a scanner never reads a
// model name as the key of the next line's identifier, and so that a duplicate
// AAGUID is visible here (a Map would keep only the last one).
type Pair = readonly [string, string];

const AAGUID_FORM = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function tableProblems(pairs: ReadonlyArray<Pair>): string[] {
  const problems: string[] = [];
  const seen = new Set<string>();
  for (const [aaguid, name] of pairs) {
    if (!AAGUID_FORM.test(aaguid)) problems.push(`malformed AAGUID ${aaguid}`);
    if (seen.has(aaguid)) problems.push(`duplicate AAGUID ${aaguid}`);
    seen.add(aaguid);
    if (name.trim() === '') problems.push(`empty name for ${aaguid}`);
  }
  return problems;
}

const OWN_AAGUID = '5150e208-1ab8-5162-bc67-f5e4f24adefa';

function fido2Factor(metadata: Record<string, string>): AuthFactor {
  return {
    id: 'f1',
    type: 'fido2',
    label: 'key',
    metadata,
    registered_at: '2026-01-01T00:00:00Z',
    last_used_at: null,
    revoked_at: null,
  };
}

describe('AAGUID table', () => {
  it('has no malformed, duplicated or unnamed entry', () => {
    expect(tableProblems(AAGUID_ENTRIES)).toEqual([]);
  });

  it('check reports each kind of problem', () => {
    const first = AAGUID_ENTRIES[0];
    expect(tableProblems([['not-an-aaguid', 'X']])).toHaveLength(1);
    expect(tableProblems([['AAAAAAAA-0000-0000-0000-000000000000', 'X']])).toHaveLength(1);
    expect(tableProblems([first, first])).toEqual([`duplicate AAGUID ${first[0]}`]);
    expect(tableProblems([['00000000-0000-0000-0000-000000000000', ' ']])).toHaveLength(1);
  });

  it('resolves every entry to its name, in any case', () => {
    for (const [aaguid, name] of AAGUID_ENTRIES) {
      expect(vendorFromAAGUID(aaguid)?.name).toBe(name);
      expect(vendorFromAAGUID(aaguid.toUpperCase())?.name).toBe(name);
    }
  });

  it("names xKey's own authenticator", () => {
    expect(vendorFromAAGUID(OWN_AAGUID)).toEqual({ name: 'xKey', aaguid: OWN_AAGUID });
  });

  it('shows xKey through the resolver the GUI uses, over the metadata vendor', () => {
    const factor = fido2Factor({ aaguid: OWN_AAGUID, vendor: 'Acme' });
    expect(resolveVendorBadge(factor).name).toBe('xKey');
  });

  it('unknown keys give null', () => {
    for (const key of ['constructor', '__proto__', 'toString', '']) {
      expect(vendorFromAAGUID(key)).toBeNull();
    }
  });

  it('falls back for an unknown AAGUID', () => {
    const unknown = '00000000-0000-0000-0000-000000000000';
    expect(vendorFromAAGUID(unknown)).toBeNull();
    expect(resolveVendorBadge(fido2Factor({ aaguid: unknown, vendor: 'Acme' })).name).toBe('Acme');
    expect(resolveVendorBadge(fido2Factor({ aaguid: unknown })).name).toBe('FIDO2 Key');
  });
});
