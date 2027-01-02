import { describe, it, expect } from 'vitest';
import { pcrDescription, pcrLinuxUses, pcrProfileUses } from './pcrUses';

const registers = (first: number, last: number) =>
  Array.from({ length: last - first + 1 }, (_, i) => first + i);

describe('pcrUses', () => {
  it('lists all 24 registers, and the Linux uses of 8 to 15 only', () => {
    expect(Object.keys(pcrProfileUses).map(Number)).toEqual(registers(0, 23));
    expect(Object.keys(pcrLinuxUses).map(Number)).toEqual(registers(8, 15));
  });

  it.each([...registers(0, 7), ...registers(16, 23)])('register %i has the words of the profile', (index) => {
    expect(pcrDescription(index)).toBe(pcrProfileUses[index]);
  });

  it.each(registers(8, 15))('register %i is marked as a common use on Linux', (index) => {
    expect(pcrDescription(index)).toBe(
      'defined by the operating system; common use on Linux, depending on the boot loader: ' + pcrLinuxUses[index]);
  });

  it.each([
    [16, 'debug'],
    [17, 'the dynamic root of trust and what it starts'],
    [22, 'the dynamic root of trust and what it starts'],
    [23, 'application support'],
  ])('register %i reads "%s"', (index, words) => {
    expect(pcrDescription(index)).toBe(words);
  });

  it('register 9 names the boot components', () => {
    expect(pcrDescription(9)).toContain('GRUB: the files it loads');
    expect(pcrDescription(9)).toContain("the kernel's own EFI stub: the initrd and the stub's load options");
  });

  it('a register outside the list shows its number', () => {
    expect(pcrDescription(24)).toBe('PCR 24');
  });
});
