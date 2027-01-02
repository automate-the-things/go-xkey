/**
 * What each platform configuration register (PCR) holds, in the words of the
 * help of `xkey tpm pcrs`. A Go test in cmd/xkey/cmd/tpm_pcrs_test.go reads
 * this file as text and compares both lists with the help: keep one register
 * on one line.
 */

/** The use of each register as the TCG firmware profile defines it. */
export const pcrProfileUses: Readonly<Record<number, string>> = {
  0: "the firmware's root of trust, BIOS, host platform extensions, embedded option ROMs and PI drivers",
  1: "the host platform's configuration",
  2: 'UEFI drivers and applications: their code',
  3: 'UEFI drivers and applications: their configuration and data',
  4: "the UEFI boot manager's code and the boot attempts",
  5: "the boot manager's configuration and data, and the partition table",
  6: 'specific to the maker of the host platform',
  7: 'the Secure Boot policy',
  8: 'defined by the operating system',
  9: 'defined by the operating system',
  10: 'defined by the operating system',
  11: 'defined by the operating system',
  12: 'defined by the operating system',
  13: 'defined by the operating system',
  14: 'defined by the operating system',
  15: 'defined by the operating system',
  16: 'debug',
  17: 'the dynamic root of trust and what it starts',
  18: 'the dynamic root of trust and what it starts',
  19: 'the dynamic root of trust and what it starts',
  20: 'the dynamic root of trust and what it starts',
  21: 'the dynamic root of trust and what it starts',
  22: 'the dynamic root of trust and what it starts',
  23: 'application support',
};

/** What Linux commonly does with the registers the profile leaves to it. */
export const pcrLinuxUses: Readonly<Record<number, string>> = {
  8: "GRUB: its commands and the kernel's command line",
  9: "GRUB: the files it loads; the kernel's own EFI stub: the initrd and the stub's load options",
  10: "the kernel's integrity measurements",
  11: 'systemd-stub: the unified kernel image',
  12: 'systemd-stub: the command line and configuration given to a unified kernel image',
  13: 'systemd-stub: the system extensions',
  14: 'shim: the state of the machine owner keys',
  15: 'systemd: the identity of the machine and its volumes',
};

/** Marks a Linux use as a habit of the boot chain, not a rule of the profile. */
export const pcrLinuxMark = 'common use on Linux, depending on the boot loader';

/** The words a view shows for a register. */
export function pcrDescription(index: number): string {
  const profile = pcrProfileUses[index];
  if (!profile) return `PCR ${index}`;
  const linux = pcrLinuxUses[index];
  return linux ? `${profile}; ${pcrLinuxMark}: ${linux}` : profile;
}
