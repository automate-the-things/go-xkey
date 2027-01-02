# Preparing and Inspecting the TPM — User Guide

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> Flags: [cli.md](cli.md#other-xkey-tpm-flags). Design: [architecture.md](architecture.md). Code and tests: [engineering.md](engineering.md).

`xkey tpm` looks at this computer's TPM and creates the keys xKey uses in it.

## First run

If you want xKey's data directory encrypted, run `xkey barrier init` before these
commands; see [user.md](user.md).

```bash
xkey tpm info                       # which TPM is this?
xkey tpm status                     # which keys and certificates are present?
xkey tpm ek backup --output ./ek    # keep a copy of the manufacturer's EK certificate
xkey tpm install                    # create the missing xKey keys
xkey tpm srk enroll                 # set the user PIN on the Platform SRK
xkey tpm status
```

`ek backup` needs an endorsement key (EK) and its certificate in the TPM. If it
says `tpm: not initialized - run 'tpm provision' first` or `no EK certificates
available to backup`, there is nothing to copy: go on with `install`. **Do not
run `provision` because a message names it.** It clears the TPM; `install` makes
the missing keys without that.

`xkey tpm ek restore` writes a saved certificate back. The backup holds the
certificate only, not the key.

Every command opens `/dev/tpmrm0`; use `--device` for another path, or for the
socket of a software TPM.

## Which command changes what

| Command | Changes the TPM |
|---|---|
| `info`, `status`, `pcrs`, `quote` | No |
| `install` | Adds missing keys; keeps the manufacturer's EK |
| `srk enroll` | Adds the Platform SRK, protected by your user PIN |
| `provision --confirm` | **Clears the TPM** and replaces the manufacturer's keys |
| `clear` | **Removes** all keys of the owner and endorsement hierarchies |

## Look at the TPM

`xkey tpm info` works on a TPM that was never prepared. It prints the
manufacturer, firmware, device path, provisioning state and lockout counters.
`Type` is what the TPM reports about itself; xKey does not verify it.

`xkey tpm status` prints `Provisioned: Yes` when the EK and the shared storage
root key (SSRK) are present, then:

- the EK, SSRK, IAK and IDevID with their handles, each `Present`,
  `Not Present` or an error;
- whether an EK and an IDevID certificate are stored;
- the platform policy and the current PCR values.

It does not show the LAK or whether the Platform SRK is enrolled.

`xkey tpm pcrs` prints the platform configuration registers:

```bash
xkey tpm pcrs --bank sha256 --indices 0-7,11
xkey tpm pcrs --output json
```

`--bank` takes `sha1`, `sha256`, `sha384` or `sha512`; `--indices` takes
commas and ranges from 0 to 23. A bank the TPM does not have gives no PCR values.

What each register is for, by the TCG PC Client Platform Firmware Profile, Version 1.06 Revision 52, section 3.3.4, table 1:

| Register | Holds |
|---|---|
| 0 | the firmware's root of trust, BIOS, host platform extensions, embedded option ROMs and PI drivers |
| 1 | the host platform's configuration |
| 2 | UEFI drivers and applications: their code |
| 3 | UEFI drivers and applications: their configuration and data |
| 4 | the UEFI boot manager's code and the boot attempts |
| 5 | the boot manager's configuration and data, and the partition table |
| 6 | specific to the maker of the host platform |
| 7 | the Secure Boot policy |
| 8 to 15 | defined by the operating system |
| 16 | debug |
| 17 to 22 | the dynamic root of trust and what it starts |
| 23 | application support |

Registers 8 to 15 are the operating system's choice, not the profile's.
Common uses on Linux, depending on the boot loader:

| Register | Holds on Linux |
|---|---|
| 8 | GRUB: its commands and the kernel's command line |
| 9 | GRUB: the files it loads; the kernel's own EFI stub: the initrd and the stub's load options |
| 10 | the kernel's integrity measurements |
| 11 | systemd-stub: the unified kernel image |
| 12 | systemd-stub: the command line and configuration given to a unified kernel image |
| 13 | systemd-stub: the system extensions |
| 14 | shim: the state of the machine owner keys |
| 15 | systemd: the identity of the machine and its volumes |

To read more: "Measured Boot" in the GRUB manual, and the systemd page
"TPM2 PCR Measurements Made by systemd".

`xkey tpm quote` signs PCR values with the IAK, so run `install` first:

```bash
xkey tpm quote --pcrs 0,1,7 --nonce <hex from the verifier> \
    --include-log --output quote.json
```

- `--pcrs` takes commas only; the default is `0,1,7`. `--nonce` must be hex.
- Here `--output` names a file, not a format: `--output json` writes a
  file called `json`. The file is JSON with mode 0600.
- `--include-log` adds the event log, and only together with `--output`.

With no EK and no EK certificate the command says `tpm: not initialized - run 'tpm provision'
first`, and without an IAK `IAK not found - run 'tpm provision' first`. In both
cases run `xkey tpm install`, which does not destroy the manufacturer's keys.

## Install

```bash
xkey tpm install
```

`install` keeps an existing EK and creates the SSRK, IAK and IDevID that are
missing. If all four keys are present it changes nothing, does not set the
`--auth` value and says `TPM is already fully installed with all xKey keys`. A
wrong PCR flag is still an error.

`--auth <value>` sets the owner, endorsement and lockout authorization of the
TPM to that value. Without it, and without `--hierarchy-auth`, `install` leaves
them alone. `--pcr-bank`, `--golden-pcrs` and `--platform-pcrs` are in
[cli.md](cli.md#other-xkey-tpm-flags).

Limits:

- **The IDevID needs an EK certificate.** On a TPM without one, as is common
  with software TPMs, `install` stops with an error at that step. The EK, SSRK
  and IAK it already made stay in the TPM; `xkey tpm status` shows them.
- After a successful run the result reports the SRK, IAK and IDevID as created
  even when they existed before. Compare `xkey tpm status` before and after.
- With `--output json`, one plain text line comes before the JSON.

## Enroll the Platform SRK

The TPM-backed authenticator (`xkey fido2 --backend tpm2`) and the LAK need a
Platform SRK, whose authorization is your user PIN.

```bash
xkey tpm srk enroll                                # asks for the PINs
xkey tpm srk enroll --pin-file ./user-pin --so-pin-file ./so-pin
```

| Value | Read from, in this order |
|---|---|
| User PIN | `--pin-stdin`, `--pin-file`, `XKEY_PIN`, prompt |
| SO PIN: the value given to `install --auth`; empty if none was set | `--so-pin-stdin`, `--so-pin-file`, `XKEY_SO_PIN`, prompt |

The user PIN needs at least 6 characters. A PIN file must have mode 0600 or stricter; the first line is used. Only one of
the two PINs can come from standard input. The command prints
`Platform SRK enrolled`, or `Platform SRK already enrolled` when you run it
again with the same PIN. With another PIN it refuses:
`tpm srk enroll: the Platform SRK is already enrolled with a different user PIN`.

## Device identity certificates

After `install`, the IDevID exists but has no certificate:

1. `xkey tpm idevid csr export --output idevid.csr`, and have your CA sign it.
2. `xkey tpm idevid cert import --cert idevid.pem`.
3. `xkey tpm lak create`, when you need a local attestation key. Run
   `xkey tpm srk enroll` first: the LAK is made under the Platform SRK.

If you set an authorization with `install --auth`, add `--hierarchy-auth` with
that value to `idevid cert import` and `lak create`.

[cli.md](cli.md#other-xkey-tpm-flags) has the flags. To enroll the TPM with an
ACME server instead, see [../acme/user.md](../acme/user.md).

## Provision: replaces the manufacturer's keys

Use `provision` only on a TPM whose current keys you want to destroy.
Everything sealed to the old keys becomes unreadable, and the manufacturer's EK
cannot be recreated. Before you run it:

- Make sure you can open your encrypted storage without the TPM.
- Save your work. **The computer can restart at once, without a question.** If
  the TPM refuses the clear because of a lockout or a wrong authorization, xKey
  asks the firmware to clear the TPM and resets the computer.
- **In a script there is no second question: `--confirm` is enough.** At a
  terminal you must also type `DESTROY`.

```bash
xkey tpm provision --confirm
```

Without `--confirm` it prints a warning, changes nothing and exits 0.

Limits:

- It expects a TPM with an empty lockout authorization. If one is set, the
  clear is refused and the restart above can follow.
- It does not create an IDevID, although the result says `IDevID Created: true`.
  Create one afterwards:
  `xkey tpm idevid create --model <model> --serial <serial>`. If you provisioned
  with `--auth`, add `--hierarchy-auth` with that value. This step needs an EK
  certificate in the TPM; without one it ends with an error.

## Clear

**`clear` cannot be undone.** It removes every key of the owner and endorsement
hierarchies, and with them everything sealed to those keys, and resets the
owner, endorsement and lockout authorizations. Before you clear, make sure you
can open your encrypted storage without the TPM.

```bash
xkey tpm clear
```

You must type `yes`, or pass `--yes`. The command uses `--lockout-auth`,
else `--hierarchy-auth`, else an empty value.

If the lockout value is lost, `--force` asks the firmware to clear the TPM. The
same data is lost, **and the computer restarts**: save your work first. With
`--yes` it restarts without a question. The firmware may ask you to confirm the
clear while it starts.

```bash
sudo xkey tpm clear --force
```

| Message | Meaning |
|---|---|
| `tpm: clear operation cancelled` | You did not type `yes` |
| `tpm: force clear requires root privileges` | Run `--force` with `sudo` |
| `tpm: PPI interface not found - UEFI TPM clear not supported` | Clear the TPM in the firmware setup |
| `tpm: error opening device` | No TPM at `--device`, or you may not open it |
