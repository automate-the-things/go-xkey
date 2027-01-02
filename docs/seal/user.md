# Seal & Auto-Unseal — User Guide

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Set up the barrier

`xkey barrier init` picks TPM 2.0 when the host has one, else software, and
always asks for the barrier password, twice, in the terminal. `--strategy`
forces a strategy. Run one of these commands, on its own:

```bash
xkey barrier init                    # TPM 2.0 when present, else software
```

```bash
xkey barrier init --strategy tpm2    # force TPM hardware sealing
```

```bash
xkey barrier init --strategy software
```

Or seal to a cloud KMS instead of local hardware, with one of:

```bash
xkey barrier init --strategy aws_kms --aws-region us-east-1
```

```bash
# Seal under a CMK you already manage, instead of a new one xkey creates
xkey barrier init --strategy aws_kms --aws-region us-east-1 \
  --aws-key-id arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

```bash
xkey barrier init --strategy gcp_kms --gcp-project-id my-project \
  --gcp-location us-east1 --gcp-key-ring xkey-barrier
```

```bash
xkey barrier init --strategy azure_kv --azure-vault-url https://my-vault.vault.azure.net/
```

```bash
xkey barrier init --strategy vault --vault-address https://vault.example.com:8200
```

Or seal under a key on a PKCS#11 HSM token (it asks for the token PIN, then
the barrier password):

```bash
xkey barrier init --strategy pkcs11 \
  --pkcs11-library /usr/lib/softhsm/libsofthsm2.so --pkcs11-token xkey-barrier
```

The cloud strategies are in the release binaries; a source build needs the
matching tag (`awskms`, `gcpkms`, `azurekv`, `vault`).

The cloud and pkcs11 strategies save their settings to the file the CLI reads:
`~/.xkey/config.yaml` (or `$XKEY_HOME/config.yaml`), or the file you give with
`--config`. A later `xkey barrier unseal` finds them there (see
[configuration](../configuration/app-configuration.md)).

The pkcs11 strategy saves the module and token label in that file.
Its token PIN is never a flag: it is prompted for (or read from the first
line of piped stdin, before the barrier password) and sealed to this host's
TPM under the platform PCR policy, so every later unseal logs in to the
token unattended.

Once initialized, every barrier-aware command (`xkey oath`, `xkey backup`,
`xkey fido2 --storage barrier`, `xkey ssh`, the OIDC token store, AWS
sessions, software PIV keys, password vault key factors, `xkey extension
serve`) encrypts its data at rest automatically. Of those, only `xkey
extension serve` opens a cloud KMS or `pkcs11` barrier: the others do not set
up those strategies, so their unseal fails with "strategy unavailable". A
`tpm2` barrier (the default on a host with a TPM) made by `xkey barrier init`
opens for those commands only through an enrolled TPM auto-unseal policy (see
[below](#let-an-agent-or-a-headless-daemon-unseal-without-a-password)); the
barrier password does not open it for them, and BLE pairing and `xkey device
pair` cannot use a `tpm2` barrier at all. Without a policy, use
`--strategy software`.

A cloud KMS strategy authenticates with the provider's own ambient
credentials by default (the AWS SDK's default credential chain, GCP
Application Default Credentials, Azure `DefaultAzureCredential`, or Vault's
`VAULT_TOKEN` environment variable) — nothing further to set up if the
machine already has those. `xkey barrier init` saves the strategy's
connection settings (region, project, vault URL, etc.) to the file the CLI
reads (see above), so a later `xkey barrier unseal` or `xkey extension serve`
finds the same key again. This binary must have been built with the matching Go
build tag (`awskms`, `gcpkms`, `azurekv`, or `vault`) for the strategy to be
available at all; a build without it reports which tag is missing rather
than silently falling back to another strategy.

## Let an agent (or a headless daemon) unseal without a password

This is the point of TPM auto-unseal: a human sets it up once, and from
then on nothing — not a human, not an agent — needs to hold the barrier
password.

```bash
# One-time human setup, on a TPM 2.0 machine with the barrier already
# initialized: capture the boot state as a named TPM policy, then seal the
# barrier password in the TPM under it.
xkey tpm policy create boot-policy --pcrs 0,2,4,7 --bank sha256
echo "$BARRIER_PASSWORD" | xkey tpm policy auto-unseal boot-policy
```

In the GUI: TPM → Policies → create the policy, then switch on its
auto-unseal toggle (or Settings → Storage → Barrier Auto-Unseal) and enter
the barrier password once.

From then on:

```bash
# An agent runs this instead of ever touching a password:
xkey barrier unseal --auto

# On a `tpm2` barrier, this headless daemon tries the same thing automatically.
# It refuses to start until local app access is on, which is off by default:
xkey app-access enable
xkey extension serve --socket /run/xkey/xkey.sock
```

`xkey fido2 --storage barrier` also tries the policy on a `tpm2` barrier, but
it refuses to start without `XKEY_BARRIER_PASSWORD`,
`--barrier-password-stdin` or `--barrier-password-file`, even with the policy
enrolled. On a `tpm2` barrier it does not use the value, so any non-empty
value will do; it is not the barrier password:

```bash
XKEY_BARRIER_PASSWORD=unused xkey fido2 --storage barrier
```

The other commands in the list above, except `xkey extension serve`, also need
a password before they open a `tpm2` barrier and do not use its value. In a
terminal they prompt; without one, set `XKEY_BARRIER_PASSWORD`.

On a `software` barrier `fido2` never tries the policy and needs the real
barrier password.

If the platform's measured boot state ever changes (a firmware or kernel
update), the TPM refuses the policy and auto-unseal stops working — see
"Recover after a platform change" below. It fails loudly rather than silently
degrading: on a `tpm2` barrier, `xkey extension serve` and `xkey fido2` log a
warning naming the refusal, then retry a direct TPM unseal with an empty
password, which a barrier made by `xkey barrier init` refuses, so the command
stops with an error. They do not fall back to the barrier password; only
`xkey barrier unseal` and the GUI accept it. This is something an operator will notice,
not something that quietly stops protecting the barrier. The check is the
TPM's: xKey never compares PCRs itself.

For the agent-facing version of this guidance — including which commands
are safe to run unattended and which are human-only — see the
[xkey-agent skill](../../skills/xkey-agent/SKILL.md).

## Unseal manually

Each command below goes on its own, because the first one prompts and would
read the next pasted line as the password.

Interactive: prompts for the password in the terminal.

```bash
xkey barrier unseal
```

Piped, for scripts: reads the password from standard input.

```bash
echo "$BARRIER_PASSWORD" | xkey barrier unseal
```

TPM policy only: never prompts for or reads a password.

```bash
xkey barrier unseal --auto
```

A cloud KMS barrier does not use the password. `xkey extension serve` asks
for none; `xkey barrier unseal` still asks, and any non-empty value will do.
Both rebuild the strategy from
the connection settings in the config file the CLI loads and authenticate
with the same ambient (or configured) credentials. If you ran `xkey barrier
init` with `--config`, give the same file again:

```bash
xkey barrier unseal   # prompts; type any non-empty value
```

## Recover after a platform change

After a firmware, BIOS, or kernel update, the platform's PCR values change
and the TPM stops releasing the barrier password:

```bash
xkey tpm policy verify boot-policy
# Policy:    boot-policy
# Branch <branch>:  PCRs changed: 7; approval current
```

One line is printed per policy branch, and the command exits with an error
when the policy is not satisfied.

If the new boot state is trusted (you made the update deliberately), unseal
once with the password and seal it again under a new policy. A PCR policy
cannot be re-approved from the current PCR values:

```bash
xkey barrier unseal                                    # asks for the barrier password
```

```bash
xkey tpm policy create boot-policy-2 --pcrs 0,2,4,7    # captures the new values
```

```bash
xkey tpm policy auto-unseal boot-policy-2              # asks for the password and seals it again
```

```bash
xkey tpm policy delete boot-policy                     # when nothing else is bound to it
```

On an xkmsd with a reference signer, a planned update can be approved before
it happens, from the update's signed CoRIM; then nothing is sealed again. See
[cli.md](cli.md#examples).

If it isn't trusted, leave the policy as-is: auto-unseal keeps refusing
until someone investigates, which is the intended fail-safe behavior. To
stop auto-unseal immediately everywhere, revoke the policy
(`xkey tpm policy revoke boot-policy`).

## Check barrier status

```bash
xkey barrier status              # daemon's view if one is running, else on-disk (sealed)
xkey barrier status --json | jq .sealed
xkey barrier status --source disk   # inspect on-disk state even while a daemon runs
```

## Manage auto-unseal

```bash
xkey tpm policy list                  # the auto-unseal policy is marked in the AUTO-UNSEAL column
xkey tpm policy auto-unseal --off     # stop auto-unsealing; the barrier falls back to its password
xkey tpm policy delete old-policy     # refused, listing the objects, while anything (auto-unseal included) uses it
```

Everything else about named TPM policies is in
[go-xkms/docs/tpm-policies/user.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/user.md).

## GUI: TPM-sealed LUKS volume auto-unseal

The desktop GUI has a separate auto-unseal path for a LUKS-encrypted
storage volume (as opposed to the barrier above): the first-run setup
wizard (or Settings → Storage) seals the LUKS passphrase in the TPM under
the built-in platform policy, so the volume unlocks automatically at GUI
startup. This is configured in the GUI (the setup wizard or Settings), not
the CLI — see [setup-wizard/](../setup-wizard/) for that flow. It is
unrelated to the barrier auto-unseal above: a LUKS volume (if you chose
LUKS storage) is unlocked first, and the barrier that lives on top of it is
unlocked independently, by the mechanism this document describes.

For this, seal the passphrase in the TPM under the built-in platform policy. A
named TPM policy and the keys of the `software` backend are stored on the volume
itself, so they cannot open it at startup; the app then asks for the
passphrase.
