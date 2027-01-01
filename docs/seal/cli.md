# Seal & Auto-Unseal — CLI

> **Status: NORMATIVE** · Feature: `seal` · Module: `go-xkey` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Every flag below is verified against `xkey <group> <verb> --help` built from
this checkout. See [architecture.md](architecture.md) for the auto-unseal
decision order these commands drive.

## `xkey barrier`

Persistent flags on the whole group: `--data-dir string` (default
`~/.xkey/data`), `--tpm-device string` (default `$TPM_DEVICE_PATH` or
`/dev/tpmrm0`). No flag selects a TPM simulator. A software TPM (swtpm)
is named by its socket path, which must end in `.sock`, for example
`--tpm-device /run/swtpm/swtpm.sock`, by its address, for example
`--tpm-device tcp://127.0.0.1:2321`, or by its device path.

### `xkey barrier init [flags]`

First-time setup: generates a root key and seals it. The data directory must
be empty, hold xKey's own storage, or hold only the login store (`auth`).
Otherwise the command names the other entries and changes nothing. A barrier
that is already initialized is refused too, before any setting is saved or
password asked for.

| Flag | Default | Meaning |
|---|---|---|
| `--strategy string` | auto-detect (tpm2 if available, else software) | `software`, `tpm2`, `pkcs11`, `aws_kms`, `gcp_kms`, `azure_kv`, or `vault` |
| `--aws-region string` | none | AWS region for `--strategy aws_kms` |
| `--aws-endpoint string` | AWS default | Custom AWS KMS endpoint (testing only) |
| `--aws-key-id string` | none | Existing AWS KMS key ID, ARN, alias, or alias ARN to seal under instead of provisioning a CMK |
| `--gcp-project-id string` | none | GCP project ID for `--strategy gcp_kms` |
| `--gcp-location string` | none | GCP KMS location (e.g. `us-east1`) |
| `--gcp-key-ring string` | none | GCP KMS key ring ID |
| `--gcp-credentials-file string` | Application Default Credentials | Path to a service account JSON key file |
| `--azure-vault-url string` | none | Azure Key Vault URL for `--strategy azure_kv` |
| `--azure-allow-local-vault-url` | `false` | Allow a localhost/127.0.0.1 vault URL (development only) |
| `--vault-address string` | none | HashiCorp Vault server address for `--strategy vault` |
| `--vault-mount-path string` | `transit` | Vault Transit engine mount path |
| `--pkcs11-library string` | none | PKCS#11 module path for `--strategy pkcs11` |
| `--pkcs11-token string` | none | PKCS#11 token label for `--strategy pkcs11` |

`--strategy pkcs11` reads the token user PIN and seals it under this host's
Platform SRK and the platform PCR policy, then saves the module and token
label to the config file the CLI reads (`barrier.pkcs11`; see below). The PIN
is prompted for on a terminal, or read from the first line of piped
standard input, before the barrier password. It is never a flag and never
written to the config. Every later unseal releases the PIN from the TPM and
logs in to the token without asking again. The TPM must have the Platform SRK
enrolled (`xkey tpm srk enroll`). If the platform PCRs change, the PIN is no longer
released, and `barrier init` has to be run again on a fresh data directory.

The four cloud KMS strategies need no PIN or HSM slot, and no pre-provisioned
key identifier is required: left unset, the seal key is resolved (or created
on first use) automatically under a fixed name, the same one `xkmsd` uses,
through the ONE composition path both share (`go-xkms/sdk/go.BuildCloudKMSStrategy`). `aws_kms` is the one strategy that also accepts an
operator-supplied identifier (`--aws-key-id`): set it to seal
under an existing CMK instead. A malformed value is rejected with a typed
error when the strategy is built; a well-formed one that names no key AWS
KMS actually has fails the same way, rather than silently provisioning an
unrelated CMK in its place. Otherwise, only the connection settings above are
asked for. A credential is never a flag or any other literal: leave the
credential fields unset for ambient credentials —
the AWS SDK default chain, GCP Application Default Credentials, Azure
`DefaultAzureCredential`, or Vault's `VAULT_TOKEN` environment variable,
depending on the strategy — or set an explicit `*SecretValue` reference by
hand in the config file, under `barrier.cloud_kms.<provider>`.
`xkey barrier init` saves the non-secret connection settings to the `--config`
file, else to `$XKEY_HOME/config.yaml` (or `~/.xkey/config.yaml`), so a later
`xkey barrier unseal` or `xkey extension serve` finds them without a flag. The
rest of the file keeps its values, and no `XKEY_*` value is written to it. A
home without a `config.yaml` gets one that starts from `/etc/xkey/xkey.yaml` or
the defaults. A file that cannot be loaded is an error and stays as it is. Only
the settings whose flag is given change, so a credential reference set by hand
stays; an empty flag value, or `=false`, clears a setting. See
[configuration](../configuration/app-configuration.md). A
binary built without the matching Go build tag (`awskms`, `gcpkms`,
`azurekv`, `vault`) reports a typed error naming the tag rather than
silently falling back to another strategy.

### `xkey barrier unseal [flags]`

Decrypts the root key and derives the DEK. Accepts a piped password on
stdin — it is not an interactive-only command:

```bash
read -rs BARRIER_PASSWORD
```

The `read -rs` line waits for typed input, so paste it on its own, then:

```bash
printf '%s\n' "$BARRIER_PASSWORD" | xkey barrier unseal
```

| Flag | Default | Meaning |
|---|---|---|
| `--auto` | `false` | Unseal with the password the TPM releases under the auto-unseal policy only (any strategy that takes a password). **Never prompts for or reads a password.** Fails with a typed error if no policy carries the auto-unseal mark, or the TPM refuses the policy (the PCRs changed, or the policy was revoked). |

### `xkey barrier seal`

Zeroes the DEK. Idempotent.

### `xkey barrier status [flags]`

| Flag | Default | Meaning |
|---|---|---|
| `--json` | `false` | Output as JSON |
| `--socket string` | auto-detect | IPC socket of a running daemon |
| `--source string` | `auto` | `auto`, `daemon`, or `disk` — the running daemon owns the barrier, so its state is read over IPC when one is running; with none running, only the on-disk (necessarily sealed) state is available |

## `xkey tpm policy auto-unseal`

The named TPM policies themselves are managed with `xkey tpm policy`,
documented in [go-xkms/docs/tpm-policies/cli.md](https://github.com/automate-the-things/go-xkms/blob/main/docs/tpm-policies/cli.md).
The verb that belongs to this feature is `auto-unseal`:

| Usage | Notes |
|---|---|
| `xkey tpm policy auto-unseal <name>` | Makes `<name>` the auto-unseal policy and seals the barrier password (read from the terminal, or from stdin when piped) in the TPM under it; replaces any previous one |
| `xkey tpm policy auto-unseal --off` | Clears the mark and deletes the sealed password; the barrier then needs its password |
| `xkey tpm policy create <name> --pcrs ... --auto-unseal` | Creates the policy and enables auto-unseal in one step |

With an xkmsd server configured (`--xkmsd-url`, `XKMSD_URL`,
`XKEY_XKMSD_URL` or `xkmsd.address` in the xkey config) the verb sets the
mark on the server's policy instead, for the server's barrier.

## Other `xkey tpm` flags

[tpm.md](tpm.md) explains the group; the flags no other page documents are
listed here (generated help:
[skills/xkey-agent/reference/cli.md](../../skills/xkey-agent/reference/cli.md)).

Persistent flags on the whole `tpm` group:

| Flag | Default | Meaning |
|---|---|---|
| `--hierarchy-auth string` | empty | Hierarchy authorization password. `tpm policy create` and `delete` use it as the TPM owner password for the policy's NV index; `tpm clear` falls back to it when `--lockout-auth` is unset; `ek restore`, `idevid`, `lak` and `provision`/`install` pass it to the TPM as well |
| `--device string` | `/dev/tpmrm0` | TPM device path; a software TPM (swtpm) is named by its socket path (`*.sock`), for example `/run/swtpm/swtpm.sock`, its address `tcp://host:port`, or its device path |
| `--output`, `-o string` | `text` | Output format, `text` or `json`. `ek backup`, `ek export`, `iak export`/`csr` and `idevid export`/`csr`/`csr export` and `quote` declare their own `--output` file or directory flag, which takes its place there |
| `--verbose`, `-v` | `false` | Enable verbose output |

| Command | Flag | Default | Meaning |
|---|---|---|---|
| `tpm clear` | `--hierarchy string` | `lockout` | Accepted (`lockout`, `owner` or `platform`), but a standard clear does not use or check it: it authorizes with `--lockout-auth`, else `--hierarchy-auth` |
| `tpm clear` | `--lockout-auth string` | empty | Lockout hierarchy password; empty falls back to `--hierarchy-auth`, and empty is valid on a TPM whose lockout hierarchy has none |
| `tpm ek show`, `export`, `restore` | `--ec` | `false` | Use the EC EK certificate instead of the RSA one |
| `tpm ek restore` | `--input string` | none (**required**) | PEM file holding the EK certificate to restore |
| `tpm idevid create` | `--model string` | none (**required**) | Device model name |
| `tpm install`, `tpm provision` | `--golden-pcrs string` | empty: the go-xkms default (`tpm status` reports `0,7,9,10`) | Comma-separated PCR indices of the golden measurement, e.g. `0,1,2,7` |
| `tpm install`, `tpm provision` | `--pcr-bank string` | empty: `sha256` | Override the platform PCR bank, e.g. `sha256`, `sha384` |
| `tpm install`, `tpm provision` | `--platform-pcrs string` | `tpm.platform-pcrs` from the config, else `7,11` | Comma-separated sealing PCR set of the platform policy; `16` and `23` are refused |
| `tpm provision` | `--confirm` | `false` | Confirm destroying the manufacturer keys; `provision` refuses to run without it |
| `tpm lak cert export` | `--certify-info string` | none (**required**) | Output file for the raw TPM2_Certify `certifyInfo` (`TPMS_ATTEST`) |
| `tpm lak cert export` | `--signature string` | none (**required**) | Output file for the IAK's signature over `certifyInfo` |
| `tpm lak cert export` | `--public-area string` | none (**required**) | Output file for the LAK's marshalled `TPMT_PUBLIC` |
| `tpm lak cert export` | `--nonce string` | empty: no qualifying data | Hex-encoded qualifying data the evidence echoes |
| `tpm pcrs` | `--indices string` | all, `0-23` | Comma-separated PCR indices to display |
| `tpm quote` | `--nonce string` | generated | Hex-encoded nonce; a non-hex value is refused |
| `tpm quote` | `--include-log` | `false` | Include the event log in the output, when one is available |
| `tpm policy create` | `--branch string` | none | One policy branch, conditions joined by `;`: `pcr=[BANK:]LIST` (bank `sha256` when omitted), `auth_value`, `locality=LIST` (0-4), `name=NAME` (default `branch-N`). Repeatable; branches are tried in order. Mutually exclusive with `--pcrs` |
| `tpm policy create` | `--description string` | empty | Free-text description of the policy (change it later with `tpm policy describe`) |
| `tpm policy update` | `--branch string` | empty: the policy is re-approved as it is; one with a `pcr` condition is refused | Update only the named branch, e.g. `next`; needs `--reference-values` |
| `tpm policy update` | `--reference-values string` | none | Signed CoRIM file the branch's PCR values are predicted from; it must verify under the reference signer xkmsd is configured with; the local TPM of this host has none, so there the update is refused. Needs `--branch` |

```bash
xkey tpm policy create boot --branch 'name=current;pcr=0,7' --branch 'name=next;pcr=0,7'
xkey tpm policy update boot --branch next --reference-values bootloader-v2.corim
```

### `xkey tpm ek backup`

Writes the TPM's EK certificates to `<dir>/ek-cert-rsa.pem` and
`<dir>/ek-cert-ec.pem` (mode 0600, written atomically; the directory is
created with mode 0750 when missing) and prints the issuer CN and serial of
each. It opens the TPM like the other `tpm` verbs, which needs a persistent
EK: on a TPM without one it fails with `ErrTPMNotInitialized` (`tpm: not
initialized - run 'tpm provision' first`) before it reads any certificate.
Where a persistent EK exists, run it before `tpm provision`, which destroys
the manufacturer keys; where none exists, it cannot run before
`tpm provision`.

| Flag | Default | Meaning |
|---|---|---|
| `--output string` | `.` | Directory the certificates are written to |

```bash
xkey tpm ek backup --output ./ek-backup
```

With a persistent EK but neither certificate on the TPM it fails with
`no EK certificates available to backup`. `tpm ek export` also takes
`--output`, and there it is required.

### `xkey tpm authority rotate`

Takes no arguments. Replaces the scope's TPM-resident policy authority:
every policy is re-approved under the new authority and the old authority
stops authorizing. Nothing is re-keyed. It prints the new authority's
generation, name and epoch (`-o json` for JSON). With an xkmsd server
configured it rotates the server's authority, otherwise the local one. The
server is the first of `--xkmsd-url`, `XKMSD_URL`, `XKEY_XKMSD_URL` and the
`xkmsd.address` key of the xkey config, so an `xkmsd.address` in the config
alone sends the rotation to the server.

```bash
xkey tpm authority rotate
```

### `xkey tpm policy objects <name>`

Lists the ids of the keys and sealed objects bound to the policy, or prints
`No objects are bound to "<name>"`. `-o json` prints JSON. Like the other
`tpm policy` verbs it acts on xkmsd when a server is configured
(`--xkmsd-url`, `XKMSD_URL`, `XKEY_XKMSD_URL` or `xkmsd.address` in the xkey
config), and on the local policies otherwise.

```bash
xkey tpm policy objects boot
```

### `xkey tpm iak`

The Initial Attestation Key, persisted at handle `0x81010002` by default.

| Verb | Flags | What it does |
|---|---|---|
| `iak show` | `-o json` | Shows the IAK |
| `iak create` | `--force` (`false`): recreate an existing IAK; `--template string` (`rsa2048`): `rsa2048`, `rsa-pss` or `ecc256`, applied only when set, otherwise the configured key type is used | Creates the IAK; needs the EK |
| `iak export` | `--output string` (**required**; `-` for stdout) | Exports the IAK certificate as PEM; fails with `ErrCertificateNotFound` when the TPM holds none |
| `iak csr` | `--output string` (**required**); `--subject string`, which has no effect | Writes a TCG-CSR-IDEVID; needs the IDevID and the IAK, and warns when no EK certificate is present |

```bash
xkey tpm iak create --template ecc256
xkey tpm iak export --output iak.pem
```

Errors: `ErrInvalidIAKTemplate` (`tpm: invalid IAK template - must be
rsa2048, rsa-pss, or ecc256`); `ErrIAKAlreadyExists` (`tpm: IAK already
exists - use --force to recreate`); `EK not found - run 'tpm provision'
first`; for `csr`, `IDevID not found - create with 'tpm idevid create'
first` and `IAK not found - run 'tpm provision' first`; for `export`,
`ErrCertificateNotFound` when there is no IAK certificate.

### `xkey tpm idevid`

The Initial Device Identity key, persisted at handle `0x81020000` by
default.

| Verb | Flags | What it does |
|---|---|---|
| `idevid show` | `-o json` | Shows the IDevID key and certificate |
| `idevid create` | `--force` (`false`): recreate, removing the old certificate; `--template string` (`rsa2048`); `--model string` (**required**); `--serial string` (**required**) | Creates the IDevID key; needs the IAK. The model and serial are printed |
| `idevid export` | `--output string` (**required**; `-` for stdout) | Exports the IDevID certificate |
| `idevid csr` | `--output string` (**required**); `--subject string`, which has no effect | Writes a TCG-CSR-IDEVID |
| `idevid csr export` | `--output string` (**required**; `-` for stdout); `--organization`, `--organizational-unit`, `--country`, `--province`, `--locality` (each overrides the OpenSSL config default) | Writes a PEM X.509 CSR signed by the IDevID key |
| `idevid cert import` | `--cert string` (**required**); `--force` (`false`): skip the public key check | Stores a CA-issued IDevID certificate in owner-hierarchy NV, authorized with `--hierarchy-auth` |

```bash
xkey tpm idevid create --model edge-1 --serial SN0001
xkey tpm idevid csr export --output idevid.csr --organization Example
xkey tpm idevid cert import --cert idevid.pem
```

Errors: `ErrInvalidIDevIDTemplate`; `ErrIDevIDExists` (`tpm: IDevID
already exists - use --force to recreate`); `ErrIDevIDCertRemove` when
`--force` cannot remove the old certificate; `ErrCertificateNotFound` from
`export` with no certificate; `ErrIDevIDCSRExportFailed`;
`ErrIDevIDInvalidCertificate` for bad PEM or a self-signed certificate
(subject equal to issuer); `ErrIDevIDPublicKeyMismatch` (`use --force to
override`); `ErrIDevIDCertImportFailed`.

### `xkey tpm lak`

The Local Attestation Key: a restricted, sign-only child of the Platform
SRK.

| Verb | Flags | What it does |
|---|---|---|
| `lak show` | `-o json` | Shows the LAK |
| `lak create` | `--force` (`false`): recreate an existing LAK | Creates the LAK, with `--hierarchy-auth` as owner auth; needs the IAK and the enrolled Platform SRK (`xkey tpm srk enroll`) |
| `lak cert export` | `--certify-info`, `--signature`, `--public-area` (all **required**); `--nonce` (hex) | Certifies the LAK under the IAK with TPM2_Certify and writes the evidence `xkmsctl ca tcg issue-lak` takes (flags in the table above) |
| `lak cert import` | `--cert string` (**required**); `--force` (`false`): skip the public key check | Stores the CA-issued LAK certificate |

```bash
xkey tpm lak create
xkey tpm lak cert export --certify-info lak.attest --signature lak.sig --public-area lak.pub
xkey tpm lak cert import --cert lak.pem
```

Errors: `ErrLAKPlatformSRKNotEnrolled`; `tpm: LAK already exists - use
--force to recreate`; `ErrLAKCreateFailed`; `ErrLAKCertifyFailed`;
`ErrLAKInvalidCertificate` for a self-signed certificate;
`ErrLAKPublicKeyMismatch`; `ErrLAKCertImportFailed`.

## `xkey key ota-image`

No feature page owns `xkey key` either. `xkey key ota-image`
(`cmd/xkey/cmd/key_ota_image.go`) manages the ES256 key that signs a
trusted-firmware board's OTA images, on xkmsd. Each board has one key,
named `ota-image-<board-id>`. A board id is 1-63 characters of `a-z`, `0-9`
and single inner hyphens; xkmsd refuses a malformed one. Every verb is
remote only: the server is chosen as for `xkey ca` (`--xkmsd-url`, then
`XKMSD_URL`, then `XKEY_XKMSD_URL`, then `xkmsd.address` in the xkey
config), and with none configured the verb fails with
`ErrXKMSdURLRequired`, wrapped in its own error. The global `--backend`
flag (default `software`) names the key backend on the server.

Persistent flag on the whole `key` group:

| Flag | Default | Meaning |
|---|---|---|
| `--tls-ca string` | empty (`XKMSD_TLS_CA`) | TLS CA certificate file used to verify the xkmsd server on a TLS transport |

Every verb takes `--json` (default `false`), which prints the server's
response as JSON instead of the text line. An empty board id is
`ErrOTAImageBoardIDRequired`.

### `xkey key ota-image create <board-id>`

Creates the board's key and prints
`Successfully created OTA image key: <key-id>`.

| Flag | Default | Meaning |
|---|---|---|
| `--algorithm string` | `ES256` | Key algorithm; xkmsd accepts only `ES256` |
| `--json` | `false` | Output the result as JSON |

```bash
xkey key ota-image create cm4 --backend software
```

A refusal from the server (a malformed board id, another algorithm) is
`ErrOTAImageKeyCreateFailed`.

### `xkey key ota-image rotate <board-id>`

Rotates the board's key to a new version and prints
`Successfully rotated OTA image key: <key-id> (current version <n>)`.
Images signed with an earlier version still verify. When the key has a
certificate, a warning on standard error says it still certifies the
previous version and has to be re-issued.

| Flag | Default | Meaning |
|---|---|---|
| `--algorithm string` | `ES256` | Key algorithm; xkmsd accepts only `ES256` |
| `--json` | `false` | Output the result as JSON |

```bash
xkey key ota-image rotate cm4 --backend software
```

A refusal from the server is `ErrOTAImageKeyRotateFailed`.

### `xkey key ota-image export <board-id>`

Prints the public half of the current version of the board's key: the key
id, the board id, the version, the raw 64-byte `X||Y` point in hex and the
COSE_Key in base64. A board image embeds the raw point to verify its
images.

| Flag | Default | Meaning |
|---|---|---|
| `--json` | `false` | Output the result as JSON |

```bash
xkey key ota-image export cm4 --json
```

A refusal from the server is `ErrOTAImagePublicKeyExportFailed`.

### `xkey key ota-image sign <board-id> <image-file>`

Signs an OTA image with the current version of the board's key on xkmsd
and prints the base64 ES256 signature; `--json` prints the signature and
the key version.

| Flag | Default | Meaning |
|---|---|---|
| `--digest` | `false` | `<image-file>` holds the image's SHA-256 digest, not the image |
| `--json` | `false` | Output the result as JSON |

```bash
xkey key ota-image sign cm4 firmware.bin --backend software
```

An image file that cannot be read is `ErrOTAImageReadFailed`; a refusal
from the server is `ErrOTAImageSignFailed`.

## Headless daemons that auto-unseal

`xkey extension serve` and `xkey fido2`/`fido2 start` (with `--storage
barrier`) both accept the barrier flags below. For a `tpm2`-strategy
barrier they try TPM-policy auto-unseal first, then a direct TPM unseal with
an empty password. The direct unseal works only for a barrier created without a
password, which `xkey barrier init` refuses to create, so a `tpm2` barrier made
by the CLI needs an enrolled auto-unseal policy. `fido2` still refuses to start
without a password flag or `XKEY_BARRIER_PASSWORD`, even with the policy
enrolled; on a `tpm2` barrier it does not use the value, so any non-empty value
satisfies the check. For a cloud KMS strategy (`aws_kms`, `gcp_kms`,
`azure_kv`, `vault`) `extension serve` rebuilds the backend from the
connection settings in the config file the CLI loaded and unseals with it — no
password. `xkey barrier init` saved those settings to that file
(see `xkey barrier init`). For `pkcs11` `extension serve` releases the token
PIN that `xkey barrier init` sealed to the TPM, logs in to the token named in
the config file, and unseals, again with no password. `fido2` opens neither a
cloud KMS nor a `pkcs11` barrier: it does not set up those strategies, so its
unseal fails with "strategy unavailable". For `software` both need the
barrier password; neither tries the policy. Both refuse `shamir`, because no
headless process can collect an operator quorum: `extension serve` with a typed
error naming the interactive alternative (`xkey barrier unseal`), `fido2` with
"strategy unavailable: shamir".

| Flag | Commands | Meaning |
|---|---|---|
| `--barrier-password-stdin` | `extension serve`, `fido2` | Read the barrier password from standard input |
| `--barrier-password-file string` | `extension serve`, `fido2` | First line of the named file |
| `--tpm-device string` | `extension serve` (also `barrier`) | Same TPM selection as `barrier` |
| `--no-barrier` | `extension serve` | Skip the barrier entirely, plain file storage (testing only) |

`XKEY_BARRIER_PASSWORD` is honored by both when no password flag is set.

## TPM device resolution

Shared by `barrier` and `extension serve` (`resolveTPMDevice`); `xkey tpm policy` uses the `tpm` group's `--device`:

1. `--tpm-device` flag (a device path, or a software TPM's socket path or `tcp://host:port` address)
2. `TPM_DEVICE_PATH` environment variable
3. `/dev/tpmrm0` (default)

## Data directory resolution

Used by `barrier`, `pin`, `tpm` (including `tpm policy`), `oath`, `backup` and
most other commands that keep state in the data directory (`resolveDataDir`):

1. The command's own `--data-dir` flag
2. `XKEY_DATA_DIR` environment variable
3. `data_dir` in the config file
4. `XKEY_HOME`-relative (or default `~/.xkey/`) `data/` subdirectory

`extension serve` uses only step 4, and so do `fido2` and `xkey device` pairing
when they open the barrier. Software PIV keys and password vault key factors
use steps 2 to 4.
`ssh` keeps its store in the step 4 directory, or in `~/.xkey-store` when no
xKey home was resolved.

## `barrier status` fields

| Field | Description |
|---|---|
| `initialized` | Whether the data directory's storage engine holds a sealed root key |
| `sealed` | Whether the barrier is currently sealed |
| `strategy` | Which sealing strategy protects the root key: `software` for a passphrase barrier, otherwise the raw ID (`tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault`); the cloud KMS IDs differ from the `--strategy` names `aws_kms`, `gcp_kms`, `azure_kv` |
| `hardware_backed` | Whether the strategy uses dedicated cryptographic hardware or an external key-management service; true for `tpm2`, `pkcs11` and the cloud KMS strategies |
| `data_dir` | Path to the data directory (the go-qrdb file engine's root); only set when the state is read from disk |
| `root_key_entry` | Engine entry holding the sealed root key blob (`barrier/root_key`); not a file below `data_dir`; only set when the state is read from disk |
| `source` | What answered: `daemon` or `data directory` |
| `source_location` | The daemon's socket path, or the data directory |
| `source_reason` | Why the data directory was read, for example `no daemon running`; omitted when empty |

On a fresh data directory run `xkey barrier init` before `xkey tpm` or
`xkey pin`: the file engine only claims an empty directory.

## Examples

First-time setup with TPM hardware sealing. `xkey barrier init` asks for the
barrier password twice in the terminal, so run it on its own:

```bash
xkey barrier init --strategy tpm2
```

```bash
# A human captures the current boot state as a named TPM policy and seals
# the barrier password under it. Both branches start with the live PCR
# values; "next" is the one a later update sets
xkey tpm policy create boot-policy --branch 'name=current;pcr=sha256:0,2,4,7' \
  --branch 'name=next;pcr=sha256:0,2,4,7'
```

Type the barrier password; each `read -rs` line in this section waits for
typed input, so paste it on its own:

```bash
read -rs BARRIER_PASSWORD
```

```bash
printf '%s\n' "$BARRIER_PASSWORD" | xkey tpm policy auto-unseal boot-policy

# From then on, an agent's unseal needs no password
xkey barrier unseal --auto

# ...and neither does a headless daemon. It refuses to start until local app
# access is on, which is off by default
xkey app-access enable
xkey extension serve --socket /run/xkey/xkey.sock
```

A PKCS#11 token seals the root key; its PIN (first line) is sealed to the
TPM. Type the token PIN:

```bash
read -rs TOKEN_PIN
```

```bash
printf '%s\n%s\n%s\n' "$TOKEN_PIN" "$BARRIER_PASSWORD" "$BARRIER_PASSWORD" |
  xkey barrier init --strategy pkcs11 \
    --pkcs11-library /usr/lib/softhsm/libsofthsm2.so --pkcs11-token xkey-barrier
```

Before a firmware or kernel update changes the measured boot state, set the "next" branch from the update's signed CoRIM. A PCR policy is re-approved only from a signed CoRIM, never from the current PCR values. The update needs an xkmsd with a reference signer; the local TPM of this host has none and refuses it:

```bash
xkey tpm policy update boot-policy --branch next --reference-values kernel-v2.corim   # nothing is re-sealed
xkey tpm policy verify boot-policy   # after the update: reports a change, non-zero exit
```

A key or sealed object bound to a PCR policy cannot be used after the PCR values change, for example by a firmware update, unless a branch of the policy was set to the new values before. On a host without a reference signer no branch can be set, so there every such change ends the use of the policy's objects. `xkey tpm policy create --pcrs` prints this as a warning on stderr.

The way back is a new policy over the new values, with each object created or sealed again under it. For the barrier, unseal with the password, then seal the password under the new policy. Run each command that asks for the password on its own:

```bash
xkey barrier unseal                                    # asks for the barrier password
```

```bash
xkey tpm policy create boot-policy-2 --pcrs 0,2,4,7    # captures the new values
xkey tpm policy auto-unseal boot-policy-2              # asks for the password and seals it again
```

```bash
xkey tpm policy delete boot-policy                     # the old policy, when nothing else is bound to it
```

A sealed secret is sealed again from its original. A TPM key bound to the old policy cannot be moved to another one: create a new key under the new policy and enroll its public key again wherever the old one was used.
