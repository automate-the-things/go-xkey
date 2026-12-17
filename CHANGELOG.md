# Changelog

## Unreleased

- `policy.pairing_allowed_applications` entries now decode `signing_digests` (#45) and refuse unknown keys; a sealed policy whose entries mix spellings (for example `PackageName` beside `signing_digests`) no longer verifies after the upgrade, and the SO must review it and seal it again.
