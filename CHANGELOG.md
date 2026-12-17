# Changelog

## Unreleased

- `policy.pairing_allowed_applications` entries now decode `package_name` and `signing_digests` (#45). An entry with an unknown key, two different values for one field, or a `signing_digests` that is not a list still loads, so commands that do not use the allow-list keep working, but the policy can be neither sealed nor verified until the entry is fixed. A sealed policy no longer verifies when the values decoded now differ from the values it was sealed over (for example `package_name` or `signing_digests` that the earlier decoder ignored): the SO must review it and seal it again. Mixed key spellings alone do not decide this.