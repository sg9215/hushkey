# Drawer format

The drawer is a small JSON file - by default `~/.hushkey/drawer.json` -
that maps profile names to secret **references**. It never contains
secret values; that is enforced at load time, not by convention.

## Schema

```json
{
  "version": 1,
  "profiles": {
    "github": {
      "source": "env:GITHUB_TOKEN",
      "inject_as": "GITHUB_TOKEN"
    },
    "openai": {
      "source": "file:~/.hushkey/openai.key",
      "inject_as": "OPENAI_API_KEY"
    }
  }
}
```

| Field | Meaning | Validation |
|---|---|---|
| `version` | schema version | must be exactly `1` |
| `profiles` | name -> reference map | object, 1..64 entries |
| `source` | where the secret lives | `env:VAR_NAME` or `file:/path` (tilde-expanded) |
| `inject_as` | environment variable the child receives it in | `[A-Za-z_][A-Za-z0-9_]{0,63}` |

Profile names are lowercase kebab-case, at most 32 chars.

## Fail-closed rules (all enforced at load time)

- The file must exist, be valid UTF-8 JSON, and be at most 64 KiB.
- `version` must be `1`; anything else is refused.
- `profiles` must be a non-empty object with at most 64 entries.
- Each profile must have exactly the two documented keys - unknown or
  missing fields are refused. This is what structurally prevents the
  drawer from becoming a place where secrets get stored "just this
  once": there is no field a value could hide in.
- `source` must parse as a reference. A literal secret (any string that
  is not `env:`/`file:`) is refused with an explanation.
- `env:` variable names and `inject_as` must be legal environment
  variable names.

## Resolution

- `env:VAR` - the value of `VAR` in hushkey's own environment. Missing
  or empty is an error (exit 125 for `exec`; for `audit` the profile is
  reported as unresolved and skipped, because an unreadable secret
  cannot have leaked).
- `file:PATH` - the file's bytes, with trailing `\r\n` stripped for
  injection. Missing file, unreadable file, empty file or a file larger
  than 1 MiB are errors.

Values are read at run time, held in memory only, and never written to
disk or printed. Error messages name the profile and the *reference*
("environment variable GITHUB_TOKEN is not set"), never the value.

## Permissions

`hushkey init` creates the drawer with mode `0600` (and its parent
directory with `0700`) using an atomic write that refuses to overwrite
an existing drawer. If a drawer's permissions are looser than `0600`,
hushkey warns on stderr but continues - the drawer holds references,
not secrets, so loose permissions are a hygiene issue rather than a
leak. Tighten it anyway: `chmod 600 ~/.hushkey/drawer.json`.

## Sizes and bounds

| Bound | Value |
|---|---|
| drawer file | 64 KiB |
| profiles | 64 |
| secret file | 1 MiB |
| inject variable name | 64 chars |
