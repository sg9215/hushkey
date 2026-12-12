# Contributing

Thanks for improving hushkey.

## Development setup

```bash
git clone https://github.com/sg9215/hushkey.git
cd hushkey
cd tests && python3 -m unittest discover -v   # 96 tests, no deps
```

Python 3.10+, standard library only - please keep it that way. New
dependencies are a design smell here: the single-file zero-dependency
property is part of the security story (nothing to install, nothing to
trust, no supply chain).

## Ground rules

- **Security first**: any change to scrubbing, drawer validation or
  env handling must come with adversarial tests. A PR that weakens a
  check to make a test pass will be declined.
- **Determinism**: no timestamps, no randomness, no dict-order
  dependence in outputs. CI byte-replays the committed example
  artifacts - if your change alters them, regenerate them with
  `bash examples/make-examples.sh` and commit both together, with an
  explanation of what changed and why.
- **Fail closed**: new inputs and edge cases should refuse loudly
  rather than guess.
- **Exit codes are a contract**: 0/2/3/4 for audit, child/124/125/126/
  127 for exec. If you need a new code, document it in
  references/finding-codes.md and the README first.
- **No secrets in fixtures**: test credentials must contain the
  `TESTTEST` marker (the publish-time secret scan refuses anything
  else), and PEM fixtures use the `-----BEGIN TESTTEST ... PRIVATE
  KEY-----` form so they are recognizably inert.

## Conventional workflow

1. Fork, branch (`feat/...`, `fix/...`), change.
2. Add or extend tests - including an adversarial case for the
   behavior you touched.
3. Run the suite and the example replay (see above).
4. Open a PR describing the change, the tests, and the security
   implications.

For vulnerabilities, see [SECURITY.md](SECURITY.md) - do not open
public issues.
