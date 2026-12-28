# Contributing

Thanks for your interest in improving compose-audit!

## Ground rules

* Open an issue first for larger changes or new rules so the approach can
  be discussed.
* Rule IDs (`CA001`...) and names are stable; never reuse a retired ID.
* Every rule change needs tests for both a finding and a near miss that
  must stay clean.
* Never put real secrets in fixtures; use obvious placeholders and
  documentation names (`example.com`, 192.0.2.0/24, 2001:db8::/32).
* Findings must not echo secret values.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest --cov
ruff check . && ruff format --check .
mypy
```

## Commit and PR style

* Write descriptive commit messages in the imperative mood.
* Update `CHANGELOG.md` under `[Unreleased]`.
