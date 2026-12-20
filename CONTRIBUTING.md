# Contributing to nos-eye

Issues and pull requests are welcome. This page covers what a change needs; [AGENTS.md](AGENTS.md) has the full working rules, which apply to human and AI contributors alike.

## Before you start

- Read [docs/PLAN.md](docs/PLAN.md): it describes what nos-eye is meant to do and why.
- For anything larger than a small fix, open an issue first so the approach can be agreed.
- nos-eye has hard limits on what it may do, listed under "Hard limits" in AGENTS.md. Pull requests that cross them are not accepted, even as an option that is off by default.
- Everything in the repository is in English.

## Setting up

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Checks

Run these before you open a pull request. CI runs the same ones.

```powershell
ruff check .
ruff format --check .
mypy --strict src
python tools/check_language.py
pytest
```

Unit tests never touch the network. Do not scan real people while developing: use `example.com` and invented names.

The web UI lives in `frontend/`. After changing it, run `npm ci` and `npm run build` there and commit the rebuilt files; CI fails when they do not match.

## Adding a source

Follow "Adding a source" in AGENTS.md: read the source's API documentation and terms of use first, and record its rate limit, storage permission and commercial-use rule in [docs/sources.md](docs/sources.md).

## Pull requests

- One topic per pull request, with tests for the change.
- Add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.

## Security problems

Report vulnerabilities privately through [a security advisory](https://github.com/Nosvemos/nos-eye/security/advisories/new), not in a public issue.

## Code of conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
