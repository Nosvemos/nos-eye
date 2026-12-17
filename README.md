# nos-eye

nos-eye is an evidence-based OSINT tool. You give it a domain, IP address, username, or email address. It queries open sources and official APIs, stores every finding with its source, time, URL, and confidence, and shows how the findings relate.

- Every finding has evidence.
- "Not found" and "could not check" are kept apart. A source that blocks the tool or fails is never shown as "no result".
- Each source declares its rate limit, storage permission, and commercial-use rule, and the tool enforces them.

See [docs/PLAN.md](docs/PLAN.md) for scope, design, and the phase plan, and [AGENTS.md](AGENTS.md) for the working rules.

## Status

Phase 0 (project skeleton). The command line only prints its version so far.

## Requirements

- Python 3.12 or newer
- git (used by the language check)

## Install for development

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Linux or macOS:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```sh
nos-eye --version
```

## Checks

All of these must pass before a phase is finished. CI runs them on Windows and Linux.

```sh
ruff check .
ruff format --check .
mypy --strict src
python tools/check_language.py
pytest
```

`pytest` skips tests marked `live`, which send real network requests. Run them manually with `pytest -m live`.

## Configuration

API keys are read from environment variables. `.env.example` lists them; never commit a real key.

## License

No license has been chosen yet.
