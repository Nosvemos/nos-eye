# Releasing nos-eye

A release is a version number, a tag, and a GitHub release. Publishing the GitHub release runs [`.github/workflows/release.yml`](../.github/workflows/release.yml), which builds the package and uploads it to PyPI. It also attaches the wheel and the sdist to the GitHub release, so the package can be installed from there too.

## One-time setup on PyPI

The upload uses [trusted publishing](https://docs.pypi.org/trusted-publishers/): PyPI trusts this repository's release workflow, so no API token is stored in GitHub. Until this is set up, the `Publish to PyPI` job fails and nothing is uploaded.

1. Sign in at <https://pypi.org> and open **Your account → Publishing**.
2. Under **Add a new pending publisher**, choose **GitHub** and enter:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `nos-eye` |
   | Owner | `Nosvemos` |
   | Repository name | `nos-eye` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

   If PyPI says the name is taken, choose another name and change `name` in `pyproject.toml` and the URL in `release.yml` to match.
3. In the GitHub repository, open **Settings → Environments** and create an environment named `pypi`. Adding yourself as a required reviewer makes every upload wait for your approval.

## Making a release

1. Set the version in `src/nos_eye/__init__.py`, for example `0.1.0`. PyPI never accepts the same version twice.
2. In `CHANGELOG.md`, rename `Unreleased` to the version and the date, and start a new `Unreleased` section above it.
3. Run the checks from [AGENTS.md](../AGENTS.md), then build and try the package:

   ```powershell
   python -m pip install build twine
   python -m build
   python -m twine check --strict dist/*
   ```

4. Commit, merge to `main`, and wait for CI to pass.
5. Create a GitHub release whose tag is `v` plus the version, for example `v0.1.0`. The workflow stops if the tag and the version differ.
6. When the workflow has finished, check the page at <https://pypi.org/project/nos-eye/> and install it in a clean environment:

   ```powershell
   pipx install nos-eye
   nos-eye --version
   ```

## What is in the package

The wheel holds the Python code and its data files: the database migrations, the site list, the dork sets, the report template, and the built web UI from `src/nos_eye/web/static/app`. The web UI is not built during a release; CI already fails when the committed build does not match `frontend/`.

Tests, tools, and `frontend/` are not installed.
