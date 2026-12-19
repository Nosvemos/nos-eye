# Security policy

## Supported versions

nos-eye has no release yet. Fixes go to the `main` branch only.

## Reporting a vulnerability

Report a vulnerability in private. Do not open a public issue for it.

Use GitHub's private reporting: on the repository page, open **Security**, then **Report a vulnerability**. If that button is missing, open an issue that says only that you have a security report, with no details, and wait for a private channel.

Please include:

- what the problem is and what an attacker gains from it,
- the steps or a small test case that shows it,
- the version (`nos-eye --version`) or commit, and your operating system.

Use `example.com`, invented names, and placeholder keys in the report. Do not include real scan results, real people's data, or real API keys.

This is a project maintained in spare time. Expect a first answer within a week. Fixes are published with credit to the reporter, unless you ask not to be named.

## What counts

nos-eye reads data from many outside sources and runs on its user's machine, so these are in scope:

- **Requests to places they must not go.** A way to make the network gateway contact a private, loopback, or link-local address, or a host a source does not declare: through a redirect, a DNS answer, or a crafted input.
- **Checks without authorization.** A way to make an active or vulnerability check run on a domain that is not marked authorized in the case scope.
- **Leaked secrets.** An API key or token that reaches the database, a log, a report, an error message, or the terminal.
- **Untrusted text that becomes code.** Data from a source that runs as script in the HTML report or the web UI, as a formula in a CSV export, or as control sequences in the terminal.
- **The local web UI driven from outside.** A way for another website, or another machine, to read from or act on the web UI: getting past the loopback binding, the `Host` check, or the CSRF protection.
- **Local file access.** A way for scan data to make nos-eye read or write files it should not.

## What does not count

- Vulnerabilities in the sites or services nos-eye queries. Report those to their owners.
- What someone could do by misusing the tool against a target they are not allowed to assess. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).
- Attacks that need an attacker who already controls the user's account or machine, such as editing the database file or the environment.
- A source returning wrong or outdated data. That is a bug; open a normal issue.

## How nos-eye protects its user

- Every request goes through one gateway. It resolves names itself, connects to the address it checked, refuses non-public addresses, follows redirects only by its own rules, and caps response size and time.
- API keys are read from the environment or a local `.env` file. They are never stored, and they are redacted from messages and logs.
- The web UI binds to `127.0.0.1` only, checks the `Host` header, requires a CSRF token for every change, and sends a strict content security policy.
- Text from sources is escaped in HTML, neutralized in CSV, and stripped of control characters in the terminal.
- Raw responses are not stored.
