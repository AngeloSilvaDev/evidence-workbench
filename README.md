# Cyber AI Assistant · Evidence Workbench

[![Tests](https://github.com/PROLX368/evidence-workbench/actions/workflows/tests.yml/badge.svg)](https://github.com/PROLX368/evidence-workbench/actions/workflows/tests.yml)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)

Evidence Workbench helps a local operator review OpenSSH authentication logs and previously collected Nmap XML inventories. Import a file, inspect the observations behind a finding and export the report in Markdown. The Portuguese-language dashboard runs offline.

## Install and run

Use Python 3.11 or later and an unprivileged account on Linux.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m dashboard.app
```

Enter a credential of at least 32 characters at the hidden prompt. Open `http://127.0.0.1:5001` and sign in with that credential. Keep the service on loopback. To choose a different local port, pass `--port` at startup.

## Review a case

1. Download the example SSH log from the dashboard and upload it. Inspect the lines supporting the correlation between failures and a successful login.
2. Import `examples/inventory.xml` and review the observed services. An open port alone cannot confirm a vulnerability.
3. Export the Markdown report. History lists up to 100 reports per page. Search a literal part of a filename, select a severity, and use the page links. The dashboard counts only the displayed page. Search parameters can remain in browser history and local server logs.
4. To delete a report, open its deletion control and confirm the operation. The audit trail retains the event.

## Architecture

```mermaid
flowchart LR
    Operator --> Browser --> Flask
    Flask --> Access[Session and origin checks]
    Flask --> Parser[SSH or XML parser]
    Parser --> Report[Markdown report]
    Report --> Store[(SQLite reports and audit events)]
```

Uploads are processed locally within the application process. Raw uploads are discarded after analysis. Reports can contain excerpts from the original evidence. Keep the original evidence separately when case retention or forensic custody matters. Treat risk labels and SSH alerts as hypotheses for review.

## Data and access

The default database is `data/defensive/reports.sqlite3`. Set `CYBERAI_SSH_DATA_DIR` to select another private directory. An operator session expires after eight hours. Signing out revokes access immediately. Five failed sign-in attempts temporarily limit further attempts for up to 60 seconds.

The `audit_events` table records the UTC time, pseudonymous session identifier, action, scope, approval, outcome and internal report ID. Inspect it locally with a SQLite client. Protect the database and any backups with operating-system access controls.

## Evidence and interpretation

For new uploads, the dashboard stores the SHA-256 of the exact uploaded bytes, byte count and parser ID in the same transaction as the report and audit event. Open **Verificar origem do relatório** or download the Markdown to compare the digest to a separately retained original using `sha256sum`. A digest in the same local database cannot attest to authorship or provide independent custody. Historical reports remain readable with an explicit indication when provenance was unavailable. Deleting a report also deletes its provenance row.

The SSH parser groups comparable timestamps, checks a ten-minute window for five explicit failures per source, and requires the same source and account for a failure followed by success. A source with no usable failure timestamps retains a low-priority file count warning. Syslog dates without a year are compared in a fixed year, so year boundaries require manual review. A successful retry after a typo can still trigger an alert, and a distributed pattern can escape a per-source rule. Run `python benchmark_ssh.py` for nine synthetic examples with review-priority labels. These inputs illustrate limitations and provide regression measurements.

## HTTP interface

All report operations require the operator cookie. Submit POST forms from the same loopback origin.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/login` | Sign in with the `token` field |
| GET | `/?q=demo&severity=MEDIUM&page=1` | Search filenames, using optional filters |
| GET | `/example` | Download the sample SSH log |
| POST | `/analyze` | Submit one multipart `file`, up to 8 MiB |
| GET | `/reports/<uuid>` | Review the analysis and available provenance |
| GET | `/reports/<uuid>/download` | Export Markdown |
| POST | `/reports/<uuid>/delete` | Submit the session-bound confirmation within five minutes |
| POST | `/logout` | Revoke this session |

## Tests

```sh
python -m unittest discover -s tests -v
```

The suite uses synthetic inputs and temporary databases. It exercises parser behavior, session controls, authenticated imports, pagination, persistence after application recreation and report deletion. Detection accuracy on operational traffic requires separate evaluation.


For browser acceptance testing, run the following in a separate developer environment after installing the application dependencies. The smoke test starts its own ephemeral loopback server, seeds a temporary database, checks login, upload, export, filtering, pagination, mobile width and logout, then shuts down.

```sh
python -m pip install playwright==1.55.0
python -m playwright install chromium
python browser_smoke.py
```

The Linux CPython 3.14 lock file records the exact wheels used in the local acceptance run. Install those packages with `python -m pip install --require-hashes -r requirements-linux-py314.lock` on a compatible x86-64 system. Other supported systems can use `requirements.txt`.

## Scope

This standalone defensive edition of Cyber AI Assistant uses Flask, Jinja, SQLite and defusedxml. It accepts previously collected evidence. All demonstration files shipped with this edition are synthetic.


## Version

0.1.0

## Screenshot

![Evidence Workbench after analyzing a synthetic SSH log](docs/evidence-workbench.png)

## Local verification

31 tests passed. Chromium also passed sign-in, synthetic file upload, export, filtering, pagination, mobile width and sign-out. Results were recorded on Python 3.14 with disposable data and network isolation.

## Author

Angelo Lucas · [PROLX368](https://github.com/PROLX368)
