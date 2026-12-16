<h1 align="center">🦉 OPgX</h1>

<p align="center"><b>Offline PostgreSQL Configuration Auditor</b><br/>
postgresql.conf · auto.conf · pg_hba.conf · pg_ident.conf · TLS · auth · HBA · replication · pgAudit</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPgX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only databases you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OPgX audits a PostgreSQL cluster from its configuration on disk, strictly
read-only. Parsers for `postgresql.conf` (and `postgresql.auto.conf`),
`pg_hba.conf` and `pg_ident.conf` build a cluster model, which is then checked
for `listen_addresses` / network exposure, TLS (`ssl`, ciphers, certificate
permissions), authentication (`password_encryption`, md5 vs scram-sha-256),
host-based access rules in `pg_hba` (`trust` / `password` / `md5` / `peer` and
overly broad CIDRs), replication, logging and pgAudit, and config / data file
permissions. Each finding maps to the CIS PostgreSQL Benchmark, a CWE and a
MITRE ATT&CK technique, is scored into an A–F grade, and exports as TXT /
Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

`pg_hba.conf` is where PostgreSQL security is won or lost — one `host all all
0.0.0.0/0 trust` line is a full compromise — and `postgresql.conf` adds TLS off,
md5 instead of scram, and no logging. The rules interact (an `auto.conf`
overrides the main file; a `hostssl` vs `host` matters), so I wanted one offline
tool that parses all of it the way the server does, checks it against the CIS
benchmark, and grades the cluster with the hardened config to fix it.

## ✨ Features

- **Parsers** — `postgresql.conf` (+ `auto.conf` overrides), `pg_hba.conf`, `pg_ident.conf`
- **Network** — `listen_addresses`, port, exposure
- **TLS** — `ssl`, cipher suites, certificate / key permissions
- **Authentication** — `password_encryption` (md5 vs scram-sha-256), methods
- **pg_hba** — `trust` / `password` / `md5` / `peer`, broad CIDRs, replication lines
- **Replication**, **logging**, **pgAudit**
- **Permissions** — config & data directory ownership / mode
- **Framework mapping** — CIS PostgreSQL Benchmark + CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery, include handling
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened template** (`--template`), rule catalogue, **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPgX.git
cd OPgX
pip install .          # installs the `OPgX` command
# or: python3 -m opgx
```

## 🚀 Usage

```bash
OPgX                                             # interactive menu
OPgX --demo                                      # insecure sample cluster
OPgX --conf /etc/postgresql/16/main/postgresql.conf --hba .../pg_hba.conf
OPgX --root ./rootfs --scan                      # audit an extracted tree
OPgX --conf postgresql.conf --hba pg_hba.conf --format sarif -o out.sarif --fail-on high
OPgX --template | --explain PGX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`opgx/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `postgresql_conf_parser`, `pg_hba_parser`,
`pg_ident_parser`, `cluster_model`, `checks_postgresql`, `checks_hba`,
`discovery`, `scoring`, `rendering`, `exports`, `save_clipboard`,
`demo_selftest`, `hardened_template`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
