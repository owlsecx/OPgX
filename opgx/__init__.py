# OPgX — Offline PostgreSQL Configuration Auditor
# Audits a PostgreSQL cluster off disk and read-only: parsers for
# postgresql.conf (+ auto.conf), pg_hba.conf and pg_ident.conf build a
# cluster model, then check listen_addresses / network exposure, TLS
# (ssl, ciphers, cert perms), authentication methods in pg_hba (trust /
# password / md5 / scram / peer), host-based access rules, replication,
# logging and pgAudit, and config/data file permissions. Maps findings
# to the CIS PostgreSQL Benchmark, CWE and MITRE ATT&CK with a score,
# an A–F grade, a hardened template and TXT / MD / JSON / CSV / SARIF
# export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
