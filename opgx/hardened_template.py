from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATE
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATE = """# ── OPgX hardened baseline (PostgreSQL 14+) ──────────────────
# postgresql.conf
listen_addresses = 'localhost,10.0.0.5'      # never '*' on untrusted networks
port = 5432
ssl = on
ssl_cert_file = '/etc/postgresql/tls/server.crt'
ssl_key_file  = '/etc/postgresql/tls/server.key'   # chmod 600, owner postgres
ssl_ca_file   = '/etc/postgresql/tls/root.crt'
ssl_min_protocol_version = 'TLSv1.2'
ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES:!RC4'
ssl_prefer_server_ciphers = on
password_encryption = 'scram-sha-256'
authentication_timeout = 30s
unix_socket_permissions = 0770
idle_in_transaction_session_timeout = '10min'
tcp_keepalives_idle = 60
logging_collector = on
log_destination = 'csvlog'
log_file_mode = 0600
log_connections = on
log_disconnections = on
log_statement = 'ddl'
log_line_prefix = '%m [%p] %q%u@%d %h %a '
log_lock_waits = on
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'ddl,role'
pgaudit.log_parameter = off

# pg_hba.conf  (first match wins — most specific first)
# local   all          postgres                    peer
# local   all          all                         scram-sha-256
# host    all          all        127.0.0.1/32     scram-sha-256
# hostssl app          app_rw     10.20.0.0/24     scram-sha-256
# hostssl replication  replicator 10.0.0.9/32      scram-sha-256
# hostssl all          dba        10.30.0.10/32    cert clientcert=verify-full
# host    all          all        0.0.0.0/0        reject
# host    all          all        ::/0             reject
"""
