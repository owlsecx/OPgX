from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Server parameters (GUCs) understood by PostgreSQL 12 – 17.
KNOWN_GUCS: Set[str] = set("""
data_directory config_file hba_file ident_file external_pid_file listen_addresses port
max_connections reserved_connections superuser_reserved_connections unix_socket_directories
unix_socket_group unix_socket_permissions bonjour bonjour_name tcp_keepalives_idle
tcp_keepalives_interval tcp_keepalives_count tcp_user_timeout client_connection_check_interval
authentication_timeout password_encryption scram_iterations db_user_namespace krb_server_keyfile
krb_caseins_users gss_accept_delegation ssl ssl_ca_file ssl_cert_file ssl_crl_file ssl_crl_dir
ssl_key_file ssl_ciphers ssl_prefer_server_ciphers ssl_ecdh_curve ssl_groups ssl_min_protocol_version
ssl_max_protocol_version ssl_dh_params_file ssl_passphrase_command
ssl_passphrase_command_supports_reload ssl_library shared_buffers huge_pages huge_page_size
temp_buffers max_prepared_transactions work_mem hash_mem_multiplier maintenance_work_mem
autovacuum_work_mem logical_decoding_work_mem max_stack_depth shared_memory_type
dynamic_shared_memory_type min_dynamic_shared_memory temp_file_limit max_files_per_process
vacuum_cost_delay vacuum_cost_page_hit vacuum_cost_page_miss vacuum_cost_page_dirty
vacuum_cost_limit vacuum_buffer_usage_limit bgwriter_delay bgwriter_lru_maxpages
bgwriter_lru_multiplier bgwriter_flush_after backend_flush_after effective_io_concurrency
maintenance_io_concurrency max_worker_processes max_parallel_workers_per_gather
max_parallel_maintenance_workers max_parallel_workers parallel_leader_participation
old_snapshot_threshold wal_level fsync synchronous_commit wal_sync_method full_page_writes
wal_log_hints wal_compression wal_init_zero wal_recycle wal_buffers wal_writer_delay
wal_writer_flush_after wal_skip_threshold commit_delay commit_siblings checkpoint_timeout
checkpoint_completion_target checkpoint_flush_after checkpoint_warning max_wal_size min_wal_size
archive_mode archive_library archive_command archive_timeout restore_command
archive_cleanup_command recovery_end_command recovery_target_name recovery_target_time
recovery_target_xid recovery_target_lsn recovery_target_inclusive recovery_target_timeline
recovery_target_action recovery_target recovery_prefetch wal_decode_buffer_size
recovery_init_sync_method summarize_wal wal_summary_keep_time
max_wal_senders max_replication_slots wal_keep_size max_slot_wal_keep_size wal_sender_timeout
track_commit_timestamp synchronous_standby_names vacuum_defer_cleanup_age primary_conninfo
primary_slot_name promote_trigger_file hot_standby max_standby_archive_delay
max_standby_streaming_delay wal_receiver_create_temp_slot wal_receiver_status_interval
hot_standby_feedback wal_receiver_timeout wal_retrieve_retry_interval recovery_min_apply_delay
sync_replication_slots synchronized_standby_slots
max_logical_replication_workers max_sync_workers_per_subscription
max_parallel_apply_workers_per_subscription enable_async_append enable_bitmapscan
enable_gathermerge enable_hashagg enable_hashjoin enable_incremental_sort enable_indexscan
enable_indexonlyscan enable_material enable_memoize enable_mergejoin enable_nestloop
enable_parallel_append enable_parallel_hash enable_partition_pruning enable_partitionwise_join
enable_partitionwise_aggregate enable_presorted_aggregate enable_seqscan enable_sort
enable_tidscan enable_group_by_reordering seq_page_cost random_page_cost cpu_tuple_cost
cpu_index_tuple_cost cpu_operator_cost parallel_setup_cost parallel_tuple_cost
min_parallel_table_scan_size min_parallel_index_scan_size effective_cache_size jit_above_cost
jit_inline_above_cost jit_optimize_above_cost geqo geqo_threshold geqo_effort geqo_pool_size
geqo_generations geqo_selection_bias geqo_seed default_statistics_target constraint_exclusion
cursor_tuple_fraction from_collapse_limit jit join_collapse_limit plan_cache_mode
recursive_worktable_factor log_destination logging_collector log_directory log_filename
log_file_mode log_rotation_age log_rotation_size log_truncate_on_rotation syslog_facility
syslog_ident syslog_sequence_numbers syslog_split_messages event_source
log_min_messages log_min_error_statement log_min_duration_statement log_min_duration_sample
log_statement_sample_rate log_transaction_sample_rate log_startup_progress_interval
debug_print_parse debug_print_rewritten debug_print_plan debug_pretty_print
log_autovacuum_min_duration log_checkpoints log_connections log_disconnections log_duration
log_error_verbosity log_hostname log_line_prefix log_lock_waits log_recovery_conflict_waits
log_parameter_max_length log_parameter_max_length_on_error log_statement log_replication_commands
log_temp_files log_timezone cluster_name update_process_title track_activities
track_activity_query_size track_counts track_io_timing track_wal_io_timing track_functions
stats_fetch_consistency compute_query_id log_statement_stats log_parser_stats log_planner_stats
log_executor_stats autovacuum autovacuum_max_workers autovacuum_naptime
autovacuum_vacuum_threshold autovacuum_vacuum_insert_threshold autovacuum_analyze_threshold
autovacuum_vacuum_scale_factor autovacuum_vacuum_insert_scale_factor
autovacuum_analyze_scale_factor autovacuum_freeze_max_age autovacuum_multixact_freeze_max_age
autovacuum_vacuum_cost_delay autovacuum_vacuum_cost_limit client_min_messages search_path
row_security default_table_access_method default_tablespace default_toast_compression
temp_tablespaces check_function_bodies default_transaction_isolation
default_transaction_read_only default_transaction_deferrable session_replication_role
statement_timeout lock_timeout idle_in_transaction_session_timeout idle_session_timeout
transaction_timeout vacuum_freeze_table_age vacuum_freeze_min_age vacuum_failsafe_age
vacuum_multixact_freeze_table_age vacuum_multixact_freeze_min_age
vacuum_multixact_failsafe_age bytea_output xmlbinary xmloption gin_pending_list_limit
createrole_self_grant event_triggers restrict_nonsystem_relation_kind
datestyle intervalstyle timezone timezone_abbreviations extra_float_digits client_encoding
lc_messages lc_monetary lc_numeric lc_time icu_validation_level default_text_search_config
local_preload_libraries session_preload_libraries shared_preload_libraries jit_provider
dynamic_library_path gin_fuzzy_search_limit deadlock_timeout max_locks_per_transaction
max_pred_locks_per_transaction max_pred_locks_per_relation max_pred_locks_per_page
array_nulls backslash_quote escape_string_warning lo_compat_privileges quote_all_identifiers
standard_conforming_strings synchronize_seqscans transform_null_equals allow_alter_system
exit_on_error restart_after_crash data_sync_retry recovery_init_sync_method
allow_in_place_tablespaces allow_system_table_mods backtrace_functions debug_discard_caches
debug_io_direct debug_parallel_query force_parallel_mode ignore_system_indexes
post_auth_delay pre_auth_delay trace_notify trace_recovery_messages trace_sort trace_locks
trace_lwlocks trace_userlocks trace_lock_oidmin trace_lock_table debug_deadlocks
log_btree_build_stats wal_consistency_checking wal_debug ignore_checksum_failure
zero_damaged_pages ignore_invalid_pages jit_debugging_support jit_dump_bitcode jit_expressions
jit_profiling_support jit_tuple_deforming data_directory_mode stats_temp_directory
vacuum_cleanup_index_scale_factor operator_precedence_warning wal_keep_segments
checkpoint_segments
""".split())

# GUC defaults used when a parameter is absent (PostgreSQL 16 defaults).
_PG_DEFAULTS: Dict[str, str] = {
    "listen_addresses": "localhost", "port": "5432", "ssl": "off",
    "ssl_min_protocol_version": "TLSv1.2", "ssl_ciphers": "HIGH:MEDIUM:+3DES:!aNULL",
    "ssl_prefer_server_ciphers": "on", "ssl_cert_file": "server.crt",
    "ssl_key_file": "server.key", "ssl_ca_file": "", "password_encryption": "scram-sha-256",
    "scram_iterations": "4096", "authentication_timeout": "1min", "db_user_namespace": "off",
    "krb_caseins_users": "off", "logging_collector": "off", "log_connections": "off",
    "log_disconnections": "off", "log_statement": "none", "log_line_prefix": "%m [%p] ",
    "log_file_mode": "0600", "log_min_messages": "warning", "log_min_error_statement": "error",
    "log_destination": "stderr", "log_checkpoints": "on", "log_lock_waits": "off",
    "log_hostname": "off", "shared_preload_libraries": "", "unix_socket_permissions": "0777",
    "max_connections": "100", "statement_timeout": "0",
    "idle_in_transaction_session_timeout": "0", "tcp_keepalives_idle": "0", "fsync": "on",
    "full_page_writes": "on", "row_security": "on", "allow_system_table_mods": "off",
    "ignore_system_indexes": "off", "dynamic_library_path": "$libdir",
    "local_preload_libraries": "", "session_preload_libraries": "", "track_activities": "on",
    "track_counts": "on", "wal_level": "replica", "archive_mode": "off", "archive_command": "",
    "lo_compat_privileges": "off", "data_directory_mode": "0700", "primary_conninfo": "",
    "zero_damaged_pages": "off", "ignore_checksum_failure": "off", "hba_file": "",
    "ident_file": "", "data_directory": "",
}

# Values PostgreSQL accepts as boolean true / false.
_TRUE_WORDS: Set[str] = {"on", "true", "yes", "1", "t", "y", "tr", "tru", "ye"}
_FALSE_WORDS: Set[str] = {"off", "false", "no", "0", "f", "n", "fa", "fal", "fals", "of"}

HBA_TYPES: Set[str] = {"local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"}
HBA_METHODS: Set[str] = {"trust", "reject", "scram-sha-256", "md5", "password", "gss", "sspi",
                         "ident", "peer", "ldap", "radius", "cert", "pam", "bsd", "oauth"}
_STRONG_METHODS: Set[str] = {"scram-sha-256", "cert", "gss", "sspi"}
_PASSWORD_RELAY: Set[str] = {"ldap", "radius", "pam", "bsd"}
_SUPERUSERS: Set[str] = {"postgres", "pgsql", "root", "admin", "rdsadmin", "azure_superuser",
                         "cloudsqladmin", "supabase_admin", "enterprisedb"}

_TLS_ORDER: Dict[str, int] = {"": 0, "sslv3": 1, "tlsv1": 2, "tlsv1.1": 3, "tlsv1.2": 4,
                              "tlsv1.3": 5}

_WEAK_CIPHER_RE = re.compile(r"(^|[:+\s,])(?!!|-)[A-Za-z0-9-]*(NULL|EXPORT|EXP|RC4|DES|3DES|MD5|"
                             r"aNULL|eNULL|ADH|AECDH|LOW|SEED|IDEA|RC2|PSK)\b")
_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")

_SECRET_RE = re.compile(r"(?i)\b(password|passwd|pwd|sslpassword|secret|token)\s*=\s*('[^']*'|\S+)")
