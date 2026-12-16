from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import re

from .cluster_model import Cluster, listen_class
from .config import CONFIG
from .knowledge_base import KNOWN_GUCS, _FALSE_WORDS, _SECRET_RE, _TEMP_DIRS, _TLS_ORDER, _WEAK_CIPHER_RE
from .path_helpers import file_mode, is_world_readable, is_world_writable, mask_secrets, mode_str, parse_duration_ms, parse_octal, split_list
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — postgresql.conf
# ═══════════════════════════════════════════════════════════════


def check_network(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    la = c.get("listen_addresses")
    lc = listen_class(la)
    f, ln = c.where("listen_addresses")
    if lc == "any":
        if not c.bool("ssl"):
            out.append(finding("PGX-001", evidence=c.evidence("listen_addresses") + ", " +
                               c.evidence("ssl"), file=f, line=ln))
        else:
            out.append(finding("PGX-002", evidence=c.evidence("listen_addresses"), file=f, line=ln))
    elif lc in ("specific",) and not c.bool("ssl"):
        out.append(finding("PGX-001", evidence=c.evidence("listen_addresses") + " (public address), " +
                           c.evidence("ssl"), file=f, line=ln, severity="high",
                           title="Public listen address with TLS disabled"))
    elif lc in ("loopback", "none"):
        out.append(finding("PGX-003", evidence=c.evidence("listen_addresses"), file=f, line=ln))
    if lc in ("any", "specific") and c.get("port").strip() == "5432":
        pf, pl = c.where("port")
        out.append(finding("PGX-004", evidence=c.evidence("port"), file=pf, line=pl))
    sp = parse_octal(c.get("unix_socket_permissions"))
    if sp is not None and sp & 0o006:
        sf, sl = c.where("unix_socket_permissions")
        hba_local_weak = False
        if cl.hba:
            for r in cl.hba.valid():
                if r.type == "local" and r.method == "trust":
                    hba_local_weak = True
        sev = "high" if hba_local_weak else ("medium" if c.is_set("unix_socket_permissions") else "low")
        out.append(finding("PGX-005", evidence="unix_socket_permissions = " + oct(sp)[2:].zfill(4) +
                           (" + local trust in pg_hba" if hba_local_weak else
                            ("" if c.is_set("unix_socket_permissions") else " (default)")),
                           file=sf, line=sl, severity=sev))
    idle = parse_duration_ms(c.get("idle_in_transaction_session_timeout"), "ms") or 0
    ka = parse_duration_ms(c.get("tcp_keepalives_idle"), "s") or 0
    if lc in ("any", "specific", "private") and idle <= 0 and ka <= 0:
        out.append(finding("PGX-006", evidence="idle_in_transaction_session_timeout=" +
                           c.get("idle_in_transaction_session_timeout") + ", tcp_keepalives_idle=" +
                           c.get("tcp_keepalives_idle"), file=c.display))
    return out

def check_tls(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    f, ln = c.where("ssl")
    lc = listen_class(c.get("listen_addresses"))
    if not c.bool("ssl"):
        sev = "high" if lc in ("any", "specific", "private") else "low"
        out.append(finding("PGX-010", evidence=c.evidence("ssl") +
                           ("" if sev == "high" else " (loopback-only listener)"),
                           file=f, line=ln, severity=sev))
        return out
    weak = False
    mp = c.get("ssl_min_protocol_version").strip().lower()
    if _TLS_ORDER.get(mp, 4) < 4:
        mf, ml = c.where("ssl_min_protocol_version")
        out.append(finding("PGX-011", evidence=c.evidence("ssl_min_protocol_version"), file=mf, line=ml))
        weak = True
    mx = c.get("ssl_max_protocol_version").strip().lower()
    if mx and _TLS_ORDER.get(mx, 5) < 4:
        mf, ml = c.where("ssl_max_protocol_version")
        out.append(finding("PGX-011", evidence=c.evidence("ssl_max_protocol_version") +
                           " caps TLS below 1.2", file=mf, line=ml,
                           title="ssl_max_protocol_version below TLSv1.2"))
        weak = True
    ci = c.get("ssl_ciphers")
    wm = _WEAK_CIPHER_RE.search(ci) if c.is_set("ssl_ciphers") else None
    if wm and not re.search(r"!" + re.escape(wm.group(2)) + r"\b", ci):
        cf, cln = c.where("ssl_ciphers")
        out.append(finding("PGX-012", evidence=c.evidence("ssl_ciphers") + " — enables " + wm.group(2),
                           file=cf, line=cln))
        weak = True
    if c.is_set("ssl_prefer_server_ciphers") and not c.bool("ssl_prefer_server_ciphers"):
        pf, pl = c.where("ssl_prefer_server_ciphers")
        out.append(finding("PGX-016", evidence=c.evidence("ssl_prefer_server_ciphers"), file=pf, line=pl))
    for key in ("ssl_cert_file", "ssl_key_file"):
        rp = c.resolve(c.get(key))
        kf, kl = c.where(key)
        if not rp.is_file():
            out.append(finding("PGX-013", evidence=key + " → " + cl.ctx.display(rp) + " not found",
                               file=kf, line=kl, severity="low" if not c.is_set(key) else "medium"))
        elif key == "ssl_key_file" and CONFIG.get("check_perms", True):
            m = file_mode(rp)
            try:
                uid = rp.stat().st_uid
            except OSError:
                uid = -1
            if m is not None and ((uid == 0 and m & 0o037) or (uid != 0 and m & 0o077)):
                out.append(finding("PGX-014", evidence=cl.ctx.display(rp) + " mode " + mode_str(rp),
                                   file=kf, line=kl))
    if not c.get("ssl_ca_file"):
        uses_cert = bool(cl.hba and any(r.method == "cert" or "clientcert" in r.options
                                        for r in cl.hba.valid()))
        out.append(finding("PGX-015", evidence="ssl_ca_file not set" +
                           (" but pg_hba uses cert/clientcert" if uses_cert else ""),
                           file=c.display, severity="medium" if uses_cert else "low"))
    ppc = c.get("ssl_passphrase_command")
    if ppc and re.search(r"\b(echo|printf)\b", ppc):
        pf, pl = c.where("ssl_passphrase_command")
        out.append(finding("PGX-018", evidence="ssl_passphrase_command = '" + mask_secrets(ppc)[:60] + "'",
                           file=pf, line=pl, title="ssl_passphrase_command echoes a literal secret"))
    if not weak:
        out.append(finding("PGX-017", evidence="ssl=on, min protocol " +
                           c.get("ssl_min_protocol_version"), file=f, line=ln))
    return out

def check_auth(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    pe = c.get("password_encryption").strip().lower()
    f, ln = c.where("password_encryption")
    if pe in ("md5", "on", "true"):
        out.append(finding("PGX-020", evidence=c.evidence("password_encryption"), file=f, line=ln))
    elif pe in ("off", "false", "plain", "unencrypted"):
        out.append(finding("PGX-021", evidence=c.evidence("password_encryption"), file=f, line=ln))
    elif pe == "scram-sha-256":
        out.append(finding("PGX-026", evidence=c.evidence("password_encryption"), file=f, line=ln))
    try:
        it = int(c.get("scram_iterations"))
        if it < 4096:
            sf, sl = c.where("scram_iterations")
            out.append(finding("PGX-022", evidence=c.evidence("scram_iterations"), file=sf, line=sl))
    except ValueError:
        pass
    at = parse_duration_ms(c.get("authentication_timeout"), "s")
    if at is not None and at > 120000:
        af, al = c.where("authentication_timeout")
        out.append(finding("PGX-023", evidence=c.evidence("authentication_timeout"), file=af, line=al))
    if c.bool("db_user_namespace"):
        df, dl = c.where("db_user_namespace")
        out.append(finding("PGX-024", evidence=c.evidence("db_user_namespace"), file=df, line=dl))
    if c.bool("krb_caseins_users"):
        kf, kl = c.where("krb_caseins_users")
        out.append(finding("PGX-025", evidence=c.evidence("krb_caseins_users"), file=kf, line=kl))
    return out

def check_logging(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    dest = c.get("log_destination").lower()
    if not c.bool("logging_collector") and "syslog" not in dest and "eventlog" not in dest:
        f, ln = c.where("logging_collector")
        out.append(finding("PGX-070", evidence=c.evidence("logging_collector") + ", " +
                           c.evidence("log_destination"), file=f, line=ln))
    if dest.strip() == "stderr" and not c.bool("logging_collector"):
        f, ln = c.where("log_destination")
        out.append(finding("PGX-079", evidence=c.evidence("log_destination"), file=f, line=ln))
    for key, rid in (("log_connections", "PGX-071"), ("log_disconnections", "PGX-072")):
        v = c.get(key).strip().lower()
        if v in _FALSE_WORDS or v == "":
            f, ln = c.where(key)
            out.append(finding(rid, evidence=c.evidence(key), file=f, line=ln))
    ls = c.get("log_statement").strip().lower()
    f, ln = c.where("log_statement")
    if ls == "none":
        out.append(finding("PGX-073", evidence=c.evidence("log_statement"), file=f, line=ln))
    elif ls == "all":
        out.append(finding("PGX-077", evidence=c.evidence("log_statement"), file=f, line=ln))
    lp = c.get("log_line_prefix")
    missing = [x for x in ("%u", "%d", "%h") if x not in lp and not (x == "%h" and "%r" in lp)]
    if missing or not re.search(r"%[mtn]", lp):
        f, ln = c.where("log_line_prefix")
        out.append(finding("PGX-074", evidence=c.evidence("log_line_prefix") + " — missing " +
                           " ".join(missing or ["%m"]), file=f, line=ln))
    lm = parse_octal(c.get("log_file_mode"))
    if lm is not None and lm & 0o077:
        f, ln = c.where("log_file_mode")
        out.append(finding("PGX-075", evidence="log_file_mode = " + oct(lm)[2:].zfill(4), file=f, line=ln,
                           severity="medium" if lm & 0o007 else "low"))
    levels = ["debug5", "debug4", "debug3", "debug2", "debug1", "info", "notice", "warning",
              "error", "log", "fatal", "panic"]
    for key, limit in (("log_min_messages", "warning"), ("log_min_error_statement", "error")):
        v = c.get(key).strip().lower()
        if v in levels and levels.index(v) > levels.index(limit):
            f, ln = c.where(key)
            out.append(finding("PGX-076", evidence=c.evidence(key), file=f, line=ln))
    off = [k for k in ("log_checkpoints", "log_lock_waits") if c.is_set(k) and not c.bool(k)]
    if c.bool("log_hostname"):
        off.append("log_hostname=on")
    if off:
        out.append(finding("PGX-078", evidence=", ".join(off), file=c.display))
    return out

def check_audit(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    libs = [x.strip().lower() for x in split_list(c.get("shared_preload_libraries"))]
    f, ln = c.where("shared_preload_libraries")
    names = [Path(x).name.replace(".so", "") for x in libs]
    if "pgaudit" not in names:
        if CONFIG.get("expect_pgaudit", True):
            out.append(finding("PGX-080", evidence=c.evidence("shared_preload_libraries"), file=f, line=ln))
    else:
        out.append(finding("PGX-083", evidence=c.evidence("shared_preload_libraries"), file=f, line=ln))
        pl = c.raw_get("pgaudit.log")
        if pl is None or pl.strip().lower() in ("", "none"):
            pf, pln = c.where("pgaudit.log")
            out.append(finding("PGX-081", evidence="pgaudit.log = '" + (pl or "") + "'", file=pf, line=pln))
    for key in ("shared_preload_libraries", "local_preload_libraries", "session_preload_libraries"):
        for lib in split_list(c.get(key)):
            if "/" in lib and not lib.startswith("$libdir"):
                lp = cl.ctx.real(lib)
                bad = lib.startswith(_TEMP_DIRS) or (lp.parent.is_dir() and is_world_writable(lp.parent)) \
                    or (lp.exists() and is_world_writable(lp))
                if bad:
                    kf, kl = c.where(key)
                    out.append(finding("PGX-082", evidence=key + " → " + lib, file=kf, line=kl))
    return out

def check_replication_conf(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    pc = c.get("primary_conninfo")
    if pc:
        f, ln = c.where("primary_conninfo")
        if re.search(r"(?i)\bpassword\s*=", pc):
            out.append(finding("PGX-053", evidence="primary_conninfo = '" + mask_secrets(pc) + "'",
                               file=f, line=ln))
        sm = re.search(r"(?i)\bsslmode\s*=\s*'?([a-z-]+)", pc)
        if not sm or sm.group(1).lower() not in ("verify-ca", "verify-full"):
            out.append(finding("PGX-054", evidence="sslmode=" + (sm.group(1) if sm else "(default prefer)"),
                               file=f, line=ln))
    wl = c.get("wal_level").strip().lower()
    if wl == "minimal" and (c.bool("archive_mode") or int(c.get("max_wal_senders") or "10") > 0
                            and c.is_set("max_wal_senders")):
        f, ln = c.where("wal_level")
        out.append(finding("PGX-055", evidence=c.evidence("wal_level"), file=f, line=ln))
    ac = c.get("archive_command")
    if ac:
        f, ln = c.where("archive_command")
        why = ""
        if any(t in ac for t in _TEMP_DIRS):
            why = "archives into a temporary directory"
        elif re.search(r"(^|\s)cp\s", ac) and "test ! -f" not in ac:
            why = "cp without `test ! -f` (silent overwrite)"
        elif re.search(r"\b(curl|wget|nc|ncat|scp\s+-o\s*StrictHostKeyChecking=no)\b", ac):
            why = "network tool in archive_command"
        elif re.search(r"[;&|]\s*(rm|chmod)\b", ac):
            why = "destructive chained command"
        if why:
            out.append(finding("PGX-056", evidence=why + ": " + mask_secrets(ac)[:80], file=f, line=ln))
    return out

def check_perms(cl: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    paths: List[Tuple[Path, str]] = []
    if cl.conf:
        paths.append((cl.conf.path, cl.conf.display))
        if cl.conf.auto_path:
            paths.append((cl.conf.auto_path, cl.ctx.display(cl.conf.auto_path)))
    if cl.hba:
        paths.append((cl.hba.path, cl.hba.display))
    if cl.ident:
        paths.append((cl.ident.path, cl.ident.display))
    for p, d in paths:
        if is_world_writable(p):
            out.append(finding("PGX-093", evidence=d + " mode " + mode_str(p), file=d))
        elif is_world_readable(p) and (p.name in ("pg_hba.conf", "postgresql.auto.conf",
                                                 "pg_ident.conf")):
            out.append(finding("PGX-091", evidence=d + " mode " + mode_str(p), file=d, severity="low"))
    if cl.conf:
        dd = cl.conf.data_dir()
        ddisp = cl.ctx.display(dd)
        raw_dd = cl.conf.raw_get("data_directory") or ""
        if raw_dd.startswith(_TEMP_DIRS):
            f, ln = cl.conf.where("data_directory")
            out.append(finding("PGX-094", evidence=cl.conf.evidence("data_directory"), file=f, line=ln))
        looks_pgdata = (dd / "PG_VERSION").is_file() or bool(raw_dd)
        m = file_mode(dd) if dd.is_dir() else None
        if looks_pgdata and m is not None:
            if m & 0o007:
                out.append(finding("PGX-090", evidence=ddisp + " mode " + oct(m)[2:].zfill(4) +
                                   " (world access)", file=cl.conf.display))
            elif m & 0o070:
                gm = parse_octal(cl.conf.get("data_directory_mode")) or 0o700
                if m & 0o020 or not gm & 0o050:
                    out.append(finding("PGX-090", evidence=ddisp + " mode " + oct(m)[2:].zfill(4) +
                                       " (group access)", file=cl.conf.display, severity="medium"))
                else:
                    out.append(finding("PGX-092", evidence=ddisp + " mode " + oct(m)[2:].zfill(4) +
                                       ", data_directory_mode=" + cl.conf.get("data_directory_mode"),
                                       file=cl.conf.display))
        elif looks_pgdata and raw_dd and m is None:
            out.append(finding("PGX-114", evidence="data_directory " + raw_dd +
                               " not present on this filesystem (offline hint only)",
                               file=cl.conf.display, title="Data directory not available for inspection"))
    return out

def check_hardening(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    try:
        mc = int(c.get("max_connections"))
        if mc > 1000:
            f, ln = c.where("max_connections")
            out.append(finding("PGX-100", evidence=c.evidence("max_connections"), file=f, line=ln))
    except ValueError:
        pass
    st = parse_duration_ms(c.get("statement_timeout"), "ms")
    if c.is_set("statement_timeout") and st == 0:
        f, ln = c.where("statement_timeout")
        out.append(finding("PGX-101", evidence=c.evidence("statement_timeout"), file=f, line=ln))
    for k in ("fsync", "full_page_writes"):
        if c.is_set(k) and not c.bool(k):
            f, ln = c.where(k)
            out.append(finding("PGX-102", evidence=c.evidence(k), file=f, line=ln))
    if c.is_set("row_security") and not c.bool("row_security"):
        f, ln = c.where("row_security")
        out.append(finding("PGX-103", evidence=c.evidence("row_security"), file=f, line=ln))
    for k in ("allow_system_table_mods", "ignore_system_indexes", "zero_damaged_pages",
              "ignore_checksum_failure", "allow_in_place_tablespaces"):
        if c.bool(k):
            f, ln = c.where(k)
            out.append(finding("PGX-104", evidence=c.evidence(k), file=f, line=ln))
    dlp = c.get("dynamic_library_path")
    if dlp and dlp.strip() != "$libdir":
        f, ln = c.where("dynamic_library_path")
        sev = "medium" if any(t in dlp for t in _TEMP_DIRS) else "low"
        out.append(finding("PGX-105", evidence=c.evidence("dynamic_library_path"), file=f, line=ln,
                           severity=sev))
    if c.get("local_preload_libraries"):
        f, ln = c.where("local_preload_libraries")
        out.append(finding("PGX-105", evidence=c.evidence("local_preload_libraries"), file=f, line=ln))
    for k in ("track_activities", "track_counts"):
        if c.is_set(k) and not c.bool(k):
            f, ln = c.where(k)
            out.append(finding("PGX-106", evidence=c.evidence(k), file=f, line=ln))
    if c.bool("lo_compat_privileges"):
        f, ln = c.where("lo_compat_privileges")
        out.append(finding("PGX-108", evidence=c.evidence("lo_compat_privileges"), file=f, line=ln))
    for name, s in c.settings.items():
        if name in ("primary_conninfo",):
            continue
        if _SECRET_RE.search(s.value) or (re.search(r"(?i)(password|secret)$", name) and s.value):
            shown = mask_secrets(s.value) if _SECRET_RE.search(s.value) else "****"
            out.append(finding("PGX-107", evidence=name + " = '" + shown[:60] + "'",
                               file=s.file, line=s.line))
    return out

def check_hygiene(cl: Cluster) -> List[Dict[str, Any]]:
    c = cl.conf
    out: List[Dict[str, Any]] = []
    if not c:
        return out
    out.extend(c.problems)
    for name, hist in c.history.items():
        if "." in name:
            continue  # extension / custom GUC namespace
        if name not in KNOWN_GUCS:
            st = hist[-1]
            out.append(finding("PGX-110", evidence=name + " = '" + mask_secrets(st.value) + "'",
                               file=st.file, line=st.line))
        non_auto = [h for h in hist if not h.auto]
        if len(non_auto) > 1:
            vals = {h.value for h in non_auto}
            if len(vals) > 1:
                st = non_auto[-1]
                out.append(finding("PGX-111", evidence=name + " set " + str(len(non_auto)) +
                                   "× (effective '" + mask_secrets(hist[-1].value) + "', first at line " +
                                   str(non_auto[0].line) + ")", file=st.file, line=st.line))
        autos = [h for h in hist if h.auto]
        if autos and non_auto and autos[-1].value != non_auto[-1].value:
            out.append(finding("PGX-113", evidence=name + ": '" + mask_secrets(non_auto[-1].value) +
                               "' → '" + mask_secrets(autos[-1].value) + "'",
                               file=autos[-1].file, line=autos[-1].line))
    return out
