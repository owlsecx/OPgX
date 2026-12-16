from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import shutil
import tempfile

from .identity_constants import __author__, __version__, __website__
from .cluster_model import Cluster
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import build_cluster, discover, discover_orphan_hba
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_template import HARDENED_TEMPLATE
from .path_helpers import Ctx
from .pg_hba_parser import HbaFile
from .pg_ident_parser import IdentMap
from .rendering import render_findings, render_hba, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .scoring import audit_cluster, audit_clusters, filter_min
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, optional: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        if not optional:
            err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not p.is_file():
        err("Not a file: " + str(p))
        return None
    return p

def _run_and_show(clusters: List[Cluster], ctx: Ctx, label: str = "") -> None:
    if not clusters:
        warn("Nothing to audit.")
        return
    for i, c in enumerate(clusters, 1):
        print(progress_bar(i, len(clusters), label=c.label), end="\r")
    print()
    res = audit_clusters(clusters, ctx)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_cluster() -> None:
    print_header("Audit a cluster (postgresql.conf + pg_hba.conf)")
    hint("pg_hba.conf / pg_ident.conf / postgresql.auto.conf are located automatically when possible.")
    p = _ask_path("Path to postgresql.conf")
    if not p:
        return
    ctx = Ctx(None)
    cl = build_cluster(ctx, p)
    if cl.hba is None:
        warn("pg_hba.conf not found automatically.")
        h = _ask_path("Path to pg_hba.conf (Enter to skip)", optional=True)
        if h:
            cl.hba = HbaFile(h, ctx).load()
    _run_and_show([cl], ctx, label=_safe_name(str(p.parent)))

def module_audit_hba() -> None:
    print_header("Audit a standalone pg_hba.conf")
    hint("Without postgresql.conf, TLS is assumed ON (hostssl rules are trusted).")
    p = _ask_path("Path to pg_hba.conf")
    if not p:
        return
    ctx = Ctx(None)
    ident = p.parent / "pg_ident.conf"
    cl = Cluster(ctx, None, HbaFile(p, ctx).load(),
                 IdentMap(ident, ctx).load() if ident.is_file() else None)
    _run_and_show([cl], ctx, label="hba")

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _run_and_show(collect_root(ctx), ctx, label=_safe_name(str(p)))

def collect_root(ctx: Ctx) -> List[Cluster]:
    base = ctx.root if ctx.root else Path("/")
    info("Discovering PostgreSQL configuration under " + str(base) + " ...")
    found = discover(base)
    clusters = [build_cluster(ctx, f) for f in found]
    for f in found:
        ok(ctx.display(f))
    for h in discover_orphan_hba(base, found):
        used = {str(c.hba.path.resolve()) for c in clusters if c.hba}
        if str(h.resolve()) not in used:
            ok(ctx.display(h) + "  (standalone)")
            clusters.append(build_cluster(ctx, None, hba_path=h))
    if not clusters:
        warn("No postgresql.conf / pg_hba.conf found under " + str(base))
    return clusters

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc/postgresql, /var/lib/pgsql, /var/lib/postgresql ... Read-only.")
    ctx = Ctx(None)
    _run_and_show(collect_root(ctx), ctx, label="localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_hba_line() -> None:
    print_header("Explain a single pg_hba.conf line")
    hint("Paste one rule, e.g.  host all all 0.0.0.0/0 md5")
    line = ask("pg_hba line")
    if not line:
        return
    tmp = Path(tempfile.mkdtemp(prefix="opgx-line-"))
    try:
        p = tmp / "pg_hba.conf"
        p.write_text(line + "\n", encoding="utf-8")
        ctx = Ctx(None)
        cl = Cluster(ctx, None, HbaFile(p, ctx).load(), None)
        saved = CONFIG.get("check_perms", True)
        CONFIG["check_perms"] = False
        try:
            rep = audit_cluster(cl)
        finally:
            CONFIG["check_perms"] = saved
        render_hba(rep)
        rep["findings"] = [f for f in rep["findings"] if f["rule"] not in ("PGX-114", "PGX-042")]
        render_findings(rep, verbose=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cis"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CIS", "CWE", "ATT&CK"], rows, max_col=46)
    print()
    info(str(len(RULES)) + " rules.")

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "postgresql-hardened.conf")
    offer_clipboard(HARDENED_TEMPLATE)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 64:
                        raise ValueError("value must be 1–64")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OPgX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: configuration files are only read, never modified.")
    hint("No database connection is ever opened.")
    hint("Audit only systems you own or are authorised to assess.")
