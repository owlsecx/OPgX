from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .cluster_model import Cluster
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import build_cluster, discover, discover_orphan_hba
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_template import HARDENED_TEMPLATE
from .interactive_modules import collect_root
from .path_helpers import Ctx
from .postgresql_conf_parser import PgConf
from .rendering import render_result
from .rule_catalogue import RULES
from .scoring import audit_clusters, filter_min, worst_severity

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OPgX --conf /etc/postgresql/16/main/postgresql.conf     audit one cluster (auto-finds pg_hba)
  OPgX --hba /var/lib/pgsql/data/pg_hba.conf              audit access rules only
  OPgX --conf postgresql.conf --hba pg_hba.conf --ident pg_ident.conf
  OPgX --root /mnt/image                                  discover & audit an offline tree
  OPgX --scan                                             discover clusters on this host
  OPgX --root /mnt/img --format sarif -o opgx.sarif
  OPgX --conf postgresql.conf --min-severity medium --fail-on high
  OPgX --list-rules --format md
  OPgX --demo                                             self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    if fmt in ("json", "sarif"):
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cis", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cis"], r["cwe"],
                        r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CIS | CWE | ATT&CK |",
             "|---|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cis"], r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        refs = " ".join(x for x in (r["cis"], r["cwe"], r["mitre"]) if x)
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(13) +
                 r["title"] + (("  [" + refs + "]") if refs else ""))
    return "\n".join(L)

def _resolve_arg(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if p.is_file() else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OPgX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OPgX — offline PostgreSQL configuration & pg_hba auditor (read-only)")
    parser.add_argument("-c", "--conf", metavar="FILE", action="append",
                        help="postgresql.conf to audit (repeatable)")
    parser.add_argument("--hba", metavar="FILE", action="append",
                        help="pg_hba.conf (paired with --conf in order, or standalone)")
    parser.add_argument("--ident", metavar="FILE", help="pg_ident.conf for the first cluster")
    parser.add_argument("--auto-conf", metavar="FILE", help="explicit postgresql.auto.conf")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true",
                        help="discover clusters on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-auto", action="store_true", help="ignore postgresql.auto.conf")
    parser.add_argument("--no-includes", action="store_true", help="do not follow include directives")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-pgaudit", action="store_true",
                        help="do not flag a missing pgaudit preload")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--template", action="store_true", help="print a hardened config template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OPgX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_pgaudit:
        CONFIG["expect_pgaudit"] = False
    fmt = (args.format or ("json" if args.json else "sarif" if args.sarif else
                           "md" if args.md else "csv" if args.csv else "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.template:
        return _emit(HARDENED_TEMPLATE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    confs: List[Path] = []
    hbas: List[Path] = []
    for c in args.conf or []:
        p = _resolve_arg(ctx, c)
        if p is None:
            print(f"[ERROR] config not found: {c}", file=sys.stderr)
            return 1
        confs.append(p)
    for h in args.hba or []:
        p = _resolve_arg(ctx, h)
        if p is None:
            print(f"[ERROR] pg_hba.conf not found: {h}", file=sys.stderr)
            return 1
        hbas.append(p)
    ident: Optional[Path] = None
    if args.ident:
        ident = _resolve_arg(ctx, args.ident)
        if ident is None:
            print(f"[ERROR] pg_ident.conf not found: {args.ident}", file=sys.stderr)
            return 1
    auto: Optional[Path] = None
    if args.auto_conf:
        auto = _resolve_arg(ctx, args.auto_conf)
        if auto is None:
            print(f"[ERROR] auto.conf not found: {args.auto_conf}", file=sys.stderr)
            return 1

    clusters: List[Cluster] = []
    for i, cp in enumerate(confs):
        hp = hbas[i] if i < len(hbas) else None
        cl = build_cluster(ctx, cp, hba_path=hp, ident_path=ident if i == 0 else None,
                           no_auto=args.no_auto)
        if auto is not None and i == 0 and not args.no_auto:
            cl.conf = PgConf(cp, ctx).load(auto=auto)
        clusters.append(cl)
    for hp in hbas[len(confs):]:
        clusters.append(build_cluster(ctx, None, hba_path=hp,
                                      ident_path=ident if not confs else None))
    if args.root or args.scan:
        known = {str(c.conf.path.resolve()) for c in clusters if c.conf}
        for cl in collect_root(ctx) if sys.stdout.isatty() and fmt == "txt" else _quiet_collect(ctx):
            if cl.conf is None or str(cl.conf.path.resolve()) not in known:
                clusters.append(cl)
    if not clusters:
        if args.root or args.scan:
            print("[!] no PostgreSQL configuration discovered", file=sys.stderr)
            return 0
        parser.print_help()
        return 0

    result = audit_clusters(clusters, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc

def _quiet_collect(ctx: Ctx) -> List[Cluster]:
    """collect_root() without console chatter (machine-readable output modes)."""
    base = ctx.root if ctx.root else Path("/")
    found = discover(base)
    clusters = [build_cluster(ctx, f) for f in found]
    used = {str(c.hba.path.resolve()) for c in clusters if c.hba}
    for h in discover_orphan_hba(base, found):
        if str(h.resolve()) not in used:
            clusters.append(build_cluster(ctx, None, hba_path=h))
    return clusters
