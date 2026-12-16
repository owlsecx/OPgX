from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .checks_hba import check_hba, check_ident
from .checks_postgresql import check_audit, check_auth, check_hardening, check_hygiene, check_logging, check_network, check_perms, check_replication_conf, check_tls
from .cluster_model import Cluster
from .colour_design_system import C
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

_CHECKS = (check_network, check_tls, check_auth, check_hba, check_replication_conf,
           check_ident, check_logging, check_audit, check_perms, check_hardening, check_hygiene)

def audit_cluster(cl: Cluster) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    for fn in _CHECKS:
        try:
            ff.extend(fn(cl))
        except Exception as e:  # never let one check kill the audit
            ff.append(finding("PGX-115", evidence=fn.__name__ + ": " + type(e).__name__ + ": " + str(e),
                              file=cl.label))
    files: List[str] = []
    if cl.conf:
        files.extend(cl.conf.files)
    if cl.hba:
        files.extend(cl.hba.files)
    if cl.ident:
        files.append(cl.ident.display)
    ff.append(finding("PGX-114", file=cl.label,
                      evidence=str(len(cl.conf.settings) if cl.conf else 0) + " parameters, " +
                      str(len(cl.hba.rules) if cl.hba else 0) + " hba rules, " +
                      str(len(cl.ident.entries) if cl.ident else 0) + " ident maps in " +
                      str(len(files)) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": cl.label,
        "conf": cl.conf.display if cl.conf else None,
        "hba": cl.hba.display if cl.hba else None,
        "ident": cl.ident.display if cl.ident else None,
        "files": files,
        "summary": cl.conf.summary() if cl.conf else {},
        "hba_rules": [r.to_dict() for r in cl.hba.rules] if cl.hba else [],
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_clusters(clusters: List[Cluster], ctx: Ctx) -> Dict[str, Any]:
    reports = [audit_cluster(c) for c in clusters]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OPgX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
