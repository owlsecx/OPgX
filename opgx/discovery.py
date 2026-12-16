from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set
import os

from .cluster_model import Cluster, discover_companion
from .path_helpers import Ctx
from .pg_hba_parser import HbaFile
from .pg_ident_parser import IdentMap
from .postgresql_conf_parser import PgConf

# ═══════════════════════════════════════════════════════════════
# DISCOVERY (offline tree / local host)
# ═══════════════════════════════════════════════════════════════


_SEARCH_DIRS: List[str] = [
    "etc/postgresql", "var/lib/postgresql", "var/lib/pgsql", "var/lib/postgres",
    "usr/local/pgsql", "usr/local/var/postgres", "usr/local/var/postgresql",
    "opt/homebrew/var/postgresql", "opt/homebrew/var/postgres", "opt/postgresql",
    "opt/PostgreSQL", "srv/postgresql", "data/postgresql", "var/lib/docker/volumes",
    "etc/pgsql", "usr/local/etc/postgresql",
]
_SKIP_DIRS: Set[str] = {"base", "global", "pg_wal", "pg_xlog", "pg_xact", "pg_clog",
                        "pg_multixact", "pg_subtrans", "pg_stat_tmp", "pg_logical", "pg_tblspc",
                        "pg_commit_ts", "pg_serial", "pg_snapshots", "pg_replslot", "proc", "sys"}

def discover(root: Path, limit: int = 200) -> List[Path]:
    """Return postgresql.conf files under the known locations of `root`."""
    found: List[Path] = []
    seen: Set[str] = set()
    bases = [root / d for d in _SEARCH_DIRS]
    if root != Path("/"):
        bases.append(root)
    for b in bases:
        if not b.is_dir():
            continue
        for dp, dns, fns in os.walk(b, followlinks=False):
            dns[:] = [d for d in dns if d not in _SKIP_DIRS and not d.startswith(".")]
            depth = len(Path(dp).relative_to(b).parts) if dp != str(b) else 0
            if depth > 7:
                dns[:] = []
                continue
            if "postgresql.conf" in fns:
                p = Path(dp) / "postgresql.conf"
                try:
                    k = str(p.resolve())
                except OSError:
                    k = str(p)
                if k not in seen:
                    seen.add(k)
                    found.append(p)
                    if len(found) >= limit:
                        return found
    return sorted(found)

def discover_orphan_hba(root: Path, confs: List[Path]) -> List[Path]:
    """pg_hba.conf files that are not next to a discovered postgresql.conf."""
    have = {str(c.parent.resolve()) for c in confs}
    out: List[Path] = []
    for d in _SEARCH_DIRS:
        b = root / d
        if not b.is_dir():
            continue
        for dp, dns, fns in os.walk(b):
            dns[:] = [x for x in dns if x not in _SKIP_DIRS and not x.startswith(".")]
            if "pg_hba.conf" in fns and str(Path(dp).resolve()) not in have:
                out.append(Path(dp) / "pg_hba.conf")
    return out

def build_cluster(ctx: Ctx, conf_path: Optional[Path] = None, hba_path: Optional[Path] = None,
                  ident_path: Optional[Path] = None, no_auto: bool = False) -> Cluster:
    conf = PgConf(conf_path, ctx).load(no_auto=no_auto) if conf_path else None
    if hba_path is None and conf is not None:
        hba_path = discover_companion(conf, "hba")
    if ident_path is None and conf is not None:
        ident_path = discover_companion(conf, "ident")
    if ident_path is None and hba_path is not None:
        cand = hba_path.parent / "pg_ident.conf"
        if cand.is_file():
            ident_path = cand
    hba = HbaFile(hba_path, ctx).load() if hba_path else None
    ident = IdentMap(ident_path, ctx).load() if ident_path else None
    return Cluster(ctx, conf, hba, ident)
