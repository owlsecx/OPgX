from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import ipaddress

from .path_helpers import Ctx
from .pg_hba_parser import HbaFile
from .pg_ident_parser import IdentMap
from .postgresql_conf_parser import PgConf

# ═══════════════════════════════════════════════════════════════
# CLUSTER MODEL
# ═══════════════════════════════════════════════════════════════


class Cluster:
    """One PostgreSQL cluster: server config + hba + ident (any may be absent)."""

    def __init__(self, ctx: Ctx, conf: Optional[PgConf] = None, hba: Optional[HbaFile] = None,
                 ident: Optional[IdentMap] = None) -> None:
        self.ctx = ctx
        self.conf = conf
        self.hba = hba
        self.ident = ident

    @property
    def label(self) -> str:
        if self.conf:
            return self.conf.display
        if self.hba:
            return self.hba.display
        return "(cluster)"

    def ssl_on(self) -> bool:
        return bool(self.conf and self.conf.bool("ssl"))

    def tls_known(self) -> bool:
        return self.conf is not None

def listen_class(v: str) -> str:
    """Classify listen_addresses: 'none' | 'loopback' | 'private' | 'specific' | 'any'."""
    items = [x.strip().lower() for x in (v or "").split(",") if x.strip()]
    if not items:
        return "none"
    cls = "loopback"
    for it in items:
        if it in ("*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
            return "any"
        if it in ("localhost", "127.0.0.1", "::1") or it.startswith("127."):
            continue
        try:
            ip = ipaddress.ip_address(it)
            if ip.is_private or ip.is_link_local:
                cls = "private" if cls in ("loopback", "private") else cls
            else:
                cls = "specific"
        except ValueError:
            cls = "specific"
    return cls

def discover_companion(conf: PgConf, kind: str) -> Optional[Path]:
    """Locate hba_file / ident_file for a parsed config."""
    key = "hba_file" if kind == "hba" else "ident_file"
    fname = "pg_hba.conf" if kind == "hba" else "pg_ident.conf"
    v = conf.raw_get(key)
    cands: List[Path] = []
    if v:
        cands.append(conf.resolve(v))
    cands.append(conf.path.parent / fname)
    cands.append(conf.data_dir() / fname)
    for c in cands:
        if c.is_file():
            return c
    return None
