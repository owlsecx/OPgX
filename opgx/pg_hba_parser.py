from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import os
import re

from .knowledge_base import HBA_METHODS, HBA_TYPES
from .path_helpers import Ctx
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# pg_hba.conf PARSER
# ═══════════════════════════════════════════════════════════════


class HbaRule:
    def __init__(self, file: str, line: int, raw: str) -> None:
        self.file = file
        self.line = line
        self.raw = raw
        self.type = ""
        self.databases: List[str] = []
        self.users: List[str] = []
        self.address = ""
        self.netmask = ""
        self.network: Optional[Any] = None
        self.hostname = False
        self.method = ""
        self.options: Dict[str, str] = {}
        self.error = ""

    @property
    def is_remote(self) -> bool:
        return self.type != "local"

    def prefixlen(self) -> Optional[int]:
        if self.network is not None:
            return self.network.prefixlen
        return None

    def addr_count(self) -> int:
        if self.network is not None:
            return self.network.num_addresses
        if self.address in ("all",):
            return 2 ** 32
        return 1

    def is_any(self) -> bool:
        if self.address == "all":
            return True
        return self.network is not None and self.network.prefixlen == 0

    def is_loopback(self) -> bool:
        if self.address in ("samehost",):
            return True
        if self.address == "localhost":
            return True
        return self.network is not None and self.network.is_loopback

    def is_private(self) -> bool:
        if self.address in ("samenet", "samehost", "localhost"):
            return True
        return self.network is not None and (self.network.is_private or self.network.is_loopback)

    def addr_text(self) -> str:
        if self.type == "local":
            return "(socket)"
        return self.address + ((" " + self.netmask) if self.netmask else "")

    def to_dict(self) -> Dict[str, Any]:
        return {"file": self.file, "line": self.line, "type": self.type,
                "database": ",".join(self.databases), "user": ",".join(self.users),
                "address": self.addr_text(), "method": self.method,
                "options": dict(self.options), "error": self.error}

def hba_tokens(line: str) -> List[Tuple[str, bool]]:
    """Tokenise a pg_hba / pg_ident line → [(token, was_quoted)]; comments stripped."""
    toks: List[Tuple[str, bool]] = []
    cur = ""
    quoted = False
    inq = False
    i = 0
    while i < len(line):
        ch = line[i]
        if inq:
            if ch == '"':
                inq = False
            else:
                cur += ch
        elif ch == '"':
            inq = True
            quoted = True
        elif ch == "#":
            break
        elif ch in " \t":
            if cur or quoted:
                toks.append((cur, quoted))
            cur = ""
            quoted = False
        else:
            cur += ch
        i += 1
    if cur or quoted:
        toks.append((cur, quoted))
    return toks

def _expand_list(tok: str, quoted: bool, base: Path, ctx: Ctx, depth: int = 0) -> List[str]:
    """Expand comma lists and @file references in database / user columns."""
    out: List[str] = []
    for part in (tok.split(",") if not quoted else [tok]):
        part = part.strip()
        if not part:
            continue
        if part.startswith("@") and not quoted and depth < 4:
            fp = ctx.real(part[1:], base=base)
            try:
                for ln in fp.read_text(encoding="utf-8", errors="replace").splitlines():
                    for t, q in hba_tokens(ln):
                        out.extend(_expand_list(t, q, fp.parent, ctx, depth + 1))
            except OSError:
                out.append(part)
            continue
        out.append(part)
    return out

class HbaFile:
    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.rules: List[HbaRule] = []
        self.files: List[str] = []
        self.problems: List[Dict[str, Any]] = []

    def load(self) -> "HbaFile":
        self._load(self.path, 0)
        return self

    def _load(self, p: Path, depth: int) -> None:
        disp = self.ctx.display(p)
        if depth > 8:
            return
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.problems.append(finding("PGX-043", evidence=disp + ": " + str(e), file=disp))
            return
        self.files.append(disp)
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            no = i + 1
            raw = lines[i]
            # PG16+: a trailing backslash continues the line
            while raw.rstrip().endswith("\\") and i + 1 < len(lines):
                raw = raw.rstrip()[:-1] + " " + lines[i + 1]
                i += 1
            i += 1
            toks = hba_tokens(raw)
            if not toks:
                continue
            first = toks[0][0].lower()
            if first in ("include", "include_if_exists", "include_dir") and not toks[0][1]:
                self._include(first, toks, p, disp, no, depth)
                continue
            self.rules.append(self._parse(toks, raw.strip(), p, disp, no))

    def _include(self, kind: str, toks: List[Tuple[str, bool]], cur: Path, disp: str,
                 no: int, depth: int) -> None:
        if len(toks) < 2:
            self.problems.append(finding("PGX-043", evidence="include without file", file=disp,
                                         line=no))
            return
        target = self.ctx.real(toks[1][0], base=cur.parent)
        if kind == "include_dir":
            if target.is_dir():
                for n in sorted(os.listdir(target)):
                    if n.endswith(".conf") and not n.startswith("."):
                        self._load(target / n, depth + 1)
            else:
                self.problems.append(finding("PGX-043", evidence="include_dir missing: " + toks[1][0],
                                             file=disp, line=no))
            return
        if target.is_file():
            self._load(target, depth + 1)
        elif kind == "include":
            self.problems.append(finding("PGX-043", evidence="include missing: " + toks[1][0],
                                         file=disp, line=no))

    def _parse(self, toks: List[Tuple[str, bool]], raw: str, cur: Path, disp: str,
               no: int) -> HbaRule:
        r = HbaRule(disp, no, raw)
        t = toks[0][0].lower()
        r.type = t
        if t not in HBA_TYPES:
            r.error = "unknown connection type '" + toks[0][0] + "'"
            return r
        need = 4 if t == "local" else 5
        if len(toks) < need:
            r.error = "too few fields"
            return r
        r.databases = [x.lower() if x in ("all", "sameuser", "samerole", "samegroup", "replication")
                       else x for x in _expand_list(toks[1][0], toks[1][1], cur.parent, self.ctx)]
        r.users = _expand_list(toks[2][0], toks[2][1], cur.parent, self.ctx)
        idx = 3
        if t != "local":
            addr = toks[3][0]
            idx = 4
            r.address = addr
            if addr in ("all", "samehost", "samenet"):
                pass
            elif "/" in addr:
                try:
                    r.network = ipaddress.ip_network(addr, strict=False)
                except ValueError:
                    r.error = "invalid CIDR '" + addr + "'"
                    return r
            else:
                try:
                    ip = ipaddress.ip_address(addr)
                    if len(toks) > 4 and re.match(r"^[0-9a-fA-F:.]+$", toks[4][0]) and \
                            toks[4][0].lower() not in HBA_METHODS:
                        r.netmask = toks[4][0]
                        idx = 5
                        try:
                            r.network = ipaddress.ip_network(addr + "/" + r.netmask, strict=False)
                        except ValueError:
                            r.error = "invalid netmask '" + r.netmask + "'"
                            return r
                    else:
                        r.network = ipaddress.ip_network(str(ip) + ("/32" if ip.version == 4 else "/128"))
                except ValueError:
                    r.hostname = True
        if idx >= len(toks):
            r.error = "missing authentication method"
            return r
        r.method = toks[idx][0].lower()
        if r.method == "crypt" or r.method == "krb5":
            r.error = "obsolete method '" + r.method + "'"
        elif r.method not in HBA_METHODS:
            r.error = "unknown method '" + toks[idx][0] + "'"
        for tk, _q in toks[idx + 1:]:
            if "=" in tk:
                k, v = tk.split("=", 1)
                r.options[k.strip().lower()] = v.strip()
            else:
                r.options[tk.lower()] = ""
        return r

    def valid(self) -> List[HbaRule]:
        return [r for r in self.rules if not r.error]
