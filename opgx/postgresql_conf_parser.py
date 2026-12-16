from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import re

from .config import CONFIG
from .knowledge_base import _PG_DEFAULTS
from .path_helpers import Ctx, as_bool, mask_secrets
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# postgresql.conf PARSER
# ═══════════════════════════════════════════════════════════════


class Setting:
    __slots__ = ("name", "value", "file", "line", "raw", "auto")

    def __init__(self, name: str, value: str, file: str, line: int, raw: str,
                 auto: bool = False) -> None:
        self.name = name
        self.value = value
        self.file = file
        self.line = line
        self.raw = raw
        self.auto = auto

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "value": mask_secrets(self.value), "file": self.file,
                "line": self.line, "auto": self.auto}

_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.$-]*)\s*(=\s*|\s+)(.*)$")

def _parse_value(rest: str) -> Tuple[Optional[str], str]:
    """Return (value, trailing) for the text after `name =`. None on syntax error."""
    s = rest.lstrip()
    if not s:
        return "", ""
    if s[0] == "'":
        out = ""
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    out += "'"
                    i += 2
                    continue
                return out, s[i + 1:]
            if ch == "\\" and i + 1 < len(s):
                nxt = s[i + 1]
                out += {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}.get(nxt, nxt)
                i += 2
                continue
            out += ch
            i += 1
        return None, ""
    m = re.match(r"^([^\s#]+)(.*)$", s)
    if not m:
        return "", s
    return m.group(1), m.group(2)

class PgConf:
    """Parsed effective server configuration (postgresql.conf + includes + auto.conf)."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.settings: Dict[str, Setting] = {}
        self.history: Dict[str, List[Setting]] = {}
        self.files: List[str] = []
        self.problems: List[Dict[str, Any]] = []
        self.auto_path: Optional[Path] = None
        self.lines = 0

    # -- loading --------------------------------------------------
    def load(self, auto: Optional[Path] = None, no_auto: bool = False) -> "PgConf":
        self._load_file(self.path, depth=0, auto=False)
        if not no_auto:
            cand = auto if auto else self.path.parent / "postgresql.auto.conf"
            if not auto:
                dd = self.raw_get("data_directory")
                if dd and not cand.is_file():
                    alt = self.ctx.real(dd) / "postgresql.auto.conf"
                    if alt.is_file():
                        cand = alt
            if cand.is_file():
                self.auto_path = cand
                self._load_file(cand, depth=0, auto=True)
        return self

    def _load_file(self, p: Path, depth: int, auto: bool) -> None:
        disp = self.ctx.display(p)
        if depth > int(CONFIG.get("max_include", 16)):
            self.problems.append(finding("PGX-112", evidence="include depth exceeded at " + disp,
                                         file=disp))
            return
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.problems.append(finding("PGX-112", evidence=disp + ": " + str(e), file=disp))
            return
        self.files.append(disp)
        for no, raw in enumerate(text.splitlines(), 1):
            self.lines += 1
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = _LINE_RE.match(line)
            if not m:
                self.problems.append(finding("PGX-116", evidence=line[:120], file=disp, line=no))
                continue
            name = m.group(1).lower()
            val, trail = _parse_value(m.group(3))
            if val is None:
                self.problems.append(finding("PGX-116", evidence="unterminated quote: " + line[:100],
                                             file=disp, line=no))
                continue
            trail = trail.strip()
            if trail and not trail.startswith("#"):
                self.problems.append(finding("PGX-116", evidence="trailing junk: " + line[:100],
                                             file=disp, line=no))
            if name in ("include", "include_if_exists", "include_dir") and not auto:
                if CONFIG.get("follow_includes", True):
                    self._include(name, val, p, disp, no, depth)
                continue
            st = Setting(name, val, disp, no, line, auto)
            self.history.setdefault(name, []).append(st)
            self.settings[name] = st

    def _include(self, kind: str, val: str, cur: Path, disp: str, no: int, depth: int) -> None:
        target = self.ctx.real(val, base=cur.parent)
        if kind == "include_dir":
            if not target.is_dir():
                self.problems.append(finding("PGX-112", evidence="include_dir " + val + " not found",
                                             file=disp, line=no))
                return
            try:
                names = sorted(x for x in os.listdir(target)
                               if x.endswith(".conf") and not x.startswith("."))
            except OSError:
                return
            for n in names:
                self._load_file(target / n, depth + 1, False)
            return
        if not target.is_file():
            if kind == "include":
                self.problems.append(finding("PGX-112", evidence="include " + val + " not found",
                                             file=disp, line=no))
            return
        self._load_file(target, depth + 1, False)

    # -- accessors -------------------------------------------------
    def raw_get(self, name: str) -> Optional[str]:
        st = self.settings.get(name)
        return st.value if st else None

    def get(self, name: str) -> str:
        st = self.settings.get(name)
        if st is not None:
            return st.value
        return _PG_DEFAULTS.get(name, "")

    def is_set(self, name: str) -> bool:
        return name in self.settings

    def where(self, name: str) -> Tuple[str, int]:
        st = self.settings.get(name)
        if st:
            return st.file, st.line
        return self.display, 0

    def bool(self, name: str) -> bool:
        return as_bool(self.get(name), False)

    def evidence(self, name: str) -> str:
        st = self.settings.get(name)
        if st:
            return name + " = '" + mask_secrets(st.value) + "'" + (" (ALTER SYSTEM)" if st.auto else "")
        return name + " (default: '" + _PG_DEFAULTS.get(name, "") + "')"

    def data_dir(self) -> Path:
        dd = self.raw_get("data_directory")
        if dd:
            return self.ctx.real(dd)
        return self.path.parent

    def resolve(self, value: str) -> Path:
        """Resolve a server-relative path (relative to the data directory)."""
        if not value:
            return Path("")
        if value.startswith("/"):
            return self.ctx.real(value)
        return self.data_dir() / value

    def summary(self) -> Dict[str, Any]:
        return {
            "files": self.files,
            "listen_addresses": self.get("listen_addresses"),
            "port": self.get("port"),
            "ssl": self.get("ssl"),
            "ssl_min_protocol_version": self.get("ssl_min_protocol_version"),
            "password_encryption": self.get("password_encryption"),
            "logging_collector": self.get("logging_collector"),
            "log_statement": self.get("log_statement"),
            "shared_preload_libraries": self.get("shared_preload_libraries"),
            "data_directory": self.ctx.display(self.data_dir()),
            "wal_level": self.get("wal_level"),
            "settings": len(self.settings),
        }
