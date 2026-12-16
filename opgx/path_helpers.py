from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional
import re
import stat

from .config import CONFIG
from .knowledge_base import _FALSE_WORDS, _SECRET_RE, _TRUE_WORDS

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secrets(s: str) -> str:
    if CONFIG.get("show_values", True) is False:
        return "***"
    return _SECRET_RE.sub(lambda m: m.group(1) + "=****", s)

def as_bool(v: Optional[str], default: bool = False) -> bool:
    if v is None:
        return default
    t = v.strip().lower()
    if t in _TRUE_WORDS:
        return True
    if t in _FALSE_WORDS:
        return False
    return default

_UNIT_MS: Dict[str, float] = {"us": 0.001, "ms": 1.0, "s": 1000.0, "min": 60000.0,
                              "h": 3600000.0, "d": 86400000.0}

def parse_duration_ms(v: str, default_unit: str = "s") -> Optional[float]:
    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*$", v or "")
    if not m:
        return None
    unit = (m.group(2) or default_unit).lower()
    if unit not in _UNIT_MS:
        return None
    return float(m.group(1)) * _UNIT_MS[unit]

def parse_octal(v: str) -> Optional[int]:
    t = (v or "").strip()
    try:
        if t.startswith("0x") or t.startswith("0X"):
            return int(t, 16)
        if t.startswith("0") and len(t) > 1:
            return int(t, 8)
        return int(t)
    except ValueError:
        return None

def split_list(v: str) -> List[str]:
    """Split a GUC list value: comma separated, optional double quotes."""
    out: List[str] = []
    cur = ""
    q = False
    for ch in v or "":
        if ch == '"':
            q = not q
            continue
        if ch == "," and not q:
            if cur.strip():
                out.append(cur.strip())
            cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out
