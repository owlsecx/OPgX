from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set
import re

from .path_helpers import Ctx
from .pg_hba_parser import hba_tokens
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# pg_ident.conf PARSER
# ═══════════════════════════════════════════════════════════════


class IdentMap:
    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.entries: List[Dict[str, Any]] = []
        self.problems: List[Dict[str, Any]] = []

    def load(self) -> "IdentMap":
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.problems.append(finding("PGX-063", evidence=str(e), file=self.display))
            return self
        for no, raw in enumerate(text.splitlines(), 1):
            toks = hba_tokens(raw)
            if not toks:
                continue
            if toks[0][0].lower() in ("include", "include_if_exists", "include_dir"):
                continue
            if len(toks) != 3:
                self.problems.append(finding("PGX-063", evidence=raw.strip()[:120],
                                             file=self.display, line=no))
                continue
            sysu = toks[1][0]
            entry = {"map": toks[0][0], "system": sysu, "pg": toks[2][0], "line": no,
                     "regex": sysu.startswith("/"), "raw": raw.strip()}
            if entry["regex"]:
                try:
                    re.compile(sysu[1:])
                except re.error as e:
                    self.problems.append(finding("PGX-063", evidence="bad regex " + sysu + ": " + str(e),
                                                 file=self.display, line=no))
                    continue
            self.entries.append(entry)
        return self

    def maps(self) -> Set[str]:
        return {e["map"] for e in self.entries}
