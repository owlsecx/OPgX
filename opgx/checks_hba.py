from __future__ import annotations

from typing import Any, Dict, List
import re

from .cluster_model import Cluster
from .config import CONFIG
from .knowledge_base import _PASSWORD_RELAY, _STRONG_METHODS, _SUPERUSERS
from .pg_hba_parser import HbaRule
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — pg_hba.conf
# ═══════════════════════════════════════════════════════════════


def _rule_ev(r: HbaRule) -> str:
    return re.sub(r"\s+", " ", r.raw)[:110]

def _has_super(r: HbaRule) -> bool:
    return any(u.lower() in _SUPERUSERS or u.lower() == "all" for u in r.users)

def _covers(a: HbaRule, b: HbaRule) -> bool:
    """True if rule `a` matches every connection rule `b` would match."""
    if a.error or b.error:
        return False
    tmap = {"host": {"host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"},
            "hostssl": {"hostssl"}, "hostnossl": {"hostnossl"}, "hostgssenc": {"hostgssenc"},
            "hostnogssenc": {"hostnogssenc"}, "local": {"local"}}
    if b.type not in tmap.get(a.type, set()):
        return False

    def cov(lst_a: List[str], lst_b: List[str], allkw: str = "all") -> bool:
        if allkw in [x.lower() for x in lst_a]:
            if allkw == "all" and "replication" in [x.lower() for x in lst_b]:
                return False  # 'all' never matches replication
            return True
        return set(lst_b) <= set(lst_a)
    if not cov(a.databases, b.databases) or not cov(a.users, b.users):
        return False
    if a.type == "local":
        return True
    if a.address == "all":
        return True
    if a.network is None or b.network is None:
        return a.address == b.address and a.netmask == b.netmask
    if a.network.version != b.network.version:
        return False
    try:
        return b.network.subnet_of(a.network)
    except (TypeError, ValueError):
        return False

def check_hba(cl: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    h = cl.hba
    if h is None:
        if cl.conf:
            out.append(finding("PGX-044", file=cl.conf.display,
                               evidence="hba_file = " + (cl.conf.raw_get("hba_file") or "(default)")))
        return out
    out.extend(h.problems)
    ssl_on = cl.ssl_on() if cl.tls_known() else True
    reject_tail = False
    for r in h.rules:
        if r.error:
            out.append(finding("PGX-043", evidence=r.error + " — " + _rule_ev(r), file=r.file, line=r.line))
    rules = h.valid()
    for i, r in enumerate(rules):
        ev = _rule_ev(r)
        is_repl = "replication" in r.databases
        broad = r.is_any() or (r.network is not None and r.network.prefixlen <= 15 and r.network.version == 4) \
            or (r.network is not None and r.network.version == 6 and r.network.prefixlen <= 32)
        public = r.is_remote and not r.is_private() and not r.hostname
        if r.method == "reject":
            if r.is_any() or r.type == "local":
                reject_tail = True
            continue
        # -- local socket
        if r.type == "local":
            if r.method == "trust":
                if "all" in r.databases and "all" in [u.lower() for u in r.users]:
                    out.append(finding("PGX-035", evidence=ev, file=r.file, line=r.line))
                else:
                    out.append(finding("PGX-035", evidence=ev, file=r.file, line=r.line,
                                       severity="medium", title="local trust for a subset of roles"))
            if r.method == "password":
                out.append(finding("PGX-031", evidence=ev, file=r.file, line=r.line, severity="low"))
            continue
        # -- loopback
        if r.is_loopback():
            if r.method == "trust":
                out.append(finding("PGX-036", evidence=ev, file=r.file, line=r.line))
            elif r.method == "password":
                out.append(finding("PGX-031", evidence=ev, file=r.file, line=r.line, severity="low"))
            if is_repl and r.method == "trust":
                out.append(finding("PGX-050", evidence=ev, file=r.file, line=r.line, severity="high"))
            continue
        # -- remote
        if r.method == "trust":
            out.append(finding("PGX-050" if is_repl else "PGX-030", evidence=ev, file=r.file, line=r.line))
        elif r.method == "password":
            sev = "high" if (r.type != "hostssl" or not ssl_on) else "medium"
            out.append(finding("PGX-031", evidence=ev, file=r.file, line=r.line, severity=sev))
        elif r.method == "md5":
            out.append(finding("PGX-032", evidence=ev, file=r.file, line=r.line,
                               severity="high" if public or broad else "medium"))
        elif r.method == "ident":
            out.append(finding("PGX-037", evidence=ev, file=r.file, line=r.line))
        elif r.method == "ldap":
            opt = r.options
            if opt.get("ldaptls", "0") != "1" and opt.get("ldapscheme", "").lower() != "ldaps" \
                    and not opt.get("ldapurl", "").lower().startswith("ldaps://"):
                out.append(finding("PGX-046", evidence=ev, file=r.file, line=r.line))
            if r.type != "hostssl":
                out.append(finding("PGX-047", evidence=ev, file=r.file, line=r.line))
        elif r.method in _PASSWORD_RELAY and r.type != "hostssl":
            out.append(finding("PGX-047", evidence=ev, file=r.file, line=r.line))
        if r.method in ("gss", "sspi") and r.options.get("include_realm", "1") == "0" \
                and "krb_realm" not in r.options and "map" not in r.options:
            out.append(finding("PGX-049", evidence=ev, file=r.file, line=r.line))
        if r.is_any():
            out.append(finding("PGX-033", evidence=ev, file=r.file, line=r.line,
                               severity="critical" if r.method in ("trust", "password") else "high"))
        elif broad and not is_repl:
            out.append(finding("PGX-039", evidence=ev + "  (" + str(r.addr_count()) + " addresses)",
                               file=r.file, line=r.line))
        if r.hostname:
            out.append(finding("PGX-040", evidence=ev, file=r.file, line=r.line))
        if r.type in ("host", "hostnossl") and r.method not in ("gss",):
            if not ssl_on or r.type == "hostnossl":
                out.append(finding("PGX-034", evidence=ev + ("  [ssl=off]" if not ssl_on else ""),
                                   file=r.file, line=r.line,
                                   severity="high" if (public or broad) else "medium"))
            else:
                out.append(finding("PGX-034", evidence=ev, file=r.file, line=r.line,
                                   severity="medium" if (public or broad) else "low",
                                   title="Remote 'host' rule accepts non-TLS sessions"))
        if r.type == "hostssl" and not ssl_on:
            out.append(finding("PGX-034", evidence=ev + "  [hostssl but ssl=off → rule never matches]",
                               file=r.file, line=r.line, severity="low",
                               title="hostssl rule is dead because ssl = off"))
        if not is_repl and _has_super(r) and (public or broad) and r.method != "cert":
            out.append(finding("PGX-038", evidence=ev, file=r.file, line=r.line))
        cc = r.options.get("clientcert")
        if cc is not None:
            if r.type != "hostssl":
                out.append(finding("PGX-045", evidence=ev + "  (clientcert on non-hostssl)",
                                   file=r.file, line=r.line))
            elif cc in ("0", "1", "no-verify"):
                out.append(finding("PGX-045", evidence=ev + "  (clientcert=" + cc + ")",
                                   file=r.file, line=r.line, severity="low"))
        # -- replication specifics
        if is_repl:
            if not (r.type == "hostssl" and r.method in ("scram-sha-256", "cert") and ssl_on):
                if r.method != "trust":
                    out.append(finding("PGX-051", evidence=ev, file=r.file, line=r.line))
            if broad or (r.network is not None and r.network.num_addresses > 256):
                out.append(finding("PGX-052", evidence=ev + "  (" + str(r.addr_count()) + " addresses)",
                                   file=r.file, line=r.line))
        if r.type == "hostssl" and r.method in _STRONG_METHODS and ssl_on and not r.is_any():
            out.append(finding("PGX-048", evidence=ev, file=r.file, line=r.line))
    # -- shadowing
    for j, b in enumerate(rules):
        for a in rules[:j]:
            if _covers(a, b) and a.method != b.method:
                sev = "medium" if (a.method in ("trust", "password", "md5") and
                                   b.method in _STRONG_METHODS | {"reject"}) else "low"
                out.append(finding("PGX-041", evidence="line " + str(b.line) + " (" + b.method +
                                   ") is shadowed by line " + str(a.line) + " (" + a.method + ")",
                                   file=b.file, line=b.line, severity=sev))
                break
    if rules and not reject_tail and any(r.is_remote for r in rules):
        out.append(finding("PGX-042", evidence=str(len(rules)) + " rules, none is a catch-all reject",
                           file=h.display))
    # -- ident maps
    if cl.ident is not None and CONFIG.get("check_ident", True):
        defined = cl.ident.maps()
        for r in rules:
            mp = r.options.get("map")
            if mp and mp not in defined:
                out.append(finding("PGX-062", evidence="map=" + mp + " — " + _rule_ev(r),
                                   file=r.file, line=r.line))
    return out

def check_ident(cl: Cluster) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    im = cl.ident
    if im is None or not CONFIG.get("check_ident", True):
        return out
    out.extend(im.problems)
    for e in im.entries:
        if not e["regex"]:
            if e["system"] == "all" or e["system"] == "*":
                out.append(finding("PGX-061", evidence=e["raw"], file=im.display, line=e["line"]))
            continue
        pat = e["system"][1:]
        catch = pat in (".*", "^.*$", "^(.*)$", "(.*)", ".+", "^(.+)$", "^.*", "^(.*)") or \
            bool(re.fullmatch(r"\^?\(?\.[*+]\)?\$?", pat))
        if not catch:
            try:
                rx = re.compile(pat)
                probes = ["www-data", "nobody", "attacker", "x"]
                catch = all(rx.search(p) for p in probes)
            except re.error:
                catch = False
        pgu = e["pg"].lower()
        if catch and (pgu in _SUPERUSERS or pgu == "all"):
            out.append(finding("PGX-060", evidence=e["raw"], file=im.display, line=e["line"]))
        elif catch and "\\1" not in e["pg"]:
            out.append(finding("PGX-061", evidence=e["raw"], file=im.display, line=e["line"]))
        elif catch:
            out.append(finding("PGX-061", evidence=e["raw"] + "  (identity passthrough)",
                               file=im.display, line=e["line"], severity="low"))
    return out
