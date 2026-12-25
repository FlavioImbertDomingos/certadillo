"""Owner finder: who an unmanaged certificate probably belongs to, and why.

For a certificate nobody has claimed (discovered or imported, no app), this
gathers evidence from what Certadillo can check and ranks the onboarded apps
it points to:

- approved domains: one of the certificate's names is in the app's onboarding
  scope. Only such apps can be proposed (proposals.py refuses the rest), so
  the others are listed as leads, not candidates;
- related certificates: the app's own certificates share a name, or the
  parent domain, with this one (certificates found through Certificate
  Transparency included);
- scan location: the app's certificates were found on the same host;
- DNS: the names resolve to the same addresses as the app's certificates;
- ServiceNow CMDB: the configuration item for the name has a support group
  that is a Certadillo team owning the app.

Nothing here changes anything. An agent (or a person) turns a candidate into
an owner proposal; assigning stays an approval. Every source is optional and
a failing source is reported, not fatal.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from typing import Callable

from certadillo.db import App, Certificate, DiscoveryFinding, Team
from certadillo.policy.engine import domain_allowed

log = logging.getLogger("certadillo.ownerfinder")

WEIGHTS = {"approved_domain": 40, "related_certificate": 25, "same_host": 20, "dns": 10, "cmdb": 15}
MAX_DNS_LOOKUPS = 20


def _names(c: Certificate) -> list[str]:
    out = []
    for n in [c.common_name, *(c.sans or [])]:
        n = (n or "").strip().lower().rstrip(".")
        if n and "." in n and " " not in n and "://" not in n and n not in out:
            out.append(n)
    return out


def _parent(name: str) -> str | None:
    parts = name.lstrip("*.").split(".")
    return ".".join(parts[1:]) if len(parts) >= 3 else None


def _host(location: str | None) -> str | None:
    if not location or location.startswith(("ct:", "keycensus:", "/", "file:")) or "://" in location:
        return None
    host = location.rsplit(":", 1)[0] if location.count(":") == 1 else location
    return host.strip("[]").lower() or None


def _default_resolver(name: str) -> set[str]:
    import dns.resolver

    r = dns.resolver.Resolver()
    r.lifetime = 2.0
    out: set[str] = set()
    for rtype in ("A", "AAAA"):
        try:
            out |= {a.to_text() for a in r.resolve(name, rtype)}
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue  # no answer is an answer; a timeout is not, and reaches the caller
    return out


def _cmdb_groups(settings, names: list[str], http=None) -> dict[str, str]:
    """name -> support group, from the ServiceNow CMDB (cmdb_ci, by FQDN or name)."""
    from certadillo.integrations.servicenow import ServiceNowClient

    client = ServiceNowClient(settings, http)
    out = {}
    for n in names[:10]:
        r = client.http.get(f"{client.base}/api/now/table/cmdb_ci", auth=client.auth,
                            headers={"Accept": "application/json"},
                            params={"sysparm_query": f"fqdn={n}^ORname={n}", "sysparm_limit": "5",
                                    "sysparm_fields": "name,fqdn,support_group.name,owned_by.name",
                                    "sysparm_display_value": "true"})
        r.raise_for_status()
        for row in r.json().get("result", []):
            g = row.get("support_group.name") or row.get("support_group") or ""
            if isinstance(g, dict):
                g = g.get("display_value", "")
            if g:
                out[n] = str(g)
                break
    return out


def candidates(session, settings, cert: Certificate, dns: bool = False, cmdb: bool = False,
               resolver: Callable[[str], set[str]] | None = None, cmdb_http=None) -> dict:
    names = _names(cert)
    apps = {a.id: a for a in session.query(App).filter(App.status == "active")}
    teams = {t.id: t for t in session.query(Team)}
    evidence: dict[int, list[dict]] = defaultdict(list)
    sources: dict[str, str] = {}

    def add(app_id: int, kind: str, ref: str, excerpt: str) -> None:
        if app_id in apps and not any(e["type"] == kind and e["ref"] == ref for e in evidence[app_id]):
            evidence[app_id].append({"type": kind, "ref": ref[:300], "excerpt": excerpt[:500]})

    for a in apps.values():
        for n in names:
            pats = [p for p in a.allowed_domains or [] if domain_allowed(n, [p])]
            if pats:
                add(a.id, "approved_domain", n, f"{n} is in {a.name}'s approved domains ({pats[0]})")
    sources["approved_domain"] = "checked"

    managed = [c for c in session.query(Certificate).filter(Certificate.app_id.isnot(None),
                                                            Certificate.id != cert.id)]
    parents = {p for p in (_parent(n) for n in names) if p}
    host = _host(cert.location)
    for m in managed:
        mn = set(_names(m))
        shared = sorted(mn & set(names))
        if shared and m.app_id in apps:
            add(m.app_id, "related_certificate", f"certificate:{m.id}",
                f"{apps[m.app_id].name}'s certificate {m.common_name} also covers {shared[0]}")
        else:
            near = sorted(p for p in parents if any(_parent(x) == p for x in mn))
            if near:
                add(m.app_id, "related_certificate", f"certificate:{m.id}",
                    f"{m.common_name} is under the same parent domain {near[0]}")
        if host and _host(m.location) == host:
            add(m.app_id, "same_host", m.location or host, f"{m.common_name} was found on the same host {host}")
    sources["related_certificate"] = sources["same_host"] = "checked"

    ct = []
    for f in session.query(DiscoveryFinding).filter_by(kind="unknown_public_cert"):
        fnames = {str(x).lower() for x in (f.detail or {}).get("dns_names", []) or []}
        if fnames & set(names):
            ct.append({"type": "certificate_transparency", "ref": f.location or f.key,
                       "excerpt": f"a public certificate for {sorted(fnames & set(names))[0]} is in CT logs"})
    sources["certificate_transparency"] = "checked"

    if dns:
        res = resolver or _default_resolver
        try:
            mine = set()
            for n in [n for n in names if not n.startswith("*.")][:5]:
                mine |= res(n)
            looked = 0
            if mine:
                for m in managed:
                    if m.app_id not in apps or looked >= MAX_DNS_LOOKUPS:
                        continue
                    for n in [x for x in _names(m) if not x.startswith("*.")][:1]:
                        looked += 1
                        both = mine & res(n)
                        if both:
                            add(m.app_id, "dns", n, f"{n} resolves to {sorted(both)[0]}, like this certificate's names")
            sources["dns"] = "checked" if mine else "no addresses for this certificate's names"
        except Exception as exc:  # noqa: BLE001
            sources["dns"] = f"failed: {str(exc)[:120]}"
    if cmdb:
        if not getattr(settings, "snow_url", None):
            sources["cmdb"] = "not configured (CERTADILLO_SNOW_URL)"
        else:
            try:
                groups = _cmdb_groups(settings, names, cmdb_http)
                by_team = {t.name.lower(): t.id for t in teams.values()}
                for n, g in groups.items():
                    tid = by_team.get(g.lower())
                    for a in apps.values():
                        if tid is not None and a.team_id == tid:
                            add(a.id, "cmdb", n, f"the CMDB lists {g} as the support group for {n}")
                sources["cmdb"] = "checked"
            except Exception as exc:  # noqa: BLE001
                sources["cmdb"] = f"failed: {str(exc)[:120]}"

    rows = []
    for app_id, ev in evidence.items():
        a = apps[app_id]
        score = sum(WEIGHTS.get(e["type"], 0) for e in ev)
        proposable = any(e["type"] == "approved_domain" for e in ev)
        rows.append({"app_id": a.id, "app": a.name, "team": teams[a.team_id].name if a.team_id in teams else None,
                     "environment": a.environment, "score": min(score, 100), "proposable": proposable,
                     "evidence": ev})
    rows.sort(key=lambda r: (not r["proposable"], -r["score"], r["app"]))
    return {"certificate_id": cert.id, "common_name": cert.common_name, "names": names,
            "location": cert.location, "already_owned": cert.app_id is not None,
            "candidates": [r for r in rows if r["proposable"]],
            "leads": [r for r in rows if not r["proposable"]],
            "certificate_transparency": ct, "sources": sources,
            "repo_history": "not available: Certadillo does not read source repositories",
            "note": "a candidate is proposable when one of the names is in the app's approved domains; "
                    "propose_owner with its evidence, and a person decides"}
