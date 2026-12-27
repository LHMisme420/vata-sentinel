"""Behavioral campaign correlation across clients and days.

Links clients into campaigns strictly on observed request-pattern similarity
(shared request paths and Jaccard overlap). Never claims common operator
attribution beyond the observed telemetry.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CAMPAIGN_SCHEMA_VERSION = "vata.campaigns.v1"

ATTRIBUTION_DISCLAIMER = (
    "Behavioral similarity links shared request patterns across clients and days; "
    "it does not establish common operator attribution beyond the observed telemetry."
)


class CampaignError(ValueError):
    """Raised when campaign correlation input is malformed."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _merge_requests(docs: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    merged: dict[str, list[dict[str, Any]]] = {}
    for doc in docs:
        if not isinstance(doc, dict):
            raise CampaignError("Requests input must be a JSON object.")
        if isinstance(doc.get("clients"), dict):
            for cid, entry in doc["clients"].items():
                rows = entry.get("rows", []) if isinstance(entry, dict) else []
                merged.setdefault(str(cid), []).extend(r for r in rows if isinstance(r, dict))
        elif isinstance(doc.get("rows"), list):
            for r in doc["rows"]:
                if isinstance(r, dict):
                    cid = str(r.get("client") or "unknown")
                    merged.setdefault(cid, []).append(r)
        else:
            raise CampaignError("Unsupported requests snapshot format.")
    return merged


def _merge_hits(docs: list[dict[str, Any] | list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    merged: dict[str, list[dict[str, Any]]] = {}
    for doc in docs:
        rows = doc if isinstance(doc, list) else (doc.get("rows", []) if isinstance(doc, dict) else None)
        if not isinstance(rows, list):
            raise CampaignError("Unsupported canary hits format.")
        for r in rows:
            if isinstance(r, dict):
                cid = str(r.get("hit_client") or "unknown")
                merged.setdefault(cid, []).append(r)
    return merged


def _client_profile(cid: str, rows: list[dict[str, Any]], hits: list[dict[str, Any]]) -> dict[str, Any]:
    path_tokens = sorted(
        {
            f"{str(r.get('method', 'GET')).upper()} {r['path']}"
            for r in rows
            if isinstance(r.get("path"), str) and str(r["path"]).startswith("/")
        }
    )
    explicit_paths = sorted(p for p in path_tokens if " /redacted/" not in p)
    timestamps = sorted(str(r["ts"]) for r in rows if isinstance(r.get("ts"), str))
    hit_ts = sorted(str(h["ts"]) for h in hits if isinstance(h.get("ts"), str))
    all_ts = sorted(timestamps + hit_ts)
    asns = sorted({int(r["asn"]) for r in rows if isinstance(r.get("asn"), int) and not isinstance(r.get("asn"), bool)})
    countries = sorted({str(r["country"]) for r in rows if isinstance(r.get("country"), str) and r["country"]})
    surfaces = sorted({str(h["surface"]) for h in hits if isinstance(h.get("surface"), str) and h["surface"]})
    obs_sources = sorted(
        {str(h["observation_source"]) for h in hits if isinstance(h.get("observation_source"), str) and h["observation_source"]}
    )
    hit_ids = sorted(int(h["id"]) for h in hits if isinstance(h.get("id"), int))
    days = sorted({ts[:10] for ts in all_ts if len(ts) >= 10})
    return {
        "client": cid,
        "request_count": len(rows),
        "path_tokens": path_tokens,
        "explicit_paths": explicit_paths,
        "first_ts": all_ts[0] if all_ts else None,
        "last_ts": all_ts[-1] if all_ts else None,
        "active_days": days,
        "asns": asns,
        "countries": countries,
        "canary_hit_ids": hit_ids,
        "canary_surfaces": surfaces,
        "observation_sources": obs_sources,
    }


def correlate_campaigns(
    request_docs: list[dict[str, Any]],
    canary_hit_docs: list[dict[str, Any] | list[dict[str, Any]]] | None = None,
    *,
    min_jaccard: float = 0.5,
    min_shared_paths: int = 3,
) -> dict[str, Any]:
    """Group clients into behavioral campaigns based on shared request-path patterns."""
    if not (0.0 < min_jaccard <= 1.0):
        raise CampaignError("min_jaccard must be in (0.0, 1.0].")
    if min_shared_paths < 1:
        raise CampaignError("min_shared_paths must be >= 1.")

    client_rows = _merge_requests(request_docs)
    client_hits = _merge_hits(canary_hit_docs or [])
    client_ids = sorted(client_rows.keys())

    profiles = {
        cid: _client_profile(cid, client_rows.get(cid, []), client_hits.get(cid, []))
        for cid in client_ids
    }
    path_sets = {cid: set(profiles[cid]["path_tokens"]) for cid in client_ids}

    # Build adjacency graph over clients meeting both Jaccard and shared-path thresholds
    adj: dict[str, set[str]] = {cid: set() for cid in client_ids}
    pair_edges: list[dict[str, Any]] = []
    for i, a in enumerate(client_ids):
        sa = path_sets[a]
        if not sa:
            continue
        for b in client_ids[i + 1 :]:
            sb = path_sets[b]
            if not sb:
                continue
            inter = sa & sb
            union = sa | sb
            jacc = len(inter) / len(union) if union else 0.0
            if len(inter) >= min_shared_paths and jacc >= min_jaccard:
                adj[a].add(b)
                adj[b].add(a)
                pair_edges.append(
                    {
                        "client_a": a,
                        "client_b": b,
                        "shared_path_count": len(inter),
                        "union_path_count": len(union),
                        "jaccard": round(jacc, 4),
                    }
                )

    # Deterministic connected components
    visited: set[str] = set()
    campaigns: list[dict[str, Any]] = []
    unlinked_clients: list[str] = []

    for cid in client_ids:
        if cid in visited:
            continue
        stack = [cid]
        comp: list[str] = []
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp.append(cur)
            stack.extend(sorted(adj[cur] - visited, reverse=True))
        comp.sort()
        if len(comp) < 2:
            unlinked_clients.append(comp[0])
            continue

        core_paths = sorted(set.intersection(*(path_sets[c] for c in comp)))
        core_explicit = [p for p in core_paths if " /redacted/" not in p]
        comp_edges = [e for e in pair_edges if e["client_a"] in comp and e["client_b"] in comp]
        avg_jacc = round(sum(e["jaccard"] for e in comp_edges) / len(comp_edges), 4) if comp_edges else 0.0
        all_days = sorted({d for c in comp for d in profiles[c]["active_days"]})
        all_ts = sorted(
            [t for c in comp for t in (profiles[c]["first_ts"], profiles[c]["last_ts"]) if t is not None]
        )
        all_asns = sorted({a for c in comp for a in profiles[c]["asns"]})
        all_countries = sorted({co for c in comp for co in profiles[c]["countries"]})
        all_hit_ids = sorted({hid for c in comp for hid in profiles[c]["canary_hit_ids"]})
        all_surfaces = sorted({s for c in comp for s in profiles[c]["canary_surfaces"]})
        all_sources = sorted({s for c in comp for s in profiles[c]["observation_sources"]})

        fp_seed = json.dumps({"core_paths": core_paths, "surfaces": all_surfaces}, sort_keys=True).encode("utf-8")
        campaign_id = f"CAMP-{hashlib.sha256(fp_seed).hexdigest()[:10].upper()}"

        campaigns.append(
            {
                "campaign_id": campaign_id,
                "client_count": len(comp),
                "clients": comp,
                "active_days": all_days,
                "day_span_count": len(all_days),
                "first_ts": all_ts[0] if all_ts else None,
                "last_ts": all_ts[-1] if all_ts else None,
                "asns": all_asns,
                "countries": all_countries,
                "canary_hit_ids": all_hit_ids,
                "canary_surfaces": all_surfaces,
                "observation_sources": all_sources,
                "evidence_basis": {
                    "shared_path_count": len(core_paths),
                    "shared_explicit_paths": core_explicit[:20],
                    "mean_pairwise_jaccard": avg_jacc,
                    "pairwise_links": comp_edges,
                },
                "attribution_disclaimer": ATTRIBUTION_DISCLAIMER,
            }
        )

    campaigns.sort(key=lambda c: (-c["client_count"], c["campaign_id"]))

    return {
        "schema_version": CAMPAIGN_SCHEMA_VERSION,
        "generated_at": _utc_now_iso(),
        "parameters": {
            "min_jaccard": min_jaccard,
            "min_shared_paths": min_shared_paths,
        },
        "total_clients_evaluated": len(client_ids),
        "campaign_count": len(campaigns),
        "unlinked_client_count": len(unlinked_clients),
        "unlinked_clients": unlinked_clients,
        "campaigns": campaigns,
        "attribution_disclaimer": ATTRIBUTION_DISCLAIMER,
    }
