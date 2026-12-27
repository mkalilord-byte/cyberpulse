"""Advanced, evidence-led correlation paths for CyberPulse.

This module preserves evidence classes and provenance. It does not infer actor attribution,
incident causality, or campaign identity from shared infrastructure or ATT&CK knowledge.
"""
import json
import re
import time
import copy
from threading import RLock
from collections import defaultdict, deque, Counter
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, or_, func
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Event, IOC, AttackObject, AttackRelationship, IntelligenceCorrelation

router = APIRouter(prefix="/api/analysis", tags=["advanced-threat-correlation"])
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def _db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _json(value, fallback=None):
    try:
        return json.loads(value or "[]")
    except (TypeError, ValueError):
        return fallback if fallback is not None else []


def _stamp(value):
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _build_graph(db):
    nodes = {}
    edges = []
    adjacency = defaultdict(list)

    iocs = db.scalars(select(IOC).order_by(IOC.reputation_score.desc().nullslast()).limit(2500)).all()
    events = db.scalars(select(Event).order_by(Event.published_at.desc().nullslast()).limit(2000)).all()
    attacks = db.scalars(select(AttackObject).where(
        AttackObject.revoked.is_(False), AttackObject.deprecated.is_(False)
    ).order_by(AttackObject.name).limit(3000)).all()

    for item in iocs:
        key = f"ioc:{item.id}"
        nodes[key] = {"id": key, "kind": "ioc", "name": item.ioc_value, "subtype": item.ioc_type,
            "source": item.source_name, "timestamp": _stamp(item.last_seen or item.first_seen or item.updated_at),
            "url": item.reference, "score": item.reputation_score,
            "details": {"malware": item.malware, "threat_type": item.threat_type,
                "confidence": item.confidence_score, "freshness": item.freshness_score,
                "source_count": item.source_count or 1}}
    for item in events:
        key = f"event:{item.id}"
        cves = sorted({x.upper() for x in CVE_RE.findall(" ".join(
            (item.title or "", item.summary or "", item.external_id or "")))})
        nodes[key] = {"id": key, "kind": "vulnerability" if item.category == "vulnerability" else "event",
            "name": item.title, "subtype": item.category, "source": item.source_name,
            "timestamp": _stamp(item.published_at or item.collected_at), "url": item.url,
            "score": item.cvss_score, "details": {"cves": cves, "cvss": item.cvss_score,
                "epss": item.epss_score, "severity": item.cvss_severity or item.severity}}
    for item in attacks:
        kind = {"malware": "malware", "tool": "tool", "intrusion-set": "actor",
            "campaign": "campaign", "attack-pattern": "technique"}.get(item.object_type, "attack_object")
        key = f"attack:{item.id}"
        nodes[key] = {"id": key, "kind": kind, "name": item.name, "subtype": item.object_type,
            "source": item.source_version or "ATT&CK/STIX", "timestamp": _stamp(item.modified_at),
            "url": item.url, "score": None, "details": {"external_id": item.external_id,
                "aliases": _json(item.aliases), "description": (item.description or "")[:1600],
                "tactics": _json(item.kill_chain_phases)}}

    def add_edge(edge):
        if edge["source"] not in nodes or edge["target"] not in nodes or edge["source"] == edge["target"]:
            return
        edges.append(edge)
        adjacency[edge["source"]].append(edge)
        adjacency[edge["target"]].append(edge)

    # CVEs explicitly named in event records become first-class nodes so paths can bridge
    # multiple reports without implying those reports describe the same incident.
    for event_id, node in [(key, value) for key, value in list(nodes.items()) if value["kind"] in {"event", "vulnerability"}]:
        for cve in node.get("details", {}).get("cves", []):
            cve_key = "cve:" + cve.upper()
            nodes.setdefault(cve_key, {"id": cve_key, "kind": "cve", "name": cve.upper(),
                "subtype": "CVE", "source": "Explicit event text reference",
                "timestamp": None, "url": "https://nvd.nist.gov/vuln/detail/" + cve.upper(),
                "score": None, "details": {"reference_semantics": "explicit_text_reference"}})
            add_edge({"id": "event-cve:" + event_id + ":" + cve.upper(),
                "source": event_id, "target": cve_key, "family": "explicit_vulnerability_reference",
                "type": "event_explicitly_mentions_CVE", "confidence": None,
                "evidence": "CVE identifier is explicitly present in the event title, summary or external identifier.",
                "provenance": "Event record " + event_id,
                "recorded_at": node.get("timestamp"), "direction": "undirected_explicit_reference"})

    correlations = db.scalars(select(IntelligenceCorrelation).order_by(
        IntelligenceCorrelation.confidence.desc()).limit(12000)).all()
    for row in correlations:
        refs = []
        if row.ioc_id: refs.append(f"ioc:{row.ioc_id}")
        if row.event_id: refs.append(f"event:{row.event_id}")
        if row.attack_object_id: refs.append(f"attack:{row.attack_object_id}")
        refs = [x for x in refs if x in nodes]
        for left_index in range(len(refs)):
            for right_index in range(left_index + 1, len(refs)):
                add_edge({"id": f"correlation:{row.id}:{left_index}:{right_index}",
                    "source": refs[left_index], "target": refs[right_index],
                    "family": "stored_correlation", "type": row.correlation_type,
                    "confidence": max(0, min(100, int(row.confidence or 0))),
                    "evidence": (row.evidence or "")[:1800],
                    "provenance": "CyberPulse intelligence_correlations record #" + str(row.id),
                    "recorded_at": _stamp(row.created_at), "direction": "undirected_evidence_link"})

    # Published ATT&CK STIX relationships are retained, but explicitly separated from incident evidence.
    attack_by_stix = {item.stix_id: f"attack:{item.id}" for item in attacks}
    relationships = db.scalars(select(AttackRelationship).where(
        AttackRelationship.revoked.is_(False)).limit(8000)).all()
    for rel in relationships:
        left, right = attack_by_stix.get(rel.source_ref), attack_by_stix.get(rel.target_ref)
        if left in nodes and right in nodes:
            add_edge({"id": "stix:" + str(rel.id), "source": left, "target": right,
                "family": "published_attack_knowledge", "type": rel.relationship_type,
                "confidence": None, "evidence": (rel.description or "Published ATT&CK STIX relationship")[:1200],
                "provenance": "STIX relationship " + rel.stix_id,
                "recorded_at": _stamp(rel.modified_at), "direction": "source_to_target"})

    # Exact malware-name/alias matches are useful context, but not proof that the IOC belongs to that malware.
    malware_objects = [x for x in attacks if x.object_type in {"malware", "tool"}]
    for ioc in iocs:
        if not ioc.malware:
            continue
        for obj in malware_objects:
            aliases = [obj.name] + [x for x in _json(obj.aliases) if isinstance(x, str)]
            if any(ioc.malware.casefold() == alias.casefold() for alias in aliases):
                add_edge({"id": f"label:{ioc.id}:{obj.id}", "source": f"ioc:{ioc.id}",
                    "target": f"attack:{obj.id}", "family": "malware_label_overlap",
                    "type": "exact_malware_label_match", "confidence": None,
                    "evidence": "IOC malware label exactly matches an ATT&CK malware/tool name or alias.",
                    "provenance": f"IOC record #{ioc.id} malware field + ATT&CK object {obj.stix_id}",
                    "recorded_at": _stamp(ioc.updated_at), "direction": "contextual_undirected"})

    # Shared observables are represented as two-hop paths through the IOC node, never as direct actor-to-actor attribution.
    return nodes, edges, adjacency, {"iocs": len(iocs), "events": len(events),
        "attack_objects": len(attacks), "stored_correlations": len(correlations),
        "published_attack_relationships": len(relationships)}


_GRAPH_LOCK = RLock()
_GRAPH_CACHE = {"expires": 0.0, "value": None}

def _cached_graph(db):
    now = time.monotonic()
    with _GRAPH_LOCK:
        if now < _GRAPH_CACHE["expires"] and _GRAPH_CACHE["value"] is not None:
            return copy.deepcopy(_GRAPH_CACHE["value"])
        value = _build_graph(db)
        _GRAPH_CACHE.update({"expires": now + 45.0, "value": value})
        return copy.deepcopy(value)


def _path_payload(node_path, edge_path, nodes):
    steps = []
    for index, node_id in enumerate(node_path):
        node = nodes[node_id]
        steps.append({"index": index, "entity": node})
        if index < len(edge_path):
            steps.append({"index": index, "relationship": edge_path[index]})
    families = sorted({edge["family"] for edge in edge_path})
    confidences = [edge["confidence"] for edge in edge_path if edge["confidence"] is not None]
    return {"id": "path:" + ":".join(node_path), "nodes": [nodes[x] for x in node_path],
        "edges": edge_path, "steps": steps, "length": len(edge_path),
        "evidence_families": families, "recorded_confidence_min": min(confidences) if confidences else None,
        "interpretation": "A traversable evidence path, not proof of causal sequence, common control or actor attribution."}


@router.get("/overview")
def analysis_overview(db: Session = Depends(_db)):
    nodes, edges, _, coverage = _cached_graph(db)
    families = Counter(x["family"] for x in edges)
    return {"generated_at": datetime.now(timezone.utc), "nodes": len(nodes), "edges": len(edges),
        "by_kind": dict(Counter(x["kind"] for x in nodes.values())),
        "by_evidence_family": dict(families), "coverage": coverage,
        "method": "Bounded graph of persisted CyberPulse correlations, published ATT&CK relationships and exact malware-label overlaps.",
        "caveats": ["Stored correlation confidence is a heuristic supplied by the existing correlation engine, not a probability.",
            "Published ATT&CK relationships describe framework knowledge, not evidence that an actor participated in a particular event.",
            "Shared infrastructure and malware-label matches are contextual leads only."]}


@router.get("/paths")
def analysis_paths(q: str = Query(..., min_length=2, max_length=200),
                   target_kind: str | None = Query(None, max_length=32),
                   max_depth: int = Query(4, ge=1, le=6),
                   limit: int = Query(30, ge=1, le=100),
                   include_attack_knowledge: bool = Query(False),
                   db: Session = Depends(_db)):
    nodes, edges, adjacency, coverage = _cached_graph(db)
    term = q.strip().casefold()
    roots = [key for key, node in nodes.items()
        if term in (node["name"] + " " + str(node.get("subtype") or "") + " " +
            str(node.get("details", {}).get("external_id") or "") + " " +
            " ".join(node.get("details", {}).get("cves", []))).casefold()]
    roots = roots[:30]
    if not roots:
        return {"query": q, "roots": [], "items": [], "total": 0, "coverage": coverage,
            "note": "No entity matched the query in the bounded graph."}

    allowed_families = {"stored_correlation", "malware_label_overlap", "explicit_vulnerability_reference"}
    if include_attack_knowledge:
        allowed_families.add("published_attack_knowledge")
    results = []
    for root in roots:
        queue = deque([(root, [root], [])])
        visited_paths = 0
        while queue and len(results) < limit * 3 and visited_paths < 500:
            current, node_path, edge_path = queue.popleft()
            if len(edge_path) >= max_depth:
                continue
            for edge in adjacency.get(current, []):
                if edge["family"] not in allowed_families:
                    continue
                other = edge["target"] if edge["source"] == current else edge["source"]
                if other in node_path:
                    continue
                next_nodes = node_path + [other]
                traversal = "source_to_target" if edge["source"] == current else "target_to_source"
                next_edges = edge_path + [{**edge, "traversal": traversal}]
                visited_paths += 1
                kind = nodes[other]["kind"]
                if other != root and (target_kind is None or kind == target_kind):
                    results.append(_path_payload(next_nodes, next_edges, nodes))
                if len(next_edges) < max_depth:
                    queue.append((other, next_nodes, next_edges))
                if len(results) >= limit * 3:
                    break
    unique = {}
    for item in results:
        key = tuple(x["id"] for x in item["nodes"])
        reverse = tuple(reversed(key))
        normalized = min(key, reverse)
        existing = unique.get(normalized)
        if existing is None or len(item["evidence_families"]) > len(existing["evidence_families"]):
            unique[normalized] = item
    items = list(unique.values())
    items.sort(key=lambda x: (len(x["evidence_families"]), x["recorded_confidence_min"] or 0,
        -x["length"]), reverse=True)
    return {"query": q, "roots": [nodes[x] for x in roots], "items": items[:limit],
        "total": len(items), "max_depth": max_depth, "coverage": coverage,
        "note": "Paths are graph connectivity, not attack execution chains. Enable published ATT&CK knowledge only when framework context is useful."}


@router.get("/hypotheses")
def analysis_hypotheses(limit: int = Query(40, ge=1, le=100),
                        min_families: int = Query(2, ge=2, le=4),
                        db: Session = Depends(_db)):
    nodes, edges, adjacency, coverage = _cached_graph(db)
    # Components use only persisted correlation and explicit malware-label edges; STIX knowledge is not used to merge incidents.
    remaining = set(nodes)
    hypotheses = []
    while remaining:
        seed = remaining.pop()
        component = {seed}
        queue = [seed]
        component_edges = []
        seen_edge_ids = set()
        while queue:
            current = queue.pop()
            for edge in adjacency.get(current, []):
                if edge["family"] not in {"stored_correlation", "malware_label_overlap"}:
                    continue
                if edge["id"] not in seen_edge_ids:
                    seen_edge_ids.add(edge["id"])
                    component_edges.append(edge)
                other = edge["target"] if edge["source"] == current else edge["source"]
                if other in remaining:
                    remaining.remove(other)
                    component.add(other)
                    queue.append(other)
        if len(component) < 3:
            continue
        families = sorted({x["family"] + ":" + x["type"] for x in component_edges})
        kinds = Counter(nodes[x]["kind"] for x in component)
        if len(families) < min_families or len(kinds) < 2:
            continue
        evidence = sorted(component_edges, key=lambda x: (x["confidence"] or 0), reverse=True)[:30]
        members = sorted((nodes[x] for x in component), key=lambda x: (x["kind"], x["name"]))[:40]
        timestamps = sorted(x["timestamp"] for x in members if x.get("timestamp"))
        hypotheses.append({"id": "lead:" + ":".join(sorted(component)[:6]),
            "label": next((x["name"] for x in members if x["kind"] in {"malware", "actor", "campaign"}), members[0]["name"]),
            "entity_count": len(component), "entity_kinds": dict(kinds),
            "evidence_family_count": len(families), "evidence_families": families,
            "edge_count": len(component_edges), "entities": members, "evidence": evidence,
            "campaign_evidence_quality": summarize_campaign_evidence(component_edges),
            "first_observed": timestamps[0] if timestamps else None,
            "last_observed": timestamps[-1] if timestamps else None,
            "assessment": "Multi-family evidence lead for analyst review; no incident, campaign or actor attribution is asserted.",
            "caveats": ["Connected records can reflect source reuse, shared hosting, generic malware labels or inherited ATT&CK context.",
                "No temporal or causal ordering is inferred.",
                "A missing relationship means no matching stored evidence was available in the bounded dataset."]})
    hypotheses.sort(key=lambda x: (x["evidence_family_count"], x["edge_count"], x["entity_count"]), reverse=True)
    return {"items": hypotheses[:limit], "total": len(hypotheses), "coverage": coverage,
        "method": "Components from persisted CyberPulse correlations and exact malware-label overlaps; published ATT&CK knowledge is excluded from component construction."}


@router.get("/entity/{kind}/{entity_id}")
def analysis_entity(kind: str, entity_id: int, db: Session = Depends(_db)):
    nodes, edges, adjacency, coverage = _cached_graph(db)
    key = f"{'attack' if kind in {'actor','campaign','malware','tool','technique','attack_object'} else kind}:{entity_id}"
    node = nodes.get(key)
    if not node:
        return {"error": "Entity not found in the current bounded graph", "kind": kind, "id": entity_id}
    related = []
    for edge in adjacency.get(key, []):
        other = edge["target"] if edge["source"] == key else edge["source"]
        related.append({"entity": nodes[other], "relationship": edge})
    return {"entity": node, "relationships": related[:200], "coverage": coverage,
        "note": "Neighboring relationships are shown with their evidence class and provenance; no attribution is inferred."}


# Sprint D: quality-scored, deduplicated correlation review
from .correlation_quality import assess_correlation_quality, deduplicate_correlation_edges, summarize_campaign_evidence


@router.get("/quality")
def analysis_correlation_quality(limit: int = Query(100, ge=1, le=500),
                                  band: str | None = Query(None, max_length=32),
                                  db: Session = Depends(_db)):
    """Read-only quality review of deduplicated graph edges."""
    nodes, edges, _, coverage = _cached_graph(db)
    unique_edges = deduplicate_correlation_edges(edges)
    items = []
    for edge in unique_edges:
        assessment = assess_correlation_quality(edge)
        source = nodes.get(edge["source"], {})
        target = nodes.get(edge["target"], {})
        item = {
            **edge,
            "source_entity": {"id": source.get("id"), "kind": source.get("kind"), "name": source.get("name")},
            "target_entity": {"id": target.get("id"), "kind": target.get("kind"), "name": target.get("name")},
            "quality": assessment,
        }
        if band and assessment["band"] != band:
            continue
        items.append(item)
    items.sort(key=lambda item: (
        item["quality"]["score"] is not None,
        item["quality"]["score"] if item["quality"]["score"] is not None else -1,
        item["observation_count"],
    ), reverse=True)
    assessed = [item for item in items if item["quality"]["assessed"]]
    weak = [item for item in items if item["quality"]["band"] == "weak_review_candidate"]
    contextual = [item for item in items if not item["quality"]["assessed"]]
    return {
        "items": items[:limit],
        "total": len(items),
        "deduplicated_edges": len(unique_edges),
        "raw_edges": len(edges),
        "duplicate_observations_collapsed": max(0, len(edges) - len(unique_edges)),
        "quality_summary": {
            "assessed_correlations": len(assessed),
            "weak_review_candidates": len(weak),
            "context_only_edges": len(contextual),
            "average_quality_score": round(sum(item["quality"]["score"] for item in assessed) / len(assessed), 1) if assessed else None,
        },
        "coverage": coverage,
        "method": "Deduplication by unordered endpoint pair, evidence family and relationship type; stored CyberPulse correlations receive an explainable quality ranking.",
        "caveats": [
            "The quality score ranks evidence completeness and recency; it is not a probability or confirmation.",
            "ATT&CK knowledge, explicit CVE mentions and malware-label overlaps remain context-only and unscored.",
            "Different feed labels may share upstream datasets and do not prove independent corroboration.",
            "Weak links are surfaced for review, never automatically deleted or suppressed.",
        ],
    }


# Sprint E: coverage-aware investigation queue for evidence gaps.
from .evidence_gaps import assess_gap_priority


@router.get("/gaps")
def analysis_evidence_gaps(limit: int = Query(100, ge=1, le=500),
                           min_priority: float = Query(0, ge=0, le=100),
                           db: Session = Depends(_db)):
    """Prioritize IOC/vulnerability records without persisted correlation evidence."""
    nodes, edges, adjacency, coverage = _cached_graph(db)
    items = []
    by_kind = Counter()
    by_gap_type = Counter()
    scanned = 0

    for key, node in nodes.items():
        if node.get("kind") not in {"ioc", "vulnerability"}:
            continue
        scanned += 1
        persisted = [edge for edge in adjacency.get(key, [])
                     if edge.get("family") == "stored_correlation"]
        if persisted:
            continue
        contextual = [edge for edge in adjacency.get(key, [])
                      if edge.get("family") != "stored_correlation"]
        priority = assess_gap_priority(node)
        if priority["score"] is not None and priority["score"] < min_priority:
            continue
        gap_type = "context_only_relationships" if contextual else "no_recorded_relationships"
        item = {
            "id": node["id"], "kind": node["kind"], "name": node.get("name"),
            "subtype": node.get("subtype"), "source": node.get("source"),
            "timestamp": node.get("timestamp"), "url": node.get("url"),
            "details": node.get("details") or {},
            "gap_type": gap_type,
            "context_relationship_count": len(contextual),
            "priority": priority,
            "review_reason": (
                "No persisted CyberPulse correlation is recorded; contextual links exist but do not count as incident evidence."
                if contextual else
                "No persisted CyberPulse correlation or contextual graph relationship is currently recorded."
            ),
        }
        items.append(item)
        by_kind[node["kind"]] += 1
        by_gap_type[gap_type] += 1

    items.sort(key=lambda item: (
        item["priority"]["score"] is not None,
        item["priority"]["score"] if item["priority"]["score"] is not None else -1,
        item["timestamp"] or "",
    ), reverse=True)
    assessed = sum(1 for item in items if item["priority"]["score"] is not None)
    return {
        "items": items[:limit],
        "total_candidates": len(items),
        "returned": min(len(items), limit),
        "scanned_entities": scanned,
        "assessed_candidates": assessed,
        "unassessed_candidates": len(items) - assessed,
        "by_kind": dict(by_kind),
        "by_gap_type": dict(by_gap_type),
        "min_priority": min_priority,
        "coverage": coverage,
        "method": "Bounded IOC/vulnerability graph scan. Entities with a persisted correlation are excluded; context-only relationships remain visible as evidence gaps. Priority uses only available public evidence and renormalizes missing components.",
        "caveats": [
            "An absent correlation means no matching persisted link was found in the bounded graph, not proof that the entity is unrelated to other activity.",
            "Contextual ATT&CK, explicit-CVE and malware-label relationships are not treated as persisted incident evidence.",
            "Priority is a review-ordering heuristic, not a probability, compromise verdict, exploit confirmation or attribution.",
            "The graph uses bounded record windows and a 45-second process-local cache; source coverage limits apply.",
        ],
    }
