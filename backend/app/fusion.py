"""Threat Intelligence Fusion Center: bounded, evidence-led entity clustering."""
import json
import re
import hashlib
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, or_, text
from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import Event, IOC, AttackObject, AttackRelationship, IntelligenceCorrelation
from .campaign_attribution import assess_attribution_confidence
from .campaign_evidence import assess_campaign_evidence, actor_context_by_cluster
from .predictive_intel import analyze_trend
from .predictive_intel_v2 import analyze_trend_v2

router = APIRouter(prefix="/api/fusion", tags=["threat-intelligence-fusion"])
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)


def get_db():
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


def _event_priority(event):
    factors = []
    if event.cvss_score is not None:
        factors.append((max(0.0, min(10.0, float(event.cvss_score))) * 10, .40))
    if event.epss_score is not None:
        factors.append((max(0.0, min(1.0, float(event.epss_score))) * 100, .35))
    if "CISA KEV" in (event.source_name or ""):
        factors.append((100.0, .25))
    weight = sum(w for _, w in factors)
    return (round(sum(v*w for v, w in factors) / weight, 1), round(weight*100)) if weight else (None, 0)


def _iso(value):
    if not value:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def build_fusion(db: Session, q: str | None = None, limit: int = 500):
    """Build ephemeral connected components from recorded, source-backed correlations."""
    pattern = f"%{q.strip()}%" if q and q.strip() else None
    ioc_stmt = select(IOC).order_by(IOC.reputation_score.desc().nullslast()).limit(limit)
    event_stmt = select(Event).order_by(Event.published_at.desc().nullslast()).limit(limit)
    attack_stmt = select(AttackObject).where(AttackObject.revoked.is_(False),
        AttackObject.deprecated.is_(False)).order_by(AttackObject.name).limit(limit)
    if pattern:
        ioc_stmt = ioc_stmt.where(or_(IOC.ioc_value.ilike(pattern), IOC.malware.ilike(pattern),
            IOC.threat_type.ilike(pattern), IOC.tags.ilike(pattern)))
        event_stmt = event_stmt.where(or_(Event.title.ilike(pattern), Event.summary.ilike(pattern),
            Event.external_id.ilike(pattern)))
        attack_stmt = attack_stmt.where(or_(AttackObject.name.ilike(pattern),
            AttackObject.aliases.ilike(pattern), AttackObject.external_id.ilike(pattern)))
    iocs = db.scalars(ioc_stmt).all()
    events = db.scalars(event_stmt).all()
    attacks = db.scalars(attack_stmt).all()
    correlations = db.scalars(select(IntelligenceCorrelation).order_by(
        IntelligenceCorrelation.confidence.desc()).limit(5000)).all()

    nodes = {}
    for x in iocs:
        key = f"ioc:{x.id}"
        nodes[key] = {"id": key, "kind": "ioc", "name": x.ioc_value, "subtype": x.ioc_type,
            "source": x.source_name, "score": round(float(x.reputation_score), 1) if x.reputation_score is not None else None,
            "confidence": round(float(x.confidence_score), 1) if x.confidence_score is not None else None,
            "updated_at": _iso(x.last_seen or x.first_seen or x.updated_at), "url": x.reference,
            "details": {"malware": x.malware, "threat_type": x.threat_type, "source_count": x.source_count or 1}}
    for x in events:
        score, coverage = _event_priority(x)
        key = f"event:{x.id}"
        nodes[key] = {"id": key, "kind": "vulnerability" if x.category == "vulnerability" else "event",
            "name": x.title, "subtype": x.category, "source": x.source_name, "score": score,
            "confidence": None, "updated_at": _iso(x.published_at or x.collected_at), "url": x.url,
            "details": {"cves": sorted(set(c.upper() for c in CVE_RE.findall(
                " ".join((x.title or "", x.summary or "", x.external_id or ""))))),
                "cvss": x.cvss_score, "epss": x.epss_score, "kev": "CISA KEV" in (x.source_name or ""),
                "score_coverage": coverage}}
    for x in attacks:
        key = f"attack:{x.id}"
        kind = {"malware": "malware", "tool": "tool", "intrusion-set": "actor",
            "campaign": "campaign"}.get(x.object_type, "attack-pattern" if x.object_type == "attack-pattern" else "attack-object")
        nodes[key] = {"id": key, "kind": kind, "name": x.name, "subtype": x.object_type,
            "source": x.source_version or "ATT&CK/STIX", "score": None, "confidence": None,
            "updated_at": _iso(x.modified_at), "url": x.url,
            "details": {"external_id": x.external_id, "aliases": _json(x.aliases, [])}}

    edges = []
    adjacency = defaultdict(set)
    # Preserve published STIX relationships as a distinct evidence class.
    attack_by_stix = {obj.stix_id: f"attack:{obj.id}" for obj in attacks}
    stix_relationships = db.scalars(select(AttackRelationship).where(
        AttackRelationship.revoked.is_(False)).limit(5000)).all()
    for rel in stix_relationships:
        left, right = attack_by_stix.get(rel.source_ref), attack_by_stix.get(rel.target_ref)
        if left in nodes and right in nodes:
            edges.append({"id": "stix:" + str(rel.id), "source": left, "target": right,
                "type": "ATT&CK " + rel.relationship_type, "confidence": None,
                "evidence": rel.description or "Published STIX relationship",
                "provenance": "STIX relationship " + rel.stix_id})
            adjacency[left].add(right)
            adjacency[right].add(left)
    for row in correlations:
        left = f"ioc:{row.ioc_id}" if row.ioc_id else (f"event:{row.event_id}" if row.event_id else None)
        right = f"attack:{row.attack_object_id}" if row.attack_object_id else None
        # Some correlation records connect only two of IOC/event/ATT&CK references.
        if row.ioc_id and row.event_id:
            left, right = f"ioc:{row.ioc_id}", f"event:{row.event_id}"
        elif row.event_id and row.attack_object_id:
            left, right = f"event:{row.event_id}", f"attack:{row.attack_object_id}"
        elif row.ioc_id and row.attack_object_id:
            left, right = f"ioc:{row.ioc_id}", f"attack:{row.attack_object_id}"
        if left in nodes and right in nodes:
            edge = {"id": row.id, "source": left, "target": right,
                "type": row.correlation_type, "confidence": max(0, min(100, int(row.confidence or 0))),
                "evidence": _json(row.evidence, row.evidence or "")}
            edges.append(edge)
            adjacency[left].add(right)
            adjacency[right].add(left)

    # Shared infrastructure candidates: the same recorded IP/domain/URL IOC is
    # explicitly correlated with multiple ATT&CK software/actor/campaign objects.
    ioc_to_attack = defaultdict(set)
    for row in correlations:
        if row.ioc_id and row.attack_object_id:
            ioc_key, attack_key = f"ioc:{row.ioc_id}", f"attack:{row.attack_object_id}"
            if ioc_key in nodes and attack_key in nodes and nodes[ioc_key]["subtype"] in {"ip", "ipv4", "ipv6", "domain", "url"}:
                ioc_to_attack[ioc_key].add(attack_key)
    for ioc_key, related in ioc_to_attack.items():
        related = sorted(related)
        if len(related) < 2:
            continue
        infrastructure = nodes[ioc_key]
        # Bound pair expansion to prevent dense infrastructure records from exploding the graph.
        for index, left in enumerate(related[:12]):
            for right in related[index + 1:12]:
                edges.append({"id": "shared:" + hashlib.sha256((ioc_key + "|" + left + "|" + right).encode()).hexdigest()[:16],
                    "source": left, "target": right, "type": "shared-infrastructure-candidate",
                    "confidence": None, "evidence": "Both entities are independently linked to the same IOC record.",
                    "provenance": "Shared observable " + infrastructure["subtype"] + ": " + infrastructure["name"],
                    "via": ioc_key})
                adjacency[left].add(right)
                adjacency[right].add(left)

    # Search mode retains matched nodes and their immediate evidence-backed neighbours.
    if pattern:
        matched = {key for key, node in nodes.items() if pattern[1:-1].lower() in
            (node["name"] + " " + str(node.get("subtype") or "")).lower()}
        keep = set(matched)
        for key in matched:
            keep.update(adjacency[key])
        nodes = {key: value for key, value in nodes.items() if key in keep}
        edges = [edge for edge in edges if edge["source"] in keep and edge["target"] in keep]

    # Connected components are clusters of recorded correlations, not inferred campaigns.
    remaining = set(nodes)
    clusters = []
    while remaining:
        seed = remaining.pop()
        component = {seed}
        stack = [seed]
        while stack:
            current = stack.pop()
            for other in adjacency[current]:
                if other in remaining and other in nodes:
                    remaining.remove(other)
                    component.add(other)
                    stack.append(other)
        if len(component) < 2:
            continue
        members = [nodes[key] for key in component]
        scores = [n["score"] for n in members if n["score"] is not None]
        high_conf = [e for e in edges if e["source"] in component and e["target"] in component]
        score = round(sum(scores) / len(scores), 1) if scores else None
        coverage = round(len(scores) / len(members) * 100)
        chronological = sorted((n for n in members if n.get("updated_at")),
            key=lambda n: n["updated_at"])
        timeline = []
        previous = None
        for observation in chronological[:100]:
            stamp = datetime.fromisoformat(observation["updated_at"].replace("Z", "+00:00"))
            gap = round((stamp - previous).total_seconds() / 3600, 1) if previous else None
            timeline.append({"node_id": observation["id"], "kind": observation["kind"],
                "name": observation["name"], "timestamp": observation["updated_at"],
                "hours_since_previous": gap, "source": observation["source"], "url": observation["url"]})
            previous = stamp
        shared_links = [e for e in high_conf if e["type"] == "shared-infrastructure-candidate"]
        temporal_span = round((previous - datetime.fromisoformat(chronological[0]["updated_at"].replace("Z", "+00:00"))).total_seconds() / 3600, 1) if len(chronological) > 1 else 0
        clusters.append({"id": "cluster-" + hashlib.sha256("|".join(sorted(component)).encode()).hexdigest()[:16],
            "name": next((n["name"] for n in members if n["kind"] in {"campaign", "actor", "malware"}), members[0]["name"]),
            "node_count": len(members), "edge_count": len(high_conf), "score": score,
            "coverage": coverage, "max_edge_confidence": max((e["confidence"] or 0 for e in high_conf), default=0),
            "shared_infrastructure_links": len(shared_links), "timeline": timeline,
            "first_observed": chronological[0]["updated_at"] if chronological else None,
            "last_observed": chronological[-1]["updated_at"] if chronological else None,
            "temporal_span_hours": temporal_span,
            "unknown_timestamp_count": sum(1 for n in members if not n.get("updated_at")),
            "kinds": dict((kind, sum(1 for n in members if n["kind"] == kind))
                for kind in sorted({n["kind"] for n in members})),
            "nodes": sorted(members, key=lambda n: (-(n["score"] or -1), n["kind"], n["name"]))[:40],
            "edges": high_conf[:80]})
    clusters.sort(key=lambda c: (c["score"] is not None, c["score"] or -1, c["node_count"]), reverse=True)
    return nodes, edges, clusters


@router.get("/overview")
def fusion_overview(db: Session = Depends(get_db)):
    nodes, edges, clusters = build_fusion(db, limit=500)
    kinds = {}
    for node in nodes.values():
        kinds[node["kind"]] = kinds.get(node["kind"], 0) + 1
    return {"generated_at": datetime.now(timezone.utc), "nodes": len(nodes), "relationships": len(edges),
        "clusters": len(clusters), "by_kind": kinds, "high_confidence_relationships": sum(
            1 for edge in edges if edge["confidence"] is not None and edge["confidence"] >= 80),
        "method": "Connected components from persisted CyberPulse correlations and published STIX relationships; no new attribution is inferred.",
        "coverage_note": "Only the most recent/top-ranked bounded source records and existing correlations are included."}


@router.get("/clusters")
def fusion_clusters(q: str | None = Query(None, max_length=200),
                    limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    _, _, clusters = build_fusion(db, q=q, limit=500)
    return {"items": clusters[:limit], "total": len(clusters),
        "method": "Clusters join records through persisted CyberPulse correlations and published ATT&CK/STIX relationships.",
        "caveats": ["A cluster is not proof of a single incident, campaign or common operator.",
            "Scores summarize available node scores; coverage reports scored-node share.",
            "A missing edge means no matching stored correlation was available."]}


@router.get("/assessments")
def fusion_assessments(q: str | None = Query(None, max_length=200),
                       limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    _, _, clusters = build_fusion(db, q=q, limit=500)
    items = []
    for cluster in clusters[:limit]:
        items.append({"id": cluster["id"], "subject": cluster["name"], "risk_score": cluster["score"],
            "coverage": cluster["coverage"], "priority": "critical" if cluster["score"] is not None and cluster["score"] >= 85
                else "high" if cluster["score"] is not None and cluster["score"] >= 70
                else "medium" if cluster["score"] is not None and cluster["score"] >= 40 else "unassessed",
            "entities": cluster["node_count"], "relationships": cluster["edge_count"],
            "shared_infrastructure_links": cluster["shared_infrastructure_links"],
            "first_observed": cluster["first_observed"], "last_observed": cluster["last_observed"],
            "temporal_span_hours": cluster["temporal_span_hours"],
            "evidence": cluster["nodes"][:8]})
    return {"items": items, "total": len(items),
        "method": "Risk score is the mean of available IOC reputation and vulnerability priority scores; it is not probability."}


@router.get("/infrastructure")
def fusion_infrastructure(q: str | None = Query(None, max_length=200),
                          limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    """List infrastructure observables linked to multiple ATT&CK entities by stored correlations."""
    nodes, edges, _ = build_fusion(db, q=q, limit=500)
    grouped = defaultdict(set)
    for edge in edges:
        if edge["type"] == "shared-infrastructure-candidate" and edge.get("via"):
            grouped[edge["via"]].update([edge["source"], edge["target"]])
    items = []
    for ioc_id, related_ids in grouped.items():
        observable = nodes.get(ioc_id)
        if not observable:
            continue
        related = [nodes[key] for key in sorted(related_ids) if key in nodes]
        items.append({"id": ioc_id, "observable": observable["name"],
            "observable_type": observable["subtype"], "source": observable["source"],
            "reputation_score": observable["score"], "reference": observable["url"],
            "related_entities": [{"id": item["id"], "kind": item["kind"], "name": item["name"],
                "source": item["source"], "reference": item["url"]} for item in related],
            "reuse_count": len(related), "interpretation": "Shared observable candidate based on independent stored IOC-to-ATT&CK correlations."})
    items.sort(key=lambda item: (item["reuse_count"], item["reputation_score"] or 0), reverse=True)
    return {"items": items[:limit], "total": len(items),
        "caveats": ["Shared infrastructure is a candidate association, not proof of common ownership or operator.",
            "Only IP, domain and URL IOC records linked to multiple ATT&CK objects through stored correlations are included.",
            "A shared observable may be a hosting provider, sinkhole, CDN or other multi-tenant service."]}


@router.get("/timeline")
def fusion_timeline(q: str | None = Query(None, max_length=200),
                    cluster_id: str | None = Query(None, max_length=80),
                    limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)):
    """Chronological observation view within evidence clusters; timestamps are not causal."""
    _, _, clusters = build_fusion(db, q=q, limit=500)
    if cluster_id:
        clusters = [cluster for cluster in clusters if cluster["id"] == cluster_id]
    items = []
    for cluster in clusters:
        for observation in cluster.get("timeline", []):
            items.append({"cluster_id": cluster["id"], "cluster_name": cluster["name"], **observation})
    items.sort(key=lambda item: item["timestamp"], reverse=True)
    return {"items": items[:limit], "total": len(items),
        "caveats": ["Ordering reflects source publication, ATT&CK modification or IOC observation timestamps.",
            "Timestamp proximity does not establish a shared incident, causal relationship or attack sequence.",
            "Missing timestamps are excluded from the ordered timeline and counted on each cluster."]}




@router.get("/detected-campaigns")
def fusion_detected_campaigns(q: str | None = Query(None, max_length=200),
                              limit: int = Query(50, ge=1, le=200),
                              window_days: int = Query(30, ge=1, le=90),
                              db: Session = Depends(get_db)):
    """Generate explainable, ephemeral campaign hypotheses from independent evidence signals."""
    nodes, edges, clusters = build_fusion(db, q=q, limit=500)
    now = datetime.now(timezone.utc)
    items = []

    for cluster in clusters:
        # Reconstruct the full connected component; cluster cards intentionally expose
        # only a bounded sample of nodes for display.
        graph = defaultdict(set)
        for edge in edges:
            graph[edge["source"]].add(edge["target"])
            graph[edge["target"]].add(edge["source"])
        seeds = [node["id"] for node in cluster.get("nodes", [])]
        if not seeds:
            continue
        member_ids = set()
        stack = [seeds[0]]
        while stack:
            current = stack.pop()
            if current in member_ids or current not in nodes:
                continue
            member_ids.add(current)
            stack.extend(graph[current] - member_ids)
        members = [nodes[key] for key in member_ids]
        if len(member_ids) < 3:
            continue
        member_edges = [edge for edge in edges
                        if edge["source"] in member_ids and edge["target"] in member_ids]
        iocs = [node for node in members if node["kind"] == "ioc"]
        events = [node for node in members if node["kind"] in {"event", "vulnerability"}]
        attack_nodes = [node for node in members if node["id"].startswith("attack:")]
        signals = []
        evidence = []

        shared = [edge for edge in member_edges if edge["type"] == "shared-infrastructure-candidate"]
        shared_observables = sorted({edge.get("via") for edge in shared if edge.get("via")})
        if shared_observables:
            signals.append({"key": "shared_infrastructure", "label": "Shared infrastructure",
                            "strength": "supporting", "count": len(shared_observables)})
            for observable_id in shared_observables[:10]:
                observable = nodes.get(observable_id)
                if observable:
                    evidence.append({"signal": "shared_infrastructure", "label": observable["name"],
                                     "detail": f"Observable {observable['subtype']} collegato a più entità ATT&CK.",
                                     "source": observable["source"], "url": observable["url"]})

        malware_groups = defaultdict(list)
        for node in iocs:
            malware = (node.get("details") or {}).get("malware")
            if malware:
                malware_groups[str(malware).strip().lower()].append(node)
        recurring = {name: group for name, group in malware_groups.items() if len(group) >= 2}
        if recurring:
            count = sum(len(group) for group in recurring.values())
            signals.append({"key": "malware_recurrence", "label": "Malware recurrence",
                            "strength": "supporting", "count": len(recurring)})
            for name, group in list(sorted(recurring.items()))[:8]:
                evidence.append({"signal": "malware_recurrence", "label": name,
                                 "detail": f"Family label presente su {len(group)} IOC distinti.",
                                 "source": ", ".join(sorted({str(x.get('source') or 'unknown') for x in group})),
                                 "url": next((x.get("url") for x in group if x.get("url")), None)})

        cve_events = defaultdict(list)
        for node in events:
            for cve in (node.get("details") or {}).get("cves", []):
                cve_events[cve].append(node)
        overlapping_cves = {cve: group for cve, group in cve_events.items() if len(group) >= 2}
        if overlapping_cves:
            signals.append({"key": "vulnerability_overlap", "label": "Vulnerability overlap",
                            "strength": "supporting", "count": len(overlapping_cves)})
            for cve, group in sorted(overlapping_cves.items())[:10]:
                evidence.append({"signal": "vulnerability_overlap", "label": cve,
                                 "detail": f"Riferimento CVE presente in {len(group)} record evento distinti.",
                                 "source": ", ".join(sorted({str(x.get('source') or 'unknown') for x in group})),
                                 "url": next((x.get("url") for x in group if x.get("url")), None)})

        dated = []
        for node in members:
            raw = node.get("updated_at")
            if not raw:
                continue
            try:
                stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=timezone.utc)
                dated.append((stamp, node))
            except (TypeError, ValueError):
                continue
        window_start = now - timedelta(days=window_days)
        recent = [(stamp, node) for stamp, node in dated if stamp >= window_start]
        if len(recent) >= 3:
            recent_stamps = sorted(stamp for stamp, _ in recent)
            span_days = (recent_stamps[-1] - recent_stamps[0]).total_seconds() / 86400
            if span_days <= window_days:
                signals.append({"key": "temporal_cooccurrence", "label": "Temporal co-occurrence",
                                "strength": "supporting", "count": len(recent)})
                evidence.append({"signal": "temporal_cooccurrence", "label": f"{len(recent)} observations / {span_days:.1f} days",
                                 "detail": f"Timestamp di fonte/osservazione concentrati nella finestra mobile di {window_days} giorni; non prova una sequenza d'attacco.",
                                 "source": "Event, IOC and ATT&CK timestamps", "url": None})

        sources = {str(node.get("source")).strip() for node in members if node.get("source")}
        if len(sources) >= 2 and len(iocs) >= 2:
            signals.append({"key": "cross_source", "label": "Cross-source corroboration",
                            "strength": "supporting", "count": len(sources)})
            evidence.append({"signal": "cross_source", "label": f"{len(sources)} distinct sources",
                             "detail": "Le entità del cluster riportano più fonti dichiarate; la diversità delle fonti non garantisce indipendenza editoriale.",
                             "source": ", ".join(sorted(sources)[:12]), "url": None})

        # Published ATT&CK campaigns are contextual references, never treated as proof
        # that the observed cluster belongs to that campaign.
        published_campaigns = [{"name": node["name"], "url": node.get("url"), "source": node.get("source")}
                               for node in attack_nodes if node.get("kind") == "campaign"]
        signal_count = len(signals)
        if signal_count < 2:
            continue
        weights = {"shared_infrastructure": 30, "malware_recurrence": 25,
                   "vulnerability_overlap": 25, "temporal_cooccurrence": 20,
                   "cross_source": 15}
        confidence = min(85, sum(weights.get(signal["key"], 0) for signal in signals))
        confidence = min(85, confidence + (5 if len(sources) >= 3 else 0))
        confidence_level = "high" if confidence >= 65 else "medium" if confidence >= 40 else "low"
        risk_values = [node["score"] for node in members if node.get("score") is not None]
        risk_score = round(sum(risk_values) / len(risk_values), 1) if risk_values else None
        chronological = sorted(dated, key=lambda item: item[0])
        first_seen = chronological[0][0].isoformat() if chronological else None
        last_seen = chronological[-1][0].isoformat() if chronological else None
        span = round((chronological[-1][0] - chronological[0][0]).total_seconds() / 3600, 1) if len(chronological) > 1 else 0
        items.append({
            "id": "hypothesis-" + cluster["id"].replace("cluster-", ""),
            "cluster_id": cluster["id"],
            "hypothesis_type": "observed-activity-cluster",
            "label": cluster["name"] or "Observed activity cluster",
            "summary": f"Cluster di {len(members)} entità con {signal_count} famiglie di segnali indipendenti disponibili.",
            "confidence_score": confidence,
            "confidence_level": confidence_level,
            "confidence_semantics": "Heuristic evidence-strength score; not a probability or attribution confidence.",
            "risk_score": risk_score,
            "risk_semantics": "Mean of available IOC reputation and vulnerability priority scores; separate from hypothesis confidence.",
            "signal_count": signal_count,
            "signals": signals,
            "evidence": evidence[:40],
            "entities": [{"id": node["id"], "kind": node["kind"], "name": node["name"],
                          "source": node.get("source"), "url": node.get("url"), "score": node.get("score"), "subtype": node.get("subtype")} for node in members[:40]],
            "related_attack_campaigns": published_campaigns[:10],
            "first_observed": first_seen,
            "last_observed": last_seen,
            "temporal_span_hours": span,
            "caveats": [
                "Ipotesi di clustering osservazionale: non dimostra che i record appartengano a una singola campagna o incidente.",
                "Nessuna attribuzione di attore o operatore viene effettuata.",
                "Le campagne ATT&CK pubblicate sono mostrate solo come contesto separato.",
                "Timestamp, infrastruttura condivisa, CVE e label malware possono avere spiegazioni alternative.",
                "Confidenza e rischio sono metriche euristiche distinte, non probabilità."
            ]
        })

    items.sort(key=lambda item: (item["confidence_score"], item["risk_score"] or -1,
                                 item["signal_count"], item["last_observed"] or ""), reverse=True)
    return {"items": items[:limit], "total": len(items),
            "method": "Rule-based, on-demand campaign hypotheses over bounded evidence clusters. No database writes or ATT&CK campaign objects are created.",
            "window_days": window_days,
            "caveats": ["Hypotheses require at least two distinct signal families.",
                        "A cluster with one shared observable alone is not promoted to a campaign hypothesis.",
                        "Confidence is an evidence-strength heuristic, not a probability.",
                        "Published ATT&CK campaigns are contextual references, not inferred attribution."]}




@router.get("/campaign-assessments")
def fusion_campaign_assessments(
    limit: int = Query(50, ge=1, le=200),
    window_days: int = Query(30, ge=1, le=90),
    db: Session = Depends(get_db),
):
    """Expose evidence coverage and explicit gaps for each current campaign hypothesis."""
    detected = fusion_detected_campaigns(
        q=None, limit=200, window_days=window_days, db=db
    )
    attribution = fusion_actor_attribution(limit=200, min_score=0, db=db)
    actor_context = actor_context_by_cluster(attribution.get("items", []))
    items = []
    for hypothesis in detected.get("items", []):
        assessment = assess_campaign_evidence(hypothesis)
        items.append({
            "hypothesis_id": hypothesis["id"],
            "cluster_id": hypothesis["cluster_id"],
            "label": hypothesis["label"],
            "hypothesis_confidence": hypothesis["confidence_score"],
            "hypothesis_confidence_level": hypothesis["confidence_level"],
            "risk_score": hypothesis["risk_score"],
            "evidence_assessment": assessment,
            "actor_context": actor_context.get(hypothesis["cluster_id"], []),
            "actor_context_semantics": "Separate analyst-review context only; it is not included in campaign confidence or evidence coverage and does not establish attribution.",
            "first_observed": hypothesis["first_observed"],
            "last_observed": hypothesis["last_observed"],
            "signal_families": hypothesis["signals"],
            "evidence_sample": hypothesis["evidence"][:20],
        })
    items.sort(key=lambda item: (
        item["evidence_assessment"]["score"],
        item["hypothesis_confidence"],
        item["last_observed"] or "",
    ), reverse=True)
    return {
        "items": items[:limit],
        "total": len(items),
        "window_days": window_days,
        "method": "Evidence coverage is assessed separately from hypothesis confidence and risk. Scores are heuristic triage indicators, not probabilities.",
        "caveats": [
            "Assessments are generated on demand from current bounded evidence clusters.",
            "A high evidence-coverage score does not confirm a campaign or identify its operator.",
            "Source-label diversity does not guarantee independent sources.",
            "Missing evidence is a coverage gap, not evidence that activity did not occur.",
        ],
    }


@router.get("/risk-deltas")
def fusion_risk_deltas(limit: int = Query(100, ge=1, le=500),
                       direction: str | None = Query(None, max_length=24),
                       db: Session = Depends(get_db)):
    """Read-only current risk movement by global, organization, country and sector."""
    if direction not in {None, "baseline", "increased", "decreased", "stable"}:
        direction = None
    rows = db.execute(text("""
        SELECT entity_key,entity_type,entity_name,previous_score,current_score,delta,
               direction,coverage,last_alerted_score,last_alerted_at,evidence,history,updated_at
        FROM risk_delta_states
        WHERE (:direction IS NULL OR direction=:direction)
        ORDER BY ABS(delta) DESC, updated_at DESC
        LIMIT :limit
    """), {"direction": direction, "limit": limit}).mappings().all()
    items=[]
    for row in rows:
        item=dict(row)
        for key in ("evidence","history"):
            value=item.get(key)
            if isinstance(value,str):
                try:item[key]=json.loads(value)
                except ValueError:item[key]=[] if key=="history" else {}
        for key in ("last_alerted_at","updated_at"):
            if item.get(key) is not None:item[key]=item[key].isoformat()
        items.append(item)
    counts=db.execute(text("""
        SELECT COUNT(*) AS total,
          COUNT(*) FILTER (WHERE direction='increased') AS increased,
          COUNT(*) FILTER (WHERE direction='decreased') AS decreased,
          COUNT(*) FILTER (WHERE direction='baseline') AS baseline
        FROM risk_delta_states
    """)).mappings().first()
    return {"items":items,"total":counts["total"],"increased":counts["increased"],
        "decreased":counts["decreased"],"baseline":counts["baseline"],
        "methodology":"Deltas compare consecutive successful strategic snapshots. Alert thresholds accumulate from the last emitted alert. Unassessed or absent entities are not converted to zero; scores are heuristic index points, not probabilities."}

@router.get("/alert-events")
def fusion_alert_events(limit: int = Query(100, ge=1, le=500),
                        severity: str | None = Query(None, max_length=24),
                        db: Session = Depends(get_db)):
    """Read-only dashboard channel: persistent alert events and per-channel delivery state."""
    where = "WHERE (CAST(:severity AS VARCHAR(24)) IS NULL OR e.severity = CAST(:severity AS VARCHAR(24)))"
    rows = db.execute(text("""
        SELECT e.id,e.fingerprint,e.category,e.severity,e.title,e.message,e.hypothesis_id,
               e.evidence,e.correlation_key,e.priority_score,e.priority_band,e.priority_reasons,
               e.occurrences,e.first_seen_at,e.last_seen_at,e.updated_at,e.created_at,
               COALESCE(json_agg(json_build_object(
                   'channel',d.channel,'status',d.status,'attempts',d.attempts,
                   'last_attempt_at',d.last_attempt_at,'delivered_at',d.delivered_at,
                   'last_error',d.last_error
               )) FILTER (WHERE d.id IS NOT NULL),'[]'::json) AS deliveries
        FROM alert_events e
        LEFT JOIN alert_channel_deliveries d ON d.event_id=e.id
        """ + where + """
        GROUP BY e.id ORDER BY e.priority_score DESC,e.last_seen_at DESC LIMIT :limit
    """), {"severity": severity, "limit": limit}).mappings().all()
    items=[]
    for row in rows:
        item=dict(row)
        for key in ("evidence","deliveries","priority_reasons"):
            value=item.get(key)
            if isinstance(value,str):
                try:item[key]=json.loads(value)
                except ValueError:item[key]=[]
        items.append(item)
    return {"items":items,"total":len(items),
        "note":"Dashboard history is persisted by the collector. Delivery status is tracked independently for each configured channel."}


@router.get("/alert-summary")
def fusion_alert_summary(db: Session = Depends(get_db)):
    counts=db.execute(text("""
        SELECT COUNT(*) AS total,
          COUNT(*) FILTER (WHERE severity='critical') AS critical,
          COUNT(*) FILTER (WHERE severity='high') AS high,
          COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL '24 hours') AS last_24h
        FROM alert_events
    """)).mappings().first()
    deliveries=db.execute(text("""
        SELECT channel,status,COUNT(*) AS count FROM alert_channel_deliveries
        GROUP BY channel,status ORDER BY channel,status
    """)).mappings().all()
    return {"total":counts["total"],"critical":counts["critical"],"high":counts["high"],
        "last_24h":counts["last_24h"],"deliveries":[dict(x) for x in deliveries]}


@router.get("/campaign-lifecycle")
def fusion_campaign_lifecycle(limit: int = Query(100, ge=1, le=500),
                              db: Session = Depends(get_db)):
    rows=db.execute(text("""
        SELECT hypothesis_id,label,status,confidence_score,risk_score,signal_count,
               entity_ids,first_seen_at,last_seen_at,missed_checks,history,updated_at
        FROM campaign_lifecycle_states
        ORDER BY updated_at DESC LIMIT :limit
    """),{"limit":limit}).mappings().all()
    items=[]
    for row in rows:
        item=dict(row)
        for key in ("entity_ids","history"):
            value=item.get(key)
            if isinstance(value,str):
                try:item[key]=json.loads(value)
                except ValueError:item[key]=[]
        items.append(item)
    return {"items":items,"total":len(items),
        "note":"Server-side lifecycle state is updated after successful collector detection runs. Missing observations do not establish campaign termination."}


@router.get("/alerts")
def fusion_alerts(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    nodes, edges, clusters = build_fusion(db, limit=500)
    items = []
    for node in nodes.values():
        if node["kind"] == "vulnerability" and node["details"].get("kev"):
            items.append({"id": node["id"], "kind": "CISA KEV", "title": node["name"],
                "score": node["score"], "source": node["source"], "url": node["url"], "updated_at": node["updated_at"]})
        elif node["kind"] == "ioc" and node["score"] is not None and node["score"] >= 90:
            items.append({"id": node["id"], "kind": "High-reputation IOC", "title": node["name"],
                "score": node["score"], "source": node["source"], "url": node["url"], "updated_at": node["updated_at"]})
    items.sort(key=lambda x: (x["score"] or 0, x["updated_at"] or ""), reverse=True)
    return {"items": items[:limit], "total": len(items),
        "note": "This view surfaces existing high-priority observations; it does not replace configured alert delivery."}


@router.get("/early-warning")
def fusion_early_warning(limit: int = Query(48, ge=1, le=500),
                         db: Session = Depends(get_db)):
    """Read-only history and latest assessment from the collector's early-warning engine."""
    rows=db.execute(text("""
        SELECT id,created_at,score,band,confidence,coverage,metrics,signals,
               alert_triggered,baseline_mature,method_version
        FROM early_warning_snapshots
        ORDER BY created_at DESC LIMIT :limit
    """),{"limit":limit}).mappings().all()
    items=[]
    for row in rows:
        item=dict(row)
        for key,fallback in (("metrics",{}),("signals",[])):
            value=item.get(key)
            if isinstance(value,str):
                try:item[key]=json.loads(value)
                except ValueError:item[key]=fallback
        if item.get("created_at") is not None:
            item["created_at"]=item["created_at"].isoformat()
        items.append(item)
    counts=db.execute(text("""
        SELECT COUNT(*) AS total,
          COUNT(*) FILTER (WHERE created_at>=NOW()-INTERVAL '24 hours') AS last_24h,
          COUNT(*) FILTER (WHERE band IN ('high','critical')) AS elevated,
          MAX(score) AS peak_score
        FROM early_warning_snapshots
    """)).mappings().first()
    return {
        "latest":items[0] if items else None,
        "items":items,
        "total":counts["total"],
        "last_24h":counts["last_24h"],
        "elevated":counts["elevated"],
        "peak_score":counts["peak_score"],
        "methodology":"Deterministic 24-hour signal convergence and event-volume deviation against the preceding six-day baseline. Score and confidence are analyst triage heuristics, not probabilities, forecasts, incident confirmation or attribution. The first collection cycle establishes history; missing metrics are not treated as zero-risk evidence."
    }


@router.get("/early-warning/entities")
def fusion_early_warning_entities(
    limit: int = Query(100, ge=1, le=500),
    entity_type: str | None = Query(None, max_length=32),
    q: str | None = Query(None, max_length=160),
    db: Session = Depends(get_db)
):
    """Read-only organization, sector, country and technology early-warning profiles."""
    allowed={"organization","sector","country","technology"}
    if entity_type not in allowed:
        entity_type=None
    rows=db.execute(text("""
        SELECT entity_key,entity_type,entity_name,score,band,confidence,coverage,
               strategic_score,strategic_delta,metrics,signals,evidence,history,updated_at
        FROM early_warning_entity_states
        WHERE (CAST(:entity_type AS VARCHAR) IS NULL OR entity_type=CAST(:entity_type AS VARCHAR))
          AND (CAST(:q AS VARCHAR) IS NULL OR entity_name ILIKE '%' || CAST(:q AS VARCHAR) || '%')
        ORDER BY score DESC, ABS(COALESCE(strategic_delta,0)) DESC, updated_at DESC
        LIMIT :limit
    """),{"entity_type":entity_type,"q":q,"limit":limit}).mappings().all()
    items=[]
    for row in rows:
        item=dict(row)
        for key,fallback in (("metrics",{}),("signals",[]),("evidence",[]),("history",[])):
            value=item.get(key)
            if isinstance(value,str):
                try:item[key]=json.loads(value)
                except ValueError:item[key]=fallback
        if item.get("updated_at") is not None:
            item["updated_at"]=item["updated_at"].isoformat()
        items.append(item)
    counts=db.execute(text("""
        SELECT entity_type,COUNT(*) AS total,
          COUNT(*) FILTER (WHERE band IN ('high','critical')) AS elevated,
          MAX(score) AS peak_score
        FROM early_warning_entity_states
        GROUP BY entity_type
    """)).mappings().all()
    return {
        "items":items,"total":len(items),
        "counts":[dict(row) for row in counts],
        "entity_types":["organization","sector","country","technology"],
        "methodology":"Entity-level deterministic triage based on explicit entity mentions in collected public event text, new vulnerability/KEV evidence, linked high-reputation IOCs, campaign-label matches and strategic risk movement. Technology names are extracted only from a curated exact-match product catalogue. Country associations are text mentions, not attack origin or victim location. Organization and sector mentions do not prove compromise. Scores are heuristic, not probabilities or forecasts."
    }



@router.get("/predictive")
def fusion_predictive_intelligence(
    horizon_hours: float = Query(24, ge=1, le=168),
    entity_limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Expose explainable global and entity-level temporal trend projections."""
    rows = db.execute(text("""
        SELECT created_at, score, coverage
        FROM early_warning_snapshots
        ORDER BY created_at DESC LIMIT 48
    """)).mappings().all()
    global_samples = [
        {"at": row["created_at"], "score": row["score"], "coverage": row["coverage"]}
        for row in reversed(rows)
    ]
    global_trend = analyze_trend(global_samples, horizon_hours=horizon_hours)

    entity_rows = db.execute(text("""
        SELECT entity_key, entity_type, entity_name, score, band, confidence,
               coverage, history, updated_at
        FROM early_warning_entity_states
        ORDER BY score DESC, updated_at DESC
        LIMIT :limit
    """), {"limit": entity_limit}).mappings().all()
    entity_trends = []
    for row in entity_rows:
        history = row["history"]
        if isinstance(history, str):
            try:
                history = json.loads(history)
            except ValueError:
                history = []
        trend = analyze_trend(history or [], horizon_hours=horizon_hours)
        trend.update({
            "entity_key": row["entity_key"], "entity_type": row["entity_type"],
            "entity_name": row["entity_name"], "current_band": row["band"],
            "current_confidence": row["confidence"], "updated_at": _iso(row["updated_at"]),
        })
        entity_trends.append(trend)
    entity_trends.sort(
        key=lambda item: (
            item.get("status") == "available",
            item.get("projected_score") if item.get("projected_score") is not None else -1,
        ), reverse=True
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "global": global_trend,
        "entities": entity_trends,
        "entity_count": len(entity_trends),
        "horizon_hours": horizon_hours,
        "methodology": (
            "Bounded linear extrapolation of persisted early-warning index history. "
            "Trend direction and acceleration describe observed index movement; projected scores "
            "are scenario indicators, not incident probabilities, confirmed attacks or attribution. "
            "Insufficient history is explicitly unassessed."
        ),
    }



@router.get("/predictive-v2")
def fusion_predictive_intelligence_v2(
    horizon_hours: float = Query(24, ge=1, le=168),
    entity_limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Robust index outlook with model diagnostics, persisted signal drivers and vulnerability trajectory."""
    now = datetime.now(timezone.utc)
    rows = db.execute(text("""
        SELECT created_at, score, coverage, band, confidence, metrics, signals, baseline_mature
        FROM early_warning_snapshots
        ORDER BY created_at DESC LIMIT 48
    """)).mappings().all()
    global_samples = [
        {"at": row["created_at"], "score": row["score"], "coverage": row["coverage"]}
        for row in reversed(rows)
    ]
    global_trend = analyze_trend_v2(global_samples, horizon_hours=horizon_hours)

    def decode(value, fallback):
        if isinstance(value, (dict, list)):
            return value
        try:
            result = json.loads(value or "")
            return result if isinstance(result, type(fallback)) else fallback
        except (TypeError, ValueError):
            return fallback

    latest_row = rows[0] if rows else None
    latest_metrics = decode(latest_row["metrics"], {}) if latest_row else {}
    latest_signals = decode(latest_row["signals"], []) if latest_row else []
    recent_drivers = {}
    cutoff = now - timedelta(hours=24)
    for row in rows:
        stamp = row["created_at"]
        if stamp is None:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        if stamp.astimezone(timezone.utc) < cutoff:
            continue
        for signal in decode(row["signals"], []):
            if not isinstance(signal, dict) or not signal.get("key"):
                continue
            key = str(signal["key"])
            item = recent_drivers.setdefault(key, {
                "key": key, "label": signal.get("label") or key,
                "assessment_persistence": 0, "latest_detail": None,
                "latest_at": None, "latest_points": None,
            })
            item["assessment_persistence"] += 1
            if item["latest_at"] is None or stamp.isoformat() >= item["latest_at"]:
                item["latest_at"] = stamp.isoformat()
                item["latest_detail"] = signal.get("detail")
                item["latest_points"] = signal.get("points")
    top_drivers = sorted(recent_drivers.values(), key=lambda item: (
        item["assessment_persistence"], item["latest_points"] or 0
    ), reverse=True)[:12]

    entity_rows = db.execute(text("""
        SELECT entity_key, entity_type, entity_name, score, band, confidence,
               coverage, strategic_score, strategic_delta, metrics, signals, history, updated_at
        FROM early_warning_entity_states
        ORDER BY score DESC, ABS(COALESCE(strategic_delta,0)) DESC, updated_at DESC
        LIMIT :limit
    """), {"limit": entity_limit}).mappings().all()
    entity_trends = []
    for row in entity_rows:
        history = decode(row["history"], [])
        trend = analyze_trend_v2(history, horizon_hours=horizon_hours)
        trend.update({
            "entity_key": row["entity_key"], "entity_type": row["entity_type"],
            "entity_name": row["entity_name"], "current_band": row["band"],
            "current_confidence": row["confidence"],
            "strategic_score": row["strategic_score"],
            "strategic_delta": row["strategic_delta"],
            "updated_at": _iso(row["updated_at"]),
            "latest_signals": decode(row["signals"], []),
            "latest_metrics": decode(row["metrics"], {}),
        })
        entity_trends.append(trend)
    entity_trends.sort(key=lambda item: (
        item.get("status") == "available",
        item.get("direction") == "rising",
        item.get("projected_score") if item.get("projected_score") is not None else -1,
        item.get("confidence") or 0,
    ), reverse=True)

    daily_rows = db.execute(text("""
        WITH cve_days AS (
            SELECT date_trunc('day', collected_at) AS day,
                   COALESCE(NULLIF(upper(external_id), ''), source_key) AS cve_key,
                   MAX(CASE WHEN epss_score >= 0.5 THEN 1 ELSE 0 END) AS high_epss,
                   MAX(CASE WHEN lower(source_name) LIKE '%cisa kev%' THEN 1 ELSE 0 END) AS in_kev,
                   MAX(CASE WHEN lower(source_name) LIKE '%exploit-db%' THEN 1 ELSE 0 END) AS public_exploit
            FROM events
            WHERE category='vulnerability'
              AND collected_at >= NOW() - INTERVAL '14 days'
            GROUP BY date_trunc('day', collected_at),
                     COALESCE(NULLIF(upper(external_id), ''), source_key)
        )
        SELECT day, COUNT(*) AS vulnerability_records,
               SUM(high_epss) AS high_epss_records,
               SUM(in_kev) AS kev_records,
               SUM(public_exploit) AS public_exploit_records
        FROM cve_days GROUP BY day ORDER BY day
    """)).mappings().all()
    vulnerability_series = [{
        "day": _iso(row["day"]),
        "vulnerability_records": int(row["vulnerability_records"] or 0),
        "high_epss_records": int(row["high_epss_records"] or 0),
        "kev_records": int(row["kev_records"] or 0),
        "public_exploit_records": int(row["public_exploit_records"] or 0),
    } for row in daily_rows]

    vulnerability_summary = db.execute(text("""
        SELECT
          COUNT(DISTINCT COALESCE(NULLIF(upper(external_id), ''), source_key))
            FILTER (WHERE collected_at >= NOW() - INTERVAL '24 hours') AS records_24h,
          COUNT(DISTINCT COALESCE(NULLIF(upper(external_id), ''), source_key))
            FILTER (WHERE collected_at >= NOW() - INTERVAL '24 hours' AND epss_score >= 0.5) AS high_epss_24h,
          COUNT(DISTINCT COALESCE(NULLIF(upper(external_id), ''), source_key))
            FILTER (WHERE collected_at >= NOW() - INTERVAL '24 hours' AND lower(source_name) LIKE '%cisa kev%') AS kev_24h,
          COUNT(DISTINCT COALESCE(NULLIF(upper(external_id), ''), source_key))
            FILTER (WHERE collected_at >= NOW() - INTERVAL '24 hours' AND lower(source_name) LIKE '%exploit-db%') AS public_exploit_24h,
          COUNT(DISTINCT COALESCE(NULLIF(upper(external_id), ''), source_key))
            FILTER (WHERE collected_at >= NOW() - INTERVAL '7 days' AND collected_at < NOW() - INTERVAL '24 hours') AS records_previous_6d
        FROM events WHERE category='vulnerability'
          AND collected_at >= NOW() - INTERVAL '7 days'
    """)).mappings().first() or {}
    vulnerability_outlook = {
        "series": vulnerability_series,
        "records_24h": int(vulnerability_summary.get("records_24h") or 0),
        "high_epss_24h": int(vulnerability_summary.get("high_epss_24h") or 0),
        "kev_24h": int(vulnerability_summary.get("kev_24h") or 0),
        "public_exploit_24h": int(vulnerability_summary.get("public_exploit_24h") or 0),
        "records_previous_6d": int(vulnerability_summary.get("records_previous_6d") or 0),
        "methodology": "Distinct vulnerability identifiers from the local collected event corpus. EPSS >= 0.5, CISA KEV membership and Exploit-DB public references are separate signals. A public exploit reference is not confirmation of exploitation.",
    }
    return {
        "generated_at": now.isoformat(),
        "global": global_trend,
        "entities": entity_trends,
        "entity_count": len(entity_trends),
        "horizon_hours": horizon_hours,
        "top_drivers": top_drivers,
        "latest_context": {
            "score": latest_row["score"] if latest_row else None,
            "band": latest_row["band"] if latest_row else "unassessed",
            "confidence": latest_row["confidence"] if latest_row else 0,
            "coverage": latest_row["coverage"] if latest_row else 0,
            "baseline_mature": latest_row["baseline_mature"] if latest_row else False,
            "metrics": latest_metrics, "signals": latest_signals,
            "assessed_at": _iso(latest_row["created_at"]) if latest_row else None,
        },
        "vulnerability_outlook": vulnerability_outlook,
        "methodology": (
            "Robust Theil-Sen pairwise slope blended with OLS direction and an EWMA-smoothed latest level. "
            "Lower/upper values are heuristic dispersion bounds, not statistically calibrated confidence intervals. "
            "Entity outlook uses persisted entity history. No model output is an incident probability, exploitation forecast, "
            "confirmed attack, compromise finding or actor attribution."
        ),
    }


@router.get("/actor-attribution")
def fusion_actor_attribution(
    limit: int = Query(50, ge=1, le=200),
    min_score: int = Query(0, ge=0, le=100),
    db: Session = Depends(get_db),
):
    """Rank direct actor-to-telemetry links for analyst review; never infer responsibility."""
    nodes, edges, clusters = build_fusion(db, limit=500)
    adjacency = defaultdict(set)
    for edge in edges:
        adjacency[edge["source"]].add(edge["target"])
        adjacency[edge["target"]].add(edge["source"])

    items = []
    for cluster in clusters:
        seeds = [node.get("id") for node in cluster.get("nodes", []) if node.get("id")]
        if not seeds:
            continue
        member_ids = set()
        stack = [seeds[0]]
        while stack:
            current = stack.pop()
            if current in member_ids or current not in nodes:
                continue
            member_ids.add(current)
            stack.extend(adjacency[current] - member_ids)

        actors = [nodes[key] for key in member_ids
                  if key in nodes and nodes[key].get("kind") == "actor"]
        for actor in actors:
            # build_fusion assigns integer IDs only to persisted IntelligenceCorrelation
            # rows. STIX relationships and shared-observable projections use string IDs.
            direct_edges = [
                edge for edge in edges
                if isinstance(edge.get("id"), int)
                and actor["id"] in {edge.get("source"), edge.get("target")}
            ]
            assessment = assess_attribution_confidence(actor, direct_edges, nodes)
            if assessment["score"] is not None and assessment["score"] < min_score:
                continue
            items.append({
                "id": cluster["id"] + ":" + actor["id"],
                "cluster_id": cluster["id"],
                "cluster_label": cluster.get("name"),
                "actor": {
                    "id": actor["id"], "name": actor.get("name"),
                    "external_id": actor.get("details", {}).get("external_id"),
                    "reference": actor.get("url"),
                },
                "attribution_assessment": assessment,
                "status": "candidate_for_analyst_review" if assessment["assessed"] else "context_only",
            })

    items.sort(key=lambda item: (
        item["attribution_assessment"]["score"] is not None,
        item["attribution_assessment"]["score"] or -1,
        item["attribution_assessment"]["direct_correlation_count"],
    ), reverse=True)
    return {
        "items": items[:limit],
        "total": len(items),
        "method": "Direct persisted actor-to-event/IOC correlations only. Scores rank evidence strength for analyst review and are not probabilities or attribution findings.",
        "caveats": [
            "ATT&CK/STIX actor relationships are displayed as context and do not increase attribution scores.",
            "Shared infrastructure, temporal proximity and malware labels are not actor-specific proof.",
            "No direct telemetry link results in context_only/unassessed, never an inferred attribution.",
        ],
    }
