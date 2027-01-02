"""Evidence-backed intelligence graph built from CyberPulse source records."""
import hashlib
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session
from .db import SessionLocal

router = APIRouter(prefix="/api/knowledge-graph", tags=["Intelligence graph"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _id(kind, value):
    raw = f"{kind}:{value}".casefold()
    return kind + ":" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def _json(value):
    return json.dumps(value, ensure_ascii=False, default=str)


def build_graph(db):
    nodes, edges = {}, {}
    def node(kind, key, label, external_id=None, **attrs):
        identifier = _id(kind, key)
        nodes[identifier] = {"id": identifier, "type": kind, "label": str(label)[:500],
            "external_id": external_id, "attributes": attrs}
        return identifier
    def edge(source, target, relation, confidence, evidence):
        if not source or not target or source == target:
            return
        identifier = _id("edge", "|".join(sorted([source, target])) + "|" + relation)
        current = edges.get(identifier)
        if current:
            current["confidence"] = max(current["confidence"], max(0, min(100, int(confidence))))
            current["evidence"]["records"].append(evidence)
        else:
            edges[identifier] = {"id": identifier, "source": source, "target": target,
                "relationship": relation, "confidence": max(0, min(100, int(confidence))),
                "evidence": {"records": [evidence], "interpretation": "Observed association; not proof of causality or attribution."}}
    iocs = db.execute(text("""SELECT id,ioc_value,ioc_type,source_name,malware,confidence,reputation_score,reference,last_seen
        FROM iocs ORDER BY updated_at DESC LIMIT 5000""")).mappings().all()
    ioc_nodes = {}
    malware_nodes = {}
    for row in iocs:
        ident = node("ioc", row["ioc_value"], row["ioc_value"], row["ioc_type"],
            ioc_type=row["ioc_type"], source=row["source_name"], malware=row["malware"],
            reputation_score=row["reputation_score"], reference=row["reference"], last_seen=row["last_seen"])
        ioc_nodes[row["id"]] = ident
        if row["malware"]:
            mid = node("malware", row["malware"], row["malware"])
            malware_nodes[row["malware"].casefold()] = mid
            edge(ident, mid, "associated_with_malware", row["confidence"] or 50,
                 {"source": row["source_name"], "basis": "IOC malware field", "ioc_id": row["id"]})
    events = db.execute(text("""SELECT id,title,summary,url,source_name,external_id,published_at,category
        FROM events ORDER BY collected_at DESC LIMIT 5000""")).mappings().all()
    event_nodes, cve_nodes = {}, {}
    import re
    cve_re = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
    for row in events:
        eid = node("event", row["id"], row["title"], row["external_id"], url=row["url"],
            source=row["source_name"], category=row["category"], published_at=row["published_at"])
        event_nodes[row["id"]] = eid
        for cve in sorted(set(cve_re.findall(" ".join([row["title"] or "", row["summary"] or "", row["external_id"] or ""])))):
            cid = node("vulnerability", cve.upper(), cve.upper(), cve.upper())
            cve_nodes[cve.upper()] = cid
            edge(eid, cid, "mentions_vulnerability", 95,
                 {"source": row["source_name"], "event_id": row["id"], "basis": "Exact CVE identifier"})
    attacks = db.execute(text("""SELECT id,stix_id,object_type,external_id,name,url,aliases
        FROM attack_objects WHERE revoked=FALSE AND deprecated=FALSE LIMIT 5000""")).mappings().all()
    attack_nodes = {}
    attack_nodes_by_id = {}
    attack_types_by_id = {}
    for row in attacks:
        kind = row["object_type"] if row["object_type"] in {"malware","tool","intrusion-set","campaign","attack-pattern"} else "attack-object"
        aid = node(kind, row["stix_id"], row["name"], row["external_id"], stix_id=row["stix_id"],
            url=row["url"], aliases=json.loads(row["aliases"] or "[]"))
        attack_nodes[row["stix_id"]] = aid
        attack_nodes_by_id[row["id"]] = aid
        attack_types_by_id[row["id"]] = row["object_type"]
    relationships = db.execute(text("""SELECT source_ref,target_ref,relationship_type,description
        FROM attack_relationships WHERE revoked=FALSE LIMIT 15000""")).mappings().all()
    attack_by_stix = {row["stix_id"]: attack_nodes[row["stix_id"]] for row in attacks}
    for rel in relationships:
        if rel["source_ref"] in attack_by_stix and rel["target_ref"] in attack_by_stix:
            edge(attack_by_stix[rel["source_ref"]], attack_by_stix[rel["target_ref"]],
                rel["relationship_type"], 100, {"source": "MITRE ATT&CK STIX", "description": (rel["description"] or "")[:1000]})
    correlations = db.execute(text("""SELECT id,ioc_id,event_id,attack_object_id,correlation_type,confidence,evidence
        FROM intelligence_correlations ORDER BY created_at DESC LIMIT 15000""")).mappings().all()
    for rel in correlations:
        left = ioc_nodes.get(rel["ioc_id"]) if rel["ioc_id"] else None
        right = event_nodes.get(rel["event_id"]) if rel["event_id"] else None
        if left and right:
            edge(left, right, rel["correlation_type"], rel["confidence"],
                 {"source": "CyberPulse correlation", "evidence": (rel["evidence"] or "")[:1200]})
        attack_node = attack_nodes_by_id.get(rel["attack_object_id"]) if rel["attack_object_id"] else None
        if attack_node and attack_types_by_id.get(rel["attack_object_id"]) == "intrusion-set":
            # These edges reflect an explicit stored actor reference in a correlation row.
            # They remain review leads, not proof that the actor operated the event.
            if rel["event_id"] and rel["event_id"] in event_nodes:
                edge(attack_node, event_nodes[rel["event_id"]], "actor_telemetry_correlation",
                     rel["confidence"], {"source": "CyberPulse stored correlation",
                     "correlation_type": rel["correlation_type"], "correlation_id": rel["id"],
                     "evidence": (rel["evidence"] or "")[:1200],
                     "interpretation": "Direct stored actor reference for analyst review only; not attribution proof."})
            if rel["ioc_id"] and rel["ioc_id"] in ioc_nodes:
                edge(attack_node, ioc_nodes[rel["ioc_id"]], "actor_telemetry_correlation",
                     rel["confidence"], {"source": "CyberPulse stored correlation",
                     "correlation_type": rel["correlation_type"], "correlation_id": rel["id"],
                     "evidence": (rel["evidence"] or "")[:1200],
                     "interpretation": "Direct stored actor reference for analyst review only; not actor ownership proof."})
        elif attack_node and rel["ioc_id"] and rel["ioc_id"] in ioc_nodes:
            edge(ioc_nodes[rel["ioc_id"]], attack_node, rel["correlation_type"], rel["confidence"],
                 {"source": "CyberPulse correlation", "evidence": (rel["evidence"] or "")[:1200],
                  "correlation_id": rel["id"]})
    assets = db.execute(text("""SELECT id,asset_type,asset_value,organization,source_name,confidence,source_url
        FROM external_surface_assets ORDER BY last_seen DESC LIMIT 5000""")).mappings().all()
    for row in assets:
        aid = node("asset", f"{row['organization']}|{row['asset_type']}|{row['asset_value']}",
            row["asset_value"], row["asset_type"], organization=row["organization"],
            source=row["source_name"], source_url=row["source_url"])
        if row["asset_type"] in {"domain","subdomain","ip"}:
            for ioc in iocs:
                if ioc["ioc_value"].casefold() == row["asset_value"].casefold():
                    edge(aid, ioc_nodes[ioc["id"]], "same_observed_indicator", min(row["confidence"], ioc["confidence"] or 50),
                         {"source": "External surface + IOC exact value match", "asset_id": row["id"]})
    now = datetime.now(timezone.utc)
    db.execute(text("UPDATE intelligence_graph_nodes SET active=FALSE"))
    for item in nodes.values():
        db.execute(text("""INSERT INTO intelligence_graph_nodes(id,node_type,label,external_id,attributes_json)
            VALUES(:id,:type,:label,:external_id,:attrs)
            ON CONFLICT(id) DO UPDATE SET label=EXCLUDED.label,external_id=EXCLUDED.external_id,
            attributes_json=EXCLUDED.attributes_json,last_seen=now(),active=TRUE"""),
            {"id": item["id"], "type": item["type"], "label": item["label"],
             "external_id": item["external_id"], "attrs": _json(item["attributes"])})
    db.execute(text("UPDATE intelligence_graph_edges SET active=FALSE"))
    for item in edges.values():
        db.execute(text("""INSERT INTO intelligence_graph_edges(id,source_id,target_id,relationship,confidence,evidence_json)
            VALUES(:id,:source,:target,:relationship,:confidence,:evidence)
            ON CONFLICT(id) DO UPDATE SET confidence=EXCLUDED.confidence,evidence_json=EXCLUDED.evidence_json,last_seen=now(),active=TRUE"""),
            {"id": item["id"], "source": item["source"], "target": item["target"],
             "relationship": item["relationship"], "confidence": item["confidence"], "evidence": _json(item["evidence"])})
    db.execute(text("""INSERT INTO intelligence_graph_snapshots(node_count,edge_count,source_counts_json)
        VALUES(:nodes,:edges,:sources)"""), {"nodes": len(nodes), "edges": len(edges),
        "sources": _json({"iocs":len(iocs),"events":len(events),"attack_objects":len(attacks),"attack_relationships":len(relationships),"assets":len(assets),"correlations":len(correlations)})})
    db.commit()
    return nodes, edges


@router.get("/graph")
def get_graph(q: str = Query("", max_length=240), limit: int = Query(1200, ge=1, le=5000),
              offset: int = Query(0, ge=0, le=100000), db: Session = Depends(get_db)):
    """Read persisted graph data only; never rebuild it during a GET request."""
    query = q.strip()
    params = {"limit": limit, "offset": offset}
    where = "n.active=TRUE"
    if query:
        where += " AND (n.label ILIKE :query OR COALESCE(n.external_id, '') ILIKE :query OR n.attributes_json ILIKE :query)"
        params["query"] = f"%{query}%"
    total_nodes = db.execute(text(f"SELECT COUNT(*) FROM intelligence_graph_nodes n WHERE {where}"), params).scalar() or 0
    rows = db.execute(text(f"""SELECT n.id,n.node_type,n.label,n.external_id,n.attributes_json
        FROM intelligence_graph_nodes n WHERE {where}
        ORDER BY n.node_type,n.label,n.id LIMIT :limit OFFSET :offset"""), params).mappings().all()
    node_list = []
    for row in rows:
        try: attrs = json.loads(row["attributes_json"] or "{}")
        except (TypeError, ValueError): attrs = {}
        node_list.append({"id":row["id"],"type":row["node_type"],"label":row["label"],"external_id":row["external_id"],**attrs})
    allowed = [item["id"] for item in node_list]
    edge_list = []
    if allowed:
        edge_rows = db.execute(text("""SELECT id,source_id AS source,target_id AS target,relationship,confidence,evidence_json
            FROM intelligence_graph_edges WHERE active=TRUE AND source_id = ANY(:node_ids) AND target_id = ANY(:node_ids)
            ORDER BY confidence DESC,id LIMIT :edge_limit"""),
            {"node_ids":allowed,"edge_limit":min(limit*4,20000)}).mappings().all()
        for row in edge_rows:
            try: evidence = json.loads(row["evidence_json"] or "{}")
            except (TypeError, ValueError): evidence = {}
            edge_list.append({"id":row["id"],"source":row["source"],"target":row["target"],"relationship":row["relationship"],"confidence":row["confidence"],"evidence":evidence})
    total_edges = db.execute(text("SELECT COUNT(*) FROM intelligence_graph_edges WHERE active=TRUE")).scalar() or 0
    latest = db.execute(text("SELECT id,captured_at,node_count,edge_count,source_counts_json FROM intelligence_graph_snapshots ORDER BY captured_at DESC,id DESC LIMIT 1")).mappings().first()
    return {"nodes":node_list,"edges":edge_list,"total_nodes":total_nodes,"total_edges":total_edges,
        "limit":limit,"offset":offset,"has_more":offset+len(node_list)<total_nodes,
        "snapshot":dict(latest) if latest else None,"status":"ready" if latest else "awaiting_graph_snapshot",
        "generated_at":datetime.now(timezone.utc).isoformat(),
        "note":"Graph reads use persisted data. Shared labels, co-occurrence and heuristic links are not proof of compromise, causality or attribution."}


def item_in_nodes(edge, node_ids):
    return edge["source"] in node_ids and edge["target"] in node_ids


@router.get("/history")
def graph_history(limit: int = Query(30, ge=1, le=365), db: Session = Depends(get_db)):
    rows = db.execute(text("""SELECT id,captured_at,node_count,edge_count,source_counts_json
        FROM intelligence_graph_snapshots ORDER BY captured_at DESC LIMIT :limit"""), {"limit": limit}).mappings().all()
    return {"items": [{**dict(row), "source_counts": json.loads(row["source_counts_json"] or "{}")} for row in rows]}
