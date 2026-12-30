"""Evidence-weighted, passive-data external exposure prioritization."""
import hashlib
import json
import logging
from datetime import datetime, timezone

from sqlalchemy import text


def _chunks(values, size=1000):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def _object(value):
    try:
        result = json.loads(value or "{}")
        return result if isinstance(result, dict) else {}
    except (TypeError, ValueError):
        return {}


def _score(asset, vulnerabilities, iocs, campaign_count):
    metadata = _object(asset["metadata_json"])
    cves = sorted({str(value).upper() for value in (metadata.get("vulnerabilities") or [])
                   if str(value).upper().startswith("CVE-")})[:100]
    matched_vulns = [vulnerabilities[cve] for cve in cves if cve in vulnerabilities]
    max_cvss = max((float(v["cvss_score"] or 0) for v in matched_vulns), default=0.0)
    max_epss = max((float(v["epss_score"] or 0) for v in matched_vulns), default=0.0)
    known_exploited = any(v["kev_date_added"] is not None
                          or "cisa kev" in str(v["source_name"] or "").casefold()
                          for v in matched_vulns)
    exploit_reference = any("exploit-db" in str(v["source_name"] or "").casefold()
                            for v in matched_vulns)

    ports = metadata.get("ports") if isinstance(metadata.get("ports"), list) else []
    service_exposure = asset["asset_type"] == "service" or bool(ports)
    max_reputation = max((float(row["reputation_score"] or 0) for row in iocs), default=0.0)
    has_vulnerability_evidence = bool(matched_vulns)
    has_ioc_evidence = bool(iocs)
    has_campaign_evidence = campaign_count > 0

    factors = {
        "cvss": round(min(30.0, max_cvss * 3.0), 2),
        "epss": round(min(20.0, max_epss * 20.0), 2),
        "cisa_kev": 25.0 if known_exploited else 0.0,
        "exploit_reference": 5.0 if exploit_reference and not known_exploited else 0.0,
        "passive_service_exposure": 10.0 if service_exposure else 0.0,
        "ioc_reputation": round(min(10.0, max_reputation / 10.0), 2),
        "campaign_context": 5.0 if has_campaign_evidence else 0.0,
    }
    score = round(min(100.0, sum(factors.values())), 1)
    assessed_dimensions = sum((has_vulnerability_evidence, service_exposure,
                               has_ioc_evidence, has_campaign_evidence))
    coverage = round(assessed_dimensions / 4.0 * 100.0, 1)
    confidence = int(min(95, round((asset["confidence"] or 50) * (0.4 + 0.15 * assessed_dimensions))))
    if assessed_dimensions == 0:
        band = "insufficient_evidence"
    elif coverage < 50:
        band = "provisional"
    elif score >= 80:
        band = "critical"
    elif score >= 60:
        band = "high"
    elif score >= 35:
        band = "moderate"
    else:
        band = "low"

    evidence = {
        "matched_cves": [{"cve": v["external_id"], "cvss_score": v["cvss_score"],
            "epss_score": v["epss_score"], "kev_date_added": v["kev_date_added"],
            "source_name": v["source_name"]} for v in matched_vulns[:100]],
        "matched_iocs": [{"ioc": row["ioc_value"], "ioc_type": row["ioc_type"],
            "reputation_score": row["reputation_score"], "source_name": row["source_name"]}
            for row in iocs[:100]],
        "campaign_correlation_count": campaign_count,
        "passive_ports": sorted({int(p) for p in ports if str(p).isdigit()})[:100],
        "asset_source": asset["source_name"],
        "asset_last_seen": asset["last_seen"],
        "limitations": [
            "Provider CVE references are identifier-level context, not proof that the observed service version is vulnerable.",
            "Passive service observations may be historical and do not prove current reachability.",
            "A missing IOC or vulnerability match is not evidence that the asset is safe.",
        ],
    }
    return score, band, confidence, coverage, factors, evidence


def assess_external_exposure(engine, max_assets=2000):
    """Reassess a bounded inventory using current CyberPulse vulnerability and IOC context."""
    with engine.begin() as conn:
        assets = conn.execute(text("""
            SELECT id, asset_type, asset_value, root_domain, source_name, last_seen,
                   confidence, metadata_json
            FROM external_surface_assets
            ORDER BY last_seen DESC, id DESC
            LIMIT :limit
        """), {"limit": max(1, min(int(max_assets), 5000))}).mappings().all()
        if not assets:
            logging.info("Threat-informed exposure prioritization skipped: no external assets")
            return False

        cve_values = set()
        ioc_values = set()
        for asset in assets:
            metadata = _object(asset["metadata_json"])
            cve_values.update(str(v).upper() for v in (metadata.get("vulnerabilities") or [])
                              if str(v).upper().startswith("CVE-"))
            for value in (asset["asset_value"], asset["root_domain"], metadata.get("observed_hostname")):
                if isinstance(value, str) and value:
                    ioc_values.add(value.casefold())
            for value in (metadata.get("hostnames") or [])[:20]:
                if isinstance(value, str) and value:
                    ioc_values.add(value.casefold())
            if asset["asset_type"] == "service" and ":" in asset["asset_value"]:
                ioc_values.add(asset["asset_value"].rsplit(":", 1)[0].casefold())

        vulnerabilities = {}
        if cve_values:
            for cve_batch in _chunks(sorted(cve_values)):
                rows = conn.execute(text("""
                    SELECT upper(external_id) AS external_id,
                           string_agg(DISTINCT source_name, ' | ') AS source_name,
                           max(cvss_score) AS cvss_score,
                           max(epss_score) AS epss_score,
                           max(kev_date_added) AS kev_date_added
                    FROM events
                    WHERE category='vulnerability' AND upper(external_id)=ANY(:cves)
                    GROUP BY upper(external_id)
                """), {"cves": cve_batch}).mappings().all()
                vulnerabilities.update({str(row["external_id"]): dict(row) for row in rows})

        ioc_map = {}
        if ioc_values:
            for ioc_batch in _chunks(sorted(ioc_values)):
                rows = conn.execute(text("""
                    SELECT id, ioc_value, ioc_type, source_name, reputation_score
                    FROM iocs WHERE ioc_value=ANY(:values)
                """), {"values": ioc_batch}).mappings().all()
                for row in rows:
                    ioc_map[row["ioc_value"]] = dict(row)

        ioc_ids = [row["id"] for row in ioc_map.values()]
        campaign_counts = {}
        if ioc_ids:
            for ioc_batch in _chunks(ioc_ids):
                rows = conn.execute(text("""
                    SELECT c.ioc_id, COUNT(*) AS link_count
                    FROM intelligence_correlations c
                    JOIN attack_objects a ON a.id=c.attack_object_id
                    WHERE c.ioc_id=ANY(:ioc_ids)
                      AND a.revoked=FALSE AND a.deprecated=FALSE
                      AND a.object_type IN ('intrusion-set','threat-actor','campaign','malware','tool')
                    GROUP BY c.ioc_id
                """), {"ioc_ids": ioc_batch}).mappings().all()
                campaign_counts.update({row["ioc_id"]: int(row["link_count"]) for row in rows})

        assessed_at = datetime.now(timezone.utc)
        created = 0
        for asset in assets:
            candidates = {str(value).casefold() for value in (asset["asset_value"], asset["root_domain"]) if value}
            metadata = _object(asset["metadata_json"])
            candidates.add(str(metadata.get("observed_hostname")).casefold() if metadata.get("observed_hostname") else None)
            candidates.update(str(value).casefold() for value in (metadata.get("hostnames") or [])[:20] if value)
            if asset["asset_type"] == "service" and ":" in asset["asset_value"]:
                candidates.add(asset["asset_value"].rsplit(":", 1)[0].casefold())
            linked_iocs = [ioc_map[value] for value in sorted(value for value in candidates if value) if value in ioc_map]
            linked_campaigns = sum(campaign_counts.get(row["id"], 0) for row in linked_iocs)
            score, band, confidence, coverage, factors, evidence = _score(
                asset, vulnerabilities, linked_iocs, linked_campaigns)
            evidence["matched_iocs"] = evidence["matched_iocs"][:100]
            fingerprint_payload = json.dumps({
                "asset_id": asset["id"], "score": score, "band": band,
                "confidence": confidence, "coverage": coverage,
                "factors": factors, "evidence": evidence,
            }, sort_keys=True, default=str)
            fingerprint = hashlib.sha256(fingerprint_payload.encode()).hexdigest()
            result = conn.execute(text("""
                INSERT INTO external_surface_assessments
                  (asset_id, assessed_at, risk_score, risk_band, confidence,
                   coverage_percent, fingerprint, factors_json, evidence_json)
                VALUES (:asset_id, :now, :score, :band, :confidence,
                        :coverage, :fingerprint, :factors, :evidence)
                ON CONFLICT (fingerprint) DO NOTHING
                RETURNING id
            """), {"asset_id": asset["id"], "now": assessed_at, "score": score,
                "band": band, "confidence": confidence, "coverage": coverage,
                "fingerprint": fingerprint, "factors": json.dumps(factors, sort_keys=True),
                "evidence": json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str)})
            if result.scalar_one_or_none() is not None:
                created += 1
            conn.execute(text("""
                UPDATE external_surface_assets SET risk_score=:score WHERE id=:asset_id
            """), {"score": score, "asset_id": asset["id"]})

    logging.info("Threat-informed exposure prioritization completed: assets=%d new_assessments=%d",
        len(assets), created)
    return created
