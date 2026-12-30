"""Bounded continuous evaluation of persisted CyberPulse threat watchlists."""
import hashlib
import json
import logging
import os
from datetime import datetime, timezone

from sqlalchemy import text


def _json_list(value):
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def evaluate_watchlists(engine, priority_assessor):
    """Persist only new, evidence-backed matches; notification delivery uses the shared queue."""
    if os.getenv("WATCHLISTS_MONITORING_ENABLED", "true").strip().lower() not in {"1", "true", "yes", "on"}:
        logging.info("Threat watchlist monitoring disabled by WATCHLISTS_MONITORING_ENABLED")
        return 0
    now = datetime.now(timezone.utc)
    created = 0
    max_alerts_per_cycle = 500
    with engine.begin() as conn:
        targets = conn.execute(text("""
            SELECT w.id AS watchlist_id, w.name AS watchlist_name,
                   i.id AS item_id, i.target_type, i.target_value
            FROM watchlists w JOIN watchlist_items i ON i.watchlist_id = w.id
            WHERE w.enabled = TRUE AND i.enabled = TRUE
            ORDER BY w.id, i.id LIMIT 2000
        """)).mappings().all()

        for item in targets:
            if created >= max_alerts_per_cycle:
                break
            kind = item["target_type"]
            target = item["target_value"]
            matches = []
            if kind == "ioc":
                row = conn.execute(text("""
                    SELECT id, ioc_value, ioc_type, source_name, reputation_score,
                           confidence_score, reference
                    FROM iocs WHERE ioc_value = :target LIMIT 1
                """), {"target": target}).mappings().first()
                if row:
                    evidence = dict(row)
                    matches.append(("ioc_observed", str(row["id"]),
                        "high" if (row["reputation_score"] or 0) >= 90 else "medium",
                        "Watched IOC observed: " + row["ioc_value"], evidence))
                    observations = conn.execute(text("""
                        SELECT id, source_name, confidence, first_seen, last_seen, reference, observed_at
                        FROM ioc_source_observations WHERE ioc_id = :ioc_id
                        ORDER BY id DESC LIMIT 100
                    """), {"ioc_id": row["id"]}).mappings().all()
                    for observation in observations:
                        matches.append(("ioc_source_observation", str(observation["id"]), "medium",
                            "New source observation for watched IOC: " + row["ioc_value"],
                            {"ioc": row["ioc_value"], "source": observation["source_name"],
                             "confidence": observation["confidence"], "first_seen": observation["first_seen"],
                             "last_seen": observation["last_seen"], "reference": observation["reference"],
                             "observed_at": observation["observed_at"]}))
                    links = conn.execute(text("""
                        SELECT c.id, c.correlation_type, c.confidence, c.evidence,
                               a.name AS entity_name, a.object_type, a.stix_id
                        FROM intelligence_correlations c
                        JOIN attack_objects a ON a.id = c.attack_object_id
                        WHERE c.ioc_id = :ioc_id
                        ORDER BY c.id DESC LIMIT 100
                    """), {"ioc_id": row["id"]}).mappings().all()
                    for link in links:
                        evidence = {"ioc": row["ioc_value"], "entity": link["entity_name"],
                            "entity_type": link["object_type"], "stix_id": link["stix_id"],
                            "correlation_type": link["correlation_type"],
                            "confidence": link["confidence"], "evidence": link["evidence"],
                            "correlation_id": link["id"]}
                        matches.append(("ioc_campaign_link", str(link["id"]),
                            "high" if (link["confidence"] or 0) >= 80 else "medium",
                            "New intelligence link for watched IOC: " + row["ioc_value"], evidence))

            elif kind == "cve":
                rows = conn.execute(text("""
                    SELECT id, source_name, title, url, cvss_score, cvss_severity,
                           epss_score, kev_date_added
                    FROM events WHERE category = 'vulnerability'
                      AND upper(external_id) = upper(:target)
                    ORDER BY id DESC LIMIT 100
                """), {"target": target}).mappings().all()
                for row in rows:
                    source = (row["source_name"] or "").casefold()
                    exploited = "cisa kev" in source or row["kev_date_added"] is not None
                    exploit_ref = "exploit-db" in source
                    match_type = "cve_exploit_added" if exploited or exploit_ref else "cve_intelligence_update"
                    severity = "critical" if exploited else "high" if exploit_ref or (row["cvss_score"] or 0) >= 9 else "medium"
                    evidence = dict(row)
                    evidence["caveat"] = ("Exploit-DB is a public exploit reference; it does not by itself prove exploitation in the wild."
                                          if exploit_ref and not exploited else None)
                    matches.append((match_type, str(row["id"]), severity,
                        ("Exploit evidence added for watched " if exploited or exploit_ref else "Intelligence update for watched ") + target,
                        evidence))

            elif kind in {"actor", "campaign"}:
                allowed = ["intrusion-set", "threat-actor"] if kind == "actor" else ["campaign"]
                rows = conn.execute(text("""
                    SELECT id, stix_id, object_type, external_id, name, aliases, url, modified_at
                    FROM attack_objects
                    WHERE object_type = ANY(:allowed) AND revoked = FALSE AND deprecated = FALSE
                      AND (lower(name) = lower(:target) OR lower(aliases) LIKE :alias)
                    ORDER BY id LIMIT 100
                """), {"allowed": allowed, "target": target, "alias": '%"' + target.casefold() + '"%'}).mappings().all()
                for row in rows:
                    matches.append((kind + "_profile", row["stix_id"], "medium",
                        "Watched " + kind + " profile found: " + row["name"], dict(row)))
                    links = conn.execute(text("""
                        SELECT c.id, c.correlation_type, c.confidence, c.evidence,
                               i.ioc_value, e.title AS event_title
                        FROM intelligence_correlations c
                        LEFT JOIN iocs i ON i.id = c.ioc_id
                        LEFT JOIN events e ON e.id = c.event_id
                        WHERE c.attack_object_id = :object_id
                        ORDER BY c.id DESC LIMIT 100
                    """), {"object_id": row["id"]}).mappings().all()
                    for link in links:
                        evidence = {"stix_id": row["stix_id"], "entity": row["name"],
                            "ioc": link["ioc_value"], "event": link["event_title"],
                            "correlation_type": link["correlation_type"],
                            "confidence": link["confidence"], "evidence": link["evidence"],
                            "correlation_id": link["id"]}
                        matches.append((kind + "_telemetry_link", str(link["id"]),
                            "high" if (link["confidence"] or 0) >= 80 else "medium",
                            "New CyberPulse telemetry correlation for " + row["name"], evidence))

            elif kind in {"country", "sector"}:
                literal = target.replace("%", "").replace("_", " ").strip()
                if len(literal) < 2:
                    continue
                rows = conn.execute(text("""
                    SELECT id, title, source_name, published_at, url
                    FROM events WHERE title ILIKE :pattern OR summary ILIKE :pattern
                    ORDER BY published_at DESC NULLS LAST, id DESC LIMIT 100
                """), {"pattern": "%" + literal + "%"}).mappings().all()
                for row in rows:
                    evidence = dict(row)
                    evidence["interpretation"] = ("Text mention only; not evidence of victim location, attack origin "
                        "or confirmed sector impact.")
                    matches.append((kind + "_mention", str(row["id"]), "low",
                        "New public-source " + kind + " mention: " + target, evidence))

            for match_type, entity_id, severity, title, evidence in matches:
                if created >= max_alerts_per_cycle:
                    break
                version = str(evidence.get("modified_at") or "") if match_type.endswith("_profile") else ""
                identity = str(item["watchlist_id"]) + ":" + str(item["item_id"]) + ":" + match_type + ":" + entity_id + ":" + version
                fingerprint = hashlib.sha256(("watchlist:" + identity).encode()).hexdigest()
                message = ("Watchlist: " + item["watchlist_name"] + " | Target: " + kind + " " + target +
                    " | Review the linked source evidence. This is a monitoring match, not an attribution "
                    "or confirmed incident.")
                priority = priority_assessor("watchlist_match", severity, title, message, [evidence])
                alert = conn.execute(text("""
                    INSERT INTO alert_events
                      (fingerprint, category, severity, title, message, hypothesis_id, evidence,
                       correlation_key, priority_score, priority_band, priority_reasons, occurrences,
                       first_seen_at, last_seen_at, updated_at, created_at)
                    VALUES
                      (:fingerprint, 'watchlist_match', :severity, :title, :message, NULL, :evidence,
                       :correlation_key, :priority_score, :priority_band, :priority_reasons, 1,
                       :now, :now, :now, :now)
                    ON CONFLICT (fingerprint) DO NOTHING RETURNING id
                """), {"fingerprint": fingerprint, "severity": severity, "title": title[:500],
                    "message": message[:12000], "evidence": json.dumps([evidence], ensure_ascii=False, default=str),
                    "correlation_key": "watchlist:" + str(item["watchlist_id"]) + ":" + str(item["item_id"]) + ":" + match_type,
                    "priority_score": priority["priority_score"], "priority_band": priority["priority_band"],
                    "priority_reasons": json.dumps(priority["priority_reasons"], ensure_ascii=False), "now": now}).scalar_one_or_none()
                if alert is None:
                    continue
                conn.execute(text("""
                    INSERT INTO watchlist_alerts
                      (watchlist_id, item_id, alert_event_id, fingerprint, match_type,
                       matched_entity_id, severity, title, message, evidence, status, detected_at)
                    VALUES (:watchlist_id, :item_id, :alert_id, :fingerprint, :match_type,
                            :entity_id, :severity, :title, :message, :evidence, 'new', :now)
                """), {"watchlist_id": item["watchlist_id"], "item_id": item["item_id"],
                    "alert_id": alert, "fingerprint": fingerprint, "match_type": match_type,
                    "entity_id": str(entity_id)[:160], "severity": severity, "title": title[:500],
                    "message": message[:12000], "evidence": json.dumps([evidence], ensure_ascii=False, default=str), "now": now})
                if __import__("os").getenv("ALERT_CHANNEL_DASHBOARD", "true").lower() == "true":
                    conn.execute(text("""
                        INSERT INTO alert_channel_deliveries (event_id, channel, status, attempts, delivered_at)
                        VALUES (:event_id, 'dashboard', 'delivered', 0, :now)
                    """), {"event_id": alert, "now": now})
                if (__import__("os").getenv("ALERTS_ENABLED", "false").lower() == "true"
                    and __import__("os").getenv("ALERT_CHANNEL_TELEGRAM", "true").lower() == "true"
                    and __import__("os").getenv("TELEGRAM_BOT_TOKEN")
                    and __import__("os").getenv("TELEGRAM_CHAT_ID")):
                    conn.execute(text("""
                        INSERT INTO alert_channel_deliveries (event_id, channel, status, attempts)
                        VALUES (:event_id, 'telegram', 'pending', 0)
                    """), {"event_id": alert})
                created += 1
    logging.info("Threat watchlist monitoring evaluated: items=%d new_alerts=%d", len(targets), created)
    return created
