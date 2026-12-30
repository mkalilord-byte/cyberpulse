"""Passive external attack-surface intelligence from public datasets.

This module never connects to monitored domains or IPs. It queries CT logs,
RDAP and (optionally) Shodan's passive host/DNS datasets only.
"""
import hashlib
import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote

from sqlalchemy import text
from source_http import source_get

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)


def _domains():
    values = []
    for raw in os.getenv("EXTERNAL_SURFACE_DOMAINS", "").split(","):
        value = raw.strip().lower().rstrip(".")
        if value.startswith("*."):
            value = value[2:]
        if DOMAIN_RE.fullmatch(value) and value not in values:
            values.append(value)
    return values[:100]


def _ips():
    values = []
    for raw in os.getenv("EXTERNAL_SURFACE_IPS", "").split(","):
        try:
            parsed = ipaddress.ip_address(raw.strip())
            if not parsed.is_global:
                continue
            value = str(parsed)
        except ValueError:
            continue
        if value not in values:
            values.append(value)
    return values[:200]


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:60000]


def _asset(conn, *, organization, root_domain, asset_type, value, source,
           source_url, confidence, metadata, observation_type, observed_at, evidence):
    key = f"{organization.casefold()}:{asset_type}:{value.casefold()}"
    conn.execute(text("""
        INSERT INTO external_surface_assets
          (asset_key, organization, root_domain, asset_type, asset_value, source_name,
           source_url, first_seen, last_seen, status, confidence, risk_score, metadata_json)
        VALUES (:key, :org, :root, :type, :value, :source, :url, :now, :now,
                'active', :confidence, :risk, :metadata)
        ON CONFLICT (asset_key) DO UPDATE SET
          last_seen = EXCLUDED.last_seen, source_name = EXCLUDED.source_name,
          source_url = EXCLUDED.source_url, confidence = GREATEST(external_surface_assets.confidence, EXCLUDED.confidence),
          risk_score = COALESCE(EXCLUDED.risk_score, external_surface_assets.risk_score),
          root_domain = COALESCE(EXCLUDED.root_domain, external_surface_assets.root_domain),
          metadata_json = (COALESCE(external_surface_assets.metadata_json, '{}')::jsonb || EXCLUDED.metadata_json::jsonb)::text,
          status = 'active'
    """), {"key": key, "org": organization, "root": root_domain, "type": asset_type,
        "value": value, "source": source, "url": source_url, "now": observed_at,
        "confidence": confidence, "risk": metadata.get("exposure_score"),
        "metadata": _json(metadata)})
    asset_id = conn.execute(text("SELECT id FROM external_surface_assets WHERE asset_key=:key"),
        {"key": key}).scalar_one()
    fingerprint = hashlib.sha256((key + ":" + observation_type + ":" + _json(evidence)).encode()).hexdigest()
    conn.execute(text("""
        INSERT INTO external_surface_observations
          (asset_id, observed_at, source_name, observation_type, fingerprint, evidence_json, source_url)
        VALUES (:asset_id, :now, :source, :kind, :fingerprint, :evidence, :url)
        ON CONFLICT (fingerprint) DO NOTHING
    """), {"asset_id": asset_id, "now": observed_at, "source": source,
        "kind": observation_type, "fingerprint": fingerprint,
        "evidence": _json(evidence), "url": source_url})
    return asset_id


def _ct_records(domain):
    url = "https://crt.sh/"
    response = source_get(url, params={"q": "%." + domain, "output": "json"}, timeout=(8, 25),
                          headers={"User-Agent": "CyberPulse-CTI/1.0 (passive public data collection)"})
    response.raise_for_status()
    payload = response.json()
    return payload[:3000] if isinstance(payload, list) else []


def _rdap(resource_type, value):
    url = "https://rdap.org/" + resource_type + "/" + quote(value, safe="")
    response = source_get(url, timeout=(8, 20),
        headers={"Accept": "application/rdap+json", "User-Agent": "CyberPulse-CTI/1.0"})
    if response.status_code == 404:
        return None
    response.raise_for_status()
    payload = response.json()
    return payload if isinstance(payload, dict) else None


def _shodan_resolve(hostnames, key):
    if not hostnames:
        return {}
    response = source_get("https://api.shodan.io/dns/resolve",
        params={"hostnames": ",".join(hostnames[:100]), "key": key}, timeout=(8, 20))
    response.raise_for_status()
    payload = response.json()
    return payload if isinstance(payload, dict) else {}


def _shodan_host(ip, key):
    response = source_get("https://api.shodan.io/shodan/host/" + quote(ip, safe=""),
        params={"key": key}, timeout=(8, 25))
    if response.status_code == 404:
        return None
    response.raise_for_status()
    payload = response.json()
    return payload if isinstance(payload, dict) else None


def collect_external_surface(engine):
    """Refresh configured organizations using passive public datasets only."""
    domains = _domains()
    seed_ips = _ips()
    default_organization = os.getenv("EXTERNAL_SURFACE_ORGANIZATION", "default").strip()[:160] or "default"
    domain_organizations = {value: default_organization for value in domains}
    ip_organizations = {value: default_organization for value in seed_ips}
    # Administrator-managed scope is read from PostgreSQL on every cycle; no container restart is needed.
    if engine is not None:
        with engine.begin() as conn:
            rows = conn.execute(text("SELECT organization, target_type, target_value FROM external_surface_scope_targets WHERE enabled = TRUE ORDER BY id")).mappings().all()
            for row in rows:
                if row["target_type"] == "domain": domain_organizations[row["target_value"]] = row["organization"]
                elif row["target_type"] == "ip": ip_organizations[row["target_value"]] = row["organization"]
    domains = list(domain_organizations)[:100]
    seed_ips = list(ip_organizations)[:200]
    if not domains and not seed_ips:
        logging.info("External surface collection skipped: no administrator-managed or environment scope configured")
        return False
    if engine is None:
        raise ValueError("A database engine is required when external-surface scope is configured")

    organization = default_organization
    shodan_key = os.getenv("SHODAN_API_KEY", "").strip()
    now = datetime.now(timezone.utc)
    assets = 0
    discovered_domains = set(domains)
    discovered_ips = set(seed_ips)
    failures = []

    with engine.begin() as conn:
        for domain in domains:
            organization = domain_organizations.get(domain, default_organization)
            try:
                _asset(conn, organization=organization, root_domain=domain,
                    asset_type="domain", value=domain, source="Configuration",
                    source_url=None, confidence=100, metadata={"configured_scope": True},
                    observation_type="configured_scope", observed_at=now,
                    evidence={"domain": domain, "scope": "administrator_configured"})
                assets += 1
                try:
                    rdap = _rdap("domain", domain)
                    if rdap:
                        registrar = None
                        for entity in rdap.get("entities") or []:
                            if "registrar" in (entity.get("roles") or []):
                                vcard = entity.get("vcardArray") or []
                                registrar = next((entry[3] for entry in (vcard[1] if len(vcard)>1 else [])
                                    if len(entry)>3 and entry[0]=="fn"), None)
                                if registrar:
                                    break
                        nameservers = []
                        for nameserver in rdap.get("nameservers") or []:
                            name = str(nameserver.get("ldhName") or "").lower().rstrip(".")
                            if DOMAIN_RE.fullmatch(name):
                                nameservers.append(name)
                                _asset(conn, organization=organization, root_domain=domain,
                                    asset_type="nameserver", value=name, source="RDAP",
                                    source_url="https://rdap.org/domain/" + quote(domain),
                                    confidence=90, metadata={"registrar": registrar},
                                    observation_type="rdap_nameserver", observed_at=now,
                                    evidence={"domain": domain, "nameserver": name, "registrar": registrar})
                                assets += 1
                        _asset(conn, organization=organization, root_domain=domain,
                            asset_type="domain", value=domain, source="RDAP",
                            source_url="https://rdap.org/domain/" + quote(domain),
                            confidence=90, metadata={"registrar": registrar,
                            "nameservers": nameservers[:100], "status": rdap.get("status") or [],
                            "events": rdap.get("events") or []},
                            observation_type="rdap_domain_registration", observed_at=now,
                            evidence={"domain": domain, "registrar": registrar,
                            "nameservers": nameservers[:100], "status": rdap.get("status") or []})
                except Exception as exc:
                    logging.warning("RDAP domain lookup failed for %s: %s", domain, str(exc)[:300])
                records = _ct_records(domain)
                seen_names = set()
                for cert in records:
                    names = str(cert.get("name_value") or cert.get("common_name") or "").splitlines()
                    valid_names = []
                    for raw_name in names:
                        name = raw_name.strip().lower().rstrip(".")
                        if name.startswith("*."):
                            name = name[2:]
                        if DOMAIN_RE.fullmatch(name) and (name == domain or name.endswith("." + domain)):
                            valid_names.append(name)
                    for name in set(valid_names):
                        if name not in seen_names:
                            seen_names.add(name)
                            discovered_domains.add(name)
                            if name != domain:
                                _asset(conn, organization=organization, root_domain=domain,
                                    asset_type="subdomain", value=name, source="crt.sh Certificate Transparency",
                                    source_url="https://crt.sh/?q=%25." + quote(domain),
                                    confidence=85, metadata={"certificate_id": cert.get("id"),
                                    "issuer_name": cert.get("issuer_name"), "not_before": cert.get("not_before"),
                                    "not_after": cert.get("not_after"), "entry_timestamp": cert.get("entry_timestamp")},
                                    observation_type="certificate_transparency_name",
                                    observed_at=now, evidence={"certificate_id": cert.get("id"),
                                    "name": name, "issuer": cert.get("issuer_name"),
                                    "not_before": cert.get("not_before"), "not_after": cert.get("not_after")})
                                assets += 1
                    cert_id = str(cert.get("id") or "").strip()
                    if cert_id and valid_names:
                        cert_value = "crtsh:" + cert_id
                        _asset(conn, organization=organization, root_domain=domain,
                            asset_type="certificate", value=cert_value,
                            source="crt.sh Certificate Transparency",
                            source_url="https://crt.sh/?id=" + quote(cert_id),
                            confidence=90, metadata={"certificate_id": cert_id,
                            "common_name": cert.get("common_name"), "issuer_name": cert.get("issuer_name"),
                            "not_before": cert.get("not_before"), "not_after": cert.get("not_after"),
                            "names": valid_names[:100], "entry_timestamp": cert.get("entry_timestamp")},
                            observation_type="certificate_logged", observed_at=now,
                            evidence={"certificate_id": cert_id, "names": valid_names[:100],
                            "issuer": cert.get("issuer_name"), "not_after": cert.get("not_after")})
                        assets += 1
                logging.info("Passive CT inventory for %s: %d certificate records, %d unique names",
                    domain, len(records), len(seen_names))
            except Exception as exc:
                failures.append(domain)
                logging.warning("Passive CT collection failed for %s: %s", domain, str(exc)[:300])

        if shodan_key:
            try:
                resolved = _shodan_resolve(sorted(discovered_domains), shodan_key)
                for hostname, address in resolved.items():
                    try:
                        parsed_ip = ipaddress.ip_address(address)
                        if not parsed_ip.is_global:
                            continue
                        ip = str(parsed_ip)
                    except ValueError:
                        continue
                    discovered_ips.add(ip)
                    root = next((d for d in domains if hostname == d or hostname.endswith("." + d)), None)
                    _asset(conn, organization=organization, root_domain=root,
                        asset_type="ip", value=ip, source="Shodan passive DNS",
                        source_url="https://www.shodan.io/host/" + quote(ip),
                        confidence=75, metadata={"observed_hostname": hostname},
                        observation_type="passive_dns_resolution", observed_at=now,
                        evidence={"hostname": hostname, "ip": ip})
                    assets += 1

                for ip in sorted(discovered_ips)[:200]:
                    organization = ip_organizations.get(ip, default_organization)
                    try:
                        rdap = _rdap("ip", ip)
                        if rdap:
                            _asset(conn, organization=organization, root_domain=None,
                                asset_type="ip", value=ip, source="RDAP",
                                source_url="https://rdap.org/ip/" + quote(ip),
                                confidence=90, metadata={"network_name": rdap.get("name"),
                                "network_handle": rdap.get("handle"), "country_code": rdap.get("country"),
                                "start_address": rdap.get("startAddress"), "end_address": rdap.get("endAddress"),
                                "rdap_status": rdap.get("status") or []},
                                observation_type="rdap_network_registration", observed_at=now,
                                evidence={"ip": ip, "network_name": rdap.get("name"),
                                "network_handle": rdap.get("handle"), "country": rdap.get("country"),
                                "start_address": rdap.get("startAddress"), "end_address": rdap.get("endAddress")})
                            assets += 1
                        host = _shodan_host(ip, shodan_key)
                        if not host:
                            continue
                        root = next((d for d in domains if any(
                            str(name).casefold() == d or str(name).casefold().endswith("." + d)
                            for name in (host.get("hostnames") or []))), None)
                        vulns = sorted(str(v) for v in (host.get("vulns") or {}).keys())[:100]
                        ports = sorted({int(p) for p in (host.get("ports") or []) if str(p).isdigit()})[:100]
                        exposure_score = min(100, 20 + min(len(ports) * 4, 40) + min(len(vulns) * 8, 40))
                        metadata = {"org": host.get("org"), "isp": host.get("isp"), "asn": host.get("asn"),
                            "country_code": host.get("country_code"), "hostnames": host.get("hostnames") or [],
                            "domains": host.get("domains") or [], "ports": ports, "vulnerabilities": vulns,
                            "last_update": host.get("last_update"), "exposure_score": exposure_score,
                            "score_note": "Heuristic exposure signal based on passive Shodan port and CVE observations; not a validated risk rating."}
                        _asset(conn, organization=organization, root_domain=root,
                            asset_type="ip", value=ip, source="Shodan passive host dataset",
                            source_url="https://www.shodan.io/host/" + quote(ip),
                            confidence=80, metadata=metadata,
                            observation_type="passive_host_snapshot", observed_at=now,
                            evidence=metadata)
                        assets += 1
                        for service in (host.get("data") or [])[:100]:
                            port = service.get("port")
                            if not isinstance(port, int) or not 1 <= port <= 65535:
                                continue
                            service_meta = {"transport": service.get("transport"), "product": service.get("product"),
                                "version": service.get("version"), "module": (service.get("_shodan") or {}).get("module"),
                                "ssl": bool(service.get("ssl"))}
                            _asset(conn, organization=organization, root_domain=root,
                                asset_type="service", value=ip + ":" + str(port),
                                source="Shodan passive host dataset",
                                source_url="https://www.shodan.io/host/" + quote(ip),
                                confidence=80, metadata=service_meta,
                                observation_type="passive_service_banner", observed_at=now,
                                evidence={"ip": ip, "port": port, **service_meta})
                            assets += 1
                    except Exception as exc:
                        failures.append(ip)
                        logging.warning("Passive Shodan host lookup failed for %s (%s)", ip, type(exc).__name__)
            except Exception as exc:
                failures.append("Shodan DNS")
                logging.warning("Passive Shodan DNS resolution failed (%s)", type(exc).__name__)

        else:
            logging.info("Shodan enrichment disabled: SHODAN_API_KEY not configured; CT and RDAP inventory remains available")
            for ip in sorted(discovered_ips)[:200]:
                organization = ip_organizations.get(ip, default_organization)
                try:
                    rdap = _rdap("ip", ip)
                    if rdap:
                        _asset(conn, organization=organization, root_domain=None,
                            asset_type="ip", value=ip, source="RDAP",
                            source_url="https://rdap.org/ip/" + quote(ip),
                            confidence=90, metadata={"network_name": rdap.get("name"),
                            "network_handle": rdap.get("handle"), "country_code": rdap.get("country"),
                            "start_address": rdap.get("startAddress"), "end_address": rdap.get("endAddress")},
                            observation_type="rdap_network_registration", observed_at=now,
                            evidence={"ip": ip, "network_name": rdap.get("name"),
                            "network_handle": rdap.get("handle"), "country": rdap.get("country")})
                        assets += 1
                except Exception as exc:
                    failures.append(ip)
                    logging.warning("RDAP IP lookup failed for %s: %s", ip, str(exc)[:300])

    logging.info("External surface collection completed: domains=%d names=%d ips=%d assets=%d failures=%d",
        len(domains), len(discovered_domains), len(discovered_ips), assets, len(failures))
    return {"domains": len(domains), "names": len(discovered_domains), "ips": len(discovered_ips),
        "assets": assets, "failures": len(failures), "skipped": False}
