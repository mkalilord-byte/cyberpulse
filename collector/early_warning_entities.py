"""Entity-level early-warning assessment.

Entity matching is deliberately conservative: only explicit name mentions in
collected event text are used. Technology attribution is limited to this small,
reviewable product catalogue; no fuzzy vendor inference is performed.
"""
import re
import math

TECHNOLOGY_CATALOG = {
    "Microsoft Exchange": ("Microsoft Exchange", "Exchange Server"),
    "Microsoft SharePoint": ("Microsoft SharePoint", "SharePoint Server"),
    "Microsoft Windows": ("Windows Server", "Microsoft Windows"),
    "Microsoft Active Directory": ("Active Directory", "AD DS"),
    "Cisco IOS": ("Cisco IOS", "IOS XE"),
    "Cisco ASA": ("Cisco ASA", "Adaptive Security Appliance"),
    "Fortinet FortiOS": ("FortiOS", "FortiGate"),
    "Fortinet FortiProxy": ("FortiProxy",),
    "Ivanti Connect Secure": ("Ivanti Connect Secure", "Pulse Connect Secure"),
    "VMware ESXi": ("VMware ESXi", "ESXi"),
    "VMware vCenter": ("VMware vCenter", "vCenter Server"),
    "Citrix NetScaler": ("Citrix NetScaler", "NetScaler ADC"),
    "Apache HTTP Server": ("Apache HTTP Server", "httpd"),
    "Apache Tomcat": ("Apache Tomcat", "Tomcat"),
    "OpenSSL": ("OpenSSL",),
    "Linux kernel": ("Linux kernel",),
    "Google Chrome": ("Google Chrome", "Chrome browser"),
    "Microsoft Edge": ("Microsoft Edge", "Edge browser"),
    "Mozilla Firefox": ("Mozilla Firefox", "Firefox browser"),
    "Atlassian Confluence": ("Atlassian Confluence", "Confluence"),
    "Atlassian Jira": ("Atlassian Jira", "Jira Software"),
    "Oracle WebLogic": ("Oracle WebLogic", "WebLogic Server"),
    "SAP NetWeaver": ("SAP NetWeaver",),
    "Palo Alto PAN-OS": ("PAN-OS", "Palo Alto Networks firewall"),
    "Juniper Junos OS": ("Junos OS", "Juniper Junos"),
    "SonicWall SMA": ("SonicWall SMA",),
    "Progress MOVEit": ("MOVEit Transfer", "Progress MOVEit"),
    "F5 BIG-IP": ("F5 BIG-IP", "BIG-IP"),
}

def technology_mentions(value):
    text = value or ""
    found = []
    for product, aliases in TECHNOLOGY_CATALOG.items():
        if any(re.search(r"(?<![A-Za-z0-9])" + re.escape(alias) + r"(?![A-Za-z0-9])", text, re.I)
               for alias in aliases):
            found.append(product)
    return found

def assess_entity_warning(metrics, strategic_score=None, strategic_delta=None):
    """Return a bounded, deterministic entity triage score and its evidence."""
    m = metrics or {}
    def number(key):
        try:
            value = float(m.get(key, 0) or 0)
            return value if math.isfinite(value) and value >= 0 else 0.0
        except (TypeError, ValueError):
            return 0.0
    events = number("event_count_24h")
    baseline = number("baseline_events_daily")
    kev = number("kev_added_24h")
    critical = number("critical_vulns_24h")
    iocs = number("high_confidence_iocs_24h")
    high_epss = number("high_epss_vulns_24h")
    public_exploits = number("public_exploit_refs_24h")
    campaigns = number("campaigns_24h")
    sources = number("active_sources_24h")
    signals = []
    score = 0.0
    if baseline >= 1 and events >= max(3, baseline * 2.5):
        points = min(20.0, 12.0 + max(0.0, events / baseline - 2.5) * 3.0)
        score += points
        signals.append({"key":"event_surge","label":"Entity reporting surge","points":round(points,1),
                        "detail":f"{events:.0f} events in 24h versus {baseline:.1f}/day baseline."})
    if kev:
        points = min(30.0, 22.0 + max(0.0, kev - 1) * 3.0)
        score += points
        signals.append({"key":"new_kev","label":"Known-exploited vulnerability evidence","points":round(points,1),
                        "detail":f"{kev:.0f} newly collected CISA KEV records mention this entity."})
    if critical:
        points = min(20.0, 12.0 + max(0.0, critical - 1) * 2.0)
        score += points
        signals.append({"key":"critical_vulnerability","label":"Critical vulnerability evidence","points":round(points,1),
                        "detail":f"{critical:.0f} newly collected CVSS ≥ 9 vulnerability records mention this entity."})
    if high_epss >= 1:
        points = min(12.0, 7.0 + (high_epss - 1) * 1.5)
        score += points
        signals.append({"key":"high_epss_vulnerabilities","label":"High EPSS vulnerability evidence","points":round(points,1),
                        "detail":f"{high_epss:.0f} distinct vulnerability identifiers have EPSS ≥ 0.5 and explicitly mention this entity."})
    if public_exploits >= 1:
        points = min(10.0, 5.0 + (public_exploits - 1) * 1.0)
        score += points
        signals.append({"key":"public_exploit_references","label":"Public exploit references","points":round(points,1),
                        "detail":f"{public_exploits:.0f} entity-matched vulnerability identifiers have public Exploit-DB references; this does not confirm exploitation in the wild."})
    if iocs >= 2:
        points = min(16.0, 8.0 + (iocs - 2) * 2.0)
        score += points
        signals.append({"key":"high_reputation_iocs","label":"High-reputation IOC evidence","points":round(points,1),
                        "detail":f"{iocs:.0f} high-reputation IOCs are linked to entity-matched events."})
    if campaigns:
        points = min(16.0, 10.0 + max(0.0, campaigns - 1) * 2.0)
        score += points
        signals.append({"key":"campaign_context","label":"Emerging campaign context","points":round(points,1),
                        "detail":f"{campaigns:.0f} emerging or strengthening campaign hypotheses mention this entity."})
    delta = None
    try:
        if strategic_delta is not None:
            delta = float(strategic_delta)
    except (TypeError, ValueError):
        delta = None
    if delta is not None and math.isfinite(delta) and delta >= 8:
        points = min(20.0, 10.0 + (delta - 8.0) * 0.5)
        score += points
        signals.append({"key":"strategic_risk_delta","label":"Strategic risk index increasing","points":round(points,1),
                        "detail":f"Strategic risk index increased by {delta:.1f} points in the latest comparison."})
    try:
        strategic = float(strategic_score) if strategic_score is not None else None
    except (TypeError, ValueError):
        strategic = None
    if strategic is not None and math.isfinite(strategic) and strategic >= 75:
        score += 8.0
        signals.append({"key":"high_strategic_risk","label":"High strategic risk index","points":8.0,
                        "detail":f"Latest strategic risk index is {strategic:.1f}/100."})
    score = round(min(100.0, score), 1)
    band = "critical" if score >= 75 else "high" if score >= 55 else "elevated" if score >= 35 else "watch"
    confidence = round(min(95.0, 25.0 + len(signals) * 12.0 + min(sources, 5) * 4.0), 1)
    families = len(signals)
    coverage = round(min(100.0, min(sources, 5) * 12.0 + min(families, 5) * 8.0), 1)
    return {"score":score,"band":band,"confidence":confidence,"coverage":coverage,
            "signals":signals,"alert_eligible":score >= 65 and confidence >= 50 and len(signals) >= 2,
            "method_version":"entity-warning-v2"}
