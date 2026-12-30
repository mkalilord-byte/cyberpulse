# CyberPulse — Deployment, Architecture and Network Requirements

## 1. Scope and deployment status

This document describes the recommended target architecture for a scalable CyberPulse deployment and the network rules required by the current application.

**Important:** Docker Compose remains the supported deployment in this repository today. The Kubernetes design below is a target architecture and sizing baseline, not a claim that production-ready Helm charts or Kubernetes manifests are already supplied. Validate the design in a staging cluster before production rollout.

CyberPulse currently consists of:
- **Web:** static React/Vite frontend served by Nginx.
- **API:** FastAPI service, including public read-only CTI APIs and operational endpoints.
- **Collector:** scheduled ingestion, enrichment, correlation, watchlist evaluation, passive external-surface collection and exposure prioritization.
- **Database:** PostgreSQL 16, persistent state and migration history.
- **Optional integrations:** Telegram notifications, webhooks, TAXII feeds, Shodan passive enrichment and an OpenAI-compatible analyst endpoint.

## 2. Recommended Kubernetes architecture

### 2.1 Logical topology

```text
Internet / trusted users
        |
   DNS + WAF / L7 Ingress (TLS 443)
        |
   +----+----------------------+
   |                           |
Web Service                 API Service
   |                           |
Web Deployment              API Deployment
2+ replicas                 2+ replicas
   |                           |
   +------------+--------------+
                |
        PostgreSQL Service
                |
   Managed PostgreSQL HA preferred
   (or PostgreSQL operator + PVC)

Collector Service (internal API access only)
Collector Deployment: 1 active replica
        |
        +---- PostgreSQL
        +---- API (ClusterIP)
        +---- external CTI providers via egress/proxy

Monitoring: Prometheus / Grafana / Alertmanager
Secrets: External Secrets / Vault / cloud secret manager
Backups: encrypted object storage + tested restore
```

### 2.2 Workload and scaling guidance

| Component | Initial production posture | Scaling policy |
|---|---|---|
| Web/Nginx | 2 replicas, stateless | HPA or fixed replicas; scale horizontally |
| FastAPI API | 2 replicas, stateless | HPA on CPU and/or request latency; keep DB pool limits in view |
| Collector | **1 replica** | Do not scale horizontally yet; use Recreate strategy or maxSurge=0 |
| PostgreSQL | HA managed service preferred | Scale database separately; connection pooling recommended |
| Ingress/WAF | Provider-managed or redundant controller | Scale independently |
| Monitoring | Prometheus/Grafana or managed equivalent | Scrape only internal/trusted endpoints |

The collector currently owns periodic work in a long-running process. Running multiple replicas without distributed leader election/leases and idempotent scheduling can duplicate source polling, enrichment, correlation and alert evaluation. Keep one active collector replica until distributed coordination is implemented and tested. Increasing `CORRELATION_WORKERS` is not the same as scaling collector replicas.

API startup applies Alembic migrations and uses a PostgreSQL advisory lock to serialize concurrent startup migrations. Keep schema migrations backward-compatible with the rolling deployment strategy.

### 2.3 Initial sizing baseline

These are starting estimates for a pilot, not measured capacity guarantees. Validate with representative ingestion volume, retention, concurrent dashboard users and collector cycles.

| Layer | Suggested starting allocation |
|---|---|
| Kubernetes worker pool | 3 nodes, each around 4 vCPU / 16 GiB RAM for a small HA application pool; control plane additional or managed |
| Web | request 100m CPU / 128 MiB; limit 500m / 256 MiB per replica |
| API | request 500m CPU / 768 MiB; limit 2 CPU / 2 GiB per replica |
| Collector | request 1 CPU / 2 GiB; limit 3 CPU / 4 GiB; begin with `CORRELATION_WORKERS=3` |
| PostgreSQL | managed HA; initial 2–4 vCPU / 8–16 GiB RAM and SSD-backed storage, starting around 100 GiB |
| Monitoring | size separately based on retention and scrape interval |

The PostgreSQL storage requirement depends mainly on event/IOC/observation growth, index overhead and retention. Measure daily growth before fixing a long-term PVC size. Enable storage encryption, automated backups, point-in-time recovery where available, and restore drills.

### 2.4 Kubernetes security and operations

- Expose only the Ingress/WAF on TCP 443. TCP 80 may be exposed solely to redirect to HTTPS.
- Keep PostgreSQL, API and collector services as ClusterIP/internal services. Never publish PostgreSQL.
- Apply NetworkPolicies: web to API; API and collector to PostgreSQL; collector to API; collector egress only to approved DNS, CTI providers, proxy and configured integrations.
- Use dedicated ServiceAccounts, least-privilege RBAC, non-root containers, read-only root filesystems where supported, dropped Linux capabilities and seccomp RuntimeDefault.
- Store credentials in Kubernetes Secrets backed by an external secret manager; do not commit plaintext secrets or place them in image layers.
- Pin container images by immutable tag/digest and scan/sign images in CI.
- Use readiness and liveness probes. API readiness should use `/api/health/ready`; collector health should be monitored via `/api/health/collector-runtime` and source-health endpoints.
- Scrape `/api/health/metrics` only from a trusted monitoring network. Do not expose metrics publicly.
- Configure PodDisruptionBudgets for replicated web/API workloads, topology spread and anti-affinity across nodes/zones.
- Use a managed PostgreSQL service where possible. If self-hosting, use a supported PostgreSQL operator with persistent volumes, backups and tested failover rather than a bare Deployment.
- Add PgBouncer or managed connection pooling before increasing API replicas significantly.
- Keep backups encrypted and off-cluster. A successful backup job is not sufficient until a restore has been tested.

## 3. Network requirements

### 3.1 Inbound traffic

| Source | Destination | Protocol/port | Requirement |
|---|---|---:|---|
| Users / approved networks | WAF or Ingress | TCP 443 | Required for published dashboard/API |
| Users / approved networks | WAF or Ingress | TCP 80 | Optional; redirect only to HTTPS |
| Admin workstation/VPN | Kubernetes control plane | Provider/distribution-specific | Administrative access only; never open broadly |
| Admin workstation/VPN | Kali host | TCP 22 | Only if SSH administration is required |
| Local Kali browser | Web container | TCP 18080 | Current Compose binding is loopback-only |
| Local Kali tools | API container | TCP 18000 | Current Compose binding is loopback-only; do not publish publicly |

No inbound connection from CTI providers is required. CyberPulse polls external sources.

### 3.2 Internal service ports

| Service | Port | Exposure |
|---|---:|---|
| Web/Nginx | TCP 8080 in container | Internal service; publish through Ingress/reverse proxy |
| FastAPI | TCP 8000 in container | Internal service; publish through Ingress only if required |
| PostgreSQL | TCP 5432 | Database network only |
| Ollama (optional) | TCP 11434 | Collector/API to the explicitly configured model host only |

For the current Docker Compose deployment, host ports are bound to loopback: dashboard `127.0.0.1:18080`, API `127.0.0.1:18000`. If publishing externally, put a TLS reverse proxy/WAF in front and preserve the trusted original scheme header as described in the production runbook.

### 3.3 Outbound traffic — required baseline

Allow outbound TCP 443 from the collector (or its egress proxy) to the following FQDNs. These are hostnames used by current default collectors and integrations; actual requests may use paths under these hosts.

| FQDN | Purpose | Status |
|---|---|---|
| `www.cisa.gov` | CISA KEV catalogue | Required |
| `services.nvd.nist.gov` | NVD CVE enrichment | Required |
| `api.first.org` | FIRST EPSS enrichment | Required |
| `raw.githubusercontent.com` | MITRE ATT&CK Enterprise STIX bundle | Required |
| `www.bleepingcomputer.com` | Default RSS feed | Default feed |
| `feeds.feedburner.com` | The Hacker News RSS feed | Default feed |
| `krebsonsecurity.com` | KrebsOnSecurity RSS feed | Default feed |
| `www.exploit-db.com` | Exploit-DB RSS | Enabled by default |
| `threatfox-api.abuse.ch` | ThreatFox IOC feed | Optional; Auth-Key required |
| `urlhaus-api.abuse.ch` | URLhaus IOC feed | Optional; Auth-Key required |
| `mb-api.abuse.ch` | MalwareBazaar IOC feed | Optional; Auth-Key required |
| `crt.sh` | Certificate Transparency passive discovery | Required when Phase 11 scope is configured |
| `rdap.org` | Domain/IP registration lookups | Required when Phase 11 scope is configured |
| `api.telegram.org` | Telegram Bot API notifications | Optional; required when Telegram alerts are enabled |

The following additional RSS feeds are included in the collector's configured feed catalogue and may be used depending on the active `RSS_FEEDS` value:

- `cert.europa.eu`
- `www.ncsc.gov.uk`
- `wid.cert-bund.de`
- `cert.pl`
- `api.msrc.microsoft.com`
- `cert-portal.siemens.com`
- `blog.talosintelligence.com`
- `unit42.paloaltonetworks.com`
- `aws.amazon.com`
- `www.microsoft.com`

### 3.4 Optional and operator-configured outbound traffic

| Destination | Port/protocol | When required |
|---|---:|---|
| `api.shodan.io` | TCP 443 | Only when `SHODAN_API_KEY` is configured; passive DNS/host enrichment |
| `www.shodan.io` | TCP 443 | Reference links; browser access, not required for collector API calls |
| Operator TAXII discovery/API root | TCP 443 preferred | Only when `TAXII_DISCOVERY_URL` is configured; allow the configured FQDN and any documented API-root host |
| Operator webhook destinations | TCP 443 | Only when `ALERT_WEBHOOK_URLS` is configured; HTTPS only by default |
| Configured AI model endpoint | TCP 443 or explicitly configured internal port | Only when `AI_ANALYST_ENABLED=true`; Ollama on the Kali host defaults to TCP 11434 |
| Configured SMTP relay | TCP 587 STARTTLS or TCP 465 implicit TLS | Not required for the current Telegram-first deployment; SMTP is deferred |
| Container registry | TCP 443 | Kubernetes nodes or Docker daemon pulling images |
| DNS resolver | UDP/TCP 53 | Nodes and workloads, according to cluster DNS design |
| NTP/time source | UDP 123 | Nodes; use the organization's approved time service |

If `RSS_FEEDS`, `CISA_KEV_URL`, `EXPLOITDB_RSS_URL`, `MITRE_ATTACK_STIX_URL`, TAXII, webhooks or the AI endpoint are overridden, add the corresponding destination FQDNs to the allowlist. Do not assume the default list covers operator-supplied feeds.

RDAP responses can redirect to registry-operated RDAP services. Permit HTTPS redirects from `rdap.org` to the authoritative registry endpoints, or route them through an egress proxy that applies FQDN policy and logs the final destination.

### 3.5 DNS, IP allowlisting and proxies

- Prefer FQDN-based egress controls or a controlled HTTPS proxy. Provider addresses can change due to CDN, cloud hosting, load balancing and registry redirection.
- Do not use a one-time DNS lookup to create permanent IP allowlists. If a firewall only supports IP rules, maintain them using the provider's official published ranges and automated change control; do not infer ranges from a single lookup.
- Allow DNS to the approved resolver over UDP and TCP 53. Permit NTP to the approved time source over UDP 123.
- For a corporate proxy, configure `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` in the local `.env`. The Compose API and collector pass these variables into their containers. Keep internal service names in `NO_PROXY`, at minimum `localhost,127.0.0.1,db,api,host.docker.internal`.
- Configure the Docker daemon's proxy separately if image pulls/builds must traverse the corporate proxy; container environment variables do not configure the daemon.
- If the proxy performs TLS inspection, install the organization's trusted CA certificate in the relevant container images. Never disable TLS certificate verification to work around proxy errors.
- Store proxy credentials securely. Avoid embedding credentials in scripts, Git URLs, Docker build arguments or logs.
- In Kubernetes, prefer an egress gateway/proxy and inject proxy settings through Secrets/ConfigMaps. Use NetworkPolicies and proxy ACLs together.

### 3.6 IP addresses

There are no stable, authoritative static IP addresses suitable for a complete CyberPulse allowlist across all listed providers. Use the FQDN list above as the source of truth and resolve dynamically through the approved DNS/proxy control. The only fixed local endpoints in the Compose profile are loopback bindings on the Kali host.

## 4. Proxy configuration for Docker Compose

Add values to the local, untracked `.env` file when an outbound proxy is required:

```dotenv
HTTPS_PROXY=http://proxy.example.net:8080
HTTP_PROXY=http://proxy.example.net:8080
NO_PROXY=localhost,127.0.0.1,db,api,host.docker.internal
```

Use the proxy URL and authentication format approved by the network team. Do not copy these example values literally. The variables are passed to API and collector containers; Docker daemon proxy configuration is separate.

## 5. Deployment acceptance checklist

- [ ] Inbound access is restricted to the approved WAF/Ingress and administrative networks.
- [ ] PostgreSQL is not reachable from the public network.
- [ ] Collector egress to required FQDNs succeeds over HTTPS.
- [ ] DNS and NTP use approved resolvers/time sources.
- [ ] Proxy and `NO_PROXY` settings are tested from inside the API and collector containers.
- [ ] TLS validation succeeds with the organization's trusted CA; certificate verification remains enabled.
- [ ] API readiness and collector heartbeat/source-health checks are monitored.
- [ ] Telegram delivery is tested if enabled.
- [ ] A database backup is created and restored in a separate test environment.
- [ ] Kubernetes collector remains at one replica until distributed coordination is implemented and validated.
- [ ] Kubernetes API/web HPA, database connection limits, storage growth, PodDisruptionBudgets and NetworkPolicies are tested under representative load.

## 6. Related documentation

- [Production Operations Runbook](PRODUCTION_RUNBOOK.md)
- [Phase 11 — External Attack Surface Intelligence](PHASE_11_EXTERNAL_ATTACK_SURFACE.md)
- [Phase 12 — Threat-informed Exposure Prioritization](PHASE_12_THREAT_INFORMED_EXPOSURE_PRIORITIZATION.md)
