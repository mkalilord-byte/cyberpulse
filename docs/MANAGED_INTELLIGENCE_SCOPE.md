# Managed intelligence scope

The External Attack Surface Intelligence and Organization & Country Intelligence pages include administrator-only creation controls.

## Enable dashboard administration

Set a strong, private value in the project `.env` file:

```dotenv
INTEL_MANAGEMENT_WRITE_TOKEN=replace-with-a-long-random-secret
```

Then recreate the API and collector containers:

```bash
docker compose up -d --build api collector web
```

Enter the same token in the relevant dashboard section. It is held in page memory only and is sent in the `X-Management-Token` header. The API does not return the token. If the variable is empty, write operations remain disabled. Do not publish the token or commit it to Git.

## External attack-surface scope

Add an organization and a domain, URL or public IP. URL entries are normalized to their hostname; URLs are never fetched. Only globally routable public IPs and valid public DNS names are accepted. Targets are persisted in PostgreSQL and read by the collector on each cycle, without a restart.

Collection remains passive: Certificate Transparency, RDAP and optional Shodan passive datasets. CyberPulse does not probe, scan, connect to or test the target. Removing a scope entry stops future collection; previously collected evidence is retained.

## Organization and country catalogs

Custom organizations and countries are persisted and included in the mention-based intelligence catalogs. Organization aliases are matched against public event titles, summaries and source names. Country aliases are matched as text mentions. A match is not proof of compromise, victim location, attacker origin or attribution.

## API

- `GET/POST /api/managed-intel/scope`
- `PATCH/DELETE /api/managed-intel/scope/{id}`
- `POST /api/managed-intel/organizations`
- `POST /api/managed-intel/countries`

All write routes require `X-Management-Token`.
