import os, time, hashlib, logging, smtplib, requests, feedparser, json, ipaddress, re, threading
from email.message import EmailMessage
from datetime import datetime, timezone, timedelta, date
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode, urljoin, unquote
from sqlalchemy import create_engine, text, func
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Mapped, mapped_column
from sqlalchemy import String, Text, DateTime, Integer, BigInteger, Float, Boolean, Date
from alert_rules import assess_vulnerability_alert, format_alert_message
from risk_delta import risk_entities, assess_risk_delta
from alert_intelligence import assess_alert_priority, alert_correlation_key
from early_warning import assess_early_warning
from early_warning_entities import assess_entity_warning, technology_mentions
from ioc_scoring import score_ioc_reputation
from campaign_intelligence import index_actor_context, actor_context_note, campaign_lifecycle_transition
from secure_logging import redact_error
from source_http import source_get, source_post
from source_circuit_breaker import circuit_is_open
from watchlist_monitor import evaluate_watchlists
from external_surface import collect_external_surface
from exposure_prioritization import assess_external_exposure

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
DB=os.environ["DATABASE_URL"]; engine=create_engine(DB,pool_pre_ping=True,connect_args={"connect_timeout":10}); Session=sessionmaker(bind=engine)

SENSITIVE_ENV_VARS = (
    "POSTGRES_PASSWORD", "TELEGRAM_BOT_TOKEN", "SMTP_PASSWORD", "NVD_API_KEY",
    "THREATFOX_AUTH_KEY", "URLHAUS_AUTH_KEY", "MALWAREBAZAAR_AUTH_KEY",
    "TAXII_TOKEN", "TAXII_PASSWORD", "ALERT_WEBHOOK_SECRET", "AI_ANALYST_API_KEY", "SHODAN_API_KEY",
)

def safe_error(exc, limit=1000):
    secrets = [DB]
    secrets.extend(os.getenv(name, "") for name in SENSITIVE_ENV_VARS)
    try:
        password = urlsplit(DB).password
        if password:
            secrets.extend((password, unquote(password)))
    except ValueError:
        pass
    return redact_error(str(exc), secrets, limit)

class Base(DeclarativeBase): pass
class Event(Base):
    __tablename__="events"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    source_key:Mapped[str]=mapped_column(String(512),unique=True,index=True)
    source_name:Mapped[str]=mapped_column(String(160)); category:Mapped[str]=mapped_column(String(48))
    title:Mapped[str]=mapped_column(String(500)); summary:Mapped[str]=mapped_column(Text,default="")
    url:Mapped[str]=mapped_column(String(2048)); severity:Mapped[str]=mapped_column(String(24),default="unknown")
    confidence:Mapped[str]=mapped_column(String(24),default="unassessed")
    published_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    collected_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    external_id:Mapped[str|None]=mapped_column(String(120),nullable=True)
    cvss_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    cvss_severity:Mapped[str|None]=mapped_column(String(24),nullable=True)
    epss_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    epss_percentile:Mapped[float|None]=mapped_column(Float,nullable=True)
    enrichment_checked_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    nvd_cvss_vector:Mapped[str|None]=mapped_column(String(256),nullable=True)
    nvd_cvss_version:Mapped[str|None]=mapped_column(String(16),nullable=True)
    nvd_cwe_ids:Mapped[str]=mapped_column(Text,default="[]")
    nvd_description:Mapped[str|None]=mapped_column(Text,nullable=True)
    nvd_status:Mapped[str|None]=mapped_column(String(32),nullable=True)
    nvd_published_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    nvd_last_modified:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    kev_date_added:Mapped[date|None]=mapped_column(Date,nullable=True)
    kev_due_date:Mapped[date|None]=mapped_column(Date,nullable=True)
    kev_required_action:Mapped[str|None]=mapped_column(Text,nullable=True)
    kev_ransomware_use:Mapped[str|None]=mapped_column(String(32),nullable=True)
class AttackObject(Base):
    __tablename__="attack_objects"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    stix_id:Mapped[str]=mapped_column(String(160),unique=True,index=True)
    object_type:Mapped[str]=mapped_column(String(48),index=True)
    external_id:Mapped[str|None]=mapped_column(String(48),nullable=True,index=True)
    name:Mapped[str]=mapped_column(String(500),index=True)
    description:Mapped[str]=mapped_column(Text,default="")
    aliases:Mapped[str]=mapped_column(Text,default="[]")
    url:Mapped[str|None]=mapped_column(String(2048),nullable=True)
    kill_chain_phases:Mapped[str]=mapped_column(Text,default="[]")
    platforms:Mapped[str]=mapped_column(Text,default="[]")
    revoked:Mapped[bool]=mapped_column(default=False)
    deprecated:Mapped[bool]=mapped_column(default=False)
    modified_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    source_version:Mapped[str]=mapped_column(String(32),default="enterprise-attack")
class AttackRelationship(Base):
    __tablename__="attack_relationships"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    stix_id:Mapped[str]=mapped_column(String(160),unique=True,index=True)
    source_ref:Mapped[str]=mapped_column(String(160),index=True)
    target_ref:Mapped[str]=mapped_column(String(160),index=True)
    relationship_type:Mapped[str]=mapped_column(String(80),index=True)
    description:Mapped[str]=mapped_column(Text,default="")
    revoked:Mapped[bool]=mapped_column(default=False)
    modified_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
class IOC(Base):
    __tablename__="iocs"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    ioc_value:Mapped[str]=mapped_column(String(2048),unique=True,index=True)
    ioc_type:Mapped[str]=mapped_column(String(32),index=True)
    source_name:Mapped[str]=mapped_column(String(80),index=True)
    threat_type:Mapped[str]=mapped_column(String(120),default="unknown")
    malware:Mapped[str|None]=mapped_column(String(240),nullable=True)
    confidence:Mapped[int|None]=mapped_column(Integer,nullable=True)
    first_seen:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    last_seen:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    reference:Mapped[str|None]=mapped_column(String(2048),nullable=True)
    tags:Mapped[str]=mapped_column(Text,default="[]")
    reporter:Mapped[str|None]=mapped_column(String(160),nullable=True)
    reputation_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    confidence_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    freshness_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    source_count:Mapped[int]=mapped_column(Integer,default=1)
    scoring_evidence:Mapped[str]=mapped_column(Text,default="{}")
    scoring_updated_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class IOCSourceObservation(Base):
    __tablename__="ioc_source_observations"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    ioc_id:Mapped[int]=mapped_column(Integer,index=True)
    source_name:Mapped[str]=mapped_column(String(160),index=True)
    confidence:Mapped[float|None]=mapped_column(Float,nullable=True)
    first_seen:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    last_seen:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    reference:Mapped[str|None]=mapped_column(String(2048),nullable=True)
    metadata_json:Mapped[str]=mapped_column(Text,default="{}")
    observed_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class IntelligenceCorrelation(Base):
    __tablename__="intelligence_correlations"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    correlation_key:Mapped[str]=mapped_column(String(512),unique=True,index=True)
    ioc_id:Mapped[int|None]=mapped_column(Integer,nullable=True,index=True)
    event_id:Mapped[int|None]=mapped_column(Integer,nullable=True,index=True)
    attack_object_id:Mapped[int|None]=mapped_column(Integer,nullable=True,index=True)
    correlation_type:Mapped[str]=mapped_column(String(48),index=True)
    confidence:Mapped[int]=mapped_column(Integer,default=50)
    evidence:Mapped[str]=mapped_column(Text,default="")
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class AlertDelivery(Base):
    __tablename__="alert_deliveries"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    fingerprint:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    category:Mapped[str]=mapped_column(String(48),index=True)
    title:Mapped[str]=mapped_column(String(500))
    delivered_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    channels:Mapped[str]=mapped_column(String(80),default="")

class CampaignLifecycleState(Base):
    __tablename__="campaign_lifecycle_states"
    hypothesis_id:Mapped[str]=mapped_column(String(160),primary_key=True)
    label:Mapped[str]=mapped_column(String(500))
    status:Mapped[str]=mapped_column(String(40),index=True)
    confidence_score:Mapped[int]=mapped_column(Integer,default=0)
    risk_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    signal_count:Mapped[int]=mapped_column(Integer,default=0)
    entity_ids:Mapped[str]=mapped_column(Text,default="[]")
    first_seen_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    last_seen_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    missed_checks:Mapped[int]=mapped_column(Integer,default=0)
    history:Mapped[str]=mapped_column(Text,default="[]")
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

class AlertEvent(Base):
    __tablename__="alert_events"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    fingerprint:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    category:Mapped[str]=mapped_column(String(64),index=True)
    severity:Mapped[str]=mapped_column(String(24),index=True)
    title:Mapped[str]=mapped_column(String(500))
    message:Mapped[str]=mapped_column(Text,default="")
    hypothesis_id:Mapped[str|None]=mapped_column(String(160),nullable=True,index=True)
    evidence:Mapped[str]=mapped_column(Text,default="[]")
    correlation_key:Mapped[str]=mapped_column(String(512),default="",index=True)
    priority_score:Mapped[float]=mapped_column(Float,default=0)
    priority_band:Mapped[str]=mapped_column(String(24),default="low",index=True)
    priority_reasons:Mapped[str]=mapped_column(Text,default="[]")
    occurrences:Mapped[int]=mapped_column(Integer,default=1)
    first_seen_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    last_seen_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)

class AlertChannelDelivery(Base):
    __tablename__="alert_channel_deliveries"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    event_id:Mapped[int]=mapped_column(Integer,index=True)
    channel:Mapped[str]=mapped_column(String(32),index=True)
    status:Mapped[str]=mapped_column(String(24),index=True,default="pending")
    attempts:Mapped[int]=mapped_column(Integer,default=0)
    last_attempt_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    delivered_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    last_error:Mapped[str|None]=mapped_column(Text,nullable=True)

class RiskDeltaState(Base):
    __tablename__="risk_delta_states"
    entity_key:Mapped[str]=mapped_column(String(180),primary_key=True)
    entity_type:Mapped[str]=mapped_column(String(32),index=True)
    entity_name:Mapped[str]=mapped_column(String(500))
    previous_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    current_score:Mapped[float]=mapped_column(Float)
    delta:Mapped[float]=mapped_column(Float,default=0)
    direction:Mapped[str]=mapped_column(String(24),default="baseline",index=True)
    coverage:Mapped[float]=mapped_column(Float,default=0)
    last_alerted_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    last_alerted_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    evidence:Mapped[str]=mapped_column(Text,default="{}")
    history:Mapped[str]=mapped_column(Text,default="[]")
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)

class EarlyWarningSnapshot(Base):
    __tablename__="early_warning_snapshots"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)
    score:Mapped[float]=mapped_column(Float,default=0)
    band:Mapped[str]=mapped_column(String(24),default="watch",index=True)
    confidence:Mapped[float]=mapped_column(Float,default=0)
    coverage:Mapped[float]=mapped_column(Float,default=0)
    metrics:Mapped[str]=mapped_column(Text,default="{}")
    signals:Mapped[str]=mapped_column(Text,default="[]")
    alert_triggered:Mapped[bool]=mapped_column(Boolean,default=False)
    baseline_mature:Mapped[bool]=mapped_column(Boolean,default=False)
    method_version:Mapped[str]=mapped_column(String(32),default="early-warning-v1")

class EarlyWarningEntityState(Base):
    __tablename__="early_warning_entity_states"
    entity_key:Mapped[str]=mapped_column(String(240),primary_key=True)
    entity_type:Mapped[str]=mapped_column(String(32),index=True)
    entity_name:Mapped[str]=mapped_column(String(500),index=True)
    score:Mapped[float]=mapped_column(Float,default=0)
    band:Mapped[str]=mapped_column(String(24),default="watch",index=True)
    confidence:Mapped[float]=mapped_column(Float,default=0)
    coverage:Mapped[float]=mapped_column(Float,default=0)
    strategic_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    strategic_delta:Mapped[float|None]=mapped_column(Float,nullable=True)
    metrics:Mapped[str]=mapped_column(Text,default="{}")
    signals:Mapped[str]=mapped_column(Text,default="[]")
    evidence:Mapped[str]=mapped_column(Text,default="[]")
    history:Mapped[str]=mapped_column(Text,default="[]")
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)

class CollectorRun(Base):
    __tablename__="collector_runs"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    source_name:Mapped[str]=mapped_column(String(160),index=True)
    status:Mapped[str]=mapped_column(String(24),index=True)
    started_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)
    finished_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    items_before:Mapped[int]=mapped_column(Integer,default=0)
    items_after:Mapped[int]=mapped_column(Integer,default=0)
    error:Mapped[str|None]=mapped_column(Text,nullable=True)

class ExternalSurfaceAsset(Base):
    __tablename__="external_surface_assets"
    id:Mapped[int]=mapped_column(BigInteger,primary_key=True)
    asset_key:Mapped[str]=mapped_column(String(512),unique=True,index=True)
    organization:Mapped[str]=mapped_column(String(160),default="default")
    root_domain:Mapped[str|None]=mapped_column(String(253),nullable=True)
    asset_type:Mapped[str]=mapped_column(String(32))
    asset_value:Mapped[str]=mapped_column(String(512))
    source_name:Mapped[str]=mapped_column(String(80))
    source_url:Mapped[str|None]=mapped_column(String(2048),nullable=True)
    first_seen:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    last_seen:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    status:Mapped[str]=mapped_column(String(24),default="active")
    confidence:Mapped[int]=mapped_column(Integer,default=50)
    risk_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    metadata_json:Mapped[str]=mapped_column(Text,default="{}")

class ExternalSurfaceAssessment(Base):
    __tablename__="external_surface_assessments"
    id:Mapped[int]=mapped_column(BigInteger,primary_key=True)
    asset_id:Mapped[int]=mapped_column(BigInteger,index=True)
    assessed_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    risk_score:Mapped[float]=mapped_column(Float)
    risk_band:Mapped[str]=mapped_column(String(32),index=True)
    confidence:Mapped[int]=mapped_column(Integer)
    coverage_percent:Mapped[float]=mapped_column(Float)
    fingerprint:Mapped[str]=mapped_column(String(64),unique=True,index=True)
    factors_json:Mapped[str]=mapped_column(Text,default="{}")
    evidence_json:Mapped[str]=mapped_column(Text,default="{}")

class ResponseCase(Base):
    __tablename__="response_cases"
    id:Mapped[int]=mapped_column(BigInteger,primary_key=True)
    organization:Mapped[str]=mapped_column(String(160),index=True)
    status:Mapped[str]=mapped_column(String(32),index=True)
    due_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)

class ResponseCaseAction(Base):
    __tablename__="response_case_actions"
    id:Mapped[int]=mapped_column(BigInteger,primary_key=True)
    case_id:Mapped[int]=mapped_column(BigInteger,index=True)
    category:Mapped[str]=mapped_column(String(32))
    status:Mapped[str]=mapped_column(String(24),index=True)
    verification_status:Mapped[str]=mapped_column(String(24),default="not_assessed",index=True)

class RiskPostureSnapshot(Base):
    __tablename__="risk_posture_snapshots"
    id:Mapped[int]=mapped_column(BigInteger,primary_key=True)
    scope_key:Mapped[str]=mapped_column(String(160),index=True)
    captured_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    exposure_risk_score:Mapped[float|None]=mapped_column(Float,nullable=True)
    coverage_percent:Mapped[float]=mapped_column(Float,default=0)
    asset_count:Mapped[int]=mapped_column(Integer,default=0)
    assessed_asset_count:Mapped[int]=mapped_column(Integer,default=0)
    critical_assets:Mapped[int]=mapped_column(Integer,default=0)
    high_assets:Mapped[int]=mapped_column(Integer,default=0)
    open_cases:Mapped[int]=mapped_column(Integer,default=0)
    overdue_cases:Mapped[int]=mapped_column(Integer,default=0)
    planned_actions:Mapped[int]=mapped_column(Integer,default=0)
    completed_actions:Mapped[int]=mapped_column(Integer,default=0)
    verified_actions:Mapped[int]=mapped_column(Integer,default=0)
    ineffective_actions:Mapped[int]=mapped_column(Integer,default=0)
    awaiting_verification:Mapped[int]=mapped_column(Integer,default=0)
    data_json:Mapped[str]=mapped_column(Text,default="{}")
    fingerprint:Mapped[str]=mapped_column(String(64),unique=True,index=True)

class CollectorRuntime(Base):
    __tablename__="collector_runtime_status"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    process_started_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    heartbeat_at:Mapped[datetime]=mapped_column(DateTime(timezone=True))
    cycle_started_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    cycle_finished_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    next_cycle_at:Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    status:Mapped[str]=mapped_column(String(24),default="starting")
    cycle_number:Mapped[int]=mapped_column(Integer,default=0)
    consecutive_failures:Mapped[int]=mapped_column(Integer,default=0)
    last_error:Mapped[str|None]=mapped_column(Text,nullable=True)
    last_cycle_duration_seconds:Mapped[float|None]=mapped_column(Float,nullable=True)
    successful_sources:Mapped[int]=mapped_column(Integer,default=0)
    failed_sources:Mapped[int]=mapped_column(Integer,default=0)
    skipped_sources:Mapped[int]=mapped_column(Integer,default=0)

def initialize_database():
    """Wait for the API-owned Alembic schema before the collector writes data."""
    attempt=0
    required_tables={
        "events","iocs","attack_objects","attack_relationships","intelligence_correlations",
        "collector_runs","collector_runtime_status","campaign_lifecycle_states",
        "alert_deliveries","alert_events","alert_channel_deliveries",
        "strategic_risk_snapshots","risk_delta_states",
        "early_warning_snapshots","early_warning_entity_states","ioc_source_observations",
        "watchlists","watchlist_items","watchlist_alerts",
        "external_surface_assets","external_surface_observations","external_surface_assessments",
        "response_cases","response_case_actions","response_case_activity","risk_posture_snapshots",
    }
    while True:
        attempt+=1
        try:
            from sqlalchemy import inspect
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
                version=connection.execute(text(
                    "SELECT version_num FROM alembic_version"
                )).scalar_one_or_none()
                if not version:
                    raise RuntimeError("Alembic schema is not initialized; wait for the API migration to finish.")
                inspector=inspect(connection)
                tables=set(inspector.get_table_names())
                missing=sorted(required_tables-tables)
                if missing:
                    raise RuntimeError("Database schema is incomplete; missing tables: "+", ".join(missing))
                event_columns={column["name"] for column in inspector.get_columns("events")}
                required_event_columns={"cvss_score","cvss_severity","epss_score","epss_percentile","enrichment_checked_at"}
                missing_columns=sorted(required_event_columns-event_columns)
                if missing_columns:
                    raise RuntimeError("Database schema is missing event columns: "+", ".join(missing_columns))
            logging.info("Collector database schema verified at Alembic revision %s.",version)
            return
        except Exception as exc:
            delay=min(60,5*min(attempt,12))
            logging.error("Collector database schema check failed (attempt %d); retrying in %ds: %s",attempt,delay,safe_error(exc,500))
            time.sleep(delay)

def update_runtime(status=None, **values):
    now=datetime.now(timezone.utc)
    with Session() as session:
        row=session.get(CollectorRuntime,1)
        if row is None:
            row=CollectorRuntime(id=1,process_started_at=now,heartbeat_at=now,status=status or "starting")
            session.add(row)
        row.heartbeat_at=now
        if status is not None:row.status=status
        cycle_increment=values.pop("_cycle_increment",0)
        failure_increment=values.pop("_failure_increment",0)
        if cycle_increment:row.cycle_number=(row.cycle_number or 0)+cycle_increment
        if failure_increment:row.consecutive_failures=(row.consecutive_failures or 0)+failure_increment
        for key,value in values.items():setattr(row,key,value)
        session.commit()

def canonical_url(value):
    parts=urlsplit(value)
    query=[(k,v) for k,v in parse_qsl(parts.query,keep_blank_values=True) if not k.lower().startswith("utm_") and k.lower() not in {"fbclid","gclid","mc_cid","mc_eid"}]
    return urlunsplit((parts.scheme.lower(),parts.netloc.lower(),parts.path.rstrip("/") or "/",urlencode(query), ""))
def parse_date(entry):
    try: return datetime(*entry.published_parsed[:6],tzinfo=timezone.utc)
    except Exception: return None
def store(session, **data):
    try:
        key=data["source_key"]
        existing=session.query(Event).filter_by(source_key=key).first()
        if existing:
            if str(data.get("source_name","")).casefold()=="cisa kev":
                for field in ("kev_date_added","kev_due_date","kev_required_action","kev_ransomware_use"):
                    if field in data:setattr(existing,field,data[field])
                session.commit()
            return False
        if data.get("category")=="news":
            data["url"]=canonical_url(data["url"])
            duplicate=session.query(Event).filter(Event.category=="news",Event.url==data["url"]).first()
            if duplicate:
                sources=set(duplicate.source_name.split(" | ")); sources.add(data["source_name"])
                duplicate.source_name=" | ".join(sorted(sources))[:160]; session.commit()
                logging.info("Correlated duplicate article from %s: %s",data["source_name"],data["title"][:90]); return False
        obj=Event(**data); session.add(obj); session.commit()
        logging.info("New event: %s",obj.title[:100]); notify(obj); return True
    finally: session.close()
def dispatch_alert(fingerprint, category, title, detail, reference, severity="medium"):
    """Persist every alert in the shared event ledger and use the common channel retry pipeline."""
    if os.getenv("ALERTS_ENABLED","false").lower()!="true":
        return False
    # Preserve successful legacy deliveries during the transition to the shared ledger.
    legacy_category="priority vulnerability" if category in {
        "known exploited vulnerability","public exploit reference","priority vulnerability"
    } else category
    legacy_key=hashlib.sha256((legacy_category+":"+fingerprint).encode()).hexdigest()
    with Session() as session:
        if session.query(AlertDelivery).filter_by(fingerprint=legacy_key).first():
            return False
    evidence=[{
        "label":category,
        "detail":detail[:4000],
        "source":"CyberPulse collector",
        "url":reference,
        "identity":fingerprint,
    }]
    return _persist_campaign_alert(
        category,severity,title,detail,None,evidence,fingerprint
    )


def notify(event):
    if event.category!="vulnerability":
        return
    observed=event.collected_at or event.published_at
    if observed:
        observed=observed if observed.tzinfo else observed.replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc)-observed).total_seconds()>172800:
            return
    assessment=assess_vulnerability_alert(
        event,
        min_cvss=float(os.getenv("ALERT_MIN_CVSS","9.0")),
        min_epss=float(os.getenv("ALERT_MIN_EPSS","0.50")),
    )
    if not assessment:
        return
    detail="Triggers: "+"; ".join(assessment["reasons"])
    if assessment.get("cve"):
        detail+="\nCVE: "+str(assessment["cve"])
    detail+="\n"+assessment["methodology"]
    dispatch_alert(
        "event:"+str(event.id),
        assessment["category"],
        event.title,
        detail,
        event.url,
        severity=assessment["severity"],
    )


def evaluate_vulnerability_alerts():
    # collected_at is used instead of publication time: a newly ingested KEV or
    # exploit reference can legitimately refer to an older publication date.
    cutoff=datetime.now(timezone.utc)-timedelta(hours=48)
    with Session() as session:
        rows=session.query(Event).filter(
            Event.category=="vulnerability",
            Event.collected_at>=cutoff,
        ).order_by(Event.collected_at.desc()).limit(1000).all()
        for event in rows:
            notify(event)
        logging.info("Priority vulnerability alert evaluation checked %d recently collected records",len(rows))


def evaluate_intelligence_alerts():
    now=datetime.now(timezone.utc)
    reputation_min=float(os.getenv("ALERT_IOC_REPUTATION_MIN","90"))
    confidence_min=float(os.getenv("ALERT_IOC_CONFIDENCE_MIN","70"))
    with Session() as session:
        indicators=session.query(IOC).filter(
            IOC.updated_at>=now-timedelta(hours=24),
            IOC.reputation_score>=reputation_min,
            IOC.confidence_score>=confidence_min,
        ).order_by(IOC.reputation_score.desc()).limit(100).all()
        campaigns=session.query(AttackObject).filter(
            AttackObject.object_type=="campaign",
            AttackObject.modified_at>=now-timedelta(hours=24),
            AttackObject.revoked.is_(False),
            AttackObject.deprecated.is_(False),
        ).limit(50).all()
        for item in indicators:
            detail="Type: %s; reputation: %s; confidence: %s; sources: %s" % (
                item.ioc_type,item.reputation_score,item.confidence_score,item.source_name
            )
            dispatch_alert(
                "ioc:"+str(item.id),"high-confidence IOC",item.ioc_value,
                detail,item.reference,severity="high"
            )
        if os.getenv("ALERT_CAMPAIGNS_ENABLED","false").lower()=="true":
            for item in campaigns:
                dispatch_alert(
                    "campaign:"+item.stix_id,"new campaign intelligence",item.name,
                    (item.description or "")[:1200],item.url,severity="medium"
                )

def _campaign_json(value, fallback):
    try:return json.loads(value or "")
    except (TypeError,ValueError):return fallback

def _campaign_entity_ids(item):
    return sorted({str(x.get("id")) for x in item.get("entities",[]) if x.get("id")})

def _campaign_match(item, records):
    target=set(_campaign_entity_ids(item)); exact=next((x for x in records if x.hypothesis_id==item.get("id")),None)
    if exact:return exact
    best=None; best_score=0.0
    for row in records:
        prior=set(_campaign_json(row.entity_ids,[]))
        score=len(target & prior)/len(target | prior) if target and prior else 0.0
        if score>=0.5 and score>best_score:best=row;best_score=score
    return best

def _persist_campaign_alert(category,severity,title,message,hypothesis_id,evidence,identity):
    """Persist or enrich a correlated alert group; only material escalations re-notify."""
    if os.getenv("ALERTS_ENABLED","false").lower()!="true":return False
    evidence=evidence if isinstance(evidence,list) else []
    fingerprint=hashlib.sha256((category+":"+identity).encode()).hexdigest()
    assessment=assess_alert_priority(category,severity,title,message,evidence)
    correlation_key=alert_correlation_key(category,title,message,hypothesis_id,evidence,identity)
    now=datetime.now(timezone.utc)
    window_hours=max(1,min(168,int(os.getenv("ALERT_CORRELATION_WINDOW_HOURS","24"))))
    severity_rank={"info":0,"low":1,"medium":2,"high":3,"critical":4}
    with Session() as session:
        duplicate=session.query(AlertEvent).filter_by(fingerprint=fingerprint).first()
        if duplicate:return False
        cutoff=now-timedelta(hours=window_hours)
        grouped=session.query(AlertEvent).filter(
            AlertEvent.correlation_key==correlation_key,
            AlertEvent.last_seen_at>=cutoff,
        ).order_by(AlertEvent.last_seen_at.desc()).with_for_update().first()
        if grouped:
            previous_severity=grouped.severity or "info"
            previous_priority=float(grouped.priority_score or 0)
            stored=_campaign_json(grouped.evidence,[])
            previous_warning_score=max([float(item.get("early_warning_score",0) or 0)
                for item in stored if isinstance(item,dict)] or [0.0])
            current_warning_score=max([float(item.get("early_warning_score",0) or 0)
                for item in evidence if isinstance(item,dict)] or [0.0])
            escalated=(severity_rank.get(severity,0)>severity_rank.get(previous_severity,0) or
                ("early_warning" in str(category).casefold() and (
                    assessment["priority_score"]>=previous_priority+10 or
                    current_warning_score>=previous_warning_score+10)))
            known={json.dumps(item,sort_keys=True,ensure_ascii=False) for item in stored if isinstance(item,dict)}
            for item in evidence:
                if isinstance(item,dict):
                    encoded=json.dumps(item,sort_keys=True,ensure_ascii=False)
                    if encoded not in known:
                        stored.append(item);known.add(encoded)
            grouped.evidence=json.dumps(stored[-40:],ensure_ascii=False)
            if message and message not in (grouped.message or ""):
                grouped.message=((grouped.message or "")+"\n\nCorrelated signal: "+message)[:12000]
            grouped.occurrences=(grouped.occurrences or 1)+1
            grouped.last_seen_at=now
            grouped.updated_at=now
            if assessment["priority_score"]>float(grouped.priority_score or 0):
                grouped.priority_score=assessment["priority_score"]
                grouped.priority_band=assessment["priority_band"]
            reasons=_campaign_json(grouped.priority_reasons,[])
            grouped.priority_reasons=json.dumps(list(dict.fromkeys(reasons+assessment["priority_reasons"]))[:20])
            if escalated:grouped.severity=severity
            if hypothesis_id and not grouped.hypothesis_id:grouped.hypothesis_id=hypothesis_id
            if escalated:
                channels=[]
                if os.getenv("ALERT_CHANNEL_TELEGRAM","true").lower()=="true" and os.getenv("TELEGRAM_BOT_TOKEN") and os.getenv("TELEGRAM_CHAT_ID"):channels.append("telegram")
                if os.getenv("ALERT_CHANNEL_EMAIL","false").lower()=="true" and os.getenv("SMTP_HOST") and os.getenv("ALERT_EMAIL_TO") and os.getenv("SMTP_FROM"):channels.append("email")
                if os.getenv("ALERT_CHANNEL_WEBHOOK","true").lower()=="true" and os.getenv("ALERT_WEBHOOK_URLS","").strip():channels.append("webhook")
                for channel in channels:
                    session.add(AlertChannelDelivery(event_id=grouped.id,channel=channel,status="pending"))
            session.commit()
        else:
            event=AlertEvent(
                fingerprint=fingerprint,category=category,severity=severity,title=title[:500],
                message=message[:12000],hypothesis_id=hypothesis_id,
                evidence=json.dumps(evidence[:40],ensure_ascii=False),
                correlation_key=correlation_key,
                priority_score=assessment["priority_score"],
                priority_band=assessment["priority_band"],
                priority_reasons=json.dumps(assessment["priority_reasons"],ensure_ascii=False),
                occurrences=1,first_seen_at=now,last_seen_at=now,updated_at=now,
            )
            session.add(event);session.flush()
            channels=[]
            if os.getenv("ALERT_CHANNEL_DASHBOARD","true").lower()=="true":channels.append("dashboard")
            if os.getenv("ALERT_CHANNEL_TELEGRAM","true").lower()=="true" and os.getenv("TELEGRAM_BOT_TOKEN") and os.getenv("TELEGRAM_CHAT_ID"):channels.append("telegram")
            if os.getenv("ALERT_CHANNEL_EMAIL","false").lower()=="true" and os.getenv("SMTP_HOST") and os.getenv("ALERT_EMAIL_TO") and os.getenv("SMTP_FROM"):channels.append("email")
            if os.getenv("ALERT_CHANNEL_WEBHOOK","true").lower()=="true" and os.getenv("ALERT_WEBHOOK_URLS","").strip():channels.append("webhook")
            for channel in channels:
                session.add(AlertChannelDelivery(event_id=event.id,channel=channel,status="delivered" if channel=="dashboard" else "pending",
                    attempts=0,delivered_at=now if channel=="dashboard" else None))
            session.commit()
    retry_pending_alert_deliveries()
    return True

def retry_pending_alert_deliveries():
    if os.getenv("ALERTS_ENABLED","false").lower()!="true":return
    with Session() as session:
        pending=session.query(AlertChannelDelivery).filter(AlertChannelDelivery.status.in_(["pending","failed"]),
            AlertChannelDelivery.attempts<8).order_by(AlertChannelDelivery.id).limit(100).all()
        jobs=[]
        for delivery in pending:
            event=session.get(AlertEvent,delivery.event_id)
            if not event:continue
            if delivery.last_attempt_at and (datetime.now(timezone.utc)-delivery.last_attempt_at).total_seconds()<min(3600,60*(2**min(delivery.attempts,6))):continue
            jobs.append((delivery.id,delivery.channel,event.id,event.category,event.severity,event.title,event.message,event.hypothesis_id,_campaign_json(event.evidence,[])))
    for delivery_id,channel,event_id,category,severity,title,message,hypothesis_id,evidence in jobs:
        ok=False;error=None;now=datetime.now(timezone.utc)
        try:
            if channel=="telegram":
                response=requests.post("https://api.telegram.org/bot"+os.getenv("TELEGRAM_BOT_TOKEN","")+"/sendMessage",
                    json={"chat_id":os.getenv("TELEGRAM_CHAT_ID"),
                          "text":format_alert_message(severity,title,message,evidence,3900)},timeout=15)
                response.raise_for_status();ok=True
            elif channel=="email":
                msg=EmailMessage();msg["Subject"]="[CyberPulse]["+severity.upper()+"] "+title[:180]
                msg["From"]=os.getenv("SMTP_FROM");msg["To"]=os.getenv("ALERT_EMAIL_TO");msg.set_content(format_alert_message(severity,title,message,evidence,12000))
                host=os.getenv("SMTP_HOST");port=int(os.getenv("SMTP_PORT","587"))
                if os.getenv("SMTP_USE_SSL","false").lower()=="true":
                    with smtplib.SMTP_SSL(host,port,timeout=20) as smtp:
                        user=os.getenv("SMTP_USER");password=os.getenv("SMTP_PASSWORD")
                        if user:smtp.login(user,password)
                        smtp.send_message(msg)
                else:
                    with smtplib.SMTP(host,port,timeout=20) as smtp:
                        if os.getenv("SMTP_STARTTLS","true").lower()=="true":smtp.starttls()
                        user=os.getenv("SMTP_USER");password=os.getenv("SMTP_PASSWORD")
                        if user:smtp.login(user,password)
                        smtp.send_message(msg)
                ok=True
            elif channel=="webhook":
                urls=[x.strip() for x in os.getenv("ALERT_WEBHOOK_URLS","").split(",") if x.strip()]
                if not urls:raise RuntimeError("No webhook URL configured")
                for url in urls:
                    if not url.lower().startswith("https://") and os.getenv("ALERT_WEBHOOK_ALLOW_HTTP","false").lower()!="true":
                        raise RuntimeError("Webhook requires HTTPS unless explicitly allowed for a trusted test network")
                    headers={"Content-Type":"application/json","User-Agent":"CyberPulse-Alerting/1.0"}
                    secret=os.getenv("ALERT_WEBHOOK_SECRET","")
                    if secret:headers["Authorization"]="Bearer "+secret
                    response=requests.post(url,json={"event_id":event_id,"category":category,"severity":severity,
                        "title":title,"message":message,"hypothesis_id":hypothesis_id,"evidence":evidence,
                        "created_at":now.isoformat()},headers=headers,timeout=15)
                    response.raise_for_status()
                ok=True
        except Exception as exc:
            error=safe_error(exc,1000)
            logging.warning("Alert delivery failed channel=%s event=%s: %s",channel,event_id,error)
        with Session() as session:
            row=session.get(AlertChannelDelivery,delivery_id)
            if row:
                row.attempts=(row.attempts or 0)+1;row.last_attempt_at=now
                row.status="delivered" if ok else "failed";row.delivered_at=now if ok else row.delivered_at
                row.last_error=None if ok else error
                session.commit()

def evaluate_detected_campaigns():
    if os.getenv("CAMPAIGN_ALERTING_ENABLED","true").lower()!="true":return False
    api=os.getenv("CYBERPULSE_API_URL","http://api:8000").rstrip("/")
    response=source_get(api+"/api/fusion/detected-campaigns",params={"limit":200,"window_days":int(os.getenv("CAMPAIGN_DETECTION_WINDOW_DAYS","30"))},timeout=90)
    response.raise_for_status();items=response.json().get("items",[])
    try:
        actor_response=source_get(api+"/api/fusion/actor-attribution",params={"limit":200,"min_score":0},timeout=90)
        actor_response.raise_for_status()
        actor_context_index=index_actor_context(actor_response.json().get("items",[]))
    except Exception as exc:
        logging.warning("Campaign actor context unavailable; lifecycle continues without it: %s",safe_error(exc,300))
        actor_context_index={}
    now=datetime.now(timezone.utc)
    with Session() as session:
        records=session.query(CampaignLifecycleState).all()
        seen=set()
        for item in items:
            hypothesis_id=str(item.get("id") or "")
            if not hypothesis_id:continue
            row=_campaign_match(item,records)
            entity_ids=_campaign_entity_ids(item)
            confidence=int(item.get("confidence_score") or 0);risk=item.get("risk_score")
            signal_count=int(item.get("signal_count") or 0)
            actor_context=actor_context_index.get(str(item.get("cluster_id") or ""),[])
            actor_note=actor_context_note(actor_context)
            if row is None:
                row=CampaignLifecycleState(hypothesis_id=hypothesis_id,label=str(item.get("label") or "Observed activity cluster")[:500],
                    status="emerging",confidence_score=confidence,risk_score=risk,signal_count=signal_count,
                    entity_ids=json.dumps(entity_ids),first_seen_at=now,last_seen_at=now,missed_checks=0,
                    history=json.dumps([{"at":now.isoformat(),"status":"emerging","reason":"First server-side observation.",
                        "actor_context":actor_context}]))
                session.add(row);session.flush()
                if confidence>=int(os.getenv("CAMPAIGN_ALERT_MIN_CONFIDENCE","50")):
                    _persist_campaign_alert("campaign-emerging","high" if confidence>=65 else "medium",row.label,
                        "Nuova ipotesi osservazionale rilevata. Confidence heuristic: %s/100; risk score: %s; signal families: %s."%(confidence,risk if risk is not None else "n/a",signal_count),
                        hypothesis_id,item.get("evidence",[]),"emerging:"+hypothesis_id)
            else:
                previous_confidence=row.confidence_score;previous_signals=row.signal_count;previous_status=row.status
                status,reason=campaign_lifecycle_transition(
                    previous_status,previous_confidence,confidence,previous_signals,signal_count,
                    int(os.getenv("CAMPAIGN_ALERT_CONFIDENCE_DELTA","10"))
                )
                row.label=str(item.get("label") or row.label)[:500];row.status=status
                row.confidence_score=confidence;row.risk_score=risk;row.signal_count=signal_count
                row.entity_ids=json.dumps(entity_ids);row.last_seen_at=now;row.missed_checks=0
                history=_campaign_json(row.history,[]);history.append({"at":now.isoformat(),"status":status,"reason":reason,
                    "confidence_score":confidence,"signal_count":signal_count,"actor_context":actor_context});row.history=json.dumps(history[-30:])
                if status in {"emerging","strengthening"} and confidence>=int(os.getenv("CAMPAIGN_ALERT_MIN_CONFIDENCE","50")):
                    _persist_campaign_alert("campaign-"+status,"critical" if risk is not None and float(risk)>=float(os.getenv("CAMPAIGN_ALERT_MIN_RISK","90")) else "high",
                        row.label,reason+" Confidence: %s/100; risk: %s; signals: %s. %s"%(confidence,risk if risk is not None else "n/a",signal_count,actor_note),
                        hypothesis_id,item.get("evidence",[]),status+":"+hypothesis_id+":"+str(confidence)+":"+str(signal_count))
                critical_iocs=[x for x in item.get("entities",[]) if x.get("kind")=="ioc" and x.get("score") is not None and float(x.get("score"))>=float(os.getenv("CAMPAIGN_ALERT_MIN_IOC_REPUTATION","90"))]
                for observable in critical_iocs[:10]:
                    _persist_campaign_alert("campaign-critical-ioc","critical",row.label,
                        "IOC ad alta reputazione associato all'ipotesi: %s (score %.1f/100). L'associazione è contestuale e non dimostra compromissione."%(observable.get("name"),float(observable.get("score"))),
                        hypothesis_id,[{"signal":"critical_ioc","label":observable.get("name"),"detail":"IOC reputation score sopra soglia.","source":observable.get("source"),"url":observable.get("url")}],
                        "critical-ioc:"+hypothesis_id+":"+str(observable.get("id"))+":"+str(int(float(observable.get("score")))))
                if risk is not None and float(risk)>=float(os.getenv("CAMPAIGN_ALERT_MIN_RISK","90")):
                    _persist_campaign_alert("campaign-critical-risk","critical",row.label,
                        "Ipotesi con risk score euristico >= soglia configurata (%s). Verificare le evidenze originali."%risk,
                        hypothesis_id,item.get("evidence",[]),"critical-risk:"+hypothesis_id+":"+str(int(float(risk))))
            row.updated_at=now;seen.add(row.hypothesis_id)
        # Missing records are aged only after a successful API response.
        for row in records:
            if row.hypothesis_id in seen:continue
            row.missed_checks=(row.missed_checks or 0)+1
            if row.missed_checks==1:row.status="dormant"
            elif row.missed_checks>=3:row.status="not-currently-detected"
            history=_campaign_json(row.history,[]);history.append({"at":now.isoformat(),"status":row.status,
                "reason":"Not returned by successful detection refresh; this does not prove campaign termination."})
            row.history=json.dumps(history[-30:]);row.updated_at=now
        session.commit()
    retry_pending_alert_deliveries()
    logging.info("Campaign early-warning evaluated %d hypotheses",len(items))
    return True

def record_run(source, fn, count_model=Event, circuit_breaker=False):
    started=datetime.now(timezone.utc)
    primary_key_column=next(iter(count_model.__table__.primary_key.columns))
    with Session() as session: before=session.query(func.count(primary_key_column)).scalar() or 0
    run=CollectorRun(source_name=source,status="running",started_at=started,items_before=before,items_after=before)
    with Session() as session: session.add(run); session.commit(); run_id=run.id
    try:
        failure_threshold=max(1,int(os.getenv("SOURCE_CIRCUIT_BREAKER_FAILURES","3")))
        cooldown_seconds=max(0,int(os.getenv("SOURCE_CIRCUIT_BREAKER_COOLDOWN_SECONDS","1800")))
        if circuit_breaker and cooldown_seconds:
            with Session() as session:
                history=session.query(
                    CollectorRun.status,CollectorRun.error,CollectorRun.finished_at,CollectorRun.started_at
                ).filter(
                    CollectorRun.source_name==source,CollectorRun.id!=run_id
                ).order_by(CollectorRun.started_at.desc()).limit(max(10,failure_threshold*4)).all()
                recent=[]
                for status,error,finished_at,previous_started_at in history:
                    if status=="skipped" and (error or "").startswith("Circuit breaker open"):
                        continue
                    recent.append((status,finished_at or previous_started_at))
                    if len(recent)>=failure_threshold:break
                if circuit_is_open(recent,started,failure_threshold,cooldown_seconds):
                    row=session.get(CollectorRun,run_id)
                    row.status="skipped";row.finished_at=datetime.now(timezone.utc)
                    row.error="Circuit breaker open after %d consecutive failures; cooldown=%d seconds."%(failure_threshold,cooldown_seconds)
                    session.commit()
                    logging.warning("Collector source %s skipped: circuit breaker open after %d consecutive failures.",
                        source,failure_threshold)
                    return "skipped"
        result=fn()
        with Session() as session:
            after=session.query(func.count(primary_key_column)).scalar() or 0
            row=session.get(CollectorRun,run_id); row.status="skipped" if result is False else "success"
            row.finished_at=datetime.now(timezone.utc); row.items_after=after; session.commit()
        return "skipped" if result is False else "success"
    except Exception as exc:
        with Session() as session:
            after=session.query(func.count(primary_key_column)).scalar() or 0
            row=session.get(CollectorRun,run_id); row.status="failed"; row.finished_at=datetime.now(timezone.utc)
            row.items_after=after; row.error=safe_error(exc,4000); session.commit()
        logging.error("Collector source %s failed: %s",source,safe_error(exc,1000))
        return "failed"

def collect_exploitdb():
    """Collect public Exploit-DB RSS references and attach explicit CVE identifiers."""
    url=os.getenv("EXPLOITDB_RSS_URL","https://www.exploit-db.com/rss.xml")
    response=source_get(url,timeout=30,headers={"User-Agent":"CyberPulse-CTI/1.0"})
    response.raise_for_status()
    if len(response.content)>10_000_000:raise RuntimeError("Exploit-DB RSS response exceeded 10 MB")
    feed=feedparser.parse(response.content)
    if getattr(feed,"bozo",False) and not feed.entries:
        raise RuntimeError("Exploit-DB RSS feed could not be parsed")
    count=0
    for entry in feed.entries[:150]:
        link=entry.get("link",url)
        title=(entry.get("title") or "Exploit-DB public exploit reference")[:490]
        summary=(entry.get("summary") or "")[:5000]
        content=" ".join((title,summary,entry.get("id","")))
        cves=sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,}\b",content,re.IGNORECASE)))
        if not cves:continue
        published=parse_date(entry)
        for cve in cves:
            store(Session(),source_key="exploit-db:"+cve.upper()+":"+hashlib.sha256((entry.get("id") or link).encode()).hexdigest()[:20],
                source_name="Exploit-DB",category="vulnerability",
                title=cve.upper()+": "+title,
                summary=summary+" | Public exploit reference from Exploit-DB; availability does not prove exploitation in the wild.",
                url=link,severity="unknown",confidence="public_reference",
                published_at=published,external_id=cve.upper())
            count+=1
    logging.info("Exploit-DB CVE references processed: %d",count)

def _kev_date(value):
    try:return datetime.strptime(value,"%Y-%m-%d").date() if value else None
    except (TypeError,ValueError):return None

def collect_kev():
    url=os.getenv("CISA_KEV_URL","https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    r=source_get(url,timeout=30,headers={"User-Agent":"CyberPulse-CTI/0.4"}); r.raise_for_status()
    for item in r.json().get("vulnerabilities",[]):
        cve=item.get("cveID","unknown"); link="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        added=_kev_date(item.get("dateAdded"))
        store(session=Session(),source_key="cisa-kev:"+cve,source_name="CISA KEV",category="vulnerability",
            title=f"{cve}: {item.get('vulnerabilityName','Known exploited vulnerability')}",
            summary=f"{item.get('vendorProject','')} / {item.get('product','')} — {item.get('shortDescription','')} | Added: {item.get('dateAdded','')} | Ransomware use: {item.get('knownRansomwareCampaignUse','Unknown')}",
            url=link,severity="unknown",confidence="authoritative",
            published_at=datetime.combine(added,datetime.min.time(),tzinfo=timezone.utc) if added else None,
            external_id=cve,kev_date_added=added,kev_due_date=_kev_date(item.get("dueDate")),
            kev_required_action=(item.get("requiredAction") or "")[:4000] or None,
            kev_ransomware_use=(item.get("knownRansomwareCampaignUse") or "Unknown")[:32])

def _nvd_datetime(value):
    if not value:return None
    try:
        parsed=datetime.fromisoformat(str(value).replace("Z","+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except (TypeError,ValueError):return None

def _nvd_enrichment(cve):
    descriptions=cve.get("descriptions") or []
    description=next((x.get("value") for x in descriptions if x.get("lang")=="en" and x.get("value")),None)
    cwes=set()
    for weakness in cve.get("weaknesses") or []:
        for entry in weakness.get("description") or []:
            value=entry.get("value")
            if isinstance(value,str) and re.fullmatch(r"CWE-\d+",value,re.I):cwes.add(value.upper())
    metrics=cve.get("metrics") or {}; candidates=[]
    for metric_key,version in (("cvssMetricV40","4.0"),("cvssMetricV31","3.1"),("cvssMetricV30","3.0"),("cvssMetricV2","2.0")):
        candidates.extend((item,version) for item in metrics.get(metric_key) or [])
    selected=next(((item,version) for item,version in candidates if item.get("type")=="Primary"),None)
    if selected is None and candidates:selected=candidates[0]
    cvss_data=(selected[0].get("cvssData") or {}) if selected else {}
    severity=(cvss_data.get("baseSeverity") or (selected[0].get("baseSeverity") if selected else None) or "").lower() or None
    return {"description":str(description)[:12000] if description else None,
        "cwe_ids":json.dumps(sorted(cwes)), "cvss_score":cvss_data.get("baseScore"),
        "cvss_severity":severity, "cvss_vector":cvss_data.get("vectorString"),
        "cvss_version":cvss_data.get("version") or (selected[1] if selected else None),
        "status":cve.get("vulnStatus"), "published_at":_nvd_datetime(cve.get("published")),
        "last_modified":_nvd_datetime(cve.get("lastModified"))}

def enrich_kev():
    cutoff=datetime.now(timezone.utc)-timedelta(days=1)
    with Session() as session:
        rows=session.query(Event).filter(Event.category=="vulnerability",Event.external_id.isnot(None)).filter(
            (Event.enrichment_checked_at.is_(None))|(Event.enrichment_checked_at<cutoff)).all()
        cves=sorted({e.external_id.upper() for e in rows if e.external_id and re.fullmatch(r"CVE-\d{4}-\d{4,}",e.external_id,re.IGNORECASE)})
    if not cves:return
    logging.info("Enriching %d CVEs with NVD metadata and FIRST EPSS",len(cves))
    nvd_url="https://services.nvd.nist.gov/rest/json/cves/2.0"; nvd_key=os.getenv("NVD_API_KEY")
    headers={"apiKey":nvd_key} if nvd_key else {}; nvd_success=True; epss_success=True
    for start in range(0,len(cves),100):
        batch=cves[start:start+100]
        try:
            response=source_get(nvd_url,params={"cveIds":",".join(batch)},headers=headers,timeout=45); response.raise_for_status()
            for item in response.json().get("vulnerabilities",[]):
                cve=item.get("cve",{}); cve_id=(cve.get("id") or "").upper()
                if not cve_id:continue
                normalized=_nvd_enrichment(cve)
                with Session() as session:
                    events=session.query(Event).filter_by(external_id=cve_id).filter(Event.category=="vulnerability").all()
                    for event in events:
                        if normalized["cvss_score"] is not None:event.cvss_score=normalized["cvss_score"]
                        if normalized["cvss_severity"]:event.cvss_severity=normalized["cvss_severity"]
                        event.nvd_cvss_vector=normalized["cvss_vector"]; event.nvd_cvss_version=normalized["cvss_version"]
                        event.nvd_cwe_ids=normalized["cwe_ids"]; event.nvd_description=normalized["description"]
                        event.nvd_status=normalized["status"]; event.nvd_published_at=normalized["published_at"]
                        event.nvd_last_modified=normalized["last_modified"]
                    session.commit()
        except Exception as e:
            nvd_success=False; logging.warning("NVD enrichment failed for batch starting %s: %s",batch[0],e)
        if start+100<len(cves):time.sleep(6.2)
    for start in range(0,len(cves),100):
        batch=cves[start:start+100]
        try:
            response=source_get("https://api.first.org/data/v1/epss",params={"cve":",".join(batch)},timeout=30); response.raise_for_status()
            for item in response.json().get("data",[]):
                cve_id=(item.get("cve") or "").upper()
                if not cve_id:continue
                with Session() as session:
                    events=session.query(Event).filter_by(external_id=cve_id).filter(Event.category=="vulnerability").all()
                    for event in events:
                        event.epss_score=float(item["epss"]) if item.get("epss") is not None else None
                        event.epss_percentile=float(item["percentile"]) if item.get("percentile") is not None else None
                    session.commit()
        except Exception as e:
            epss_success=False; logging.warning("EPSS enrichment failed for batch starting %s: %s",batch[0],e)
    if nvd_success and epss_success:
        with Session() as session:
            session.query(Event).filter(Event.category=="vulnerability",Event.external_id.in_(cves)).update(
                {Event.enrichment_checked_at:datetime.now(timezone.utc)},synchronize_session=False); session.commit()
    else:logging.warning("Incomplete enrichment; will retry next collector cycle.")

def parse_ioc_datetime(value):
    if not value:return None
    try:
        parsed=datetime.fromisoformat(str(value).replace("Z","+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except (TypeError,ValueError):return None

def classify_ioc(value, declared_type=None):
    value=(value or "").strip()
    if not value:return None
    t=(declared_type or "").lower()
    if "url" in t:return "url"
    if "domain" in t:return "domain"
    if "ip" in t:return "ip"
    if "md5" in t:return "md5"
    if "sha1" in t or "sha-1" in t:return "sha1"
    if "sha256" in t or "sha-256" in t:return "sha256"
    if "hash" in t:return "hash"
    try:ipaddress.ip_address(value);return "ip"
    except ValueError:pass
    if value.lower().startswith(("http://","https://")):return "url"
    low=value.lower()
    if len(low) in (32,40,64) and all(ch in "0123456789abcdef" for ch in low):
        return {32:"md5",40:"sha1",64:"sha256"}[len(low)]
    return "domain"

def upsert_ioc(session, value, source, declared_type=None, threat_type="unknown", malware=None,
               confidence=None, first_seen=None, last_seen=None, reference=None, tags=None, reporter=None):
    kind=classify_ioc(value,declared_type)
    if not kind:return False
    normalized=value.strip() if kind=="url" else value.strip().lower()
    row=session.query(IOC).filter_by(ioc_value=normalized).first()
    now=datetime.now(timezone.utc)
    if row:
        legacy_sources={x.strip() for x in (row.source_name or "").split(" | ") if x.strip()}
        legacy_sources.add(source)
        row.source_name=" | ".join(sorted(legacy_sources))[:80]
        if confidence is not None:row.confidence=max(row.confidence or 0,int(confidence))
        if malware and not row.malware:row.malware=str(malware)[:240]
        if threat_type and row.threat_type=="unknown":row.threat_type=str(threat_type)[:120]
        if first_seen and (row.first_seen is None or first_seen<row.first_seen):row.first_seen=first_seen
        if last_seen and (row.last_seen is None or last_seen>row.last_seen):row.last_seen=last_seen
        if reference and not row.reference:row.reference=str(reference)[:2048]
        old=set(json.loads(row.tags or "[]"));old.update(tags or []);row.tags=json.dumps(sorted(old)[:100])
        if reporter and not row.reporter:row.reporter=str(reporter)[:160]
        row.updated_at=now
    else:
        row=IOC(ioc_value=normalized,ioc_type=kind,source_name=source[:80],
            threat_type=str(threat_type or "unknown")[:120],malware=str(malware)[:240] if malware else None,
            confidence=int(confidence) if confidence is not None else None,first_seen=first_seen,last_seen=last_seen,
            reference=str(reference)[:2048] if reference else None,tags=json.dumps(sorted(set(tags or []))[:100]),
            reporter=str(reporter)[:160] if reporter else None,updated_at=now)
        session.add(row)
        session.flush()
    observation=session.query(IOCSourceObservation).filter_by(ioc_id=row.id,source_name=source[:160]).first()
    observation_metadata={"threat_type":str(threat_type or "unknown")[:120],
        "malware":str(malware)[:240] if malware else None,
        "tags":sorted(set(str(x)[:120] for x in (tags or []) if x))[:100],
        "reporter":str(reporter)[:160] if reporter else None}
    if observation:
        if confidence is not None:
            observation.confidence=max(observation.confidence or 0,float(confidence))
        if first_seen and (observation.first_seen is None or first_seen<observation.first_seen):
            observation.first_seen=first_seen
        if last_seen and (observation.last_seen is None or last_seen>observation.last_seen):
            observation.last_seen=last_seen
        if reference:observation.reference=str(reference)[:2048]
        try:
            old_meta=json.loads(observation.metadata_json or "{}")
        except (TypeError,ValueError):
            old_meta={}
        old_tags=set(old_meta.get("tags") or [])
        old_tags.update(observation_metadata["tags"])
        old_meta.update({k:v for k,v in observation_metadata.items() if v is not None})
        old_meta["tags"]=sorted(old_tags)[:100]
        observation.metadata_json=json.dumps(old_meta,ensure_ascii=False)
        observation.observed_at=now
    else:
        session.add(IOCSourceObservation(ioc_id=row.id,source_name=source[:160],
            confidence=float(confidence) if confidence is not None else None,
            first_seen=first_seen,last_seen=last_seen,
            reference=str(reference)[:2048] if reference else None,
            metadata_json=json.dumps(observation_metadata,ensure_ascii=False),observed_at=now))
    # Keep the legacy summary field readable, but do not use it as the source
    # of truth for corroboration: it is intentionally width-limited.
    return True

def collect_threatfox():
    api_key=os.getenv("THREATFOX_AUTH_KEY","").strip()
    if not api_key:
        logging.info("ThreatFox skipped: configure THREATFOX_AUTH_KEY.")
        return False
    response=source_post("https://threatfox-api.abuse.ch/api/v1/",
        headers={"Auth-Key":api_key,"User-Agent":"CyberPulse-CTI/1.0"},
        json={"query":"get_iocs","days":3},timeout=60)
    response.raise_for_status();payload=response.json()
    if payload.get("query_status") not in ("ok","no_result"):raise RuntimeError("ThreatFox API returned "+str(payload.get("query_status")))
    count=0
    with Session() as session:
        for item in payload.get("data") or []:
            count+=bool(upsert_ioc(session,item.get("ioc"),"ThreatFox",item.get("ioc_type"),
                item.get("threat_type_desc") or item.get("threat_type") or "unknown",
                item.get("malware_printable") or item.get("malware"),item.get("confidence_level"),
                parse_ioc_datetime(item.get("first_seen")),parse_ioc_datetime(item.get("last_seen")),
                item.get("reference"),item.get("tags") or [],item.get("reporter")))
        session.commit()
    logging.info("ThreatFox IOC records processed: %d",count)

def collect_malwarebazaar():
    """Ingest recent, family-labelled malware hashes from abuse.ch MalwareBazaar."""
    api_key=os.getenv("MALWAREBAZAAR_AUTH_KEY","").strip()
    if not api_key:
        logging.info("MalwareBazaar skipped: configure MALWAREBAZAAR_AUTH_KEY.")
        return False
    response=source_post("https://mb-api.abuse.ch/api/v1/",
        headers={"Auth-Key":api_key,"User-Agent":"CyberPulse-CTI/1.0"},
        data={"query":"recent_detections","hours":48},timeout=60)
    response.raise_for_status()
    payload=response.json()
    status=payload.get("query_status")
    if status not in ("ok","no_results"):
        raise RuntimeError("MalwareBazaar API returned "+str(status))
    count=0
    with Session() as session:
        for item in payload.get("data") or []:
            family=(item.get("signature") or "").strip() or None
            first=parse_ioc_datetime(item.get("first_seen"))
            last=parse_ioc_datetime(item.get("last_seen"))
            sha256=item.get("sha256_hash")
            reference=("https://bazaar.abuse.ch/sample/"+sha256+"/") if sha256 else "https://bazaar.abuse.ch/"
            tags=[str(x)[:120] for x in (item.get("tags") or []) if x]
            for field,kind in (("sha256_hash","sha256"),("sha1_hash","sha1"),("md5_hash","md5")):
                value=item.get(field)
                if not value:continue
                metadata=list(tags)
                for key in ("file_type","file_format","file_arch"):
                    if item.get(key):metadata.append(key+":"+str(item[key])[:80])
                if item.get("file_name"):metadata.append("file:"+str(item["file_name"])[:120])
                count+=bool(upsert_ioc(session,value,"MalwareBazaar",kind,
                    "malware_sample",family,90,first,last,reference,metadata,
                    item.get("reporter")))
        session.commit()
    logging.info("MalwareBazaar family-labelled hashes processed: %d",count)

def collect_urlhaus():
    api_key=os.getenv("URLHAUS_AUTH_KEY","").strip()
    if not api_key:
        logging.info("URLhaus skipped: configure URLHAUS_AUTH_KEY.")
        return False
    # URLhaus recent URL feed is a GET endpoint; POST is reserved for lookup endpoints.
    response=source_get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/",
        headers={"Auth-Key":api_key,"User-Agent":"CyberPulse-CTI/1.0"},timeout=60)
    response.raise_for_status();payload=response.json()
    if payload.get("query_status") not in ("ok","no_results"):raise RuntimeError("URLhaus API returned "+str(payload.get("query_status")))
    count=0
    with Session() as session:
        for item in payload.get("urls") or []:
            count+=bool(upsert_ioc(session,item.get("url"),"URLhaus","url",item.get("threat") or "malware_download",
                item.get("filename"),None,parse_ioc_datetime(item.get("date_added")),
                parse_ioc_datetime(item.get("last_online")),item.get("urlhaus_reference") or item.get("url"),
                [x for x in (item.get("url_status"),) if x],None))
        session.commit()
    logging.info("URLhaus IOC records processed: %d",count)


def update_ioc_reputation():
    """Update IOC scores in bounded keyset pages and batched source-observation reads."""
    started=time.monotonic()
    now=datetime.now(timezone.utc)
    batch_size=max(100,min(5000,int(os.getenv("IOC_SCORING_BATCH_SIZE","1000"))))
    processed=0
    observation_count=0
    batch_count=0
    with Session() as session:
        max_id=session.query(func.max(IOC.id)).scalar() or 0
        last_id=0
        while last_id<max_id:
            batch=session.query(IOC).filter(
                IOC.id>last_id,IOC.id<=max_id
            ).order_by(IOC.id.asc()).limit(batch_size).all()
            if not batch:
                break
            last_id=batch[-1].id
            batch_ids=[row.id for row in batch]
            observations=session.query(IOCSourceObservation).filter(
                IOCSourceObservation.ioc_id.in_(batch_ids)
            ).order_by(IOCSourceObservation.ioc_id.asc(),IOCSourceObservation.source_name.asc()).all()
            grouped={}
            for item in observations:
                grouped.setdefault(item.ioc_id,[]).append(item)
            observation_count+=len(observations)
            for row in batch:
                row_observations=grouped.get(row.id,[])
                sources=[item.source_name for item in row_observations]
                if not sources:
                    sources=[x.strip() for x in (row.source_name or "").split(" | ") if x.strip()]
                source_confidences=[float(item.confidence) for item in row_observations if item.confidence is not None]
                feed_confidence=max(source_confidences) if source_confidences else row.confidence
                observed=row.last_seen or row.first_seen or row.updated_at
                result=score_ioc_reputation(sources,feed_confidence,observed,now=now)
                row.reputation_score=result["reputation_score"]
                row.confidence_score=result["confidence_score"]
                row.freshness_score=result["freshness_score"]
                row.source_count=len({x.casefold() for x in sources})
                evidence=dict(result["evidence"])
                evidence["source_observations"]=[{
                    "source":item.source_name,"confidence":item.confidence,
                    "first_seen":item.first_seen.isoformat() if item.first_seen else None,
                    "last_seen":item.last_seen.isoformat() if item.last_seen else None,
                    "reference":item.reference,"observed_at":item.observed_at.isoformat() if item.observed_at else None
                } for item in row_observations]
                evidence["source_count_basis"]="distinct_persisted_source_observations" if row_observations else "legacy_source_name_fallback"
                row.scoring_evidence=json.dumps(evidence,ensure_ascii=False)
                row.scoring_updated_at=now
            session.commit()
            processed+=len(batch)
            batch_count+=1
    logging.info("IOC reputation scoring updated for %d indicators using bounded keyset batches (%d observations, %d batches, batch_size=%d) in %.2fs.",
        processed,observation_count,batch_count,batch_size,time.monotonic()-started)

# Curated public CERT, government and vendor research feeds. These are additive
# to operator-configured RSS_FEEDS, with URL-level deduplication.
ADDITIONAL_RSS_FEEDS = [
    "https://cert.europa.eu/publications/security-advisories-rss",
    "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
    "https://wid.cert-bund.de/content/public/securityAdvisory/rss",
    "https://cert.pl/en/rss.xml",
    "https://api.msrc.microsoft.com/update-guide/rss",
    "https://cert-portal.siemens.com/productcert/rss/advisories.atom",
    "https://blog.talosintelligence.com/rss/",
    "https://unit42.paloaltonetworks.com/feed/",
    "https://aws.amazon.com/blogs/security/feed/",
    "https://www.microsoft.com/en-us/security/blog/feed/",
]

def collect_rss_feed(url):
    response=source_get(url,timeout=30,headers={"User-Agent":"CyberPulse-CTI/1.0"})
    response.raise_for_status()
    if len(response.content)>10_000_000:raise RuntimeError("RSS response exceeded 10 MB")
    feed=feedparser.parse(response.content)
    if getattr(feed,"bozo",False) and not feed.entries:
        raise RuntimeError("RSS feed could not be parsed")
    source=(feed.feed.get("title") or url)[:150]
    for entry in feed.entries[:100]:
        link=entry.get("link",url); title=entry.get("title","Untitled")[:490]; uid=entry.get("id",link)
        key="rss:"+hashlib.sha256((source+uid).encode()).hexdigest(); summary=entry.get("summary","")[:5000]
        store(Session(),source_key=key,source_name=source,category="news",title=title,summary=summary,url=link,severity="unknown",confidence="unverified",published_at=parse_date(entry),external_id=None)
    if getattr(feed,"bozo",False):
        logging.warning("RSS feed parsed with warnings: %s",safe_error(url,500))
    return True


def collect_rss():
    configured=[x.strip() for x in os.getenv("RSS_FEEDS","").split(",") if x.strip()]
    feeds=list(dict.fromkeys(configured + ADDITIONAL_RSS_FEEDS))
    outcomes=[]
    logging.info("RSS collection configured: %d feeds (%d operator-configured, %d curated)",len(feeds),len(configured),len(ADDITIONAL_RSS_FEEDS))
    for url in feeds:
        source_name=("RSS feed: "+(urlsplit(url).netloc or "unknown"))[:160]
        outcomes.append(record_run(source_name,lambda feed_url=url:collect_rss_feed(feed_url),Event,circuit_breaker=True))
    succeeded=outcomes.count("success"); failed=outcomes.count("failed"); skipped=outcomes.count("skipped")
    logging.info("RSS source health: attempted=%d succeeded=%d failed=%d skipped=%d",
        len(feeds),succeeded,failed,skipped)
    if feeds and succeeded==0:
        raise RuntimeError("All %d RSS feeds failed; no feed data was refreshed."%len(feeds))
    if failed:
        logging.warning("RSS collection degraded: %d of %d feeds failed.",failed,len(feeds))
    return True


ATTACK_STIX_URL=os.getenv("MITRE_ATTACK_STIX_URL","https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
ATTACK_TYPES={"attack-pattern","x-mitre-tactic","intrusion-set","campaign","malware","tool","course-of-action","x-mitre-matrix"}

def stix_datetime(value):
    if not value:return None
    try:return datetime.fromisoformat(value.replace("Z","+00:00"))
    except (TypeError,ValueError):return None

def mitre_external_ref(obj):
    for ref in obj.get("external_references",[]):
        if ref.get("source_name")=="mitre-attack":return ref.get("external_id"),ref.get("url")
    return None,None

def collect_attack():
    with Session() as session:
        latest=session.query(CollectorRun).filter_by(source_name="MITRE ATT&CK Enterprise",status="success").order_by(CollectorRun.finished_at.desc()).first()
        if latest and latest.finished_at and datetime.now(timezone.utc)-latest.finished_at < timedelta(hours=24):return False
    response=source_get(ATTACK_STIX_URL,timeout=180,headers={"User-Agent":"CyberPulse-CTI/1.0"})
    response.raise_for_status()
    objects=response.json().get("objects",[])
    accepted={}
    for obj in objects:
        if obj.get("type") not in ATTACK_TYPES:continue
        if obj.get("type") in {"x-mitre-tactic","x-mitre-matrix"} and not obj.get("id","").startswith("x-mitre-"):continue
        stix_id=obj.get("id")
        if not stix_id:continue
        external_id,url=mitre_external_ref(obj)
        if obj.get("type")=="attack-pattern" and not external_id:continue
        phases=[p.get("phase_name") for p in obj.get("kill_chain_phases",[]) if p.get("phase_name")]
        values={"stix_id":stix_id,"object_type":obj.get("type"),"external_id":external_id,
            "name":(obj.get("name") or obj.get("type") or "Unnamed")[:500],
            "description":(obj.get("description") or "")[:50000],"aliases":json.dumps(obj.get("aliases",[]) or []),"url":url,
            "kill_chain_phases":json.dumps(phases),"platforms":json.dumps(obj.get("x_mitre_platforms",[]) or []),
            "revoked":bool(obj.get("revoked",False)),"deprecated":bool(obj.get("x_mitre_deprecated",False)),
            "modified_at":stix_datetime(obj.get("modified")),"source_version":"enterprise-attack"}
        accepted[stix_id]=values
    relationships=[obj for obj in objects if obj.get("type")=="relationship" and obj.get("id")]
    with Session() as session:
        for stix_id,values in accepted.items():
            row=session.query(AttackObject).filter_by(stix_id=stix_id).first()
            if row:
                for key,value in values.items():setattr(row,key,value)
            else:session.add(AttackObject(**values))
        for obj in relationships:
            values={"stix_id":obj["id"],"source_ref":obj.get("source_ref",""),"target_ref":obj.get("target_ref",""),
                "relationship_type":obj.get("relationship_type","related-to"),"description":(obj.get("description") or "")[:10000],
                "revoked":bool(obj.get("revoked",False)),"modified_at":stix_datetime(obj.get("modified"))}
            row=session.query(AttackRelationship).filter_by(stix_id=values["stix_id"]).first()
            if row:
                for key,value in values.items():setattr(row,key,value)
            else:session.add(AttackRelationship(**values))
        session.commit()
    logging.info("MITRE ATT&CK Enterprise synced: %d objects, %d relationships",len(accepted),len(relationships))


# Worker state is initialized once per forked process. It contains only detached,
# plain-Python snapshots; workers never open database connections.
_CORRELATION_WORKER_STATE = {}

def _init_correlation_worker(transitions, failures, outputs, ioc_data, attack_by_cve):
    global _CORRELATION_WORKER_STATE
    _CORRELATION_WORKER_STATE = {
        "transitions": transitions,
        "failures": failures,
        "outputs": outputs,
        "ioc_data": ioc_data,
        "attack_by_cve": attack_by_cve,
    }

def _correlate_event_chunk(event_chunk):
    state = _CORRELATION_WORKER_STATE
    transitions = state["transitions"]
    failures = state["failures"]
    outputs = state["outputs"]
    ioc_data = state["ioc_data"]
    attack_by_cve = state["attack_by_cve"]
    boundary_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    rows = {}
    for event in event_chunk:
        haystack = " ".join((event["title"] or "", event["summary"] or "",
                             event["url"] or "", event["external_id"] or ""))
        lowered = haystack.lower()
        node = 0
        matched_ids = set()
        for index, char in enumerate(lowered):
            while node and char not in transitions[node]:
                node = failures[node]
            node = transitions[node].get(char, 0)
            for ioc_id in outputs[node]:
                value_len = ioc_data[ioc_id]["value_length"]
                left = index - value_len
                right = index + 1
                if ((left < 0 or haystack[left] not in boundary_chars) and
                        (right >= len(haystack) or haystack[right] not in boundary_chars)):
                    matched_ids.add(ioc_id)

        event_id = event["id"]
        for ioc_id in matched_ids:
            ioc = ioc_data[ioc_id]
            key = f"ioc-event:{ioc_id}:{event_id}"
            rows[key] = {
                "correlation_key": key, "ioc_id": ioc_id, "event_id": event_id,
                "attack_object_id": None, "correlation_type": "ioc_event_exact",
                "confidence": 95,
                "evidence": json.dumps({
                    "method": "exact_indicator_match",
                    "matched_fields": ["title", "summary", "url", "external_id"],
                    "indicator_type": ioc["ioc_type"], "source": ioc["source_name"],
                    "interpretation": "Observed indicator string in event content."
                }, separators=(",", ":"), ensure_ascii=False)
            }

        event_text = " ".join((event["title"] or "", event["summary"] or "",
                               event["external_id"] or ""))
        event_cves = {value.upper() for value in re.findall(
            r"\bCVE-\d{4}-\d{4,}\b", event_text, re.IGNORECASE)}
        for cve in event_cves:
            for attack_id in attack_by_cve.get(cve, []):
                key = f"event-attack-cve:{event_id}:{attack_id}:{cve}"
                rows[key] = {
                    "correlation_key": key, "ioc_id": None, "event_id": event_id,
                    "attack_object_id": attack_id, "correlation_type": "event_attack_cve",
                    "confidence": 90,
                    "evidence": json.dumps({
                        "method": "explicit_cve_overlap", "cve": cve,
                        "interpretation": "Same CVE explicitly appears in event content and ATT&CK object description."
                    }, separators=(",", ":"), ensure_ascii=False)
                }
                for ioc_id in matched_ids:
                    key = f"ioc-event-cve-attack:{ioc_id}:{event_id}:{attack_id}:{cve}"
                    rows[key] = {
                        "correlation_key": key, "ioc_id": ioc_id, "event_id": event_id,
                        "attack_object_id": attack_id,
                        "correlation_type": "ioc_event_cve_attack", "confidence": 95,
                        "evidence": json.dumps({
                            "method": "exact_ioc_and_cve_overlap", "cve": cve,
                            "interpretation": "Exact IOC and CVE appear in the same event; CVE also appears in ATT&CK description."
                        }, separators=(",", ":"), ensure_ascii=False)
                    }
    return list(rows.values())

def correlate_intelligence():
    """Rebuild evidence-backed correlations using indexed, bounded-memory matching.

    Expensive matching is performed after read sessions are closed. The final
    replacement is committed atomically, so readers never observe a partial graph.
    """
    started = time.monotonic()
    last_heartbeat = started

    def heartbeat_if_due():
        nonlocal last_heartbeat
        now = time.monotonic()
        if now - last_heartbeat >= 25:
            try:
                update_runtime()
            except Exception as exc:
                logging.warning("Collector correlation heartbeat persistence failed: %s",
                                safe_error(exc, 300))
            last_heartbeat = now

    # Snapshot source records, then release the database transaction before CPU work.
    with Session() as session:
        iocs = session.query(IOC).all()
        events = session.query(Event).all()
        attack = session.query(AttackObject).filter(
            AttackObject.revoked.is_(False),
            AttackObject.deprecated.is_(False)
        ).all()
        relationships = session.query(AttackRelationship).filter(
            AttackRelationship.revoked.is_(False)
        ).all()

    by_stix = {obj.stix_id: obj for obj in attack}
    correlations = {}

    def add(key, ioc_id=None, event_id=None, attack_object_id=None,
            correlation_type="", confidence=50, evidence=None):
        # A dictionary both deduplicates relationship paths and bounds the
        # final write set to unique correlation keys.
        correlations[key] = {
            "correlation_key": key,
            "ioc_id": ioc_id,
            "event_id": event_id,
            "attack_object_id": attack_object_id,
            "correlation_type": correlation_type,
            "confidence": confidence,
            "evidence": json.dumps(evidence or {}, separators=(",", ":"), ensure_ascii=False),
        }

    # Build an Aho-Corasick matcher so each event is scanned once rather than
    # compiling and running one regular expression per IOC/event pair.
    transitions = [{}]
    failures = [0]
    outputs = [[]]
    ioc_by_id = {ioc.id: ioc for ioc in iocs}
    for ioc in iocs:
        heartbeat_if_due()
        value = (ioc.ioc_value or "").lower()
        if len(value) < 6:
            continue
        node = 0
        for char in value:
            nxt = transitions[node].get(char)
            if nxt is None:
                nxt = len(transitions)
                transitions[node][char] = nxt
                transitions.append({})
                failures.append(0)
                outputs.append([])
            node = nxt
        outputs[node].append(ioc.id)

    from collections import deque
    queue = deque()
    for node in transitions[0].values():
        queue.append(node)
    processed_nodes = 0
    while queue:
        node = queue.popleft()
        processed_nodes += 1
        if processed_nodes % 50000 == 0:
            heartbeat_if_due()
        for char, child in transitions[node].items():
            queue.append(child)
            fallback = failures[node]
            while fallback and char not in transitions[fallback]:
                fallback = failures[fallback]
            failures[child] = transitions[fallback].get(char, 0)
            outputs[child].extend(outputs[failures[child]])


    # Prepare immutable, plain-Python lookup data for process workers.
    ioc_data = {
        ioc.id: {
            "value_length": len((ioc.ioc_value or "").lower()),
            "ioc_type": ioc.ioc_type,
            "source_name": ioc.source_name,
        }
        for ioc in iocs
    }
    attack_by_cve = {}
    for attack_index, obj in enumerate(attack):
        if attack_index % 100 == 0:
            heartbeat_if_due()
        if obj.object_type not in {"malware","tool","attack-pattern","intrusion-set","campaign"}:
            continue
        for cve in set(re.findall(r"\bCVE-\d{4}-\d{4,}\b", obj.description or "", re.IGNORECASE)):
            attack_by_cve.setdefault(cve.upper(), []).append(obj.id)

    event_payloads = [{
        "id": event.id, "title": event.title, "summary": event.summary,
        "url": event.url, "external_id": event.external_id,
    } for event in events]

    configured_workers = int(os.getenv("CORRELATION_WORKERS", "3"))
    workers = max(1, min(6, configured_workers, os.cpu_count() or 1))
    # Keep one process for orchestration/DB writes and avoid process overhead
    # on tiny datasets. Linux containers use fork so the immutable matcher
    # snapshot is passed once during worker initialization; spawn avoids forking the live heartbeat thread.
    if workers > 1 and len(event_payloads) >= 200:
        import multiprocessing
        from concurrent.futures import ProcessPoolExecutor, as_completed
        chunk_count = workers * 4
        chunk_size = max(1, (len(event_payloads) + chunk_count - 1) // chunk_count)
        chunks = [event_payloads[offset:offset + chunk_size]
                  for offset in range(0, len(event_payloads), chunk_size)]
        logging.info(
            "Correlation multiprocessing started: workers=%d events=%d chunks=%d",
            workers, len(event_payloads), len(chunks)
        )
        with ProcessPoolExecutor(
            max_workers=workers,
            mp_context=multiprocessing.get_context("spawn"),
            initializer=_init_correlation_worker,
            initargs=(transitions, failures, outputs, ioc_data, attack_by_cve),
        ) as executor:
            futures = [executor.submit(_correlate_event_chunk, chunk) for chunk in chunks]
            completed = 0
            for future in as_completed(futures):
                for row in future.result():
                    correlations[row["correlation_key"]] = row
                completed += 1
                heartbeat_if_due()
                if completed == len(futures) or completed % 4 == 0:
                    logging.info("Correlation multiprocessing progress: %d/%d chunks",
                                 completed, len(futures))
    else:
        _init_correlation_worker(transitions, failures, outputs, ioc_data, attack_by_cve)
        for offset in range(0, len(event_payloads), 100):
            for row in _correlate_event_chunk(event_payloads[offset:offset + 100]):
                correlations[row["correlation_key"]] = row
            heartbeat_if_due()

    # Replace the graph atomically. No database transaction is held while
    # Python performs the expensive matching above.
    rows = list(correlations.values())
    with Session() as session:
        session.query(IntelligenceCorrelation).delete(synchronize_session=False)
        for offset in range(0, len(rows), 1000):
            session.bulk_insert_mappings(IntelligenceCorrelation, rows[offset:offset + 1000])
        session.commit()

    logging.info(
        "Evidence-backed intelligence correlation rebuild completed: %d links in %.2fs",
        len(rows), time.monotonic() - started
    )

def collect_taxii():
    discovery=os.getenv("TAXII_DISCOVERY_URL","").strip()
    if not discovery:return False
    if not discovery.lower().startswith("https://") and os.getenv("TAXII_ALLOW_HTTP","false").lower()!="true":
        raise RuntimeError("TAXII requires HTTPS; set TAXII_ALLOW_HTTP=true only for a trusted test network")
    headers={"Accept":"application/taxii+json;version=2.1","User-Agent":"CyberPulse-TAXII-Client/1.0"}
    token=os.getenv("TAXII_TOKEN","").strip()
    username=os.getenv("TAXII_USERNAME","").strip(); password=os.getenv("TAXII_PASSWORD","")
    auth=(username,password) if username else None
    if token:headers["Authorization"]="Bearer "+token
    timeout=int(os.getenv("TAXII_TIMEOUT_SECONDS","45"))
    def get_json(url,params=None):
        response=source_get(url,headers=headers,auth=auth,params=params,timeout=timeout)
        response.raise_for_status()
        return response.json(),response
    discovery_data,_=get_json(discovery)
    roots=discovery_data.get("api_roots",[])
    configured_root=os.getenv("TAXII_API_ROOT","").strip()
    if configured_root:api_root=urljoin(discovery,configured_root.rstrip("/")+"/")
    elif roots:api_root=urljoin(discovery,roots[0].rstrip("/")+"/")
    else:raise RuntimeError("TAXII discovery did not advertise an API Root; set TAXII_API_ROOT")
    collections_data,_=get_json(urljoin(api_root,"collections/"))
    collections=collections_data.get("collections",[])
    selected={x.strip() for x in os.getenv("TAXII_COLLECTION_IDS","").split(",") if x.strip()}
    if selected:collections=[x for x in collections if x.get("id") in selected]
    if not collections:raise RuntimeError("No readable TAXII collections matched TAXII_COLLECTION_IDS")
    allowed={"attack-pattern","campaign","course-of-action","grouping","identity","indicator","infrastructure","intrusion-set","location","malware","marking-definition","note","observed-data","report","threat-actor","tool","vulnerability","relationship","sighting","x-mitre-tactic","x-mitre-matrix","x-mitre-data-component","x-mitre-data-source"}
    total_objects=0; total_relationships=0; max_pages=max(1,min(100,int(os.getenv("TAXII_MAX_PAGES","20"))))
    for collection in collections:
        cid=collection.get("id")
        if not cid:continue
        if collection.get("can_read") is False:continue
        base=urljoin(api_root,"collections/"+cid+"/objects/")
        next_token=None; seen_tokens=set(); pages=0; imported=[]
        while pages<max_pages:
            params={"limit":min(500,int(os.getenv("TAXII_PAGE_LIMIT","500")))}
            if next_token:params["next"]=next_token
            envelope,_=get_json(base,params)
            objects=envelope.get("objects",[])
            imported.extend(x for x in objects if isinstance(x,dict) and x.get("type") in allowed)
            pages+=1
            if not envelope.get("more"):break
            candidate=envelope.get("next")
            if not candidate or candidate in seen_tokens:break
            seen_tokens.add(candidate);next_token=candidate
        if pages>=max_pages and envelope.get("more"):logging.warning("TAXII collection %s reached page cap %d",cid,max_pages)
        with Session() as session:
            for obj in imported:
                stix_id=obj.get("id"); kind=obj.get("type")
                if not stix_id or not kind:continue
                if kind=="relationship":
                    if not obj.get("source_ref") or not obj.get("target_ref"):continue
                    values={"stix_id":stix_id,"source_ref":obj["source_ref"],"target_ref":obj["target_ref"],"relationship_type":obj.get("relationship_type","related-to"),"description":(obj.get("description") or "")[:10000],"revoked":bool(obj.get("revoked",False)),"modified_at":stix_datetime(obj.get("modified"))}
                    row=session.query(AttackRelationship).filter_by(stix_id=stix_id).first()
                    if row:
                        for key,value in values.items():setattr(row,key,value)
                    else:session.add(AttackRelationship(**values))
                    total_relationships+=1;continue
                if kind in {"indicator","observed-data"}:
                    pattern=obj.get("pattern","")
                    values=re.findall(r"(?:ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*'([^']+)'",pattern,re.I)
                    if not values:continue
                    for value in values:
                        upsert_ioc(session,value,"TAXII:"+str(cid),kind,obj.get("name") or "TAXII indicator",obj.get("name"),obj.get("confidence"),parse_ioc_datetime(obj.get("valid_from")),parse_ioc_datetime(obj.get("modified")),None,[],"TAXII")
                    continue
                external_id,ref_url=mitre_external_ref(obj)
                phases=[x.get("phase_name") for x in obj.get("kill_chain_phases",[]) if x.get("phase_name")]
                values={"stix_id":stix_id,"object_type":kind,"external_id":external_id,"name":(obj.get("name") or kind)[:500],"description":(obj.get("description") or "")[:50000],"aliases":json.dumps(obj.get("aliases",[]) or []),"url":ref_url,"kill_chain_phases":json.dumps(phases),"platforms":json.dumps(obj.get("x_mitre_platforms",[]) or []),"revoked":bool(obj.get("revoked",False)),"deprecated":bool(obj.get("x_mitre_deprecated",False)),"modified_at":stix_datetime(obj.get("modified")),"source_version":("taxii-"+str(cid))[:32]}
                row=session.query(AttackObject).filter_by(stix_id=stix_id).first()
                if row:
                    for key,value in values.items():setattr(row,key,value)
                else:session.add(AttackObject(**values))
                total_objects+=1
            session.commit()
    logging.info("TAXII 2.1 imported %d STIX objects and %d relationships from %d collections",total_objects,total_relationships,len(collections))
    return True

def evaluate_risk_deltas(payload):
    """Persist score movement against the last successful snapshot and alert material changes."""
    if os.getenv("RISK_DELTA_ENABLED","true").lower()!="true":
        return False
    threshold=max(0.0,float(os.getenv("RISK_DELTA_THRESHOLD","8.0")))
    min_coverage=max(0.0,min(100.0,float(os.getenv("RISK_DELTA_MIN_COVERAGE","20"))))
    alert_decreases=os.getenv("RISK_DELTA_ALERT_DECREASES","false").lower()=="true"
    entities=risk_entities(payload)
    now=datetime.now(timezone.utc)
    alerts_created=0
    with Session() as session:
        for key,item in entities.items():
            state=session.get(RiskDeltaState,key)
            if state is None:
                state=RiskDeltaState(
                    entity_key=key,entity_type=item["entity_type"],entity_name=item["entity_name"],
                    previous_score=None,current_score=item["score"],delta=0,
                    direction="baseline",coverage=item["coverage"],
                    last_alerted_score=item["score"],evidence=json.dumps(item,ensure_ascii=False),
                    history=json.dumps([{"at":now.isoformat(),"score":item["score"],
                        "delta":None,"direction":"baseline","coverage":item["coverage"]}])
                )
                session.add(state)
                continue

            previous_score=state.current_score
            previous_coverage=state.coverage
            assessed=assess_risk_delta(
                previous_score,item["score"],state.last_alerted_score,
                previous_coverage,item["coverage"],threshold,min_coverage,alert_decreases
            )
            state.previous_score=previous_score
            state.current_score=item["score"]
            state.delta=assessed["delta"] or 0
            state.direction=assessed["direction"]
            state.coverage=item["coverage"]
            state.entity_type=item["entity_type"]
            state.entity_name=item["entity_name"]
            state.evidence=json.dumps(item,ensure_ascii=False)
            history=_campaign_json(state.history,[])
            history.append({"at":now.isoformat(),"score":item["score"],
                "delta":assessed["delta"],"alert_delta":assessed["alert_delta"],
                "direction":assessed["direction"],"coverage":item["coverage"]})
            state.history=json.dumps(history[-20:],ensure_ascii=False)
            state.updated_at=now

            if not assessed["alert"]:
                continue
            alert_delta=assessed["alert_delta"]
            rising=alert_delta is not None and alert_delta>0
            if not rising and not alert_decreases:
                continue
            sign="+" if alert_delta>=0 else ""
            direction="increased" if rising else "improved"
            severity=("critical" if item["score"]>=85 and rising else
                      "high" if rising and (item["score"]>=70 or alert_delta>=15) else
                      "medium" if rising else "low")
            title="Risk "+direction+": "+item["entity_name"]+" ("+sign+str(alert_delta)+" points)"
            detail=(
                "Strategic risk index movement: "+str(previous_score)+"/100 → "+
                str(item["score"])+"/100. Change since last alert: "+sign+
                str(alert_delta)+" index points; latest cycle movement: "+
                str(assessed["delta"])+" points. Coverage: "+
                str(previous_coverage)+"% → "+str(item["coverage"])+"%. "
                "This is a heuristic public-source index movement, not a probability, "
                "confirmed compromise or loss forecast."
            )
            evidence=[{
                "label":"Strategic risk delta",
                "detail":detail,
                "source":"CyberPulse Strategic Risk Engine",
                "identity":key,
                "previous_score":previous_score,
                "current_score":item["score"],
                "delta":assessed["delta"],
                "alert_delta":alert_delta,
                "coverage":item["coverage"],
                "risk_signal_events":item["risk_signal_events"],
                "event_count":item["event_count"],
            }]
            identity=key+":"+str(state.last_alerted_score)+":"+str(item["score"])
            fingerprint=hashlib.sha256(("strategic_risk_delta:"+identity).encode()).hexdigest()
            existing=session.query(AlertEvent).filter_by(fingerprint=fingerprint).first()
            if existing:
                # Recover safely if a process stopped after alert persistence but before state commit.
                state.last_alerted_score=item["score"]
                state.last_alerted_at=existing.created_at
                continue
            if _persist_campaign_alert(
                "strategic_risk_delta",severity,title,detail,None,evidence,identity
            ):
                state.last_alerted_score=item["score"]
                state.last_alerted_at=now
                alerts_created+=1
        session.commit()
    logging.info("Strategic risk delta evaluation: entities=%d alerts=%d threshold=%.1f coverage>=%.1f%%",
        len(entities),alerts_created,threshold,min_coverage)
    return True


def capture_strategic_risk_snapshot():
    """Persist one executive risk snapshot after the intelligence refresh cycle."""
    base=os.getenv("CYBERPULSE_API_URL","http://api:8000").rstrip("/")
    response=source_get(base+"/api/strategic-risk/overview",timeout=90)
    response.raise_for_status()
    payload=response.json()
    generated=payload.get("generated_at") or datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO strategic_risk_snapshots (generated_at,payload)
            VALUES (:generated_at,CAST(:payload AS JSONB))"""),
            {"generated_at":generated,"payload":json.dumps(payload,separators=(",",":"),default=str)})
        conn.execute(text("""DELETE FROM strategic_risk_snapshots WHERE id NOT IN
            (SELECT id FROM strategic_risk_snapshots ORDER BY generated_at DESC LIMIT 1000)"""))
    logging.info("Strategic risk snapshot persisted: global score=%s, organizations=%d, countries=%d",
        payload.get("global",{}).get("score"),len(payload.get("organizations",[])),len(payload.get("countries",[])))
    evaluate_risk_deltas(payload)
    if os.getenv("STRATEGIC_RISK_REPORTS_ENABLED","true").lower()=="true":
        frequency=os.getenv("STRATEGIC_RISK_REPORT_FREQUENCY","daily").lower()
        now=datetime.now(timezone.utc)
        period=now.strftime("%Y-%m-%d") if frequency!="weekly" else now.strftime("%G-W%V")
        global_data=payload.get("global",{})
        top_orgs=[x for x in payload.get("organizations",[]) if x.get("score") is not None][:5]
        top_countries=[x for x in payload.get("countries",[]) if x.get("score") is not None][:5]
        unassessed_orgs=sum(1 for x in payload.get("organizations",[]) if x.get("score") is None)
        unassessed_countries=sum(1 for x in payload.get("countries",[]) if x.get("score") is None)
        lines=[
            "Automated "+frequency+" executive brief · "+period,
            "Global risk index: "+str(global_data.get("score"))+"/100 ("+str(global_data.get("level"))+"), coverage "+str(global_data.get("coverage"))+"%.",
            "Events: "+str(global_data.get("total_events"))+" · vulnerability records: "+str(global_data.get("vulnerability_events"))+" · CISA KEV: "+str(global_data.get("kev_events"))+" · critical: "+str(global_data.get("critical_events"))+".",
            "Highest assessed organizations: "+("; ".join(x["name"]+" "+str(x.get("score"))+"/100 · "+str(x.get("risk_signal_events",0))+" risk-signal events" for x in top_orgs) or "No organizations with measurable risk signals."),
            "Highest assessed country mentions: "+("; ".join(x["name"]+" "+str(x.get("score"))+"/100 · "+str(x.get("risk_signal_events",0))+" risk-signal events" for x in top_countries) or "No countries with measurable risk signals."),
            "Unassessed text-mention entities: "+str(unassessed_orgs)+" organizations · "+str(unassessed_countries)+" countries; excluded from risk rankings.",
            "Organization rankings use curated company entities; unclassified vendor/product names are excluded. Country associations are text mentions, not victim location or attack origin. Risk indices are heuristic, not probabilities."
        ]
        severity="critical" if global_data.get("level")=="critical" else "high" if global_data.get("level")=="high" else "medium"
        _persist_campaign_alert("strategic_risk_report",severity,
            "CyberPulse "+frequency.capitalize()+" Strategic Cyber Risk Brief",
            "\n".join(lines),None,
            [{"type":"global_risk","score":global_data.get("score"),"coverage":global_data.get("coverage")},
             *[{"type":"organization","name":x["name"],"score":x.get("score")} for x in top_orgs],
             *[{"type":"country_text_mention","name":x["name"],"score":x.get("score")} for x in top_countries]],
            "strategic-risk-v2:"+frequency+":"+period)
    return True


def evaluate_early_warning():
    """Assess 24h threat acceleration against a rolling six-day collection baseline."""
    if os.getenv("EARLY_WARNING_ENABLED","true").lower()!="true":
        return False
    now=datetime.now(timezone.utc)
    cutoff=now-timedelta(hours=24)
    baseline_cutoff=now-timedelta(days=7)
    high_ioc_threshold=max(50.0,min(100.0,float(os.getenv("EARLY_WARNING_IOC_REPUTATION_MIN","90"))))
    alert_threshold=max(0.0,min(100.0,float(os.getenv("EARLY_WARNING_ALERT_THRESHOLD","65"))))
    volume_multiplier=max(1.5,float(os.getenv("EARLY_WARNING_VOLUME_MULTIPLIER","2.5")))

    with Session() as session:
        event_count=int(session.query(func.count(Event.id)).filter(Event.collected_at>=cutoff).scalar() or 0)
        previous_events=int(session.query(func.count(Event.id)).filter(
            Event.collected_at>=baseline_cutoff,Event.collected_at<cutoff).scalar() or 0)
        baseline_daily=round(previous_events/6.0,2)
        kev_count=int(session.query(func.count(Event.id)).filter(
            Event.source_name=="CISA KEV",Event.collected_at>=cutoff).scalar() or 0)
        critical_count=int(session.query(func.count(Event.id)).filter(
            Event.category=="vulnerability",Event.cvss_score>=9.0,
            Event.collected_at>=cutoff).scalar() or 0)
        high_ioc_count=int(session.query(func.count(IOC.id)).filter(
            IOC.created_at>=cutoff,IOC.reputation_score>=high_ioc_threshold).scalar() or 0)
        high_epss_count=int(session.query(func.count(func.distinct(func.coalesce(
            func.nullif(func.upper(Event.external_id), ""), Event.source_key)))).filter(
            Event.category=="vulnerability",Event.collected_at>=cutoff,Event.epss_score>=0.5).scalar() or 0)
        public_exploit_count=int(session.query(func.count(func.distinct(func.coalesce(
            func.nullif(func.upper(Event.external_id), ""), Event.source_key)))).filter(
            Event.category=="vulnerability",Event.collected_at>=cutoff,
            Event.source_name.ilike("%exploit-db%")).scalar() or 0)
        campaign_count=int(session.query(func.count(CampaignLifecycleState.hypothesis_id)).filter(
            CampaignLifecycleState.status.in_(["emerging","strengthening"]),
            CampaignLifecycleState.updated_at>=cutoff,
            CampaignLifecycleState.confidence_score>=max(0,int(os.getenv("CAMPAIGN_ALERT_MIN_CONFIDENCE","50")))
        ).scalar() or 0)
        rising_risk_count=int(session.query(func.count(RiskDeltaState.entity_key)).filter(
            RiskDeltaState.direction=="increased",RiskDeltaState.updated_at>=cutoff,
            RiskDeltaState.delta>=max(0.0,float(os.getenv("RISK_DELTA_THRESHOLD","8")))
        ).scalar() or 0)

        event_sources={row[0] for row in session.query(Event.source_name).filter(
            Event.collected_at>=cutoff,Event.source_name.isnot(None)).distinct().all()}
        ioc_sources={row[0] for row in session.query(IOC.source_name).filter(
            IOC.created_at>=cutoff,IOC.source_name.isnot(None)).distinct().all()}
        active_sources=len(event_sources|ioc_sources)
        categories={row[0] for row in session.query(Event.category).filter(
            Event.collected_at>=cutoff,Event.category.isnot(None)).distinct().all()}
        families=set()
        if "vulnerability" in categories:families.add("vulnerability")
        if "news" in categories:families.add("threat-news")
        if kev_count:families.add("known-exploited-vulnerability")
        if high_ioc_count:families.add("high-reputation-ioc")
        if high_epss_count:families.add("high-epss-vulnerability")
        if public_exploit_count:families.add("public-exploit-reference")
        if campaign_count:families.add("campaign")
        if rising_risk_count:families.add("strategic-risk")
        if ioc_sources:families.add("ioc-observation")

        metrics={
            "event_count_24h":event_count,
            "baseline_events_daily":baseline_daily,
            "baseline_events_previous_6d":previous_events,
            "kev_added_24h":kev_count,
            "critical_vulns_24h":critical_count,
            "high_confidence_iocs_24h":high_ioc_count,
            "high_epss_vulns_24h":high_epss_count,
            "public_exploit_refs_24h":public_exploit_count,
            "active_campaigns_24h":campaign_count,
            "rising_risk_entities_24h":rising_risk_count,
            "active_sources_24h":active_sources,
            "signal_families_24h":len(families),
            "ioc_reputation_threshold":high_ioc_threshold,
            "window_hours":24,
            "baseline_days":6,
        }
        assessment=assess_early_warning(metrics,volume_multiplier,alert_threshold)
        previous=session.query(EarlyWarningSnapshot).order_by(EarlyWarningSnapshot.created_at.desc()).first()
        previous_score=float(previous.score) if previous else 0.0
        band_rank={"watch":0,"elevated":1,"high":2,"critical":3}
        crossed=assessment["score"]>=alert_threshold and (
            previous is None or previous_score<alert_threshold or not previous.alert_triggered)
        escalated=assessment["score"]>=alert_threshold and previous is not None and (
            assessment["score"]>=previous_score+10 or
            band_rank.get(assessment["band"],0)>band_rank.get(previous.band,0))
        notify=(assessment["alert_eligible"] and (crossed or escalated) and
            os.getenv("EARLY_WARNING_ALERTS_ENABLED","false").lower()=="true" and
            os.getenv("ALERTS_ENABLED","false").lower()=="true")

        snapshot=EarlyWarningSnapshot(
            created_at=now,score=assessment["score"],band=assessment["band"],
            confidence=assessment["confidence"],coverage=assessment["coverage"],
            metrics=json.dumps(metrics,ensure_ascii=False),
            signals=json.dumps(assessment["signals"],ensure_ascii=False),
            alert_triggered=False,baseline_mature=assessment["baseline_mature"],
            method_version=assessment["method_version"])
        session.add(snapshot)
        session.query(EarlyWarningSnapshot).filter(
            EarlyWarningSnapshot.created_at<now-timedelta(days=90)).delete(synchronize_session=False)
        session.commit()
        snapshot_id=snapshot.id

    alert_created=False
    if notify:
        labels="; ".join(signal["label"] for signal in assessment["signals"])
        details=("CyberPulse detected converging public-source threat signals. Early-warning index: "+
            str(assessment["score"])+"/100 ("+assessment["band"]+"); evidence confidence: "+
            str(assessment["confidence"])+"/100. Signals: "+labels+". "+
            "This is a heuristic triage warning, not a prediction, confirmed incident or attribution.")
        evidence=[{
            "label":signal["label"],"detail":signal["detail"],
            "source":"CyberPulse Early Warning Engine","signal":signal["key"],
            "source_count":metrics["active_sources_24h"],
            "confidence_score":assessment["confidence"],
            "early_warning_score":assessment["score"],
            "early_warning_band":assessment["band"],
        } for signal in assessment["signals"]]
        identity="early-warning:"+now.strftime("%Y%m%dT%H%M%S")+":"+str(assessment["score"])
        severity="critical" if assessment["band"]=="critical" else "high" if assessment["band"]=="high" else "medium"
        alert_created=_persist_campaign_alert(
            "early_warning_global",severity,
            "Early warning: multi-signal threat activity increasing",
            details,None,evidence,identity)
        if alert_created:
            with Session() as session:
                stored=session.get(EarlyWarningSnapshot,snapshot_id)
                if stored:
                    stored.alert_triggered=True
                    session.commit()

    logging.info("Early warning assessment: score=%.1f band=%s confidence=%.1f coverage=%.1f signals=%d alert=%s",
        assessment["score"],assessment["band"],assessment["confidence"],assessment["coverage"],
        len(assessment["signals"]),alert_created)
    return True


def evaluate_entity_early_warnings():
    """Persist per-entity early warnings for organizations, sectors, countries and technologies."""
    if os.getenv("EARLY_WARNING_ENABLED","true").lower()!="true":
        return False
    now=datetime.now(timezone.utc); cutoff=now-timedelta(hours=24); baseline_cutoff=now-timedelta(days=7)
    with Session() as session:
        events=session.query(Event).filter(Event.collected_at>=baseline_cutoff).all()
        states=session.query(RiskDeltaState).filter(
            RiskDeltaState.entity_type.in_(["organization","sector","country"])
        ).all()
        candidates={}
        for state in states:
            candidates[(state.entity_type,state.entity_key)]={
                "name":state.entity_name,"strategic_score":state.current_score,
                "strategic_delta":state.delta if state.direction=="increased" else None,
                "events":[event for event in events if re.search(
                    r"(?<![A-Za-z0-9])"+re.escape(state.entity_name or "")+r"(?![A-Za-z0-9])",
                    (event.title or "")+" "+(event.summary or ""),re.I)]
            }
        technology_events={}
        for event in events:
            if event.category!="vulnerability":continue
            for product in technology_mentions((event.title or "")+" "+(event.summary or "")):
                technology_events.setdefault(product,[]).append(event)
        for product,matched in technology_events.items():
            candidates[("technology","technology:"+re.sub(r"[^a-z0-9]+","-",product.casefold()).strip("-"))]={
                "name":product,"strategic_score":None,"strategic_delta":None,"events":matched}
        existing_technology_states=session.query(EarlyWarningEntityState).filter(
            EarlyWarningEntityState.entity_type=="technology"
        ).all()
        for state in existing_technology_states:
            candidates.setdefault(("technology",state.entity_key),{
                "name":state.entity_name,"strategic_score":None,"strategic_delta":None,"events":[]})
        recent_event_ids=[event.id for event in events if event.collected_at and event.collected_at>=cutoff]
        correlation_rows=session.query(IntelligenceCorrelation).filter(
            IntelligenceCorrelation.event_id.in_(recent_event_ids),
            IntelligenceCorrelation.ioc_id.isnot(None)
        ).all() if recent_event_ids else []
        ioc_ids_by_event={}
        all_ioc_ids=set()
        for link in correlation_rows:
            if link.ioc_id:
                ioc_ids_by_event.setdefault(link.event_id,set()).add(link.ioc_id)
                all_ioc_ids.add(link.ioc_id)
        iocs_by_id={ioc.id:ioc for ioc in session.query(IOC).filter(IOC.id.in_(all_ioc_ids)).all()} if all_ioc_ids else {}
        campaign_rows=session.query(CampaignLifecycleState).filter(
            CampaignLifecycleState.status.in_(["emerging","strengthening"]),
            CampaignLifecycleState.updated_at>=cutoff
        ).all()
        reputation_threshold=float(os.getenv("EARLY_WARNING_IOC_REPUTATION_MIN","90"))
        updated=0
        for (entity_type,key),candidate in candidates.items():
            matched=candidate["events"]
            recent=[event for event in matched if event.collected_at and event.collected_at>=cutoff]
            previous=[event for event in matched if event.collected_at and baseline_cutoff<=event.collected_at<cutoff]
            event_ids=[event.id for event in recent]
            related_ioc_ids=set().union(*(ioc_ids_by_event.get(event_id,set()) for event_id in event_ids)) if event_ids else set()
            iocs=[iocs_by_id[ioc_id] for ioc_id in related_ioc_ids if ioc_id in iocs_by_id]
            high_iocs=sum(1 for ioc in iocs if (ioc.reputation_score or 0)>=reputation_threshold)
            campaigns=sum(1 for item in campaign_rows if re.search(
                r"(?<![A-Za-z0-9])"+re.escape(candidate["name"])+r"(?![A-Za-z0-9])",
                item.label or "",re.I))
            sources={event.source_name for event in recent if event.source_name}
            sources.update(ioc.source_name for ioc in iocs if ioc.source_name)
            metrics={
                "event_count_24h":len(recent),"baseline_events_daily":round(len(previous)/6.0,2),
                "kev_added_24h":sum(1 for event in recent if "cisa kev" in (event.source_name or "").casefold()),
                "critical_vulns_24h":sum(1 for event in recent if event.category=="vulnerability" and (event.cvss_score or 0)>=9),
                "high_confidence_iocs_24h":high_iocs,
                "high_epss_vulns_24h":len({(event.external_id or event.source_key) for event in recent
                    if event.category=="vulnerability" and event.epss_score is not None and event.epss_score>=0.5}),
                "public_exploit_refs_24h":len({(event.external_id or event.source_key) for event in recent
                    if event.category=="vulnerability" and "exploit-db" in (event.source_name or "").casefold()}),
                "campaigns_24h":campaigns,
                "active_sources_24h":len(sources),"matched_event_count_7d":len(matched),
                "matching_ioc_count":len(iocs)
            }
            assessment=assess_entity_warning(metrics,candidate.get("strategic_score"),candidate.get("strategic_delta"))
            row=session.get(EarlyWarningEntityState,key)
            if row is None:
                row=EarlyWarningEntityState(entity_key=key,entity_type=entity_type,entity_name=candidate["name"])
                session.add(row)
                history=[]
            else:
                try:history=json.loads(row.history or "[]")
                except (TypeError,ValueError):history=[]
            history.append({"at":now.isoformat(),"score":assessment["score"],"band":assessment["band"],
                "confidence":assessment["confidence"],"coverage":assessment["coverage"]})
            row.entity_type=entity_type;row.entity_name=candidate["name"]
            row.score=assessment["score"];row.band=assessment["band"]
            row.confidence=assessment["confidence"];row.coverage=assessment["coverage"]
            row.strategic_score=candidate.get("strategic_score");row.strategic_delta=candidate.get("strategic_delta")
            row.metrics=json.dumps(metrics,ensure_ascii=False)
            row.signals=json.dumps(assessment["signals"],ensure_ascii=False)
            row.evidence=json.dumps([{
                "title":event.title,"source":event.source_name,"category":event.category,
                "url":event.url if (event.url or "").startswith(("https://","http://")) else None,
                "collected_at":event.collected_at.isoformat() if event.collected_at else None,
                "severity":event.cvss_severity or event.severity,
                "cvss_score":event.cvss_score
            } for event in sorted(recent,key=lambda item:item.collected_at or cutoff,reverse=True)[:5]],ensure_ascii=False)
            row.history=json.dumps(history[-30:],ensure_ascii=False);row.updated_at=now
            updated+=1
        session.commit()
    logging.info("Entity early-warning assessment updated %d organization/sector/country/technology profiles",updated)
    return True


def capture_risk_posture_snapshots():
    """Persist global and per-organization posture after each passive exposure assessment."""
    captured_at=datetime.now(timezone.utc)
    with engine.begin() as conn:
        asset_rows=conn.execute(text("""
            SELECT a.id, a.organization, a.asset_type, a.asset_value, a.status,
                   current.risk_score, current.risk_band, current.confidence,
                   current.coverage_percent, current.assessed_at
            FROM external_surface_assets a
            LEFT JOIN LATERAL (
                SELECT risk_score, risk_band, confidence, coverage_percent, assessed_at
                FROM external_surface_assessments
                WHERE asset_id=a.id
                ORDER BY assessed_at DESC, id DESC
                LIMIT 1
            ) current ON TRUE
            ORDER BY a.id
        """)).mappings().all()
        case_rows=conn.execute(text("""
            SELECT organization,
                   COUNT(*) FILTER (WHERE status NOT IN ('mitigated','accepted_risk','closed')) AS open_cases,
                   COUNT(*) FILTER (
                       WHERE due_at IS NOT NULL AND due_at < :now
                         AND status NOT IN ('mitigated','accepted_risk','closed')
                   ) AS overdue_cases
            FROM response_cases
            GROUP BY organization
        """),{"now":captured_at}).mappings().all()
        action_rows=conn.execute(text("""
            SELECT c.organization,
                   COUNT(*) FILTER (WHERE a.status='planned') AS planned_actions,
                   COUNT(*) FILTER (WHERE a.status='completed') AS completed_actions,
                   COUNT(*) FILTER (WHERE a.category IN ('remediation','containment') AND a.verification_status='verified') AS verified_actions,
                   COUNT(*) FILTER (WHERE a.category IN ('remediation','containment') AND a.verification_status='ineffective') AS ineffective_actions,
                   COUNT(*) FILTER (WHERE a.category IN ('remediation','containment') AND a.status='completed' AND a.verification_status='not_assessed') AS awaiting_verification
            FROM response_case_actions a
            JOIN response_cases c ON c.id=a.case_id
            GROUP BY c.organization
        """)).mappings().all()

        assets_by_org={}
        asset_payload_by_org={}
        organizations=set()
        for row in asset_rows:
            org=(row["organization"] or "unknown").strip() or "unknown"
            organizations.add(org)
            assets_by_org.setdefault(org,[]).append(row)
            asset_payload_by_org.setdefault(org,{})[str(row["id"])]={
                "risk_score":float(row["risk_score"]) if row["risk_score"] is not None else None,
                "risk_band":row["risk_band"],
                "coverage_percent":float(row["coverage_percent"]) if row["coverage_percent"] is not None else None,
                "confidence":int(row["confidence"]) if row["confidence"] is not None else None,
                "asset_type":row["asset_type"],"asset_value":row["asset_value"],
                "status":row["status"],
            }

        cases_by_org={}
        for row in case_rows:
            org=(row["organization"] or "unknown").strip() or "unknown"
            organizations.add(org)
            cases_by_org[org]={"open_cases":int(row["open_cases"] or 0),"overdue_cases":int(row["overdue_cases"] or 0)}
        actions_by_org={}
        for row in action_rows:
            org=(row["organization"] or "unknown").strip() or "unknown"
            organizations.add(org)
            actions_by_org[org]={
                "planned_actions":int(row["planned_actions"] or 0),
                "completed_actions":int(row["completed_actions"] or 0),
                "verified_actions":int(row["verified_actions"] or 0),
                "ineffective_actions":int(row["ineffective_actions"] or 0),
                "awaiting_verification":int(row["awaiting_verification"] or 0),
            }

        scopes=["*"]+sorted(organizations)
        for scope in scopes:
            if scope=="*":
                scoped_assets=[item for group in assets_by_org.values() for item in group]
                asset_data={key:value for group in asset_payload_by_org.values() for key,value in group.items()}
                case_stats={key:sum(value[key] for value in cases_by_org.values()) for key in ("open_cases","overdue_cases")}
                action_stats={key:sum(value[key] for value in actions_by_org.values()) for key in (
                    "planned_actions","completed_actions","verified_actions","ineffective_actions","awaiting_verification")}
            else:
                scoped_assets=assets_by_org.get(scope,[])
                asset_data=asset_payload_by_org.get(scope,{})
                case_stats=cases_by_org.get(scope,{"open_cases":0,"overdue_cases":0})
                action_stats=actions_by_org.get(scope,{
                    "planned_actions":0,"completed_actions":0,"verified_actions":0,
                    "ineffective_actions":0,"awaiting_verification":0})

            assessed=[item for item in scoped_assets if item["risk_score"] is not None]
            scores=[float(item["risk_score"]) for item in assessed]
            coverage_values=[float(item["coverage_percent"]) for item in assessed if item["coverage_percent"] is not None]
            risk_score=round(sum(scores)/len(scores),1) if scores else None
            coverage=round(sum(coverage_values)/len(coverage_values),1) if coverage_values else 0.0
            if scope=="*":
                global_risk_score=risk_score
            critical=sum(1 for item in assessed if (item["risk_band"] or "").lower()=="critical")
            high=sum(1 for item in assessed if (item["risk_band"] or "").lower()=="high")
            payload={"assets":asset_data,"method":"arithmetic_mean_of_latest_assessed_asset_risk_scores",
                "inventory_note":"Unassessed assets are retained in inventory counts but excluded from the risk-score mean.",
                "captured_at":captured_at.isoformat()}
            payload_json=json.dumps(payload,ensure_ascii=False,sort_keys=True,separators=(",",":"),default=str)
            fingerprint=hashlib.sha256((scope+"|"+captured_at.isoformat()+"|"+payload_json).encode()).hexdigest()
            conn.execute(text("""
                INSERT INTO risk_posture_snapshots (
                    scope_key,captured_at,exposure_risk_score,coverage_percent,asset_count,
                    assessed_asset_count,critical_assets,high_assets,open_cases,overdue_cases,
                    planned_actions,completed_actions,verified_actions,ineffective_actions,
                    awaiting_verification,data_json,fingerprint
                ) VALUES (
                    :scope,:captured,:risk,:coverage,:asset_count,:assessed,:critical,:high,
                    :open_cases,:overdue,:planned,:completed,:verified,:ineffective,:awaiting,
                    :data,:fingerprint
                ) ON CONFLICT (fingerprint) DO NOTHING
            """),{
                "scope":scope,"captured":captured_at,"risk":risk_score,"coverage":coverage,
                "asset_count":len(scoped_assets),"assessed":len(assessed),
                "critical":critical,"high":high,
                "open_cases":case_stats["open_cases"],"overdue":case_stats["overdue_cases"],
                "planned":action_stats["planned_actions"],"completed":action_stats["completed_actions"],
                "verified":action_stats["verified_actions"],"ineffective":action_stats["ineffective_actions"],
                "awaiting":action_stats["awaiting_verification"],"data":payload_json,"fingerprint":fingerprint,
            })
        conn.execute(text("""
            DELETE FROM risk_posture_snapshots
            WHERE id IN (
                SELECT id FROM (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY scope_key ORDER BY captured_at DESC,id DESC
                    ) AS position
                    FROM risk_posture_snapshots
                ) ranked WHERE position > 180
            )
        """))
    logging.info("Continuous risk posture captured: scopes=%d assets=%d assessed=%d risk=%s",
        len(scopes),len(asset_rows),sum(1 for item in asset_rows if item["risk_score"] is not None),
        global_risk_score if "*" in scopes else None)
    return len(scopes)


def run_cycle():
    """Run collectors in dependency order and persist a cycle-level health summary."""
    started_at=datetime.now(timezone.utc)
    started_clock=time.monotonic()
    update_runtime("running",cycle_started_at=started_at,last_error=None)
    jobs=[
        ("CISA Known Exploited Vulnerabilities",collect_kev,Event,True),
        ("Exploit-DB",collect_exploitdb,Event,True),
        ("NVD and FIRST EPSS enrichment",enrich_kev,Event,True),
        ("Priority vulnerability alert evaluation",evaluate_vulnerability_alerts,Event,False),
        ("RSS threat news",collect_rss,Event,False),
        ("MITRE ATT&CK Enterprise",collect_attack,AttackObject,True),
        ("TAXII 2.1",collect_taxii,AttackObject,True),
        ("ThreatFox",collect_threatfox,IOC,True),
        ("URLhaus",collect_urlhaus,IOC,True),
        ("MalwareBazaar",collect_malwarebazaar,IOC,True),
        ("IOC reputation scoring",update_ioc_reputation,IOC,False),
        ("Intelligence correlation rebuild",correlate_intelligence,IntelligenceCorrelation,False),
        ("IOC and campaign alert evaluation",evaluate_intelligence_alerts,AlertEvent,False),
        ("Campaign Alerting and Early Warning",evaluate_detected_campaigns,AlertEvent,False),
        ("Strategic Cyber Risk snapshot",capture_strategic_risk_snapshot,Event,False),
        ("Cyber Threat Early Warning assessment",evaluate_early_warning,EarlyWarningSnapshot,False),
        ("Entity-level Threat Early Warning",evaluate_entity_early_warnings,EarlyWarningEntityState,False),
        ("Passive External Attack Surface Intelligence",lambda: collect_external_surface(engine),ExternalSurfaceAsset,True),
        ("Threat-informed Exposure Prioritization",lambda: assess_external_exposure(engine),ExternalSurfaceAssessment,False),
        ("Continuous Risk Posture snapshot",capture_risk_posture_snapshots,RiskPostureSnapshot,False),
        ("Threat watchlist continuous monitoring",lambda: evaluate_watchlists(engine,assess_alert_priority),Event,False),
        ("Alert channel retry",retry_pending_alert_deliveries,AlertEvent,False),
    ]
    outcomes=[]
    try:
        for name,fn,model,use_circuit_breaker in jobs:
            outcomes.append(record_run(name,fn,model,circuit_breaker=use_circuit_breaker))
        counts={key:outcomes.count(key) for key in ("success","failed","skipped")}
        duration=round(time.monotonic()-started_clock,2)
        failed=counts["failed"]
        update_runtime("degraded" if failed else "success",
            cycle_finished_at=datetime.now(timezone.utc),_cycle_increment=1,
            consecutive_failures=0,last_error=(f"{failed} source task(s) failed" if failed else None),
            last_cycle_duration_seconds=duration,successful_sources=counts["success"],
            failed_sources=failed,skipped_sources=counts["skipped"])
        logging.info("Collector cycle completed: success=%d failed=%d skipped=%d duration=%.2fs",
            counts["success"],failed,counts["skipped"],duration)
    except Exception as exc:
        duration=round(time.monotonic()-started_clock,2)
        update_runtime("failed",cycle_finished_at=datetime.now(timezone.utc),
            _cycle_increment=1,_failure_increment=1,last_error=safe_error(exc,4000),
            last_cycle_duration_seconds=duration)
        logging.error("Unexpected collector cycle failure: %s",safe_error(exc,1000))
        raise

_shutdown_event = threading.Event()

def request_shutdown(signum, _frame):
    logging.info("Collector received shutdown signal %s; finishing the active cycle before exit", signum)
    _shutdown_event.set()

def runtime_heartbeat_loop():
    while not _shutdown_event.wait(30):
        try:
            update_runtime()
        except Exception as exc:
            logging.error("Collector heartbeat persistence failed: %s",safe_error(exc,300))

def sleep_with_heartbeat(seconds):
    # Event.wait makes the idle interval interruptible without delaying container shutdown.
    remaining=max(0,int(seconds))
    while remaining>0 and not _shutdown_event.is_set():
        chunk=min(30,remaining)
        if _shutdown_event.wait(chunk):
            break
        update_runtime()

if __name__ == "__main__":
    import signal
    signal.signal(signal.SIGTERM,request_shutdown)
    signal.signal(signal.SIGINT,request_shutdown)
    interval=max(300,int(os.getenv("COLLECTOR_INTERVAL_SECONDS","900")))
    initialize_database()
    process_started=datetime.now(timezone.utc)
    update_runtime("starting",process_started_at=process_started,heartbeat_at=process_started,
        consecutive_failures=0,last_error=None)
    logging.info("CyberPulse collector initialized; interval=%s seconds",interval)
    heartbeat_thread=threading.Thread(target=runtime_heartbeat_loop,name="collector-heartbeat",daemon=True)
    heartbeat_thread.start()
    try:
        while not _shutdown_event.is_set():
            started=time.monotonic()
            try:
                run_cycle()
            except Exception as exc:
                logging.error("Collector cycle aborted: %s",safe_error(exc,1000))
            if _shutdown_event.is_set():
                break
            elapsed=time.monotonic()-started
            next_run=datetime.now(timezone.utc)+timedelta(seconds=max(5,interval-elapsed))
            update_runtime(next_cycle_at=next_run)
            sleep_with_heartbeat(max(5,interval-elapsed))
    finally:
        _shutdown_event.set()
        update_runtime("stopped",next_cycle_at=None)
        heartbeat_thread.join(timeout=5)
        logging.info("CyberPulse collector stopped cleanly")
