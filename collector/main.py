import os, time, hashlib, logging, smtplib, requests, feedparser, json
from email.message import EmailMessage
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from sqlalchemy import create_engine, text, func
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Mapped, mapped_column
from sqlalchemy import String, Text, DateTime, Integer, Float

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
DB=os.environ["DATABASE_URL"]; engine=create_engine(DB,pool_pre_ping=True); Session=sessionmaker(bind=engine)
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
class AttackObject(Base):
    __tablename__="attack_objects"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    stix_id:Mapped[str]=mapped_column(String(160),unique=True,index=True)
    object_type:Mapped[str]=mapped_column(String(48),index=True)
    external_id:Mapped[str|None]=mapped_column(String(48),nullable=True,index=True)
    name:Mapped[str]=mapped_column(String(500),index=True)
    description:Mapped[str]=mapped_column(Text,default="")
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

Base.metadata.create_all(engine)
with engine.begin() as conn:
    for col,typ in [("cvss_score","DOUBLE PRECISION"),("cvss_severity","VARCHAR(24)"),("epss_score","DOUBLE PRECISION"),("epss_percentile","DOUBLE PRECISION"),("enrichment_checked_at","TIMESTAMP WITH TIME ZONE")]:
        conn.execute(text(f"ALTER TABLE events ADD COLUMN IF NOT EXISTS {col} {typ}"))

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
        if session.query(Event).filter_by(source_key=key).first(): return False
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
def notify(event):
    if os.getenv("ALERTS_ENABLED","false").lower()!="true" or event.category!="vulnerability": return
    if event.published_at and (datetime.now(timezone.utc)-event.published_at).total_seconds()>172800: return
    message=f"CyberPulse | {event.category.upper()}\n{event.title}\n{event.url}"
    token=os.getenv("TELEGRAM_BOT_TOKEN"); chat=os.getenv("TELEGRAM_CHAT_ID")
    if token and chat:
        try: requests.post(f"https://api.telegram.org/bot{token}/sendMessage",json={"chat_id":chat,"text":message},timeout=10).raise_for_status()
        except Exception as e: logging.warning("Telegram notification failed: %s",e)
    host=os.getenv("SMTP_HOST"); recipient=os.getenv("ALERT_EMAIL_TO")
    if host and recipient:
        try:
            msg=EmailMessage(); msg["Subject"]="CyberPulse threat alert"; msg["From"]=os.getenv("SMTP_FROM"); msg["To"]=recipient; msg.set_content(message)
            with smtplib.SMTP(host,int(os.getenv("SMTP_PORT","587")),timeout=15) as smtp:
                smtp.starttls(); user=os.getenv("SMTP_USER"); password=os.getenv("SMTP_PASSWORD")
                if user: smtp.login(user,password)
                smtp.send_message(msg)
        except Exception as e: logging.warning("Email notification failed: %s",e)
def record_run(source, fn):
    started=datetime.now(timezone.utc)
    with Session() as session: before=session.query(func.count(Event.id)).scalar() or 0
    run=CollectorRun(source_name=source,status="running",started_at=started,items_before=before,items_after=before)
    with Session() as session: session.add(run); session.commit(); run_id=run.id
    try:
        fn()
        with Session() as session:
            after=session.query(func.count(count_model.id)).scalar() or 0
            row=session.get(CollectorRun,run_id); row.status="success"; row.finished_at=datetime.now(timezone.utc); row.items_after=after; session.commit()
    except Exception as exc:
        with Session() as session:
            after=session.query(func.count(Event.id)).scalar() or 0
            row=session.get(CollectorRun,run_id); row.status="failed"; row.finished_at=datetime.now(timezone.utc); row.items_after=after; row.error=str(exc)[:4000]; session.commit()
        logging.exception("Collector source %s failed",source)

def collect_kev():
    url=os.getenv("CISA_KEV_URL","https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    r=requests.get(url,timeout=30,headers={"User-Agent":"CyberPulse-CTI/0.4"}); r.raise_for_status()
    for item in r.json().get("vulnerabilities",[]):
        cve=item.get("cveID","unknown"); link="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        store(session=Session(),source_key="cisa-kev:"+cve,source_name="CISA KEV",category="vulnerability",title=f"{cve}: {item.get('vulnerabilityName','Known exploited vulnerability')}",summary=f"{item.get('vendorProject','')} / {item.get('product','')} — {item.get('shortDescription','')} | Added: {item.get('dateAdded','')} | Ransomware use: {item.get('knownRansomwareCampaignUse','Unknown')}",url=link,severity="unknown",confidence="authoritative",published_at=datetime.strptime(item.get("dateAdded"),"%Y-%m-%d").replace(tzinfo=timezone.utc) if item.get("dateAdded") else None,external_id=cve)

def enrich_kev():
    cutoff=datetime.now(timezone.utc)-timedelta(days=1)
    with Session() as session:
        rows=session.query(Event).filter(Event.source_name.like("%CISA KEV%"),Event.external_id.isnot(None)).filter((Event.enrichment_checked_at.is_(None))|(Event.enrichment_checked_at<cutoff)).all()
        cves=[e.external_id for e in rows if e.external_id and e.external_id.startswith("CVE-")]
    if not cves:return
    logging.info("Enriching %d KEV CVEs with NVD and EPSS",len(cves))
    nvd_url="https://services.nvd.nist.gov/rest/json/cves/2.0"; nvd_key=os.getenv("NVD_API_KEY")
    headers={"apiKey":nvd_key} if nvd_key else {}; nvd_success=True; epss_success=True
    for start in range(0,len(cves),100):
        batch=cves[start:start+100]
        try:
            response=requests.get(nvd_url,params={"cveIds":",".join(batch)},headers=headers,timeout=45); response.raise_for_status()
            for item in response.json().get("vulnerabilities",[]):
                cve=item.get("cve",{}); cve_id=cve.get("id"); metrics=cve.get("metrics",{})
                candidates=metrics.get("cvssMetricV40",[])+metrics.get("cvssMetricV31",[])+metrics.get("cvssMetricV30",[])+metrics.get("cvssMetricV2",[])
                if not cve_id or not candidates:continue
                cvss=candidates[0].get("cvssData",{})
                with Session() as session:
                    event=session.query(Event).filter_by(external_id=cve_id,source_name="CISA KEV").first()
                    if event:
                        event.cvss_score=cvss.get("baseScore"); event.cvss_severity=(cvss.get("baseSeverity") or candidates[0].get("baseSeverity") or "").lower() or None; session.commit()
        except Exception as e:nvd_success=False; logging.warning("NVD enrichment failed for batch starting %s: %s",batch[0],e)
        if start+100<len(cves):time.sleep(6.2)
    for start in range(0,len(cves),100):
        batch=cves[start:start+100]
        try:
            response=requests.get("https://api.first.org/data/v1/epss",params={"cve":",".join(batch)},timeout=30); response.raise_for_status()
            for item in response.json().get("data",[]):
                with Session() as session:
                    event=session.query(Event).filter_by(external_id=item.get("cve"),source_name="CISA KEV").first()
                    if event:
                        event.epss_score=float(item["epss"]) if item.get("epss") is not None else None; event.epss_percentile=float(item["percentile"]) if item.get("percentile") is not None else None; session.commit()
        except Exception as e:epss_success=False; logging.warning("EPSS enrichment failed for batch starting %s: %s",batch[0],e)
    if nvd_success and epss_success:
        with Session() as session:session.query(Event).filter(Event.source_name.like("%CISA KEV%"),Event.external_id.in_(cves)).update({Event.enrichment_checked_at:datetime.now(timezone.utc)},synchronize_session=False); session.commit()
    else:logging.warning("Incomplete enrichment; will retry next collector cycle.")

def collect_rss():
    feeds=[x.strip() for x in os.getenv("RSS_FEEDS","").split(",") if x.strip()]
    for url in feeds:
        try:
            feed=feedparser.parse(url); source=feed.feed.get("title",url)[:150]
            for entry in feed.entries[:100]:
                link=entry.get("link",url); title=entry.get("title","Untitled")[:490]; uid=entry.get("id",link)
                key="rss:"+hashlib.sha256((source+uid).encode()).hexdigest(); summary=entry.get("summary","")[:5000]
                store(Session(),source_key=key,source_name=source,category="news",title=title,summary=summary,url=link,severity="unknown",confidence="unverified",published_at=parse_date(entry),external_id=None)
        except Exception as e:logging.warning("RSS failed %s: %s",url,e)

while True:
    record_run("CISA KEV",collect_kev)
    record_run("RSS feeds",collect_rss)
    record_run("NVD + FIRST EPSS enrichment",enrich_kev)
    time.sleep(max(300,int(os.getenv("COLLECTOR_INTERVAL_SECONDS","900"))))
