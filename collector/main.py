import os, time, hashlib, logging, smtplib, requests, feedparser
from email.message import EmailMessage
from datetime import datetime, timezone
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Mapped, mapped_column
from sqlalchemy import String, Text, DateTime, Integer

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
Base.metadata.create_all(engine)

def parse_date(entry):
    try: return datetime(*entry.published_parsed[:6],tzinfo=timezone.utc)
    except Exception: return None
def store(session, **data):
    try:
        key=data["source_key"]
        if session.query(Event).filter_by(source_key=key).first(): return False
        obj=Event(**data); session.add(obj); session.commit()
        logging.info("New event: %s",obj.title[:100]); notify(obj); return True
    finally:
        session.close()
def notify(event):
    # MVP alert policy: notify only recent CISA KEV additions, not every RSS article.
    if os.getenv("ALERTS_ENABLED","false").lower()!="true" or event.category != "vulnerability": return
    if event.published_at and (datetime.now(timezone.utc) - event.published_at).total_seconds() > 172800: return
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

def collect_kev():
    url=os.getenv("CISA_KEV_URL","https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    r=requests.get(url,timeout=30,headers={"User-Agent":"CyberPulse-CTI/0.1 contact: admin"}); r.raise_for_status()
    for item in r.json().get("vulnerabilities",[]):
        cve=item.get("cveID","unknown"); link="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        store(session=Session(), source_key="cisa-kev:"+cve, source_name="CISA KEV", category="vulnerability", title=f"{cve}: {item.get('vulnerabilityName','Known exploited vulnerability')}", summary=f"{item.get('vendorProject','')} / {item.get('product','')} — {item.get('shortDescription','')} | Added: {item.get('dateAdded','')} | Ransomware use: {item.get('knownRansomwareCampaignUse','Unknown')}", url=link, severity="unknown", confidence="authoritative", published_at=datetime.strptime(item.get("dateAdded"), "%Y-%m-%d").replace(tzinfo=timezone.utc) if item.get("dateAdded") else None, external_id=cve)

def collect_rss():
    feeds=[x.strip() for x in os.getenv("RSS_FEEDS","").split(",") if x.strip()]
    for url in feeds:
        try:
            feed=feedparser.parse(url)
            source=feed.feed.get("title",url)[:150]
            for entry in feed.entries[:100]:
                link=entry.get("link",url); title=entry.get("title","Untitled")[:490]
                uid=entry.get("id",link); key="rss:"+hashlib.sha256((source+uid).encode()).hexdigest()
                summary=entry.get("summary","")[:5000]
                store(Session(),source_key=key,source_name=source,category="news",title=title,summary=summary,url=link,severity="unknown",confidence="unverified",published_at=parse_date(entry),external_id=None)
        except Exception as e: logging.warning("RSS failed %s: %s",url,e)

while True:
    try:
        collect_kev(); collect_rss()
    except Exception: logging.exception("Collection cycle failed")
    time.sleep(max(300,int(os.getenv("COLLECTOR_INTERVAL_SECONDS","900"))))
