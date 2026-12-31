import {useEffect,useState} from 'react';
import IntelligenceWorkbench from './IntelligenceWorkbench';
import OrganizationCountryIntel from './OrganizationCountryIntel';
import StrategicRiskCenter from './StrategicRiskCenter';
import CollectorHealth from './CollectorHealth';
import AdvancedThreatIntel from './AdvancedThreatIntel';
import CampaignAlertCenter from './CampaignAlertCenter';
import EarlyWarningCenter from './EarlyWarningCenter';
import CorrelationQuality from './CorrelationQuality';
import EvidenceGaps from './EvidenceGaps';
import EnrichmentQuality from './EnrichmentQuality';
import ExecutiveReports from './ExecutiveReports';
import ThreatHunting from './ThreatHunting';
import Watchlists from './Watchlists';
import ExternalSurface from './ExternalSurface';
import ThreatActorIntel from './ThreatActorIntel';
import ExposureThreatCorrelation from './ExposureThreatCorrelation';
import ResponseOrchestration from './ResponseOrchestration';
import RiskPostureCenter from './RiskPostureCenter';
type Risk={score:number|null;level:string;coverage:number;factors:Record<string,number>};
type Event={id:number;source:string;category:string;title:string;summary:string;url:string;severity:string;confidence:string;published_at:string|null;exploitation_status:string;cvss_score:number|null;cvss_severity:string|null;epss_score:number|null;epss_percentile:number|null;correlation_count:number;risk:Risk};
type Summary={total_events:number;published_today:number;kev_entries:number;connected_sources:number};
type Source={name:string;status:string;last_run:string;last_success:string|null;last_error:string|null};
type AttackTechnique={external_id:string|null;name:string;description:string;tactics:string[];platforms:string[];url:string|null};
type AttackSummary={objects:Record<string,number>;relationships:number;source:string};
type IOCItem={id:number;ioc:string;type:string;source:string;threat_type:string;malware:string|null;confidence:number|null;first_seen:string|null;last_seen:string|null;reference:string|null;tags:string[];reporter:string|null;reputation_score:number|null;confidence_score:number|null;freshness_score:number|null;source_count:number;scoring_evidence:Record<string,number|string>;scoring_updated_at:string|null};
type IOCSummary={total:number;by_type:Record<string,number>;by_source:Record<string,number>;last_updated:string|null};
type ReputationSummary={total:number;scored:number;high:number;critical:number;average_score:number|null};
type ThreatActor={stix_id:string;id:string|null;name:string;description:string;url:string|null;related_intelligence:{type:string;name:string;external_id:string|null;url:string|null;relationship:string}[];relationship_count:number};
type Campaign={stix_id:string;id:string|null;name:string;description:string;url:string|null;related_intelligence:{type:string;name:string;external_id:string|null;url:string|null;relationship:string}[];relationship_count:number;modified_at:string|null};
type Correlation={id:number;type:string;confidence:number;evidence:string;ioc:string|null;ioc_type:string|null;malware:string|null;event_title:string|null;event_url:string|null;event_source:string|null;attack_name:string|null;attack_id:string|null;attack_type:string|null;attack_url:string|null};
type CorrelationSummary={total:number;by_type:Record<string,number>};
const navigationGroups=[
 {id:'intelligence',label:'INTELLIGENCE',icon:'◈',items:[
  {id:'feed',label:'Threat Feed',icon:'◉'},{id:'attack',label:'ATT&CK Knowledge Base',icon:'⌘'},{id:'actorintel',label:'Threat Actor Intelligence',icon:'◎'},{id:'iocs',label:'IOC Intelligence',icon:'⌁'},{id:'graph',label:'Intelligence Graph',icon:'⌘'},{id:'correlations',label:'Correlations',icon:'⇄'},{id:'correlationquality',label:'Correlation Quality',icon:'◈'},{id:'evidencegaps',label:'Evidence Gaps',icon:'⌕'},{id:'enrichment',label:'Enrichment Quality',icon:'✧'},{id:'advanced',label:'Advanced Threat Intel',icon:'⌘'}
 ]},
 {id:'operations',label:'OPERATIONS',icon:'▦',items:[
  {id:'operations',label:'Operations Center',icon:'▦'},{id:'hunting',label:'Threat Hunting',icon:'⌕'},{id:'watchlists',label:'Threat Watchlists',icon:'◉'},{id:'surface',label:'External Attack Surface',icon:'⌖'},{id:'exposurethreat',label:'Exposure-to-Threat Correlation',icon:'⇄'},{id:'sources',label:'Collector & Data Quality',icon:'◌'}
 ]},
 {id:'risk',label:'RISK & RESPONSE',icon:'◎',items:[
  {id:'orgintel',label:'Organization & Country',icon:'◎'},{id:'strategic',label:'Strategic Risk',icon:'◈'},{id:'earlywarning',label:'Threat Early Warning',icon:'◉'},{id:'responsecases',label:'Response & Remediation',icon:'⇄'},{id:'riskposture',label:'Continuous Risk Posture',icon:'◈'},{id:'alerts',label:'Proactive Alerts',icon:'⚑'}
 ]},
 {id:'reports',label:'REPORTING',icon:'▤',items:[
  {id:'reports',label:'Executive Reports',icon:'▤'}
 ]}
];
const API='/api';
export default function App(){
 const [events,setEvents]=useState<Event[]>([]);
 const [summary,setSummary]=useState<Summary>({total_events:0,published_today:0,kev_entries:0,connected_sources:0});
 const [sources,setSources]=useState<Source[]>([]);
 const [attack,setAttack]=useState<AttackSummary>({objects:{},relationships:0,source:'MITRE ATT&CK Enterprise'});
 const [techniques,setTechniques]=useState<AttackTechnique[]>([]);
 const [iocs,setIocs]=useState<IOCItem[]>([]);
 const [iocSummary,setIocSummary]=useState<IOCSummary>({total:0,by_type:{},by_source:{},last_updated:null});
 const [reputationSummary,setReputationSummary]=useState<ReputationSummary>({total:0,scored:0,high:0,critical:0,average_score:null});
 const [actors,setActors]=useState<ThreatActor[]>([]);
 const [campaigns,setCampaigns]=useState<Campaign[]>([]);
 const [actorQuery,setActorQuery]=useState('');
 const [iocQuery,setIocQuery]=useState(''),[iocType,setIocType]=useState('all'),[iocSource,setIocSource]=useState(''),[iocMalware,setIocMalware]=useState('');
 const [correlations,setCorrelations]=useState<Correlation[]>([]);
 const [correlationSummary,setCorrelationSummary]=useState<CorrelationSummary>({total:0,by_type:{}});
 const [attackQuery,setAttackQuery]=useState('');
 const [category,setCategory]=useState('all'),[source,setSource]=useState(''),[severity,setSeverity]=useState(''),[q,setQ]=useState(''),[company,setCompany]=useState(''),[country,setCountry]=useState(''),[fromDate,setFromDate]=useState(''),[toDate,setToDate]=useState('');
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 const [activeView,setActiveView]=useState('overview');
 const [theme,setTheme]=useState<'dark'|'light'>(()=>window.localStorage.getItem('cyberpulse-theme')==='light'?'light':'dark');
 const [expandedGroups,setExpandedGroups]=useState<Record<string,boolean>>({});
 useEffect(()=>{document.documentElement.dataset.theme=theme;window.localStorage.setItem('cyberpulse-theme',theme)},[theme]);
 useEffect(()=>{
  const activeGroup=navigationGroups.find(group=>group.items.some(item=>item.id===activeView));
  if(activeGroup)setExpandedGroups(current=>({...current,[activeGroup.id]:true}));
 },[activeView]);
 async function load(){
  try{
   const params=new URLSearchParams({limit:'200'});
   if(category!=='all')params.set('category',category);
   if(source.trim())params.set('source',source.trim());
   if(severity)params.set('severity',severity);
   if(q.trim())params.set('q',q.trim());
   if(company.trim())params.set('company',company.trim());
   if(country.trim())params.set('country',country.trim());
   if(fromDate)params.set('from_date',fromDate);
   if(toDate)params.set('to_date',toDate);
   const iocParams=new URLSearchParams({limit:'100'});
   if(iocQuery.trim())iocParams.set('q',iocQuery.trim());
   if(iocType!=='all')iocParams.set('ioc_type',iocType);
   if(iocSource)iocParams.set('source',iocSource);
   if(iocMalware.trim())iocParams.set('malware',iocMalware.trim());
   const requests=await Promise.allSettled([fetch(`${API}/summary`),fetch(`${API}/events?${params.toString()}`),fetch(`${API}/sources`),fetch(`${API}/attack/summary`),fetch(`${API}/attack/techniques?limit=8&q=${encodeURIComponent(attackQuery)}`),fetch(`${API}/iocs?${iocParams.toString()}`),fetch(`${API}/iocs/summary`),fetch(`${API}/correlations?limit=100`),fetch(`${API}/correlations/summary`),fetch(`${API}/iocs/reputation/summary`),fetch(`${API}/attack/actors?limit=100&q=${encodeURIComponent(actorQuery)}`),fetch(`${API}/attack/campaigns?limit=100&q=${encodeURIComponent(actorQuery)}`)]);
   async function apply<T>(index:number,setter:(value:T)=>void,required=false){
    const result=requests[index];
    if(result.status!=='fulfilled'||!result.value.ok){if(required)throw new Error('Required API endpoint unavailable: '+index);return}
    setter(await result.value.json() as T);
   }
   await apply<Summary>(0,setSummary,true);
   await apply<Event[]>(1,setEvents,true);
   await Promise.all([apply<Source[]>(2,setSources),apply<AttackSummary>(3,setAttack),apply<AttackTechnique[]>(4,setTechniques),apply<IOCItem[]>(5,setIocs),apply<IOCSummary>(6,setIocSummary),apply<Correlation[]>(7,setCorrelations),apply<CorrelationSummary>(8,setCorrelationSummary),apply<ReputationSummary>(9,setReputationSummary),apply<ThreatActor[]>(10,setActors),apply<Campaign[]>(11,setCampaigns)]);
   setError('');
  }catch{setError('Unable to reach CyberPulse API. Check that the services are running.')}
  finally{setLoading(false)}
 }
 useEffect(()=>{setLoading(true);const timer=setTimeout(()=>{load()},350);const refresh=setInterval(()=>{load()},60000);return()=>{clearTimeout(timer);clearInterval(refresh)}},[category,source,severity,q,company,country,fromDate,toDate,attackQuery,iocQuery,iocType,iocSource,iocMalware,actorQuery]);
 async function loadMoreEvents(){
  try{
   const params=new URLSearchParams({limit:'200',offset:String(events.length)});
   if(category!=='all')params.set('category',category);
   if(source.trim())params.set('source',source.trim());
   if(severity)params.set('severity',severity);
   if(q.trim())params.set('q',q.trim());
   if(company.trim())params.set('company',company.trim());
   if(country.trim())params.set('country',country.trim());
   if(fromDate)params.set('from_date',fromDate);
   if(toDate)params.set('to_date',toDate);
   const response=await fetch(`${API}/events?${params.toString()}`);
   if(!response.ok)throw new Error('Unable to load more events');
   const next=await response.json() as Event[];
   setEvents(current=>[...current,...next]);
  }catch{setError('Unable to load the next page of events.')}
 }
 function resetFilters(){setCategory('all');setSource('');setSeverity('');setQ('');setCompany('');setCountry('');setFromDate('');setToDate('')}
 return <div className="appShell">
  <aside className="sidebar">
   <div className="sidebarBrand"><div className="logo">C</div><div><b>CyberPulse</b><small>THREAT INTELLIGENCE</small></div></div>
   <div className="sidebarLabel">NAVIGATION</div>
   <nav className="sideNav" aria-label="Main navigation">
    <button className={`navItem navOverview ${activeView==='overview'?'active':''}`} onClick={()=>setActiveView('overview')}><span>◫</span> Overview</button>
    {navigationGroups.map(group=><section className={`navGroup ${expandedGroups[group.id]?'expanded':''}`} key={group.id}>
     <button className="navGroupToggle" aria-expanded={!!expandedGroups[group.id]} onClick={()=>setExpandedGroups(current=>({...current,[group.id]:!current[group.id]}))}>
      <span className="navGroupIcon">{group.icon}</span><span>{group.label}</span><span className="navGroupChevron">⌄</span>
     </button>
     {expandedGroups[group.id]&&<div className="navGroupItems">{group.items.map(item=><button key={item.id} className={`navItem ${activeView===item.id?'active':''}`} onClick={()=>setActiveView(item.id)}><span>{item.icon}</span>{item.label}</button>)}</div>}
    </section>)}
   </nav>
   <div className="sidebarBottom"><i/> SYSTEM ONLINE <small>PUBLIC CTI WORKSPACE</small><a className="legalSourceLink" href="https://github.com/mkalilord-byte/cyberpulse" target="_blank" rel="noreferrer">SOURCE CODE ↗</a><a className="legalLicenseLink" href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noreferrer">AGPL-3.0-or-later · LICENSE</a><small className="legalWarranty">© 2026 CyberPulse contributors · No warranty · Free software</small></div>
  </aside>
  <main className="workspace">
  <header className="topbar"><div><span className="eyebrow">CYBERPULSE / WORKSPACE</span><h1>{({overview:'Overview',feed:'Threat intelligence feed',iocs:'IOC Intelligence',attack:'MITRE ATT&CK Knowledge Base',actorintel:'Threat Actor Intelligence',operations:'Intelligence Operations Center',hunting:'Threat Hunting & Investigations',watchlists:'Threat Watchlists & Continuous Monitoring',surface:'External Attack Surface Intelligence',graph:'Interactive Intelligence Graph',correlations:'Intelligence Correlations',correlationquality:'Correlation Quality & Evidence Review',evidencegaps:'Evidence Gaps & Investigation Queue',enrichment:'Threat Intelligence Enrichment 2.0',sources:'Collector & Data Quality',orgintel:'Organization & Country Intelligence',strategic:'Strategic Cyber Risk Intelligence',alerts:'Proactive Alert Center',earlywarning:'Cyber Threat Early Warning',exposurethreat:'Exposure-to-Threat Correlation',responsecases:'Risk Response & Remediation',riskposture:'Continuous Risk Posture & Remediation Effectiveness',advanced:'Advanced Threat Intelligence',reports:'CTI Executive Reporting'} as Record<string,string>)[activeView]}</h1></div><div className="topbarActions"><div className="live"><i/> PUBLIC INTELLIGENCE FEED <span>·</span> REFRESH 60s</div><button className="themeToggle" type="button" onClick={()=>setTheme(current=>current==='dark'?'light':'dark')} aria-label={theme==='dark'?'Switch to light mode':'Switch to dark mode'} title={theme==='dark'?'Switch to light mode':'Switch to dark mode'}><span aria-hidden="true">{theme==='dark'?'☀':'☾'}</span><b>{theme==='dark'?'Light mode':'Dark mode'}</b></button></div></header>
  {activeView==='overview' && <>
  <section className="hero"><div><div className="eyebrow">GLOBAL THREAT SITUATION</div><h2>Understand the threat.<br/><em>Stay ahead of it.</em></h2><p>Aggregated cybersecurity intelligence from public and community sources.</p></div><div className="heroTag">OPEN SOURCE INTELLIGENCE<br/><b>OSINT · CTI · VULNERABILITY INTEL</b></div></section>
  <section className="stats">
   <Stat label="TOTAL EVENTS" value={summary.total_events} onClick={()=>{resetFilters();setActiveView('feed')}}/>
   <Stat label="PUBLISHED TODAY" value={summary.published_today} onClick={()=>{const today=new Date();const day=[today.getFullYear(),String(today.getMonth()+1).padStart(2,'0'),String(today.getDate()).padStart(2,'0')].join('-');setCategory('all');setSource('');setSeverity('');setQ('');setCompany('');setCountry('');setFromDate(day);setToDate(day);setActiveView('feed')}}/>
   <Stat label="CISA KEV ENTRIES" value={summary.kev_entries} onClick={()=>{setCategory('all');setSource('CISA KEV');setSeverity('');setQ('');setCompany('');setCountry('');setFromDate('');setToDate('');setActiveView('feed')}}/>
   <Stat label="CONNECTED SOURCES" value={summary.connected_sources} onClick={()=>setActiveView('sources')}/>
   <Stat label="IOC INDICATORS" value={iocSummary.total} onClick={()=>setActiveView('iocs')}/>
   <Stat label="ATT&CK OBJECTS" value={Object.values(attack.objects).reduce((total,count)=>total+count,0)} onClick={()=>setActiveView('attack')}/>
  </section>
  {error&&<div className="error overviewError">{error}</div>}
  <section className="overviewCollector"><b>COLLECTOR STATUS</b>{sources.length===0?<span>No collector runs recorded yet. Check the collector container logs and source health.</span>:<><span>{sources.filter(x=>x.status==='success').length} successful · {sources.filter(x=>x.status==='failed').length} failed · {sources.filter(x=>x.status==='skipped').length} skipped</span>{sources.filter(x=>x.status==='failed').slice(0,3).map(x=><small key={x.name}>{x.name}: {x.last_error||'Execution failed'}</small>)}</>}</section>
  </>}
  {activeView==='feed' && <>
  <section className="toolbar"><div><h3>Threat intelligence feed</h3><p>Search, filter and correlate public threat intelligence</p></div></section>
  <section className="filters">
   <input aria-label="Search intelligence" placeholder="Search CVE, product, malware or keyword…" value={q} onChange={e=>setQ(e.target.value)}/>
   <input aria-label="Company or vendor" placeholder="Company / vendor (e.g. Microsoft, Cisco)…" value={company} onChange={e=>setCompany(e.target.value)}/>
   <input aria-label="Country" placeholder="Country mentioned (e.g. Italy, Germany)…" value={country} onChange={e=>setCountry(e.target.value)}/>
   <select aria-label="Category" value={category} onChange={e=>setCategory(e.target.value)}><option value="all">All categories</option><option value="news">Cyber news</option><option value="vulnerability">Vulnerabilities</option></select>
   <input aria-label="Source" placeholder="Source…" value={source} onChange={e=>setSource(e.target.value)}/>
   <select aria-label="CVSS severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
   <label>From <input type="date" value={fromDate} onChange={e=>setFromDate(e.target.value)}/></label>
   <label>To <input type="date" value={toDate} onChange={e=>setToDate(e.target.value)}/></label>
   <button onClick={resetFilters}>Reset</button>
  </section>
  <div className="resultMeta">{events.length} results shown · maximum 200 per page</div>{events.length>=200&&<div className="loadMoreRow"><button onClick={()=>void loadMoreEvents()}>Load next 200 events</button></div>}
  {error&&<div className="error">{error}</div>}
  {loading?<div className="empty">Loading intelligence…</div>:events.length===0?<div className="empty">No events match the selected filters.</div>:<section className="feed">{events.map(e=><article key={e.id}>
   <div className="eventTop"><span className={'tag '+e.category}>{e.category}</span><span className="source">{e.source}</span><span className="date">{e.published_at?new Date(e.published_at).toLocaleString():'Date not supplied'}</span></div>
   <h4><a href={e.url} target="_blank" rel="noreferrer">{e.title} ↗</a></h4><p>{strip(e.summary)}</p>
   <div className="eventBottom"><span>Confidence: {e.confidence}</span><span>CVSS: {e.cvss_score!==null?`${e.cvss_score.toFixed(1)} · ${(e.cvss_severity||'unrated').toUpperCase()}`:'Not available'}</span><span>EPSS: {e.epss_score!==null?`${(e.epss_score*100).toFixed(2)}% · Pctl ${e.epss_percentile!==null?(e.epss_percentile*100).toFixed(1)+'%':'—'}`:'Not available'}</span><span>Severity: {e.severity==='unknown'?'Not assessed':e.severity}</span>{e.risk.score!==null&&<span className={'risk risk-'+e.risk.level}>CYBER RISK {e.risk.score.toFixed(1)}/100 · {e.risk.coverage}% DATA</span>}{e.exploitation_status==='known_exploited'&&<span className="exploitation">Known exploited · CISA KEV</span>}{e.correlation_count>1&&<span className="correlation">CVE correlation · {e.correlation_count} records</span>}</div>
  </article>)}</section>}
  </>}
  {activeView==='iocs' && <section className="iocPanel"><div className="toolbar"><div><h3>IOC Intelligence</h3><p>Indicator inventory · click an indicator to inspect its context in the intelligence graph.</p></div><span className="correlationTotal">{iocSummary.total.toLocaleString()} INDICATORS</span></div><div className="filters"><input aria-label="Search IOC" placeholder="Search IOC, malware or source…" value={iocQuery} onChange={e=>setIocQuery(e.target.value)}/><select aria-label="IOC type" value={iocType} onChange={e=>setIocType(e.target.value)}><option value="all">All types</option>{Object.keys(iocSummary.by_type).map(type=><option key={type} value={type}>{type}</option>)}</select><input aria-label="IOC source" placeholder="Source…" value={iocSource} onChange={e=>setIocSource(e.target.value)}/><input aria-label="Malware family" placeholder="Malware family…" value={iocMalware} onChange={e=>setIocMalware(e.target.value)}/></div><div className="resultMeta">{iocs.length} indicators loaded · API limit 100</div>{iocs.length===0?<div className="empty">No indicators match the selected filters.</div>:<div className="actorList">{iocs.map(item=><article key={item.id}><div className="actorTop"><b>{item.ioc}</b><span>{item.type}</span></div><p>{item.malware||item.threat_type||'No malware label recorded'}</p><small>{item.source} · confidence {item.confidence??'—'} · reputation {item.reputation_score??'—'} · last seen {item.last_seen?new Date(item.last_seen).toLocaleString():'—'}</small><div className="actorTags">{item.tags.slice(0,8).map(tag=><span key={tag}>{tag}</span>)}</div><button onClick={()=>{setQ(item.ioc);setActiveView('graph')}}>Explore in intelligence graph</button></article>)}</div>}</section>}
  {activeView==='attack' && <>
  <section className="attackPanel">
   <div className="toolbar"><div><h3>MITRE ATT&CK Enterprise</h3><p>Adversary tactics, techniques and documented relationships · STIX 2.1</p></div><a className="attackSource" href="https://attack.mitre.org/" target="_blank" rel="noreferrer">MITRE ATT&CK ↗</a></div>
   <div className="attackStats"><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("attack-technique-list")?.scrollIntoView({behavior:"smooth"})}><b>{(attack.objects['attack-pattern']||0).toLocaleString()}</b><span>TECHNIQUES</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("attack-technique-list")?.scrollIntoView({behavior:"smooth"})}><b>{(attack.objects['x-mitre-tactic']||0).toLocaleString()}</b><span>TACTICS</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("attack-actors-list")?.scrollIntoView({behavior:"smooth"})}><b>{(attack.objects['intrusion-set']||0).toLocaleString()}</b><span>GROUPS</span></button><button type="button" className="kpiDrilldown" onClick={()=>setActiveView("correlations")}><b>{attack.relationships.toLocaleString()}</b><span>RELATIONSHIPS</span></button></div>
   <input className="attackSearch" aria-label="Search ATT&CK techniques" placeholder="Search technique name or ID (e.g. T1059)…" value={attackQuery} onChange={e=>setAttackQuery(e.target.value)}/>
   <div id="attack-technique-list" className="attackList">{techniques.map(t=><article key={t.external_id||t.name}><div><b>{t.external_id||'ATT&CK'}</b><span>{t.platforms.slice(0,4).join(' · ')}</span></div><h4>{t.url?<a href={t.url} target="_blank" rel="noreferrer">{t.name} ↗</a>:t.name}</h4><p>{strip(t.description).slice(0,260)}{t.description.length>260?'…':''}</p><small>{t.tactics.join(' · ')||'Tactic not specified'}</small></article>)}</div>
   <p className="attackFoot">Dataset: MITRE ATT&CK Enterprise · {attack.source}. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Technique mappings are framework data, not automatic attribution of CyberPulse news events.</p>
  </section>
  <section id="attack-actors-list" className="actorPanel">
   <div className="toolbar"><div><h3>Threat Actors & Campaign Intelligence</h3><p>MITRE ATT&CK intrusion sets and campaign objects with documented STIX relationships</p></div><span className="correlationTotal">{actors.length} ACTORS · {campaigns.length} CAMPAIGNS</span></div>
   <input className="attackSearch" aria-label="Search actors and campaigns" placeholder="Search threat actor or campaign…" value={actorQuery} onChange={e=>setActorQuery(e.target.value)}/>
   <div className="actorColumns"><div><h4>Threat actors / intrusion sets</h4>{actors.length===0?<div className="empty">No actor records found in the current ATT&CK dataset.</div>:<div className="actorList">{actors.map(x=><article key={x.stix_id}><div className="actorTop"><b>{x.name}</b><span>{x.id||'ATT&CK group'}</span></div><p>{strip(x.description).slice(0,320)}{x.description.length>320?'…':''}</p><small>{x.relationship_count} documented relationships</small>{x.related_intelligence.length>0&&<div className="actorTags">{x.related_intelligence.slice(0,8).map((r,i)=><span key={i}>{r.type.replaceAll('-',' ')}: {r.name}</span>)}</div>}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">MITRE group reference ↗</a>}</article>)}</div>}</div><div><h4>Campaigns</h4>{campaigns.length===0?<div className="empty">No campaign objects are currently available in the ingested ATT&CK dataset.</div>:<div className="actorList">{campaigns.map(x=><article key={x.stix_id}><div className="actorTop"><b>{x.name}</b><span>{x.id||'Campaign'}</span></div><p>{strip(x.description).slice(0,320)}{x.description.length>320?'…':''}</p><small>{x.relationship_count} documented relationships{x.modified_at?' · Updated '+new Date(x.modified_at).toLocaleDateString():''}</small>{x.related_intelligence.length>0&&<div className="actorTags">{x.related_intelligence.slice(0,8).map((r,i)=><span key={i}>{r.type.replaceAll('-',' ')}: {r.name}</span>)}</div>}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">MITRE campaign reference ↗</a>}</article>)}</div>}</div></div>
   <p className="attackFoot">ATT&CK relationships are published framework knowledge, not attribution of CyberPulse events or IOC ownership.</p>
  </section>
  </>}
  {activeView==='operations' && <IntelligenceWorkbench />}
  {activeView==='orgintel' && <OrganizationCountryIntel />}
  {activeView==='strategic' && <StrategicRiskCenter />}
  {activeView==='alerts' && <CampaignAlertCenter />}
  {activeView==='earlywarning' && <EarlyWarningCenter />}
  {activeView==='advanced' && <AdvancedThreatIntel />}
  {activeView==='actorintel' && <ThreatActorIntel onOpenGraph={(term)=>{setQ(term);setActiveView('graph')}} />}
  {activeView==='graph' && <GraphExplorer initialQuery={q} />}
  {activeView==='hunting' && <ThreatHunting onOpenGraph={()=>setActiveView('graph')} />}
  {activeView==='watchlists' && <Watchlists />}
  {activeView==='surface' && <ExternalSurface />}
  {activeView==='exposurethreat' && <ExposureThreatCorrelation />}
  {activeView==='responsecases' && <ResponseOrchestration />}
  {activeView==='riskposture' && <RiskPostureCenter />}
  {activeView==='correlationquality' && <CorrelationQuality />}
  {activeView==='evidencegaps' && <EvidenceGaps />}
  {activeView==='enrichment' && <EnrichmentQuality />}
  {activeView==='correlations' && <>
  <section className="correlationPanel">
   <div className="toolbar"><div><h3>Intelligence Correlations</h3><p>Evidence-backed links across IOC, events, ATT&CK software, threat actors and campaigns</p></div><span className="correlationTotal">{correlationSummary.total.toLocaleString()} LINKS</span></div>
   <div className="correlationStats">{Object.entries(correlationSummary.by_type).map(([k,v])=><div key={k}><b>{v.toLocaleString()}</b><span>{k.replaceAll('_',' ').toUpperCase()}</span></div>)}</div>
   {correlations.length===0?<div className="empty">Correlations will appear after IOC and ATT&CK data have been collected.</div>:<div id="correlation-detail-list" className="correlationList">{correlations.map(x=><article key={x.id}><div className="correlationHead"><span>{x.type.replaceAll('_',' ').toUpperCase()}</span><b>{x.confidence}% CONFIDENCE</b></div><div className="correlationGraph"><div><small>IOC</small><code>{x.ioc||'—'}</code>{x.malware&&<small>{x.malware}</small>}</div><div className="correlationArrow">↔</div><div><small>{x.attack_type||'EVENT'}</small><strong>{x.attack_id?x.attack_id+' · ':''}{x.attack_name||x.event_title||'—'}</strong>{x.event_title&&x.attack_name&&<small>{x.event_title}</small>}</div></div><div className="evidenceSummary"><b>{evidenceSummary(x.evidence).method}</b><p>{evidenceSummary(x.evidence).interpretation}</p><details><summary>Evidence provenance and STIX references</summary><pre>{evidenceSummary(x.evidence).detail}</pre></details></div><div className="correlationLinks">{x.event_url&&<a href={x.event_url} target="_blank" rel="noreferrer">Open event ↗</a>}{x.attack_url&&<a href={x.attack_url} target="_blank" rel="noreferrer">MITRE reference ↗</a>}</div></article>)}</div>}
    <p className="attackFoot">Exact IOC-to-event matches and explicit CVE overlaps are evidence matches. Actor and campaign links require an exact IOC malware-family-to-ATT&CK software name/alias match plus official STIX relationships. These are contextual associations, never attribution. The graph API is available at /api/intelligence/graph.</p>
   </section>
   </>}
   {activeView==='reports' && <ExecutiveReports />}
   {activeView==='sources' && <>
   <CollectorHealth />
   </>}
  <footer><span>CYBERPULSE · PUBLIC THREAT INTELLIGENCE</span><span>Data from third-party sources · Verify before acting</span></footer>
 </main>
  </div>
}
type GraphNode={id:string;type:string;label:string;external_id?:string|null;url?:string|null;ioc_type?:string;malware?:string|null;reputation_score?:number|null;source?:string;reference?:string|null;aliases?:string[];stix_id?:string;published_at?:string|null};
type GraphEdge={id:string;source:string;target:string;relationship:string;confidence:number;evidence:Record<string,unknown>};
type GraphData={nodes:GraphNode[];edges:GraphEdge[];total_nodes:number;total_edges:number;limit:number;note:string};
function GraphExplorer({initialQuery=''}:{initialQuery?:string}){
 const [data,setData]=useState<GraphData>({nodes:[],edges:[],total_nodes:0,total_edges:0,limit:1200,note:''});
 const [query,setQuery]=useState(initialQuery),[kind,setKind]=useState('all'),[selected,setSelected]=useState(''),[edgeSelected,setEdgeSelected]=useState('');
 const [busy,setBusy]=useState(true),[failed,setFailed]=useState(false),[failureReason,setFailureReason]=useState(''),[reload,setReload]=useState(0);
 useEffect(()=>{let active=true;const timer=setTimeout(async()=>{setBusy(true);try{const p=new URLSearchParams({limit:'1200'});if(query.trim())p.set('q',query.trim());const r=await fetch(`/api/knowledge-graph/graph?${p.toString()}`);if(!r.ok){const detail=(await r.text()).slice(0,240);throw new Error(`HTTP ${r.status}${detail?` · ${detail}`:''}`)}const d=await r.json();if(active){setData(d);setFailed(false);setFailureReason('');setSelected('');setEdgeSelected('')}}catch(error){if(active){setFailed(true);setFailureReason(error instanceof Error?error.message:'Unknown request failure')}}finally{if(active)setBusy(false)}},250);return()=>{active=false;clearTimeout(timer)}},[query,reload]);
 const visible=data.nodes.filter(n=>kind==='all'||n.type===kind);
 const visibleIds=new Set(visible.map(n=>n.id));
 const edges=data.edges.filter(e=>visibleIds.has(e.source)&&visibleIds.has(e.target));
 const chosen=data.nodes.find(n=>n.id===selected);
 const selectedEdge=data.edges.find(e=>e.id===edgeSelected);
 const groups=['ioc','malware','tool','intrusion-set','campaign','event','vulnerability','asset','attack-pattern'];
 const positions:Record<string,{x:number;y:number}>={};
 const xFor=(type:string)=>({ioc:90,asset:90,malware:330,tool:330,event:330,vulnerability:570,'intrusion-set':570,campaign:810,'attack-pattern':570}[type]||570);
 const yCounts:Record<string,number>={};
 visible.forEach(n=>{const x=xFor(n.type);const idx=yCounts[n.type]||0;yCounts[n.type]=idx+1;positions[n.id]={x,y:62+idx*88}});
 const maxY=Math.max(300,...Object.values(yCounts).map(v=>62+Math.max(0,v-1)*88+55));
 return <section className="graphPanel">
  <div className="toolbar"><div><h3>Interactive Intelligence Graph</h3><p>Explore evidence paths from an IOC to malware, threat actors, campaigns, events and ATT&CK techniques.</p></div><span className="correlationTotal">{data.total_nodes} NODES · {data.total_edges} EDGES</span></div>
  <div className="graphControls"><input aria-label="Search graph" placeholder="Find IOC, malware, actor, campaign, CVE…" value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Graph node type" value={kind} onChange={e=>{setKind(e.target.value);setSelected('');setEdgeSelected('')}}><option value="all">All node types</option>{groups.map(g=><option key={g} value={g}>{g.replaceAll('-',' ')}</option>)}</select><button onClick={()=>{setQuery('');setKind('all');setSelected('');setEdgeSelected('')}}>Reset graph</button></div>
  {failed?<div className="error graphFailure"><b>Graph API request failed</b><p>{failureReason||'No diagnostic detail returned.'}</p><button type="button" onClick={()=>setReload(value=>value+1)}>Retry graph request</button><small>The rest of CyberPulse remains accessible. Check the API container logs for server-side details.</small></div>:busy?<div className="empty">Loading intelligence graph…</div>:visible.length===0?<div className="empty">No graph relationships match this search. Try an IOC or malware family collected by the feeds.</div>:<div className="graphLayout">
   <div className="graphCanvas"><div className="graphLegend"><span>IOC</span><span>Malware / tool</span><span>Threat actor</span><span>Campaign</span><span>Event / technique</span></div>
    <svg viewBox={`0 0 920 ${maxY}`} role="img" aria-label="Evidence relationship graph">
     {edges.map(e=>{const a=positions[e.source],b=positions[e.target];if(!a||!b)return null;return <g key={e.id} onClick={()=>{setEdgeSelected(e.id);setSelected('')}} className="graphEdge"><line x1={a.x+58} y1={a.y} x2={b.x-58} y2={b.y}/><text x={(a.x+b.x)/2} y={(a.y+b.y)/2-7}>{e.relationship.replaceAll('_',' ').slice(0,24)}</text></g>})}
     {visible.map(n=>{const p=positions[n.id];return <g key={n.id} onClick={()=>{setSelected(n.id);setEdgeSelected('')}} className={`graphNode graphNode-${n.type} ${selected===n.id?'isSelected':''}`}><rect x={p.x-62} y={p.y-25} width="124" height="50" rx="8"/><text x={p.x} y={p.y-3}>{n.type.replaceAll('-',' ').toUpperCase().slice(0,18)}</text><text x={p.x} y={p.y+13} className="graphNodeLabel">{n.label.length>19?n.label.slice(0,18)+'…':n.label}</text></g>})}
    </svg>
   </div>
   <aside className="graphInspector"><h4>{selectedEdge?'Selected relationship':chosen?'Selected node':'Explore the graph'}</h4>
    {chosen?<><b>{chosen.label}</b><small>{chosen.type.replaceAll('-',' ').toUpperCase()} {chosen.external_id||chosen.ioc_type||''}</small>{chosen.malware&&<p>Malware family: {chosen.malware}</p>}{chosen.reputation_score!==null&&chosen.reputation_score!==undefined&&<p>Reputation: {chosen.reputation_score.toFixed(1)}/100</p>}{chosen.aliases&&chosen.aliases.length>0&&<p>Aliases: {chosen.aliases.join(', ')}</p>}{chosen.source&&<p>Source: {chosen.source}</p>}{chosen.url&&<a href={chosen.url} target="_blank" rel="noreferrer">Open source reference ↗</a>}{chosen.reference&&<a href={chosen.reference} target="_blank" rel="noreferrer">IOC reference ↗</a>}<p className="graphHint">Connected relationships: {edges.filter(e=>e.source===chosen.id||e.target===chosen.id).length}</p></>:selectedEdge?<><b>{selectedEdge.relationship}</b><p>Evidence confidence: {selectedEdge.confidence}%</p><pre>{JSON.stringify(selectedEdge.evidence,null,2)}</pre></>:<p>Select a node or connecting line to inspect its evidence and provenance.</p>}
    <div className="graphNodeList"><b>Visible nodes ({visible.length})</b>{visible.slice(0,40).map(n=><button key={n.id} onClick={()=>{setSelected(n.id);setEdgeSelected('')}}>{n.type}: {n.label}</button>)}</div>
   </aside>
  </div>}
  <p className="attackFoot">{data.note} Confidence values are heuristic evidence-strength indicators, not statistical probabilities. Display is capped at {data.limit} correlation records.</p>
 </section>;
}

function Stat({label,value,onClick}:{label:string;value:string|number;onClick:()=>void}){return <button type="button" className="stat statClickable" onClick={onClick} aria-label={`Open ${label.toLowerCase()} details: ${value.toLocaleString()}`}><span>{label}</span><strong>{value.toLocaleString()}</strong><small>OPEN DETAILS ↗</small></button>}

function evidenceSummary(raw:string){
 try{
  const e=JSON.parse(raw);
  return {method:String(e.method||'Recorded evidence').replaceAll('_',' '),interpretation:e.interpretation||'Evidence recorded by the correlation engine.',detail:JSON.stringify(e,null,2)};
 }catch{return {method:'Recorded evidence',interpretation:raw,detail:raw};}
}
function strip(s:string){return s.replace(/<[^>]*>/g,' ').replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').trim()}
