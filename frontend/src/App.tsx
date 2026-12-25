import {useEffect,useState} from 'react';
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
 const [category,setCategory]=useState('all'),[source,setSource]=useState(''),[severity,setSeverity]=useState(''),[q,setQ]=useState(''),[fromDate,setFromDate]=useState(''),[toDate,setToDate]=useState('');
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 async function load(){
  try{
   const params=new URLSearchParams({limit:'100'});
   if(category!=='all')params.set('category',category);
   if(source.trim())params.set('source',source.trim());
   if(severity)params.set('severity',severity);
   if(q.trim())params.set('q',q.trim());
   if(fromDate)params.set('from_date',fromDate);
   if(toDate)params.set('to_date',toDate);
   const iocParams=new URLSearchParams({limit:'100'});
   if(iocQuery.trim())iocParams.set('q',iocQuery.trim());
   if(iocType!=='all')iocParams.set('ioc_type',iocType);
   if(iocSource)iocParams.set('source',iocSource);
   if(iocMalware.trim())iocParams.set('malware',iocMalware.trim());
   const [s,e,src,as,at,io,ios,co,cos,rs,ac,ca]=await Promise.all([fetch(`${API}/summary`),fetch(`${API}/events?${params.toString()}`),fetch(`${API}/sources`),fetch(`${API}/attack/summary`),fetch(`${API}/attack/techniques?limit=8&q=${encodeURIComponent(attackQuery)}`),fetch(`${API}/iocs?${iocParams.toString()}`),fetch(`${API}/iocs/summary`),fetch(`${API}/correlations?limit=100`),fetch(`${API}/correlations/summary`),fetch(`${API}/iocs/reputation/summary`),fetch(`${API}/attack/actors?limit=100&q=${encodeURIComponent(actorQuery)}`),fetch(`${API}/attack/campaigns?limit=100&q=${encodeURIComponent(actorQuery)}`)]);
   if(!s.ok||!e.ok||!src.ok||!as.ok||!at.ok||!io.ok||!ios.ok||!co.ok||!cos.ok||!rs.ok||!ac.ok||!ca.ok)throw new Error('API unavailable');
   setSummary(await s.json());setEvents(await e.json());setSources(await src.json());setAttack(await as.json());setTechniques(await at.json());setIocs(await io.json());setIocSummary(await ios.json());setCorrelations(await co.json());setCorrelationSummary(await cos.json());setReputationSummary(await rs.json());setActors(await ac.json());setCampaigns(await ca.json());setError('');
  }catch{setError('Unable to reach CyberPulse API. Check that the services are running.')}
  finally{setLoading(false)}
 }
 useEffect(()=>{setLoading(true);const timer=setTimeout(()=>{load()},350);const refresh=setInterval(()=>{load()},60000);return()=>{clearTimeout(timer);clearInterval(refresh)}},[category,source,severity,q,fromDate,toDate,attackQuery,iocQuery,iocType,iocSource,iocMalware,actorQuery]);
 function resetFilters(){setCategory('all');setSource('');setSeverity('');setQ('');setFromDate('');setToDate('')}
 return <main>
  <header><div className="brand"><div className="logo">C</div><div><h1>CyberPulse</h1><p>GLOBAL CYBER THREAT INTELLIGENCE</p></div></div><div className="live"><i/> PUBLIC INTELLIGENCE FEED <span>·</span> REFRESH 60s</div></header>
  <section className="hero"><div><div className="eyebrow">GLOBAL THREAT SITUATION</div><h2>Understand the threat.<br/><em>Stay ahead of it.</em></h2><p>Aggregated cybersecurity intelligence from public and community sources.</p></div><div className="heroTag">OPEN SOURCE INTELLIGENCE<br/><b>OSINT · CTI · VULNERABILITY INTEL</b></div></section>
  <section className="stats"><Stat label="TOTAL EVENTS" value={summary.total_events}/><Stat label="PUBLISHED TODAY" value={summary.published_today}/><Stat label="CISA KEV ENTRIES" value={summary.kev_entries}/><Stat label="CONNECTED SOURCES" value={summary.connected_sources}/></section>
  <section className="toolbar"><div><h3>Threat intelligence feed</h3><p>Search, filter and correlate public threat intelligence</p></div></section>
  <section className="filters">
   <input aria-label="Search intelligence" placeholder="Search CVE, vendor, product or keyword…" value={q} onChange={e=>setQ(e.target.value)}/>
   <select aria-label="Category" value={category} onChange={e=>setCategory(e.target.value)}><option value="all">All categories</option><option value="news">Cyber news</option><option value="vulnerability">Vulnerabilities</option></select>
   <input aria-label="Source" placeholder="Source…" value={source} onChange={e=>setSource(e.target.value)}/>
   <select aria-label="CVSS severity" value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
   <label>From <input type="date" value={fromDate} onChange={e=>setFromDate(e.target.value)}/></label>
   <label>To <input type="date" value={toDate} onChange={e=>setToDate(e.target.value)}/></label>
   <button onClick={resetFilters}>Reset</button>
  </section>
  <div className="resultMeta">{events.length} results shown · maximum 100 per query</div>
  {error&&<div className="error">{error}</div>}
  {loading?<div className="empty">Loading intelligence…</div>:events.length===0?<div className="empty">No events match the selected filters.</div>:<section className="feed">{events.map(e=><article key={e.id}>
   <div className="eventTop"><span className={'tag '+e.category}>{e.category}</span><span className="source">{e.source}</span><span className="date">{e.published_at?new Date(e.published_at).toLocaleString():'Date not supplied'}</span></div>
   <h4><a href={e.url} target="_blank" rel="noreferrer">{e.title} ↗</a></h4><p>{strip(e.summary)}</p>
   <div className="eventBottom"><span>Confidence: {e.confidence}</span><span>CVSS: {e.cvss_score!==null?`${e.cvss_score.toFixed(1)} · ${(e.cvss_severity||'unrated').toUpperCase()}`:'Not available'}</span><span>EPSS: {e.epss_score!==null?`${(e.epss_score*100).toFixed(2)}% · Pctl ${e.epss_percentile!==null?(e.epss_percentile*100).toFixed(1)+'%':'—'}`:'Not available'}</span><span>Severity: {e.severity==='unknown'?'Not assessed':e.severity}</span>{e.risk.score!==null&&<span className={'risk risk-'+e.risk.level}>CYBER RISK {e.risk.score.toFixed(1)}/100 · {e.risk.coverage}% DATA</span>}{e.exploitation_status==='known_exploited'&&<span className="exploitation">Known exploited · CISA KEV</span>}{e.correlation_count>1&&<span className="correlation">CVE correlation · {e.correlation_count} records</span>}</div>
  </article>)}</section>}
  <section className="attackPanel">
   <div className="toolbar"><div><h3>MITRE ATT&CK Enterprise</h3><p>Adversary tactics, techniques and documented relationships · STIX 2.1</p></div><a className="attackSource" href="https://attack.mitre.org/" target="_blank" rel="noreferrer">MITRE ATT&CK ↗</a></div>
   <div className="attackStats"><div><b>{(attack.objects['attack-pattern']||0).toLocaleString()}</b><span>TECHNIQUES</span></div><div><b>{(attack.objects['x-mitre-tactic']||0).toLocaleString()}</b><span>TACTICS</span></div><div><b>{(attack.objects['intrusion-set']||0).toLocaleString()}</b><span>GROUPS</span></div><div><b>{attack.relationships.toLocaleString()}</b><span>RELATIONSHIPS</span></div></div>
   <input className="attackSearch" aria-label="Search ATT&CK techniques" placeholder="Search technique name or ID (e.g. T1059)…" value={attackQuery} onChange={e=>setAttackQuery(e.target.value)}/>
   <div className="attackList">{techniques.map(t=><article key={t.external_id||t.name}><div><b>{t.external_id||'ATT&CK'}</b><span>{t.platforms.slice(0,4).join(' · ')}</span></div><h4>{t.url?<a href={t.url} target="_blank" rel="noreferrer">{t.name} ↗</a>:t.name}</h4><p>{strip(t.description).slice(0,260)}{t.description.length>260?'…':''}</p><small>{t.tactics.join(' · ')||'Tactic not specified'}</small></article>)}</div>
   <p className="attackFoot">Dataset: MITRE ATT&CK Enterprise · {attack.source}. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Technique mappings are framework data, not automatic attribution of CyberPulse news events.</p>
  </section>
  <section className="attackPanel">
   <div className="toolbar"><div><h3>MITRE ATT&CK Enterprise</h3><p>Adversary tactics, techniques and documented relationships · STIX 2.1</p></div><a className="attackSource" href="https://attack.mitre.org/" target="_blank" rel="noreferrer">MITRE ATT&CK ↗</a></div>
   <div className="attackStats"><div><b>{(attack.objects['attack-pattern']||0).toLocaleString()}</b><span>TECHNIQUES</span></div><div><b>{(attack.objects['x-mitre-tactic']||0).toLocaleString()}</b><span>TACTICS</span></div><div><b>{(attack.objects['intrusion-set']||0).toLocaleString()}</b><span>GROUPS</span></div><div><b>{attack.relationships.toLocaleString()}</b><span>RELATIONSHIPS</span></div></div>
   <input className="attackSearch" aria-label="Search ATT&CK techniques" placeholder="Search technique name or ID (e.g. T1059)…" value={attackQuery} onChange={e=>setAttackQuery(e.target.value)}/>
   <div className="attackList">{techniques.map(t=><article key={t.external_id||t.name}><div><b>{t.external_id||'ATT&CK'}</b><span>{t.platforms.slice(0,4).join(' · ')}</span></div><h4>{t.url?<a href={t.url} target="_blank" rel="noreferrer">{t.name} ↗</a>:t.name}</h4><p>{strip(t.description).slice(0,260)}{t.description.length>260?'…':''}</p><small>{t.tactics.join(' · ')||'Tactic not specified'}</small></article>)}</div>
   <p className="attackFoot">Dataset: MITRE ATT&CK Enterprise · {attack.source}. Technique mappings are framework data, not automatic attribution of CyberPulse news events.</p>
  </section>
  <section className="iocPanel">
   <div className="toolbar"><div><h3>IOC Intelligence</h3><p>Malware-associated indicators from abuse.ch · verify before operational use</p></div><a className="attackSource" href="https://abuse.ch/" target="_blank" rel="noreferrer">abuse.ch ↗</a></div>
   <div className="iocStats"><div><b>{iocSummary.total.toLocaleString()}</b><span>INDICATORS</span></div><div><b>{reputationSummary.average_score!==null?reputationSummary.average_score.toFixed(1):'—'}</b><span>AVG REPUTATION</span></div><div><b>{reputationSummary.high.toLocaleString()}</b><span>SCORE ≥75</span></div><div><b>{reputationSummary.critical.toLocaleString()}</b><span>SCORE ≥90</span></div>{['ip','domain','url','md5','sha1','sha256'].map(k=><div key={k}><b>{(iocSummary.by_type[k]||0).toLocaleString()}</b><span>{k.toUpperCase()}</span></div>)}</div>
   <div className="iocFilters"><input aria-label="Search IOC" placeholder="Search IOC, malware or tag…" value={iocQuery} onChange={e=>setIocQuery(e.target.value)}/><select aria-label="IOC type" value={iocType} onChange={e=>setIocType(e.target.value)}><option value="all">All indicator types</option>{['ip','domain','url','md5','sha1','sha256','hash'].map(x=><option key={x} value={x}>{x.toUpperCase()}</option>)}</select><select aria-label="IOC source" value={iocSource} onChange={e=>setIocSource(e.target.value)}><option value="">All IOC sources</option><option value="ThreatFox">ThreatFox</option><option value="URLhaus">URLhaus</option></select><input aria-label="Malware family" placeholder="Malware family…" value={iocMalware} onChange={e=>setIocMalware(e.target.value)}/></div>
   {iocs.length===0?<div className="empty">No IOCs collected yet. Configure THREATFOX_AUTH_KEY and URLHAUS_AUTH_KEY in .env, then restart the collector.</div>:<div className="iocList">{iocs.map(i=><article key={i.id}><div className="iocTop"><span className="iocType">{i.type.toUpperCase()}</span><span>{i.source}</span><span className="iocConfidence">{i.reputation_score!==null?'REPUTATION '+i.reputation_score.toFixed(1)+'/100':'Score pending'}</span></div><code>{i.ioc}</code><p>{i.malware||'Malware family not specified'} · {i.threat_type}</p><div className="iocScoreBar"><span style={{width:`${i.reputation_score||0}%`}}/></div><div className="iocMeta"><span>Feed confidence: {i.confidence_score!==null?i.confidence_score.toFixed(1):'—'}</span><span>Freshness: {i.freshness_score!==null?i.freshness_score.toFixed(1):'—'}</span><span>Sources: {i.source_count}</span><span>First seen: {i.first_seen?new Date(i.first_seen).toLocaleString():'—'}</span><span>Last seen: {i.last_seen?new Date(i.last_seen).toLocaleString():'—'}</span>{i.tags.length>0&&<span>{i.tags.slice(0,5).join(' · ')}</span>}{i.reference&&<a href={i.reference} target="_blank" rel="noreferrer">Reference ↗</a>}</div></article>)}</div>}
   <p className="attackFoot">Sources: ThreatFox and URLhaus by abuse.ch. IOC records are observations from external feeds, not confirmation of current compromise. Last update: {iocSummary.last_updated?new Date(iocSummary.last_updated).toLocaleString():'not yet available'}.</p>
  </section>

  <section className="actorPanel">
   <div className="toolbar"><div><h3>Threat Actors & Campaign Intelligence</h3><p>MITRE ATT&CK intrusion sets and campaign objects with documented STIX relationships</p></div><span className="correlationTotal">{actors.length} ACTORS · {campaigns.length} CAMPAIGNS</span></div>
   <input className="attackSearch" aria-label="Search actors and campaigns" placeholder="Search threat actor or campaign…" value={actorQuery} onChange={e=>setActorQuery(e.target.value)}/>
   <div className="actorColumns"><div><h4>Threat actors / intrusion sets</h4>{actors.length===0?<div className="empty">No actor records found in the current ATT&CK dataset.</div>:<div className="actorList">{actors.map(x=><article key={x.stix_id}><div className="actorTop"><b>{x.name}</b><span>{x.id||'ATT&CK group'}</span></div><p>{strip(x.description).slice(0,320)}{x.description.length>320?'…':''}</p><small>{x.relationship_count} documented relationships</small>{x.related_intelligence.length>0&&<div className="actorTags">{x.related_intelligence.slice(0,8).map((r,i)=><span key={i}>{r.type.replaceAll('-',' ')}: {r.name}</span>)}</div>}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">MITRE group reference ↗</a>}</article>)}</div>}</div><div><h4>Campaigns</h4>{campaigns.length===0?<div className="empty">No campaign objects are currently available in the ingested ATT&CK dataset.</div>:<div className="actorList">{campaigns.map(x=><article key={x.stix_id}><div className="actorTop"><b>{x.name}</b><span>{x.id||'Campaign'}</span></div><p>{strip(x.description).slice(0,320)}{x.description.length>320?'…':''}</p><small>{x.relationship_count} documented relationships{x.modified_at?' · Updated '+new Date(x.modified_at).toLocaleDateString():''}</small>{x.related_intelligence.length>0&&<div className="actorTags">{x.related_intelligence.slice(0,8).map((r,i)=><span key={i}>{r.type.replaceAll('-',' ')}: {r.name}</span>)}</div>}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">MITRE campaign reference ↗</a>}</article>)}</div>}</div></div>
   <p className="attackFoot">ATT&CK relationships are published framework knowledge, not attribution of CyberPulse events or IOC ownership.</p>
  </section>
  <section className="correlationPanel">
   <div className="toolbar"><div><h3>Intelligence Correlations</h3><p>Evidence-backed links across IOC, events, ATT&CK software, threat actors and campaigns</p></div><span className="correlationTotal">{correlationSummary.total.toLocaleString()} LINKS</span></div>
   <div className="correlationStats">{Object.entries(correlationSummary.by_type).map(([k,v])=><div key={k}><b>{v.toLocaleString()}</b><span>{k.replaceAll('_',' ').toUpperCase()}</span></div>)}</div>
   {correlations.length===0?<div className="empty">Correlations will appear after IOC and ATT&CK data have been collected.</div>:<div className="correlationList">{correlations.map(x=><article key={x.id}><div className="correlationHead"><span>{x.type.replaceAll('_',' ').toUpperCase()}</span><b>{x.confidence}% CONFIDENCE</b></div><div className="correlationGraph"><div><small>IOC</small><code>{x.ioc||'—'}</code>{x.malware&&<small>{x.malware}</small>}</div><div className="correlationArrow">↔</div><div><small>{x.attack_type||'EVENT'}</small><strong>{x.attack_id?x.attack_id+' · ':''}{x.attack_name||x.event_title||'—'}</strong>{x.event_title&&x.attack_name&&<small>{x.event_title}</small>}</div></div><div className="evidenceSummary"><b>{evidenceSummary(x.evidence).method}</b><p>{evidenceSummary(x.evidence).interpretation}</p><details><summary>Evidence provenance and STIX references</summary><pre>{evidenceSummary(x.evidence).detail}</pre></details></div><div className="correlationLinks">{x.event_url&&<a href={x.event_url} target="_blank" rel="noreferrer">Open event ↗</a>}{x.attack_url&&<a href={x.attack_url} target="_blank" rel="noreferrer">MITRE reference ↗</a>}</div></article>)}</div>}
   <p className="attackFoot">Exact IOC-to-event matches and explicit CVE overlaps are evidence matches. Actor and campaign links require an exact IOC malware-family-to-ATT&CK software name/alias match plus official STIX relationships. These are contextual associations, never attribution. The graph API is available at /api/intelligence/graph.</p>
  </section>
  <section className="sourcePanel"><div className="toolbar"><div><h3>Data source health</h3><p>Latest collector execution status. A source appears after its first run.</p></div></div>
   {sources.length===0?<div className="empty">Collector telemetry will appear after the next collection cycle.</div>:<div className="sourceGrid">{sources.map(s=><article className="sourceCard" key={s.name}><div><b>{s.name}</b><span className={'status status-'+s.status}>{s.status}</span></div><small>Last run: {new Date(s.last_run).toLocaleString()}</small>{s.last_success&&<small>Last success: {new Date(s.last_success).toLocaleString()}</small>}{s.last_error&&<small className="sourceError">{s.last_error}</small>}</article>)}</div>}
  </section>
  <footer><span>CYBERPULSE · PUBLIC THREAT INTELLIGENCE</span><span>Data from third-party sources · Verify before acting</span></footer>
 </main>
}
function Stat({label,value}:{label:string;value:string|number}){return <div className="stat"><span>{label}</span><strong>{value.toLocaleString()}</strong></div>}

function evidenceSummary(raw:string){
 try{
  const e=JSON.parse(raw);
  return {method:String(e.method||'Recorded evidence').replaceAll('_',' '),interpretation:e.interpretation||'Evidence recorded by the correlation engine.',detail:JSON.stringify(e,null,2)};
 }catch{return {method:'Recorded evidence',interpretation:raw,detail:raw};}
}
\nfunction strip(s:string){return s.replace(/<[^>]*>/g,' ').replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').trim()}
