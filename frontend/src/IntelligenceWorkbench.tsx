import {useEffect,useState} from 'react';

type Malware={stix_id:string;id:string|null;name:string;type:string;aliases:string[];description:string;url:string|null;ioc_count:number;iocs:{id:number;value:string;type:string;source:string;reputation_score:number|null;last_seen:string|null;reference:string|null}[];actors:{name:string;external_id:string|null;relationship:string;url:string|null}[];correlation_count:number};
type Campaign={stix_id:string;id:string|null;name:string;description:string;url:string|null;modified_at:string|null;related_intelligence:{type:string;name:string;external_id:string|null;url:string|null;relationship:string}[];events:{id:number;title:string;url:string;source:string;published_at:string|null}[];event_count:number;correlation_count:number;actor_count:number};
type Vulnerability={id:number;title:string;summary:string;url:string;source:string;published_at:string|null;cves:string[];cvss:number|null;cvss_severity:string|null;epss:number|null;epss_percentile:number|null;priority:{score:number|null;coverage:number;kev:boolean;method:string}};
type Chain={event_id:number;event:string;url:string;source:string;published_at:string|null;cves:string[];techniques:{id:string|null;name:string;url:string|null;tactics:string[];evidence:string;matched_cves:string[];confidence:string}[];sequence_semantics:string};
type Timeline={kind:string;id:string;title:string;description:string;timestamp:string|null;source:string;url:string|null;cves:string[]};
const API='/api/intelligence';
const date=(v:string|null)=>v?new Date(v).toLocaleString():'Date not supplied';
const clean=(s:string)=>s.replace(/<[^>]*>/g,' ').replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').trim();
export default function IntelligenceWorkbench(){
 const [query,setQuery]=useState('');
 const [malware,setMalware]=useState<Malware[]>([]);
 const [campaigns,setCampaigns]=useState<Campaign[]>([]);
 const [vulns,setVulns]=useState<Vulnerability[]>([]);
 const [chains,setChains]=useState<Chain[]>([]);
 const [timeline,setTimeline]=useState<Timeline[]>([]);
 const [summary,setSummary]=useState<Record<string,number>>({});
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 useEffect(()=>{let active=true;const timer=setTimeout(async()=>{
  setLoading(true);
  try{
   const p=encodeURIComponent(query.trim());
   const urls=[`${API}/summary`,`${API}/malware?limit=100&q=${p}`,`${API}/campaigns?limit=100&q=${p}`,`${API}/vulnerabilities?limit=100&q=${p}`,`${API}/attack-chains?limit=100&q=${p}`,`${API}/timeline?limit=200&q=${p}`];
   const responses=await Promise.all(urls.map(x=>fetch(x)));
   if(responses.some(x=>!x.ok))throw new Error('API error');
   const [s,m,c,v,a,t]=await Promise.all(responses.map(x=>x.json()));
   if(active){setSummary(s);setMalware(m);setCampaigns(c);setVulns(v.items||[]);setChains(a);setTimeline(t.items||[]);setError('')}
  }catch{if(active)setError('Intelligence APIs are temporarily unavailable.')}
  finally{if(active)setLoading(false)}
 },300);return()=>{active=false;clearTimeout(timer)}},[query]);
 return <section className="intelWorkbench">
  <div className="toolbar"><div><h3>Intelligence Operations Center</h3><p>Malware profiles, campaign context, vulnerability prioritization, attack-chain evidence and unified timeline.</p></div><span className="correlationTotal">INTELLIGENCE CORE</span></div>
  <div className="intelStats">{[['MALWARE / TOOLS',summary.malware_families],['CAMPAIGNS',summary.campaigns],['VULNERABILITY EVENTS',summary.vulnerability_events],['UNIQUE CVEs',summary.unique_cves],['IOCs',summary.ioc_count],['CORRELATIONS',summary.correlations]].map(([k,v])=><div key={String(k)}><b>{Number(v||0).toLocaleString()}</b><span>{k}</span></div>)}</div>
  <input className="intelSearch" aria-label="Search intelligence core" placeholder="Search malware, aliases, campaigns, CVEs, events or IOC…" value={query} onChange={e=>setQuery(e.target.value)}/>
  {error&&<div className="error">{error}</div>}
  {loading?<div className="empty">Loading intelligence workspace…</div>:<>
   <div className="intelColumns">
    <div className="intelBlock"><div className="intelHeading"><h4>Malware intelligence</h4><span>{malware.length} profiles</span></div>{malware.length===0?<p className="intelEmpty">No malware/tool objects match this query.</p>:malware.slice(0,30).map(x=><article key={x.stix_id}><div className="intelItemHead"><b>{x.name}</b><span>{x.id||x.type}</span></div><p>{clean(x.description).slice(0,240)}{x.description.length>240?'…':''}</p>{x.aliases.length>0&&<small>Aliases: {x.aliases.slice(0,8).join(', ')}</small>}<div className="intelPills"><span>{x.ioc_count} linked IOCs</span><span>{x.actors.length} actor links</span><span>{x.correlation_count} correlations</span></div>{x.iocs.slice(0,5).map(i=><div className="intelIOC" key={i.id}><code>{i.value}</code><span>{i.type} · {i.reputation_score===null?'unscored':i.reputation_score+'/100'}</span></div>)}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}</article>)}</div>
    <div className="intelBlock"><div className="intelHeading"><h4>Campaign intelligence</h4><span>{campaigns.length} campaigns</span></div>{campaigns.length===0?<p className="intelEmpty">No campaign objects match this query.</p>:campaigns.slice(0,30).map(x=><article key={x.stix_id}><div className="intelItemHead"><b>{x.name}</b><span>{x.id||'Campaign'}</span></div><p>{clean(x.description).slice(0,240)}{x.description.length>240?'…':''}</p><div className="intelPills"><span>{x.actor_count} actors</span><span>{x.event_count} event links</span><span>{x.correlation_count} correlations</span></div>{x.related_intelligence.slice(0,8).map((r,i)=><small className="intelRelation" key={i}>{r.type.replaceAll('-',' ')} · {r.relationship}: {r.name}</small>)}{x.events.slice(0,4).map(e=><a className="intelEventLink" key={e.id} href={e.url} target="_blank" rel="noreferrer">{e.title} ↗</a>)}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}</article>)}</div>
   </div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Vulnerability intelligence & prioritization</h4><span>{vulns.length} records shown</span></div>{vulns.length===0?<p className="intelEmpty">No vulnerability events match this query.</p>:<div className="intelVulns">{vulns.slice(0,50).map(v=><article key={v.id}><div className="intelItemHead"><b>{v.title}</b><span className={v.priority.kev?'intelKEV':''}>{v.priority.kev?'CISA KEV':'PUBLIC INTEL'}</span></div><div className="intelPills">{v.cves.map(c=><code key={c}>{c}</code>)}<span>CVSS {v.cvss??'—'}</span><span>EPSS {v.epss===null?'—':(v.epss*100).toFixed(2)+'%'}</span><span>Priority {v.priority.score===null?'—':v.priority.score+'/100'}</span><span>Coverage {v.priority.coverage}%</span></div><p>{clean(v.summary).slice(0,220)}</p><small>{v.source} · {date(v.published_at)} · {v.priority.method}</small><a href={v.url} target="_blank" rel="noreferrer">Source ↗</a></article>)}</div>}<p className="attackFoot">Prioritization is a transparent heuristic over available CVSS, EPSS and CISA KEV data. It is not a probability or replacement for vulnerability assessment.</p></div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Attack-chain reconstruction</h4><span>{chains.length} event paths</span></div>{chains.length===0?<p className="intelEmpty">No event with explicit CVE-to-ATT&CK technique evidence found.</p>:chains.slice(0,40).map(x=><article key={x.event_id}><div className="intelItemHead"><b>{x.event}</b><span>{x.cves.join(', ')||'No CVE'}</span></div><small>{x.source} · {date(x.published_at)}</small>{x.techniques.length===0?<p>No direct technique evidence linked to the event CVEs.</p>:<div className="chainSteps">{x.techniques.map((t,i)=><div key={t.id||t.name}><span>{i+1}</span><section><b>{t.id} · {t.name}</b><small>{t.tactics.join(' · ')||'Tactic not specified'} · {t.matched_cves.join(', ')}</small>{t.url&&<a href={t.url} target="_blank" rel="noreferrer">ATT&CK ↗</a>}</section></div>)}</div>}<p className="intelCaveat">{x.sequence_semantics}</p><a href={x.url} target="_blank" rel="noreferrer">Open event ↗</a></article>)}</div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Unified intelligence timeline</h4><span>{timeline.length} observations</span></div>{timeline.length===0?<p className="intelEmpty">No timeline observations found.</p>:<div className="intelTimeline">{timeline.slice(0,100).map(x=><article key={x.id}><i className={'timelineDot dot-'+x.kind}/><small>{x.kind.toUpperCase()} · {date(x.timestamp)} · {x.source}</small><b>{x.title}</b><p>{clean(x.description)}</p>{x.url&&<a href={x.url} target="_blank" rel="noreferrer">Reference ↗</a>}</article>)}</div>}<p className="attackFoot">Timeline timestamps reflect source publication or observation time; they do not prove causal sequence.</p></div>
  </>}
 </section>;
}
