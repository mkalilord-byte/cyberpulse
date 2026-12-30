import {useEffect,useState} from 'react';

type IOC={id:number;value:string;type:string;source:string;threat_type:string;malware:string|null;reputation_score:number|null;confidence_score:number|null;freshness_score:number|null;source_count:number;first_seen:string|null;last_seen:string|null;reference:string|null;tags:string[]};
type EventItem={id:number;title:string;summary:string;source:string;category:string;url:string;published_at:string|null;collected_at:string|null;external_id:string|null;severity:string;cvss:number|null;epss:number|null};
type Entity={stix_id:string;id:string|null;type:string;name:string;description:string;aliases:string[];url:string|null;modified_at:string|null};
type SearchData={query:string;iocs:IOC[];events:EventItem[];entities:Entity[];counts:{iocs:number;events:number;entities:number};limitations:string[]};
type TimelineItem={timestamp:string|null;kind:string;title:string;detail:string;source:string;url:string|null;event_id:number|null;ioc_id:number|null;confidence:number|null};
type Timeline={items:TimelineItem[];total:number;note:string};
type Profile=Record<string,unknown>;

function date(value:string|null|undefined){return value?new Date(value).toLocaleString():'Date not supplied'}
function saveFile(name:string,content:string,type:string){const blob=new Blob([content],{type});const url=URL.createObjectURL(blob);const anchor=document.createElement('a');anchor.href=url;anchor.download=name;document.body.appendChild(anchor);anchor.click();anchor.remove();URL.revokeObjectURL(url)}
function clean(value:unknown){return typeof value==='string'?value.replace(/<[^>]*>/g,' ').replace(/&nbsp;/g,' ').trim():''}

export default function ThreatHunting(){
 const [query,setQuery]=useState('');
 const [data,setData]=useState<SearchData|null>(null);
 const [profile,setProfile]=useState<Profile|null>(null);
 const [profileTitle,setProfileTitle]=useState('');
 const [timeline,setTimeline]=useState<Timeline|null>(null);
 const [busy,setBusy]=useState(false),[profileBusy,setProfileBusy]=useState(false),[error,setError]=useState('');
 const [reportBusy,setReportBusy]=useState(false);
 async function search(term=query){
  if(term.trim().length<2){setError('Enter at least two characters to start an investigation.');return}
  setBusy(true);setError('');setProfile(null);setTimeline(null);
  try{const r=await fetch('/api/investigations/search?q='+encodeURIComponent(term.trim())+'&limit=30');if(!r.ok)throw new Error('Search API returned '+r.status);setData(await r.json())}
  catch(e){setError(e instanceof Error?e.message:'Investigation search failed')}
  finally{setBusy(false)}
 }
 async function openIOC(item:IOC){
  setProfileBusy(true);setProfileTitle('IOC investigation · '+item.value);setError('');
  try{const r=await fetch('/api/investigations/ioc/'+item.id);if(!r.ok)throw new Error('IOC profile unavailable');const p=await r.json();setProfile(p);const t=await fetch('/api/investigations/timeline?ioc_id='+item.id+'&limit=100');if(t.ok)setTimeline(await t.json())}
  catch(e){setError(e instanceof Error?e.message:'Unable to load IOC investigation')}
  finally{setProfileBusy(false)}
 }
 async function openEntity(item:Entity){
  setProfileBusy(true);setProfileTitle('Entity investigation · '+item.name);setError('');
  try{const r=await fetch('/api/investigations/entity/'+encodeURIComponent(item.stix_id));if(!r.ok)throw new Error('Entity profile unavailable');const p=await r.json();setProfile(p);const t=await fetch('/api/investigations/timeline?stix_id='+encodeURIComponent(item.stix_id)+'&limit=100');if(t.ok)setTimeline(await t.json())}
  catch(e){setError(e instanceof Error?e.message:'Unable to load entity investigation')}
  finally{setProfileBusy(false)}
 }
 async function exportReport(){
  if(query.trim().length<2)return;
  setReportBusy(true);setError('');
  try{const r=await fetch('/api/investigations/report?q='+encodeURIComponent(query.trim())+'&limit=50');if(!r.ok)throw new Error('Report generation failed');const report=await r.json();const safe=query.trim().replace(/[^a-z0-9._-]+/gi,'_').slice(0,60)||'investigation';saveFile('cyberpulse-investigation-'+safe+'.json',JSON.stringify(report,null,2),'application/json')}
  catch(e){setError(e instanceof Error?e.message:'Unable to export investigation report')}
  finally{setReportBusy(false)}
 }
 useEffect(()=>{if(!data)return;const t=window.setTimeout(()=>{if(query.trim().length>=2&&query!==data.query)search(query)},500);return()=>window.clearTimeout(t)},[query]);
 const findings=profile?.ioc as IOC|undefined;
 const entity=profile?.entity as Entity|undefined;
 const correlations=(profile?.correlations as Array<Record<string,unknown>>|undefined)||[];
 const events=(profile?.events as EventItem[]|undefined)||[];
 const iocs=(profile?.iocs as IOC[]|undefined)||[];
 const observations=(profile?.observations as Array<Record<string,unknown>>|undefined)||[];
 const relationships=(profile?.documented_relationships as Array<Record<string,unknown>>|undefined)||[];
 const related=(profile?.related_entities as Entity[]|undefined)||[];
 return <section className="huntPanel">
  <div className="toolbar"><div><h3>Threat Hunting & Investigation Workspace</h3><p>Pivot across public CTI records, inspect provenance and assemble an evidence-led investigation.</p></div><span className="correlationTotal">READ-ONLY CTI</span></div>
  <div className="huntSearch"><input aria-label="Investigation search" placeholder="IOC, IP, domain, URL, hash, malware, actor, campaign or CVE…" value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>{if(e.key==='Enter')search()}}/><button disabled={busy||query.trim().length<2} onClick={()=>search()}>{busy?'Searching…':'Investigate'}</button><button className="secondary" disabled={reportBusy||query.trim().length<2} onClick={exportReport}>{reportBusy?'Preparing…':'Export report JSON'}</button></div>
  {error&&<div className="error">{error}</div>}
  {data&&<><div className="huntStats"><div><b>{data.counts.iocs}</b><span>IOC MATCHES</span></div><div><b>{data.counts.events}</b><span>EVENTS</span></div><div><b>{data.counts.entities}</b><span>ACTORS / CAMPAIGNS / SOFTWARE</span></div></div>
   <div className="huntColumns">
    <div className="huntResults"><h4>Indicators of compromise</h4>{data.iocs.length===0?<p className="empty">No IOC matches for this search.</p>:data.iocs.map(x=><article key={x.id}><div className="huntResultHead"><b>{x.value}</b><span>{x.type}</span></div><p>{x.threat_type} {x.malware?'· '+x.malware:''}</p><small>Reputation {x.reputation_score===null?'unscored':x.reputation_score+'/100'} · {x.source_count} source(s) · {x.source}</small><button onClick={()=>openIOC(x)}>Investigate IOC →</button></article>)}</div>
    <div className="huntResults"><h4>Threat actors, campaigns & software</h4>{data.entities.length===0?<p className="empty">No ATT&CK/TAXII entity matches.</p>:data.entities.map(x=><article key={x.stix_id}><div className="huntResultHead"><b>{x.name}</b><span>{x.type}</span></div><p>{clean(x.description).slice(0,220)}</p><small>{x.id||x.stix_id}</small><button onClick={()=>openEntity(x)}>Investigate entity →</button></article>)}</div>
   </div>
   <div className="huntResults huntEvents"><h4>Related public intelligence events</h4>{data.events.length===0?<p className="empty">No event matches for this search.</p>:data.events.map(x=><article key={x.id}><div className="huntResultHead"><b>{x.title}</b><span>{x.category}</span></div><p>{clean(x.summary).slice(0,260)}</p><small>{x.source} · {date(x.published_at||x.collected_at)} · CVSS {x.cvss??'—'} · EPSS {x.epss===null?'—':(x.epss*100).toFixed(2)+'%'}</small>{x.url&&<a href={x.url} target="_blank" rel="noreferrer">Open source reference ↗</a>}</article>)}</div>
   <div className="huntCaveat">{data.limitations.map((x,i)=><p key={i}>{x}</p>)}</div>
  </>}
  {profileBusy&&<div className="empty">Loading investigation evidence…</div>}
  {profile&&!profileBusy&&<section className="huntProfile"><div className="toolbar"><div><h3>{profileTitle}</h3><p>Evidence and source provenance associated with the selected object.</p></div><button className="secondary" onClick={()=>{setProfile(null);setTimeline(null)}}>Close investigation</button></div>
   {findings&&<><div className="huntSummaryGrid"><div><small>TYPE</small><b>{findings.type}</b></div><div><small>REPUTATION</small><b>{findings.reputation_score??'Unscored'}</b></div><div><small>CONFIDENCE</small><b>{findings.confidence_score??'Unassessed'}</b></div><div><small>SOURCE COUNT</small><b>{findings.source_count}</b></div></div><p className="huntAssessment">{String(profile.assessment||'')}</p><h4>Source observations</h4>{observations.length?observations.map((o,i)=><article className="huntEvidence" key={i}><b>{String(o.source||'Source')}</b><span>Observed {date(o.observed_at as string|null)}</span><small>Confidence {String(o.confidence??'not supplied')} · First seen {date(o.first_seen as string|null)} · Last seen {date(o.last_seen as string|null)}</small>{o.reference&&<a href={String(o.reference)} target="_blank" rel="noreferrer">Source reference ↗</a>}</article>):<p className="empty">No per-source observation records.</p>}</>}
   {entity&&<><div className="huntEntity"><small>{entity.type.toUpperCase()} · {entity.id||entity.stix_id}</small><h4>{entity.name}</h4><p>{clean(entity.description)}</p>{entity.aliases?.length>0&&<p>Aliases: {entity.aliases.join(', ')}</p>}{entity.url&&<a href={entity.url} target="_blank" rel="noreferrer">Framework reference ↗</a>}</div><p className="huntAssessment">{String(profile.assessment||'')}</p><h4>Documented STIX relationships</h4>{relationships.map((x,i)=><article className="huntEvidence" key={i}><b>{String(x.relationship)}</b><small>{String(x.source_ref)} → {String(x.target_ref)}</small><p>{String(x.description||'')}</p></article>)}<h4>Related framework entities</h4>{related.map(x=><p key={x.stix_id}>{x.type}: {x.name}</p>)}</>}
   <h4>Evidence-backed CyberPulse correlations ({correlations.length})</h4>{correlations.length?correlations.map((x,i)=><article className="huntEvidence" key={i}><div className="huntResultHead"><b>{String(x.type)}</b><span>{String(x.confidence)}% evidence score</span></div><p>{String(x.evidence||'')}</p><small>{String(x.ioc||'')} {x.event?'↔ '+String(x.event):''} {x.entity?'↔ '+String(x.entity):''}</small></article>):<p className="empty">No stored CyberPulse telemetry correlations for this object.</p>}
   <h4>Linked public events ({events.length})</h4>{events.map(x=><article className="huntEvidence" key={x.id}><b>{x.title}</b><small>{x.source} · {date(x.published_at||x.collected_at)}</small>{x.url&&<a href={x.url} target="_blank" rel="noreferrer">Open event ↗</a>}</article>)}
   {iocs.length>0&&<><h4>Linked indicators ({iocs.length})</h4>{iocs.map(x=><article className="huntEvidence" key={x.id}><b>{x.value}</b><small>{x.type} · Reputation {x.reputation_score??'unscored'}</small></article>)}</>}
   {timeline&&<><h4>Evidence timeline ({timeline.total})</h4><p className="huntAssessment">{timeline.note}</p><div className="huntTimeline">{timeline.items.map((x,i)=><article key={i}><i/><div><small>{date(x.timestamp)} · {x.source} · {x.kind.replaceAll('_',' ')}</small><b>{x.title}</b><p>{clean(x.detail)}</p>{x.url&&<a href={x.url} target="_blank" rel="noreferrer">Reference ↗</a>}</div></article>)}</div></>}
  </section>}
  <p className="attackFoot">Investigations are read-only and use currently stored evidence. Shared infrastructure, temporal proximity, malware labels and framework relationships are not treated as proof of attribution, compromise or causality.</p>
 </section>;
}
