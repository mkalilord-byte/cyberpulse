import {useEffect,useState} from 'react';

type Assessment={
 score:number|null;level:string;assessed:boolean;direct_correlation_count:number;
 distinct_event_count:number;distinct_ioc_count:number;source_diversity:number;
 mean_recorded_correlation_confidence:number|null;reasons:string[];interpretation:string;exclusions:string[];
};
type ActorSummary={
 stix_id:string;external_id:string|null;name:string;aliases:string[];url:string|null;
 related_campaign_count:number;malware_count:number;tool_count:number;technique_count:number;
 event_count:number;ioc_count:number;last_observed:string|null;attribution_assessment:Assessment;
};
type Relation={stix_id:string;name:string;type:string;external_id:string|null;url:string|null;relationship:string;source:string};
type EventItem={id:number;title:string;category:string;source:string;url:string;published_at:string|null;correlation_type:string;correlation_confidence:number;evidence:string};
type IOCItem={id:number;value:string;type:string;malware:string|null;source:string;reputation:number|null;confidence:number|null;first_seen:string|null;last_seen:string|null;reference:string|null;correlation_type:string;correlation_confidence:number;evidence:string};
type TimelineItem={kind:string;id:number;label:string;observed_at:string|null;source:string;url:string|null;correlation_type:string;confidence:number};
type Profile={
 stix_id:string;external_id:string|null;name:string;description:string;aliases:string[];url:string|null;modified_at:string|null;source_version:string;
 framework_context:Record<string,Relation[]>;documented_relationships:Relation[];
 telemetry:{event_count:number;ioc_count:number;correlation_count:number;events:EventItem[];iocs:IOCItem[]};
 attribution_assessment:Assessment;
 activity:{first_observed:string|null;last_observed:string|null;timeline:TimelineItem[]};
 interpretation:string;limitations:string[];
};
type Overview={actor_profiles:number;telemetry_linked:number;without_direct_telemetry:number;review_candidates:number;levels:Record<string,number>;note:string};
const API='/api/actor-intel';
const date=(v:string|null|undefined)=>v?new Date(v).toLocaleString():'Not observed';
const title=(v:string)=>v.replaceAll('_',' ').replaceAll('-',' ').replace(/\b\w/g,x=>x.toUpperCase());
const levelLabel=(v:string)=>title(v.replace('_review_candidate',' review candidate'));
export default function ThreatActorIntel({onOpenGraph}:{onOpenGraph:(query:string)=>void}){
 const [overview,setOverview]=useState<Overview|null>(null);
 const [actors,setActors]=useState<ActorSummary[]>([]);
 const [profile,setProfile]=useState<Profile|null>(null);
 const [query,setQuery]=useState('');
 const [level,setLevel]=useState('all');
 const [busy,setBusy]=useState(true),[detailBusy,setDetailBusy]=useState(false),[error,setError]=useState('');
 const [visibleCount,setVisibleCount]=useState(15);
 async function load(){
  setBusy(true);setError('');
  try{
   const params=new URLSearchParams({limit:'200',level});
   if(query.trim())params.set('q',query.trim());
   const [o,a]=await Promise.all([fetch(API+'/overview'),fetch(API+'/actors?'+params.toString())]);
   if(!o.ok||!a.ok)throw new Error('Threat Actor Intelligence API unavailable');
   const [od,ad]=await Promise.all([o.json(),a.json()]);
   setOverview(od);setActors(ad.items||[]);
   if(profile&&!((ad.items||[]).some((item:ActorSummary)=>item.stix_id===profile.stix_id)))setProfile(null);
  }catch(e){setError(e instanceof Error?e.message:'Unable to load actor intelligence')}
  finally{setBusy(false)}
 }
 useEffect(()=>{setVisibleCount(15);void load()},[level]);
 async function search(){await load()}
 async function openActor(actor:ActorSummary){
  setDetailBusy(true);setError('');
  try{
   const r=await fetch(API+'/actors/'+encodeURIComponent(actor.stix_id));
   const d=await r.json();
   if(!r.ok)throw new Error(d.detail||'Unable to load actor profile');
   setProfile(d);
  }catch(e){setError(e instanceof Error?e.message:'Unable to load actor profile')}
  finally{setDetailBusy(false)}
 }
 const a=profile?.attribution_assessment;
 return <section className="actorIntel">
  <div className="toolbar"><div><h3>Threat Actor Intelligence</h3><p>ATT&CK actor profiles, documented relationships and directly linked CyberPulse telemetry for analyst review.</p></div><span className="correlationTotal">PHASE 14</span></div>
  {overview&&<div className="advancedThreatStats actorIntelStats">
   <div><b>{overview.actor_profiles.toLocaleString()}</b><span>ATT&CK ACTOR PROFILES</span></div>
   <div><b>{overview.telemetry_linked.toLocaleString()}</b><span>WITH DIRECT STORED LINKS</span></div>
   <div><b>{overview.review_candidates.toLocaleString()}</b><span>REVIEW CANDIDATES</span></div>
   <div><b>{overview.without_direct_telemetry.toLocaleString()}</b><span>UNASSESSED</span></div>
  </div>}
  <div className="actorIntelToolbar">
   <div className="advancedThreatSearch"><input value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&void search()} placeholder="Search actor, alias, campaign, malware, event or IOC…"/><button onClick={()=>void search()} disabled={busy}>Search</button></div>
   <select aria-label="Attribution review level" value={level} onChange={e=>setLevel(e.target.value)}>
    <option value="all">All review levels</option><option value="strong_review_candidate">Strong review candidate</option><option value="moderate_review_candidate">Moderate review candidate</option><option value="weak_review_candidate">Weak review candidate</option><option value="insufficient_evidence">Insufficient evidence</option><option value="unassessed">Unassessed</option>
   </select>
   <button type="button" className="orgRefresh" onClick={()=>void load()}>↻ Refresh</button>
  </div>
  {error&&<div className="error">{error}</div>}
  {busy?<div className="empty">Loading threat actor profiles…</div>:<div className="actorIntelLayout">
   <div className="actorIntelList">
    <div className="surfaceListHeader"><b>ATT&CK intrusion sets</b><span>{Math.min(visibleCount,actors.length)} of {actors.length} shown</span></div>
    {actors.length===0?<div className="empty">No actor profiles match the selected search or review level. The ATT&CK actor dataset may not yet be populated.</div>:actors.map(actor=><button type="button" key={actor.stix_id} className={'actorIntelCard '+(profile?.stix_id===actor.stix_id?'selected':'')} onClick={()=>void openActor(actor)}>
     <span className="actorIntelCardHead"><b>{actor.name}</b><i>{actor.external_id||'Intrusion set'}</i></span>
     {actor.aliases.length>0&&<small>{actor.aliases.slice(0,4).join(' · ')}</small>}
     <span className="actorIntelMeta"><span>{actor.event_count} events</span><span>{actor.ioc_count} IOCs</span><span>{actor.related_campaign_count} campaigns</span></span>
     <span className="actorIntelCardFoot"><b className={'actorLevel actorLevel-'+actor.attribution_assessment.level}>{levelLabel(actor.attribution_assessment.level)}</b><span>{actor.attribution_assessment.score===null?'Unassessed':actor.attribution_assessment.score+'/100 evidence'}</span></span>
    </button>)}
    {actors.length>visibleCount&&<button type="button" className="actorShowMore" onClick={()=>setVisibleCount(v=>Math.min(v+15,actors.length))}>Show 15 more · {actors.length-visibleCount} remaining</button>}
   </div>
   <div className="actorIntelDetail">
    {detailBusy?<div className="empty">Loading actor profile and evidence…</div>:!profile?<div className="empty">Select a threat actor to inspect its ATT&CK profile, documented relationships, linked telemetry and evidence assessment.</div>:<>
     <div className="actorIntelProfileHead"><div><small>{profile.external_id||'MITRE ATT&CK INTRUSION SET'}</small><h3>{profile.name}</h3>{profile.aliases.length>0&&<p>{profile.aliases.join(' · ')}</p>}</div><div className="actorIntelHeadActions"><button type="button" onClick={()=>onOpenGraph(profile.name)}>Explore in graph ↗</button>{profile.url&&<a href={profile.url} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}</div></div>
     <p className="actorIntelDescription">{profile.description||'No description supplied by the ingested ATT&CK dataset.'}</p>
     <div className="actorIntelMetrics">
      <div><b>{profile.telemetry.event_count}</b><span>DIRECTLY LINKED EVENTS</span></div><div><b>{profile.telemetry.ioc_count}</b><span>DIRECTLY LINKED IOCs</span></div><div><b>{profile.framework_context.campaigns.length}</b><span>DOCUMENTED CAMPAIGNS</span></div><div><b>{profile.framework_context.techniques.length}</b><span>DOCUMENTED TECHNIQUES</span></div>
     </div>
     <section className="actorIntelAssessment">
      <div className="actorIntelSectionHead"><h4>Attribution evidence review</h4><b className={'actorLevel actorLevel-'+(a?.level||'unassessed')}>{a?levelLabel(a.level):'Unassessed'}</b></div>
      <div className="actorIntelAssessmentScore">{a?.score===null||a?.score===undefined?'Not assessed':<><strong>{a.score}</strong><span>/100 evidence strength</span></>}</div>
      <div className="actorIntelMetrics actorIntelMiniMetrics"><div><b>{a?.direct_correlation_count||0}</b><span>DIRECT LINKS</span></div><div><b>{a?.distinct_event_count||0}</b><span>DISTINCT EVENTS</span></div><div><b>{a?.distinct_ioc_count||0}</b><span>DISTINCT IOCs</span></div><div><b>{a?.source_diversity||0}</b><span>SOURCE LABELS</span></div></div>
      <ul>{(a?.reasons||[]).map((reason,i)=><li key={i}>{reason}</li>)}</ul>
      <p>{a?.interpretation}</p>
      <p className="attackFoot">This is an evidence-strength heuristic for prioritising analyst review, not a probability, proof of responsibility or confirmation that this actor operated an incident.</p>
     </section>
     <section className="actorIntelSection"><h4>Documented ATT&CK context</h4>
      {(['campaigns','malware','tools','techniques','other'] as const).map(group=><div className="actorIntelRelationGroup" key={group}><b>{title(group)} ({profile.framework_context[group]?.length||0})</b>{profile.framework_context[group]?.length?profile.framework_context[group].map((item,i)=><div className="actorIntelRelation" key={item.stix_id+'-'+i}><div><strong>{item.name}</strong><small>{item.external_id||item.type} · {item.relationship.replaceAll('_',' ')}</small></div>{item.url&&<a href={item.url} target="_blank" rel="noreferrer">Reference ↗</a>}</div>):<p className="empty">No published relationships in the ingested dataset.</p>}</div>)}
     </section>
     <section className="actorIntelSection"><h4>Directly linked telemetry</h4>
      {profile.telemetry.events.length===0&&profile.telemetry.iocs.length===0?<p className="empty">No persisted CyberPulse correlation currently references this actor. The profile remains unassessed; this is not evidence of absence.</p>:<>
       {profile.telemetry.events.map(item=><div className="actorIntelEvidence" key={'event-'+item.id}><div><b>{item.title}</b><span>{item.source||'Source unavailable'} · {date(item.published_at)} · {item.correlation_type} · confidence {item.correlation_confidence}</span>{item.evidence&&<details><summary>Stored correlation evidence</summary><p>{item.evidence}</p></details>}</div>{item.url&&<a href={item.url} target="_blank" rel="noreferrer">Source ↗</a>}</div>)}
       {profile.telemetry.iocs.map(item=><div className="actorIntelEvidence" key={'ioc-'+item.id}><div><b>{item.value}</b><span>{item.type} · {item.source||'Source unavailable'} · {item.malware||'Malware label unavailable'} · confidence {item.correlation_confidence}</span>{item.evidence&&<details><summary>Stored correlation evidence</summary><p>{item.evidence}</p></details>}</div>{item.reference&&<a href={item.reference} target="_blank" rel="noreferrer">Source ↗</a>}</div>)}
      </>}
     </section>
     <section className="actorIntelSection"><h4>Activity timeline</h4><p className="attackFoot">Timeline items are derived from directly linked telemetry timestamps, not inferred actor activity.</p>
      {profile.activity.timeline.length===0?<div className="empty">No timestamped telemetry for this actor.</div>:profile.activity.timeline.map((item,i)=><div className="actorIntelTimeline" key={item.kind+'-'+item.id+'-'+i}><i/><div><b>{item.label}</b><span>{item.kind.toUpperCase()} · {item.source||'Source unavailable'} · {date(item.observed_at)}</span></div>{item.url&&<a href={item.url} target="_blank" rel="noreferrer">↗</a>}</div>)}
     </section>
     <p className="attackFoot">{profile.interpretation} Source dataset: {profile.source_version||'MITRE ATT&CK'}. Last framework update: {date(profile.modified_at)}.</p>
    </>}
   </div>
  </div>}
  <p className="attackFoot">{overview?.note||'Actor profile coverage is limited to the currently ingested ATT&CK dataset.'} Framework relationships are context only. Only explicit stored CyberPulse actor references enter the telemetry review.</p>
 </section>;
}
