import {useEffect,useState} from 'react';
import CampaignAlertCenter from './CampaignAlertCenter';
import AdvancedCorrelationCenter from './AdvancedCorrelationCenter';

type Malware={stix_id:string;id:string|null;name:string;type:string;aliases:string[];description:string;url:string|null;ioc_count:number;iocs:{id:number;value:string;type:string;source:string;reputation_score:number|null;last_seen:string|null;reference:string|null}[];actors:{name:string;external_id:string|null;relationship:string;url:string|null}[];correlation_count:number};
type Campaign={stix_id:string;id:string|null;name:string;description:string;url:string|null;modified_at:string|null;related_intelligence:{type:string;name:string;external_id:string|null;url:string|null;relationship:string}[];events:{id:number;title:string;url:string;source:string;published_at:string|null}[];event_count:number;correlation_count:number;actor_count:number};
type Vulnerability={id:number;title:string;summary:string;url:string;source:string;published_at:string|null;cves:string[];cvss:number|null;cvss_severity:string|null;epss:number|null;epss_percentile:number|null;priority:{score:number|null;coverage:number;kev:boolean;method:string}};
type Chain={event_id:number;event:string;url:string;source:string;published_at:string|null;cves:string[];techniques:{id:string|null;name:string;url:string|null;tactics:string[];evidence:string;matched_cves:string[];confidence:string}[];linked_intelligence?:{type:string;name:string;external_id:string|null;url:string|null;relationship:string;confidence:number;evidence:string}[];iocs?:{id:number;value:string;type:string;malware:string|null;source:string;reputation_score:number|null;reference:string|null}[];sequence_semantics:string};
type Timeline={kind:string;id:string;title:string;description:string;timestamp:string|null;source:string;url:string|null;cves:string[]};
type Quality={generated_at:string;counts:Record<string,number>;checks:Record<string,number>;sources:Record<string,{status:string;started_at:string|null;finished_at:string|null;error:string}>;notes:string[]};
type CaseEvidence={id:string;kind:string;label:string;reference:string;addedAt:string};
type InvestigationCase={id:string;title:string;status:'open'|'closed';createdAt:string;updatedAt:string;notes:string;evidence:CaseEvidence[]};
type AnalystResult={query:string;analysis:string;method:string;model:string|null;evidence:{events:{id:number;title:string;source:string;url:string;cvss:number|null;epss:number|null;kev:boolean}[];iocs:{id:number;value:string;type:string;reputation:number|null;confidence:number|null;source:string}[];attack_objects:{id:number;name:string;type:string;external_id:string|null;url:string|null}[];correlations:{id:number;type:string;confidence:number}[]};caveats:string[]};
const API='/api/intelligence';
const date=(v:string|null)=>v?new Date(v).toLocaleString():'Date not supplied';
const clean=(s:string)=>s.replace(/<[^>]*>/g,' ').replace(/&nbsp;/g,' ').replace(/&amp;/g,'&').trim();

type CampaignLifecycleRecord={tracking_id:string;hypothesis_id:string;label:string;status:'emerging'|'strengthening'|'stable'|'weakening'|'dormant'|'not-currently-detected';confidence_score:number;risk_score:number|null;signal_count:number;entity_ids:string[];first_seen_at:string;last_seen_at:string;missed_checks:number;history:{at:string;status:string;confidence_score:number;signal_count:number;reason:string}[]};
const LIFECYCLE_KEY='cyberpulse.campaign-lifecycle.v1';
function reconcileCampaignLifecycle(items:any[]):CampaignLifecycleRecord[]{
 const now=new Date().toISOString();
 let previous:CampaignLifecycleRecord[]=[];
 try{previous=JSON.parse(localStorage.getItem(LIFECYCLE_KEY)||'[]')}catch{}
 const used=new Set<string>();
 const next=previous.map(x=>({...x,history:[...(x.history||[])]}));
 const overlap=(a:string[],b:string[])=>{const aa=new Set(a),bb=new Set(b);const intersection=[...aa].filter(x=>bb.has(x)).length;return intersection/Math.max(1,new Set([...aa,...bb]).size)};
 for(const item of items){
  const entityIds=(item.entities||[]).map((e:any)=>e.id).filter(Boolean);
  let match=next.find(x=>!used.has(x.tracking_id)&&x.hypothesis_id===item.id);
  if(!match){let best=0;for(const candidate of next){if(used.has(candidate.tracking_id))continue;const score=overlap(candidate.entity_ids||[],entityIds);if(score>best&&score>=0.5){best=score;match=candidate}}}
  if(!match){
   const record:CampaignLifecycleRecord={tracking_id:item.id,hypothesis_id:item.id,label:item.label,status:'emerging',confidence_score:item.confidence_score,risk_score:item.risk_score??null,signal_count:item.signal_count,entity_ids:entityIds,first_seen_at:now,last_seen_at:now,missed_checks:0,history:[{at:now,status:'emerging',confidence_score:item.confidence_score,signal_count:item.signal_count,reason:'First observation in this browser lifecycle history.'}]};
   next.unshift(record);used.add(record.tracking_id);continue;
  }
  used.add(match.tracking_id);
  const oldConfidence=match.confidence_score,oldSignals=match.signal_count;
  let status:CampaignLifecycleRecord['status']='stable',reason='No material change in available signals.';
  if(item.confidence_score>=oldConfidence+10||item.signal_count>oldSignals){status='strengthening';reason='Evidence-strength score increased by at least 10 points or new signal families appeared.'}
  else if(item.confidence_score<=oldConfidence-10||item.signal_count<oldSignals){status='weakening';reason='Evidence-strength score decreased by at least 10 points or signal families were lost.'}
  else if(match.status==='emerging'&&match.first_seen_at===match.last_seen_at){status='emerging';reason='Recently detected hypothesis; insufficient subsequent observations to classify a trend.'}
  match.history.push({at:now,status,confidence_score:item.confidence_score,signal_count:item.signal_count,reason});
  match.history=match.history.slice(-30);
  Object.assign(match,{hypothesis_id:item.id,label:item.label,status,confidence_score:item.confidence_score,risk_score:item.risk_score??null,signal_count:item.signal_count,entity_ids:entityIds,last_seen_at:now,missed_checks:0});
 }
 for(const record of next){
  if(used.has(record.tracking_id))continue;
  record.missed_checks=(record.missed_checks||0)+1;
  const status=record.missed_checks>=3?'not-currently-detected':'dormant';
  if(record.status!==status){record.status=status;record.history.push({at:now,status,confidence_score:record.confidence_score,signal_count:record.signal_count,reason:record.missed_checks>=3?'Not returned by three consecutive successful refreshes.':'Not returned by the latest successful refresh; may reflect changing evidence or source coverage.'});record.history=record.history.slice(-30)}
 }
 const retained=next.filter(x=>Date.now()-new Date(x.last_seen_at).getTime()<90*86400000||x.missed_checks<3).slice(0,200);
 try{localStorage.setItem(LIFECYCLE_KEY,JSON.stringify(retained))}catch{}
 return retained;
}

export default function IntelligenceWorkbench(){
 const [query,setQuery]=useState('');
 const [malware,setMalware]=useState<Malware[]>([]);
 const [campaigns,setCampaigns]=useState<Campaign[]>([]);
 const [vulns,setVulns]=useState<Vulnerability[]>([]);
 const [chains,setChains]=useState<Chain[]>([]);
 const [timeline,setTimeline]=useState<Timeline[]>([]);
 const [summary,setSummary]=useState<Record<string,number>>({});
 const [fusionOverview,setFusionOverview]=useState<any|null>(null);
 const [fusionAssessments,setFusionAssessments]=useState<any[]>([]);
 const [fusionClusters,setFusionClusters]=useState<any[]>([]);
 const [fusionAlerts,setFusionAlerts]=useState<any[]>([]);
 const [fusionInfrastructure,setFusionInfrastructure]=useState<any[]>([]);
 const [fusionTimeline,setFusionTimeline]=useState<any[]>([]);
 const [detectedCampaigns,setDetectedCampaigns]=useState<any[]>([]);
 const [campaignLifecycle,setCampaignLifecycle]=useState<CampaignLifecycleRecord[]>(()=>{try{return JSON.parse(localStorage.getItem(LIFECYCLE_KEY)||'[]')}catch{return[]}});
 const [fusionError,setFusionError]=useState('');
 const [quality,setQuality]=useState<Quality|null>(null);
 const [analystQuery,setAnalystQuery]=useState('');
 const [analystResult,setAnalystResult]=useState<AnalystResult|null>(null);
 const [analystLoading,setAnalystLoading]=useState(false);
 const [analystError,setAnalystError]=useState('');
 const [cases,setCases]=useState<InvestigationCase[]>(()=>{try{return JSON.parse(localStorage.getItem('cyberpulse.casebook.v1')||'[]')}catch{return[]}});
 const [activeCase,setActiveCase]=useState('');
 const [newCaseTitle,setNewCaseTitle]=useState('');
 const [evidenceKind,setEvidenceKind]=useState('IOC / CVE / ATT&CK');
 const [evidenceLabel,setEvidenceLabel]=useState('');
 const [evidenceReference,setEvidenceReference]=useState('');
 useEffect(()=>{try{localStorage.setItem('cyberpulse.casebook.v1',JSON.stringify(cases))}catch{setError('Browser storage is unavailable or full; export your casebook before leaving this page.')}},[cases]);
 const selectedCase=cases.find(x=>x.id===activeCase)||null;
 const createCase=()=>{const title=newCaseTitle.trim();if(!title)return;const now=new Date().toISOString();const item:InvestigationCase={id:crypto.randomUUID(),title,status:'open',createdAt:now,updatedAt:now,notes:'',evidence:[]};setCases(prev=>[item,...prev]);setActiveCase(item.id);setNewCaseTitle('')};
 const updateCase=(patch:Partial<InvestigationCase>)=>{if(!activeCase)return;setCases(prev=>prev.map(x=>x.id===activeCase?{...x,...patch,updatedAt:new Date().toISOString()}:x))};
 const addEvidence=()=>{if(!selectedCase||!evidenceLabel.trim())return;const item:CaseEvidence={id:crypto.randomUUID(),kind:evidenceKind,label:evidenceLabel.trim(),reference:evidenceReference.trim(),addedAt:new Date().toISOString()};updateCase({evidence:[...selectedCase.evidence,item]});setEvidenceLabel('');setEvidenceReference('')};
 const exportCasebook=()=>{const blob=new Blob([JSON.stringify({format:'CyberPulse Casebook',version:1,exportedAt:new Date().toISOString(),cases},null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='cyberpulse-casebook.json';a.click();URL.revokeObjectURL(url)};
 const deleteCase=()=>{if(!activeCase)return;setCases(prev=>prev.filter(x=>x.id!==activeCase));setActiveCase('')};
 const runAnalyst=async()=>{const q=analystQuery.trim();if(q.length<3)return;setAnalystLoading(true);setAnalystError('');try{const response=await fetch(`${API}/analyst?query=${encodeURIComponent(q)}`);if(!response.ok)throw new Error('Analyst API error');setAnalystResult(await response.json())}catch{setAnalystError('Analyst API temporarily unavailable.')}finally{setAnalystLoading(false)}};
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 useEffect(()=>{let active=true;const p=encodeURIComponent(query.trim());
  Promise.all([fetch(`/api/fusion/overview`),fetch(`/api/fusion/assessments?q=${p}&limit=50`),fetch(`/api/fusion/clusters?q=${p}&limit=30`),fetch(`/api/fusion/alerts?limit=30`),fetch(`/api/fusion/infrastructure?q=${p}&limit=50`),fetch(`/api/fusion/timeline?q=${p}&limit=200`),fetch(`/api/fusion/detected-campaigns?limit=100&window_days=30`)])
   .then(async responses=>{if(responses.some(x=>!x.ok))throw new Error('Fusion API error');return Promise.all(responses.map(x=>x.json()))})
   .then(([o,a,c,l,i,t,d])=>{if(active){setFusionOverview(o);setFusionAssessments(a.items||[]);setFusionClusters(c.items||[]);setFusionAlerts(l.items||[]);setFusionInfrastructure(i.items||[]);setFusionTimeline(t.items||[]);setDetectedCampaigns(d.items||[]);setCampaignLifecycle(reconcileCampaignLifecycle(d.items||[]));setFusionError('')}})
   .catch(()=>{if(active)setFusionError('Fusion Center API temporarily unavailable.')});
  return()=>{active=false};
 },[query]);
 useEffect(()=>{let active=true;const timer=setTimeout(async()=>{
  setLoading(true);
  try{
   const p=encodeURIComponent(query.trim());
   const urls=[`${API}/summary`,`${API}/malware?limit=100&q=${p}`,`${API}/campaigns?limit=100&q=${p}`,`${API}/vulnerabilities?limit=100&q=${p}`,`${API}/attack-chains?limit=100&q=${p}`,`${API}/timeline?limit=200&q=${p}`,`${API}/data-quality`];
   const responses=await Promise.all(urls.map(x=>fetch(x)));
   if(responses.some(x=>!x.ok))throw new Error('API error');
   const [s,m,c,v,a,t,dq]=await Promise.all(responses.map(x=>x.json()));
   if(active){setSummary(s);setMalware(m);setCampaigns(c);setVulns(v.items||[]);setChains(a);setTimeline(t.items||[]);setQuality(dq);setError('')}
  }catch{if(active)setError('Intelligence APIs are temporarily unavailable.')}
  finally{if(active)setLoading(false)}
 },300);return()=>{active=false;clearTimeout(timer)}},[query]);
 return <section className="intelWorkbench">
  <div className="toolbar"><div><h3>Intelligence Operations Center</h3><p>Malware profiles, campaign context, vulnerability prioritization, attack-chain evidence and unified timeline.</p></div><div className="intelActions"><a href={`${API}/stix/bundle?limit=5000`} target="_blank" rel="noreferrer">Export STIX 2.1 ↗</a><span className="correlationTotal">INTELLIGENCE CORE</span></div></div>
  <div className="intelStats">{[['MALWARE / TOOLS',summary.malware_families],['CAMPAIGNS',summary.campaigns],['VULNERABILITY EVENTS',summary.vulnerability_events],['UNIQUE CVEs',summary.unique_cves],['MALWARE SAMPLES',summary.malware_samples],['EXPLOIT REFERENCES',summary.exploit_references],['CISA KEV',summary.kev_entries],['IOCs',summary.ioc_count],['CORRELATIONS',summary.correlations]].map(([k,v])=><button type="button" className="kpiDrilldown" key={String(k)} onClick={()=>setQuery(String(k).toLowerCase())} aria-label={`Filter intelligence by ${String(k).toLowerCase()}`}><b>{Number(v||0).toLocaleString()}</b><span>{k}</span></button>)}</div>
  <input className="intelSearch" aria-label="Search intelligence core" placeholder="Search malware, aliases, campaigns, CVEs, events or IOC…" value={query} onChange={e=>setQuery(e.target.value)}/>
  <CampaignAlertCenter />
  <AdvancedCorrelationCenter />
  <section className="fusionCenter">
   <div className="toolbar"><div><h3>Threat Intelligence Fusion Center</h3><p>Cross-source threat clusters, transparent risk assessments and evidence provenance.</p></div><span className="correlationTotal">FUSION ENGINE</span></div>
   {fusionError&&<p className="analystError">{fusionError}</p>}
   <div className="fusionStats">{[['ENTITIES',fusionOverview?.nodes],['RECORDED LINKS',fusionOverview?.relationships],['THREAT CLUSTERS',fusionOverview?.clusters],['HIGH-CONFIDENCE LINKS',fusionOverview?.high_confidence_relationships]].map(([k,v])=><button type="button" className="kpiDrilldown" key={String(k)} onClick={()=>document.getElementById("fusion-details")?.scrollIntoView({behavior:"smooth"})}><b>{Number(v||0).toLocaleString()}</b><span>{k}</span></button>)}</div>
   <div id="fusion-details" className="fusionGrid">
    <div className="intelBlock"><div className="intelHeading"><h4>Priority assessments</h4><span>{fusionAssessments.length} clusters</span></div>
     {fusionAssessments.length===0?<p className="intelEmpty">No connected evidence clusters match the current search. This does not mean no threat exists.</p>:fusionAssessments.map((a:any)=><article key={a.id}>
      <div className="intelItemHead"><b>{a.subject}</b><span className={'fusionPriority fusion-'+a.priority}>{a.priority.toUpperCase()}</span></div>
      <div className="intelPills"><span>Risk index {a.risk_score===null?'—':a.risk_score+'/100'}</span><span>Coverage {a.coverage}%</span><span>{a.entities} entities</span><span>{a.relationships} links</span><span>{a.shared_infrastructure_links} shared-infra links</span><span>Time span {a.temporal_span_hours}h</span></div>
      <details><summary>Inspect supporting evidence ({a.evidence.length})</summary>{a.evidence.map((e:any)=><div className="fusionEvidence" key={e.id}><b>{e.kind}</b><span>{e.name}</span><small>{e.source} · {e.score===null?'not scored':e.score+'/100'}</small>{e.url&&<a href={e.url} target="_blank" rel="noreferrer">Source ↗</a>}</div>)}</details>
     </article>)}
     <p className="attackFoot">Risk index = mean of available IOC reputation and vulnerability priority scores. Coverage is the share of cluster entities with a score. Neither is a probability.</p>
    </div>
    <div className="intelBlock"><div className="intelHeading"><h4>Evidence clusters</h4><span>{fusionClusters.length} clusters</span></div>
     {fusionClusters.length===0?<p className="intelEmpty">No multi-entity clusters are currently available.</p>:fusionClusters.slice(0,20).map((c:any)=><article key={c.id}>
      <div className="intelItemHead"><b>{c.name}</b><span>{c.node_count} nodes · {c.edge_count} links · {c.shared_infrastructure_links} reuse links</span></div>
      <div className="intelPills">{Object.entries(c.kinds||{}).map(([k,v])=><span key={k}>{k}: {String(v)}</span>)}<span>Max link confidence {c.max_edge_confidence}%</span></div>
      <details><summary>View relationships and provenance</summary>{c.edges.map((e:any)=><div className="fusionEvidence" key={e.id}><b>{e.type}</b><span>{e.source} ↔ {e.target}</span><small>{e.confidence===null?'Published STIX relation · no confidence score':'Recorded correlation confidence: '+e.confidence+'%'}</small><small>{typeof e.evidence==='string'?e.evidence:JSON.stringify(e.evidence)}</small>{e.provenance&&<small>{e.provenance}</small>}</div>)}</details>
     </article>)}
     <p className="attackFoot">Clusters are connected components of persisted CyberPulse correlations. They are not proof of a single incident, campaign or common operator.</p>
    </div>
   </div>
   <div className="intelBlock detectedCampaigns"><div className="intelHeading"><h4>Detected campaign hypotheses</h4><span>{detectedCampaigns.length} hypotheses</span></div>
    {detectedCampaigns.length===0?<p className="intelEmpty">No cluster currently meets the minimum of two independent evidence-signal families. This is not evidence that no campaign exists.</p>:<div className="detectedCampaignList">{detectedCampaigns.map((h:any)=><article key={h.id}>
     <div className="intelItemHead"><b>{h.label}</b><span className={'fusionPriority fusion-'+h.confidence_level}>{h.confidence_level.toUpperCase()} · {h.confidence_score}/100</span></div>
     <p>{h.summary}</p>
     <div className="intelPills"><span>{h.signal_count} signal families</span><span>Risk index {h.risk_score===null?'—':h.risk_score+'/100'}</span><span>{h.entities.length} entities</span><span>{h.temporal_span_hours}h span</span></div>
     <div className="detectedSignalList">{h.signals.map((s:any)=><span key={s.key}>{s.label} · {s.count}</span>)}</div>
     <details><summary>Inspect evidence ({h.evidence.length}) and related entities ({h.entities.length})</summary>
      {h.evidence.map((e:any,index:number)=><div className="fusionEvidence" key={e.signal+'-'+e.label+'-'+index}><b>{e.signal}</b><span>{e.label}</span><small>{e.detail} · {e.source}</small>{e.url&&<a href={e.url} target="_blank" rel="noreferrer">Source ↗</a>}</div>)}
      <div className="detectedRelated"><b>Related entities</b>{h.entities.slice(0,20).map((e:any)=><div key={e.id}><span>{e.kind}</span> {e.name}{e.source?' · '+e.source:''}</div>)}</div>
      {h.related_attack_campaigns.length>0&&<div className="detectedRelated"><b>Published ATT&CK campaign context (not attribution)</b>{h.related_attack_campaigns.map((c:any)=><div key={c.name}>{c.url?<a href={c.url} target="_blank" rel="noreferrer">{c.name} ↗</a>:c.name}</div>)}</div>}
      {h.caveats.map((c:string)=><small className="detectedCaveat" key={c}>{c}</small>)}
     </details>
    </article>)}</div>}
    <p className="attackFoot">Rule-based hypotheses, calculated on demand. Confidence measures evidence strength, not probability; risk index is a separate metric. No campaign is written to the ATT&CK catalogue and no actor attribution is made.</p>
   </div>
   <div className="intelBlock campaignLifecycle"><div className="intelHeading"><h4>Campaign lifecycle tracking</h4><span>{campaignLifecycle.length} tracked hypotheses</span></div>
    <div className="lifecycleStats">{[['EMERGING',campaignLifecycle.filter(x=>x.status==='emerging').length],['STRENGTHENING',campaignLifecycle.filter(x=>x.status==='strengthening').length],['STABLE',campaignLifecycle.filter(x=>x.status==='stable').length],['WEAKENING',campaignLifecycle.filter(x=>x.status==='weakening').length],['DORMANT',campaignLifecycle.filter(x=>x.status==='dormant').length],['NOT CURRENTLY DETECTED',campaignLifecycle.filter(x=>x.status==='not-currently-detected').length]].map(([label,count])=><button type="button" className="kpiDrilldown" key={String(label)} onClick={()=>document.getElementById("campaign-lifecycle-details")?.scrollIntoView({behavior:"smooth"})}><b>{Number(count)}</b><span>{label}</span></button>)}</div>
    {campaignLifecycle.length===0?<p className="intelEmpty">No lifecycle history yet. It will begin accumulating after the first successful campaign analysis.</p>:<div id="campaign-lifecycle-details" className="lifecycleList">{campaignLifecycle.slice(0,30).map(record=><article key={record.tracking_id}>
     <div className="intelItemHead"><b>{record.label}</b><span className={'lifecycleStatus lifecycle-'+record.status}>{record.status.replaceAll('-',' ').toUpperCase()}</span></div>
     <div className="intelPills"><span>Confidence {record.confidence_score}/100</span><span>{record.signal_count} signal families</span><span>First seen {date(record.first_seen_at)}</span><span>Last seen {date(record.last_seen_at)}</span></div>
     <details><summary>Lifecycle history ({record.history.length} changes)</summary>{record.history.slice().reverse().map((entry,index)=><div className="lifecycleEvent" key={entry.at+'-'+index}><b>{entry.status.replaceAll('-',' ').toUpperCase()}</b><span>{date(entry.at)} · confidence {entry.confidence_score}/100 · {entry.signal_count} signal families</span><small>{entry.reason}</small></div>)}</details>
    </article>)}</div>}
    <p className="attackFoot">Lifecycle state is maintained in this browser profile and updated after successful dashboard refreshes. A missing hypothesis is marked dormant/not currently detected, not confirmed terminated. History is local, not shared with other analysts or server instances.</p>
   </div>
   <div className="intelBlock"><div className="intelHeading"><h4>Priority observations</h4><span>{fusionAlerts.length} observations</span></div>
    {fusionAlerts.length===0?<p className="intelEmpty">No CISA KEV or high-reputation IOC observations in the current bounded dataset.</p>:<div className="fusionAlertList">{fusionAlerts.map((a:any)=><article key={a.id}><div><b>{a.kind}</b><span>{a.score===null?'—':a.score+'/100'}</span></div><p>{a.title}</p><small>{a.source} · {date(a.updated_at)}</small>{a.url&&<a href={a.url} target="_blank" rel="noreferrer">Open source ↗</a>}</article>)}</div>}
    <p className="attackFoot">This is a read-only prioritization view, not a notification channel or incident declaration.</p>
   </div>
   <div className="fusionGrid">
    <div className="intelBlock"><div className="intelHeading"><h4>Shared infrastructure candidates</h4><span>{fusionInfrastructure.length} observables</span></div>
     {fusionInfrastructure.length===0?<p className="intelEmpty">No IP, domain or URL is currently linked to multiple ATT&CK entities through recorded correlations.</p>:fusionInfrastructure.slice(0,30).map((item:any)=><article key={item.id}>
      <div className="intelItemHead"><b>{item.observable}</b><span>{item.observable_type}</span></div>
      <div className="intelPills"><span>{item.reuse_count} related entities</span><span>Reputation {item.reputation_score===null?'—':item.reputation_score+'/100'}</span><span>{item.source}</span></div>
      {item.related_entities.map((entity:any)=><div className="fusionEvidence" key={entity.id}><b>{entity.kind}</b><span>{entity.name}</span><small>{entity.source}</small>{entity.reference&&<a href={entity.reference} target="_blank" rel="noreferrer">Reference ↗</a>}</div>)}
      <small>{item.interpretation}</small>{item.reference&&<a href={item.reference} target="_blank" rel="noreferrer">IOC source ↗</a>}
     </article>)}
     <p className="attackFoot">A shared IP/domain/URL is a lead for investigation, not evidence of common ownership. CDN, hosting, sinkhole and multi-tenant infrastructure can create legitimate reuse.</p>
    </div>
    <div className="intelBlock"><div className="intelHeading"><h4>Temporal reconstruction</h4><span>{fusionTimeline.length} observations</span></div>
     {fusionTimeline.length===0?<p className="intelEmpty">No timestamped observations are available inside connected clusters.</p>:<div className="intelTimeline">{fusionTimeline.slice(0,100).map((item:any,index:number)=><article key={item.cluster_id+'-'+item.node_id+'-'+index}>
      <i className="timelineDot"/><small>{item.kind.toUpperCase()} · {date(item.timestamp)}</small><b>{item.name}</b>
      <p>{item.cluster_name} · {item.source}{item.hours_since_previous===null?'':' · '+item.hours_since_previous+'h since previous observation in cluster'}</p>
      {item.url&&<a href={item.url} target="_blank" rel="noreferrer">Source ↗</a>}
     </article>)}</div>}
     <p className="attackFoot">The sequence is a chronology of source and observation timestamps, not a reconstruction of proven attack execution or causality.</p>
    </div>
   </div>
   {fusionOverview&&<p className="attackFoot">{fusionOverview.method} {fusionOverview.coverage_note}</p>}
  </section>
  <div className="casebook">
   <div className="casebookHead"><div><h4>Investigation Casebook</h4><p>Local-only case notes and evidence register · stored in this browser</p></div><button onClick={exportCasebook} disabled={!cases.length}>Export JSON</button></div>
   <div className="casebookCreate"><input aria-label="New case title" placeholder="New investigation title…" value={newCaseTitle} onChange={e=>setNewCaseTitle(e.target.value)} onKeyDown={e=>e.key==='Enter'&&createCase()}/><button onClick={createCase} disabled={!newCaseTitle.trim()}>Create case</button></div>
   {cases.length>0&&<div className="casebookSelect"><select aria-label="Select investigation" value={activeCase} onChange={e=>setActiveCase(e.target.value)}><option value="">Select an investigation…</option>{cases.map(x=><option key={x.id} value={x.id}>{x.title} · {x.status}</option>)}</select></div>}
   {selectedCase&&<div className="casebookBody">
    <div className="casebookCaseHead"><b>{selectedCase.title}</b><div><button onClick={()=>updateCase({status:selectedCase.status==='open'?'closed':'open'})}>{selectedCase.status==='open'?'Close case':'Reopen case'}</button><button className="casebookDanger" onClick={deleteCase}>Delete</button></div></div>
    <label>Investigation notes<textarea value={selectedCase.notes} onChange={e=>updateCase({notes:e.target.value})} placeholder="Hypotheses, findings, decisions and next steps…"/></label>
    <div className="casebookEvidence"><b>Evidence register ({selectedCase.evidence.length})</b>{selectedCase.evidence.map(x=><article key={x.id}><span>{x.kind}</span><b>{x.label}</b>{x.reference&&<a href={x.reference} target="_blank" rel="noreferrer">{x.reference}</a>}<button onClick={()=>updateCase({evidence:selectedCase.evidence.filter(y=>y.id!==x.id)})}>Remove</button></article>)}</div>
    <div className="casebookAdd"><select value={evidenceKind} onChange={e=>setEvidenceKind(e.target.value)}><option>IOC / CVE / ATT&CK</option><option>Event / Article</option><option>Malware / Campaign</option><option>Other evidence</option></select><input placeholder="Evidence label or identifier" value={evidenceLabel} onChange={e=>setEvidenceLabel(e.target.value)}/><input placeholder="Reference URL (optional)" value={evidenceReference} onChange={e=>setEvidenceReference(e.target.value)}/><button onClick={addEvidence} disabled={!evidenceLabel.trim()}>Add evidence</button></div>
    <small>Created {date(selectedCase.createdAt)} · Updated {date(selectedCase.updatedAt)}. Stored only in this browser; export regularly and avoid sensitive personal data.</small>
   </div>}
  </div>
  <div className="analystPanel">
   <div className="analystHead"><div><h4>AI Analyst</h4><p>Evidence-grounded triage · findings linked to collected CyberPulse records</p></div><span>CTI ASSISTANT</span></div>
   <div className="analystQuery"><input aria-label="Analyst investigation query" placeholder="Ask about a CVE, IOC, malware family, actor or campaign…" value={analystQuery} onChange={e=>setAnalystQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&runAnalyst()}/><button onClick={runAnalyst} disabled={analystLoading||analystQuery.trim().length<3}>{analystLoading?'Analysing…':'Analyse'}</button></div>
   {analystError&&<p className="analystError">{analystError}</p>}
   {analystResult&&<div className="analystResult"><div className="analystMeta">{analystResult.method==='openai-compatible'?'MODEL: '+analystResult.model:'EVIDENCE-ONLY MODE'} · {analystResult.evidence.events.length} events · {analystResult.evidence.iocs.length} IOCs · {analystResult.evidence.attack_objects.length} ATT&CK objects · {analystResult.evidence.correlations.length} correlations</div><pre>{analystResult.analysis}</pre><div className="analystEvidence">{analystResult.evidence.events.map(x=><a key={'e'+x.id} href={x.url} target="_blank" rel="noreferrer">Event #{x.id}: {x.title}</a>)}{analystResult.evidence.iocs.map(x=><span key={'i'+x.id}>IOC #{x.id}: {x.value} · {x.type} · reputation {x.reputation??'—'}</span>)}{analystResult.evidence.attack_objects.map(x=><a key={'a'+x.id} href={x.url||undefined} target="_blank" rel="noreferrer">{x.type} {x.external_id||''}: {x.name}</a>)}{analystResult.evidence.correlations.map(x=><span key={'c'+x.id}>Correlation #{x.id}: {x.type} · {x.confidence}%</span>)}</div><ul>{analystResult.caveats.map((x,i)=><li key={i}>{x}</li>)}</ul></div>}
  </div>
  {error&&<div className="error">{error}</div>}
  {loading?<div className="empty">Loading intelligence workspace…</div>:<>
   {quality&&<div className="intelBlock intelWide"><div className="intelHeading"><h4>Data quality & source health</h4><span>{Object.keys(quality.sources).length} collector sources</span></div><div className="intelPills">{Object.entries(quality.checks).map(([k,v])=><span key={k}>{k.replaceAll("_"," ")}: <b>{Number(v).toLocaleString()}</b></span>)}</div><div className="intelPills">{Object.entries(quality.sources).map(([name,s])=><span key={name}>{name}: <b>{s.status}</b>{s.error?(" · "+s.error.slice(0,100)):""}</span>)}</div><p className="attackFoot">{quality.notes.join(" ")}</p></div>}
   <div className="intelColumns">
    <div className="intelBlock"><div className="intelHeading"><h4>Malware intelligence</h4><span>{malware.length} profiles</span></div>{malware.length===0?<p className="intelEmpty">No malware/tool objects match this query.</p>:malware.slice(0,30).map(x=><article key={x.stix_id}><div className="intelItemHead"><b>{x.name}</b><span>{x.id||x.type}</span></div><p>{clean(x.description).slice(0,240)}{x.description.length>240?'…':''}</p>{x.aliases.length>0&&<small>Aliases: {x.aliases.slice(0,8).join(', ')}</small>}<div className="intelPills"><span>{x.ioc_count} linked IOCs</span><span>{x.actors.length} actor links</span><span>{x.correlation_count} correlations</span></div>{x.iocs.slice(0,5).map(i=><div className="intelIOC" key={i.id}><code>{i.value}</code><span>{i.type} · {i.source} · {i.reputation_score===null?'unscored':i.reputation_score+'/100'}</span></div>)}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}</article>)}</div>
    <div className="intelBlock"><div className="intelHeading"><h4>Campaign intelligence</h4><span>{campaigns.length} campaigns</span></div>{campaigns.length===0?<p className="intelEmpty">No campaign objects match this query.</p>:campaigns.slice(0,30).map(x=><article key={x.stix_id}><div className="intelItemHead"><b>{x.name}</b><span>{x.id||'Campaign'}</span></div><p>{clean(x.description).slice(0,240)}{x.description.length>240?'…':''}</p><div className="intelPills"><span>{x.actor_count} actors</span><span>{x.event_count} event links</span><span>{x.correlation_count} correlations</span></div>{x.related_intelligence.slice(0,8).map((r,i)=><small className="intelRelation" key={i}>{r.type.replaceAll('-',' ')} · {r.relationship}: {r.name}</small>)}{x.events.slice(0,4).map(e=><a className="intelEventLink" key={e.id} href={e.url} target="_blank" rel="noreferrer">{e.title} ↗</a>)}{x.url&&<a href={x.url} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}</article>)}</div>
   </div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Vulnerability intelligence & prioritization</h4><span>{vulns.length} records shown</span></div>{vulns.length===0?<p className="intelEmpty">No vulnerability events match this query.</p>:<div className="intelVulns">{vulns.slice(0,50).map(v=><article key={v.id}><div className="intelItemHead"><b>{v.title}</b><span className={v.priority.kev?'intelKEV':''}>{v.priority.kev?'CISA KEV':'PUBLIC INTEL'}</span></div><div className="intelPills">{v.cves.map(c=><code key={c}>{c}</code>)}<span>CVSS {v.cvss??'—'}</span><span>EPSS {v.epss===null?'—':(v.epss*100).toFixed(2)+'%'}</span><span>Priority {v.priority.score===null?'—':v.priority.score+'/100'}</span><span>Coverage {v.priority.coverage}%</span></div><p>{clean(v.summary).slice(0,220)}</p><small>{v.source} · {date(v.published_at)} · {v.priority.method}</small><a href={v.url} target="_blank" rel="noreferrer">Source ↗</a></article>)}</div>}<p className="attackFoot">Prioritization is a transparent heuristic over available CVSS, EPSS and CISA KEV data. It is not a probability or replacement for vulnerability assessment.</p></div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Attack-chain reconstruction</h4><span>{chains.length} event paths</span></div>{chains.length===0?<p className="intelEmpty">No event with explicit CVE-to-ATT&CK technique evidence found.</p>:chains.slice(0,40).map(x=><article key={x.event_id}><div className="intelItemHead"><b>{x.event}</b><span>{x.cves.join(', ')||'No CVE'}</span></div><small>{x.source} · {date(x.published_at)}</small>{x.techniques.length===0?<p>No direct technique evidence linked to the event CVEs.</p>:<div className="chainSteps">{x.techniques.map((t,i)=><div key={t.id||t.name}><span>{i+1}</span><section><b>{t.id} · {t.name}</b><small>{t.tactics.join(' · ')||'Tactic not specified'} · {t.matched_cves.join(', ')}</small>{t.url&&<a href={t.url} target="_blank" rel="noreferrer">ATT&CK ↗</a>}</section></div>)}</div>}{x.iocs&&x.iocs.length>0&&<div className="intelPills">{x.iocs.slice(0,8).map(i=><span key={i.id}>{i.type}: {i.value} · {i.source}</span>)}</div>}{x.linked_intelligence&&x.linked_intelligence.length>0&&<div className="intelPills">{x.linked_intelligence.slice(0,8).map((i,n)=><span key={n}>{i.type.replaceAll('-',' ')}: {i.name} · {i.relationship}</span>)}</div>}<p className="intelCaveat">{x.sequence_semantics}</p><a href={x.url} target="_blank" rel="noreferrer">Open event ↗</a></article>)}</div>
   <div className="intelBlock intelWide"><div className="intelHeading"><h4>Unified intelligence timeline</h4><span>{timeline.length} observations</span></div>{timeline.length===0?<p className="intelEmpty">No timeline observations found.</p>:<div className="intelTimeline">{timeline.slice(0,100).map(x=><article key={x.id}><i className={'timelineDot dot-'+x.kind}/><small>{x.kind.toUpperCase()} · {date(x.timestamp)} · {x.source}</small><b>{x.title}</b><p>{clean(x.description)}</p>{x.url&&<a href={x.url} target="_blank" rel="noreferrer">Reference ↗</a>}</article>)}</div>}<p className="attackFoot">Timeline timestamps reflect source publication or observation time; they do not prove causal sequence.</p></div>
  </>}
 </section>;
}
