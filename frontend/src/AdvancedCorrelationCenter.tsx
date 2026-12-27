import {useEffect,useState} from 'react';

type Entity={id:string;kind:string;name:string;subtype:string;source:string;timestamp:string|null;url:string|null;score:number|null;details:Record<string,any>};
type Edge={id:string;source:string;target:string;family:string;type:string;confidence:number|null;evidence:string;provenance:string;recorded_at:string|null;direction:string;traversal?:string};
type Path={id:string;nodes:Entity[];edges:Edge[];length:number;evidence_families:string[];recorded_confidence_min:number|null;interpretation:string};
type Hypothesis={id:string;label:string;entity_count:number;entity_kinds:Record<string,number>;evidence_family_count:number;evidence_families:string[];edge_count:number;entities:Entity[];evidence:Edge[];first_observed:string|null;last_observed:string|null;assessment:string;caveats:string[]};
type Overview={nodes:number;edges:number;by_kind:Record<string,number>;by_evidence_family:Record<string,number>;coverage:Record<string,number>;method:string;caveats:string[]};
type Attribution={id:string;cluster_label:string;status:string;actor:{id:string;name:string;external_id:string|null;reference:string|null};attribution_assessment:{score:number|null;level:string;assessed:boolean;direct_correlation_count:number;distinct_event_count:number;distinct_ioc_count:number;source_diversity:number;mean_recorded_correlation_confidence:number|null;reasons:string[];interpretation:string;exclusions:string[]}};
type CampaignAssessment={hypothesis_id:string;label:string;hypothesis_confidence:number;evidence_assessment:{score:number;level:string;signal_family_count:number;evidence_record_count:number;source_diversity:number;entity_count:number;gaps:string[];interpretation:string;limitations:string[]};actor_context:{actor:{id:string;name:string;reference:string|null};status:string;assessment:{score:number|null;level:string;reasons?:string[];interpretation?:string}}[];actor_context_semantics:string};
const API='/api/analysis';
const date=(value:string|null)=>value?new Date(value).toLocaleString():'Not supplied';
const familyLabel=(value:string)=>value.replaceAll('_',' ').replaceAll('-',' ');
export default function AdvancedCorrelationCenter(){
 const [overview,setOverview]=useState<Overview|null>(null);
 const [query,setQuery]=useState('');
 const [target,setTarget]=useState('actor');
 const [depth,setDepth]=useState('4');
 const [includeAttack,setIncludeAttack]=useState(false);
 const [paths,setPaths]=useState<Path[]>([]);
 const [roots,setRoots]=useState<Entity[]>([]);
 const [hypotheses,setHypotheses]=useState<Hypothesis[]>([]);
 const [attributions,setAttributions]=useState<Attribution[]>([]);
 const [campaignAssessments,setCampaignAssessments]=useState<CampaignAssessment[]>([]);
 const [loading,setLoading]=useState(false);
 const [error,setError]=useState('');
 const [searched,setSearched]=useState(false);
 useEffect(()=>{fetch(API+'/overview').then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json()}).then(setOverview).catch(()=>setError('Correlation overview is temporarily unavailable.'))},[]);
 async function search(){
  if(query.trim().length<2)return;
  setLoading(true);setError('');setSearched(true);
  try{
   const params=new URLSearchParams({q:query.trim(),max_depth:depth,limit:'40',include_attack_knowledge:String(includeAttack)});
   if(target!=='any')params.set('target_kind',target);
   const response=await fetch(API+'/paths?'+params.toString());
   if(!response.ok)throw new Error('HTTP '+response.status);
   const data=await response.json();setPaths(data.items||[]);setRoots(data.roots||[]);
  }catch(e){setError('Unable to build evidence paths: '+(e instanceof Error?e.message:'API unavailable'))}
  finally{setLoading(false)}
 }
 async function loadHypotheses(){
  setLoading(true);setError('');
  try{const response=await fetch(API+'/hypotheses?limit=40&min_families=2');if(!response.ok)throw new Error('HTTP '+response.status);const data=await response.json();setHypotheses(data.items||[])}
  catch(e){setError('Unable to load investigation leads: '+(e instanceof Error?e.message:'API unavailable'))}
  finally{setLoading(false)}
 }
 async function loadAttributions(){
  setLoading(true);setError('');
  try{const response=await fetch('/api/fusion/actor-attribution?limit=50');if(!response.ok)throw new Error('HTTP '+response.status);const data=await response.json();setAttributions(data.items||[])}
  catch(e){setError('Unable to load actor attribution evidence: '+(e instanceof Error?e.message:'API unavailable'))}
  finally{setLoading(false)}
 }
 async function loadCampaignAssessments(){
  setLoading(true);setError('');
  try{const response=await fetch('/api/fusion/campaign-assessments?limit=50&window_days=30');if(!response.ok)throw new Error('HTTP '+response.status);const data=await response.json();setCampaignAssessments(data.items||[])}
  catch(e){setError('Unable to load campaign evidence assessments: '+(e instanceof Error?e.message:'API unavailable'))}
  finally{setLoading(false)}
 }
 const familyCount=overview?Object.values(overview.by_evidence_family).reduce((a,b)=>a+b,0):0;
 return <section className="advancedCorrelation">
  <div className="toolbar"><div><h3>Advanced Threat Correlation & Attribution Analysis</h3><p>Evidence-path reconstruction across indicators, events, malware, vulnerabilities and ATT&CK knowledge.</p></div><span className="correlationTotal">EVIDENCE PATH ENGINE</span></div>
  {overview&&<div className="advancedCorrStats">
   <div><b>{overview.nodes.toLocaleString()}</b><span>GRAPH ENTITIES</span></div>
   <div><b>{overview.edges.toLocaleString()}</b><span>RELATIONSHIPS</span></div>
   <div><b>{familyCount.toLocaleString()}</b><span>EVIDENCE LINKS BY FAMILY</span></div>
   <div><b>{overview.coverage.stored_correlations?.toLocaleString()||0}</b><span>STORED CORRELATIONS</span></div>
  </div>}
  <div className="advancedCorrSearch">
   <label>Starting entity / IOC / CVE / malware / actor<input value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&search()} placeholder="e.g. CVE-2026-12345, example.com, LockBit…"/></label>
   <label>Destination type<select value={target} onChange={e=>setTarget(e.target.value)}><option value="actor">Threat actor</option><option value="campaign">Campaign</option><option value="malware">Malware</option><option value="technique">ATT&CK technique</option><option value="ioc">IOC</option><option value="event">Event</option><option value="vulnerability">Vulnerability event</option><option value="cve">CVE identifier</option><option value="any">Any connected entity</option></select></label>
   <label>Maximum path length<select value={depth} onChange={e=>setDepth(e.target.value)}><option value="2">2 links</option><option value="3">3 links</option><option value="4">4 links</option><option value="5">5 links</option><option value="6">6 links</option></select></label>
   <label className="advancedCorrToggle"><input type="checkbox" checked={includeAttack} onChange={e=>setIncludeAttack(e.target.checked)}/> Include published ATT&CK knowledge links</label>
   <button onClick={search} disabled={loading||query.trim().length<2}>{loading?'Analysing…':'Reconstruct paths'}</button>
  </div>
  <div className="advancedCorrNote">ATT&CK knowledge links are excluded by default. Enable them only to add framework context; they do not prove an actor participated in an event.</div>
  {error&&<p className="analystError">{error}</p>}
  {searched&&<div className="advancedCorrResults">
   <div className="intelHeading"><h4>Reconstructed evidence paths</h4><span>{paths.length} paths · {roots.length} matching start entities</span></div>
   {roots.length>0&&<div className="advancedCorrRoots">{roots.map(x=><span key={x.id}>{x.kind}: {x.name}</span>)}</div>}
   {paths.length===0?<p className="intelEmpty">No connected paths matched the selected filters. This may reflect missing source coverage or stored correlations, not the absence of a threat.</p>:paths.map(path=><article className="advancedPath" key={path.id}>
    <div className="advancedPathHead"><b>{path.nodes[0]?.name}</b><span>{path.length} links · {path.evidence_families.length} evidence families</span></div>
    <div className="advancedPathFlow">{path.nodes.map((node,index)=><div className="advancedPathStep" key={node.id}>
     <div className={'advancedEntity advancedEntity-'+node.kind}><small>{node.kind} · {node.subtype}</small><b>{node.name}</b><span>{node.source}{node.score!==null?' · score '+node.score:''}</span>{node.url&&<a href={node.url} target="_blank" rel="noreferrer">Source ↗</a>}</div>
     {index<path.edges.length&&<div className="advancedPathEdge"><i>↓</i><b>{familyLabel(path.edges[index].type)}</b><span>{familyLabel(path.edges[index].family)}{path.edges[index].confidence===null?' · unscored':' · recorded '+path.edges[index].confidence+'/100'}</span></div>}
    </div>)}</div>
    <details><summary>Inspect provenance and evidence ({path.edges.length})</summary>{path.edges.map(edge=><div className="advancedEdgeEvidence" key={edge.id}><b>{edge.type}</b><span>{familyLabel(edge.family)} · {edge.direction.replaceAll('_',' ')} · traversed {edge.traversal?.replaceAll('_',' ')}</span><p>{edge.evidence}</p><small>{edge.provenance}{edge.recorded_at?' · '+date(edge.recorded_at):''}</small></div>)}</details>
    <p className="attackFoot">{path.interpretation}</p>
   </article>)}
  </div>}
  <div className="advancedHypotheses">
   <div className="intelHeading"><div><h4>Multi-signal investigation leads</h4><p>Connected components with multiple recorded evidence families, excluding published ATT&CK relationships.</p></div><button onClick={loadHypotheses} disabled={loading}>{loading?'Loading…':'Generate leads'}</button></div>
   {hypotheses.length===0?<p className="intelEmpty">Generate leads to identify components that contain at least two distinct evidence-link families. No actor attribution is performed.</p>:hypotheses.map(item=><article className="advancedLead" key={item.id}>
    <div className="advancedPathHead"><b>{item.label}</b><span>{item.entity_count} entities · {item.edge_count} links</span></div>
    <div className="intelPills">{item.evidence_families.map(x=><span key={x}>{familyLabel(x)}</span>)}{Object.entries(item.entity_kinds).map(([k,v])=><span key={k}>{k}: {v}</span>)}</div>
    <p>{item.assessment}</p>
    <details><summary>Inspect entities and evidence</summary><div className="advancedLeadEntities">{item.entities.map(entity=><div key={entity.id}><b>{entity.kind}</b><span>{entity.name}</span><small>{entity.source}</small></div>)}</div>{item.evidence.map(edge=><div className="advancedEdgeEvidence" key={edge.id}><b>{edge.type}</b><span>{familyLabel(edge.family)} · {edge.confidence===null?'no confidence score':edge.confidence+'/100'}</span><p>{edge.evidence}</p><small>{edge.provenance}</small></div>)}{item.caveats.map(x=><p className="attackFoot" key={x}>{x}</p>)}</details>
   </article>)}
  </div>

  <div className="advancedHypotheses">
   <div className="intelHeading"><div><h4>Actor attribution confidence</h4><p>Direct persisted actor-to-event / IOC correlations only. Framework relationships remain contextual.</p></div><button onClick={loadAttributions} disabled={loading}>{loading?'Loading…':'Assess actor evidence'}</button></div>
   {attributions.length===0?<p className="intelEmpty">No attribution assessment loaded. Context-only relationships are never treated as proof of actor involvement.</p>:attributions.map(item=><article className="advancedLead" key={item.id}>
    <div className="advancedPathHead"><b>{item.actor.name}</b><span>{item.attribution_assessment.score===null?'Unassessed':item.attribution_assessment.score+'/100'} · {familyLabel(item.attribution_assessment.level)}</span></div>
    <p>Cluster: {item.cluster_label||'Observed activity cluster'} · {item.status.replaceAll('_',' ')}</p>
    <div className="intelPills"><span>{item.attribution_assessment.distinct_event_count} events</span><span>{item.attribution_assessment.distinct_ioc_count} IOCs</span><span>{item.attribution_assessment.source_diversity} sources</span><span>{item.attribution_assessment.direct_correlation_count} direct links</span></div>
    <ul>{item.attribution_assessment.reasons.map(reason=><li key={reason}>{reason}</li>)}</ul>
    <p className="attackFoot">{item.attribution_assessment.interpretation}</p>
    {item.actor.reference&&<a href={item.actor.reference} target="_blank" rel="noreferrer">ATT&CK reference ↗</a>}
    <details><summary>Attribution safeguards</summary>{item.attribution_assessment.exclusions.map(x=><p className="attackFoot" key={x}>{x}</p>)}</details>
   </article>)}
  </div>
  <div className="advancedHypotheses">
   <div className="intelHeading"><div><h4>Campaign evidence quality assessment</h4><p>Evidence coverage, source diversity and explicit collection gaps, kept separate from risk and attribution.</p></div><button onClick={loadCampaignAssessments} disabled={loading}>{loading?'Assessing…':'Assess campaign evidence'}</button></div>
   {campaignAssessments.length===0?<p className="intelEmpty">No campaign evidence assessment loaded. The assessment does not confirm campaign identity or operator attribution.</p>:campaignAssessments.map(item=><article className="advancedLead" key={item.hypothesis_id}>
    <div className="advancedPathHead"><b>{item.label}</b><span>{item.evidence_assessment.score}/100 · {familyLabel(item.evidence_assessment.level)}</span></div>
    <div className="intelPills"><span>{item.evidence_assessment.signal_family_count} signal families</span><span>{item.evidence_assessment.evidence_record_count} evidence records</span><span>{item.evidence_assessment.source_diversity} sources</span><span>{item.evidence_assessment.entity_count} entities</span></div>
    <p>Hypothesis confidence: {item.hypothesis_confidence}/100 · assessed independently from evidence coverage.</p>
    {item.evidence_assessment.gaps.length>0&&<><b>Evidence gaps</b><ul>{item.evidence_assessment.gaps.map(gap=><li key={gap}>{gap}</li>)}</ul></>}
    <p className="attackFoot">{item.evidence_assessment.interpretation}</p>
    {item.actor_context?.length>0&&<div><b>Related ATT&CK actor context — analyst review only</b>{item.actor_context.map((entry,index)=><p className="attackFoot" key={entry.actor.id||index}>{entry.actor.name}: {entry.assessment.score===null?'unassessed':entry.assessment.score+'/100'} · {familyLabel(entry.assessment.level)} · {entry.status}{entry.actor.reference?' · '+entry.actor.reference:''}</p>)}<p className="attackFoot">{item.actor_context_semantics}</p></div>}
    <details><summary>Assessment limitations</summary>{item.evidence_assessment.limitations.map(x=><p className="attackFoot" key={x}>{x}</p>)}</details>
   </article>)}
  </div>
  {overview&&<div className="advancedCorrMethod"><b>Methodology & limitations</b><p>{overview.method}</p><ul>{overview.caveats.map(x=><li key={x}>{x}</li>)}</ul><p>Graph coverage: {Object.entries(overview.coverage).map(([k,v])=>familyLabel(k)+': '+v.toLocaleString()).join(' · ')}</p></div>}
 </section>;
}
