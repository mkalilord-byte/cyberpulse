import {useEffect,useState} from 'react';

type Gap={
 id:string;kind:string;name:string;subtype:string|null;source:string|null;timestamp:string|null;url:string|null;
 gap_type:'no_recorded_relationships'|'context_only_relationships';context_relationship_count:number;
 details:Record<string,unknown>;review_reason:string;
 priority:{score:number|null;band:string;coverage:number;components:Record<string,number>;interpretation:string};
};
type Response={
 items:Gap[];total_candidates:number;returned:number;scanned_entities:number;assessed_candidates:number;unassessed_candidates:number;
 by_kind:Record<string,number>;by_gap_type:Record<string,number>;coverage:Record<string,number>;caveats:string[];
};
const date=(value:string|null)=>value?new Date(value).toLocaleString():'Timestamp unavailable';
export default function EvidenceGaps(){
 const [data,setData]=useState<Response|null>(null);
 const [minPriority,setMinPriority]=useState('0');
 const [busy,setBusy]=useState(true);
 const [error,setError]=useState('');
 const [refresh,setRefresh]=useState(0);
 useEffect(()=>{
  let active=true;setBusy(true);setError('');
  fetch('/api/analysis/gaps?limit=200&min_priority='+encodeURIComponent(minPriority))
   .then(r=>{if(!r.ok)throw new Error('API');return r.json()})
   .then(d=>{if(active)setData(d)})
   .catch(()=>{if(active)setError('Evidence gap API is unavailable. Check backend service health.')})
   .finally(()=>{if(active)setBusy(false)});
  return()=>{active=false};
 },[minPriority,refresh]);
 return <section className="evidenceGaps">
  <div className="toolbar"><div><h3>Evidence Gaps & Investigation Queue</h3><p>Prioritize IOCs and vulnerabilities without persisted correlation evidence, using only measurable public signals.</p></div><button onClick={()=>setRefresh(x=>x+1)}>Refresh</button></div>
  {data&&<div className="evidenceGapStats">
   <button type="button" className="kpiDrilldown" onClick={()=>setMinPriority("0")}><b>{data.total_candidates.toLocaleString()}</b><span>INVESTIGATION GAPS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setMinPriority("35")}><b>{data.assessed_candidates.toLocaleString()}</b><span>WITH MEASURABLE SIGNALS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setMinPriority("0")}><b>{data.unassessed_candidates.toLocaleString()}</b><span>UNASSESSED</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setMinPriority("0")}><b>{data.scanned_entities.toLocaleString()}</b><span>ENTITIES SCANNED</span></button>
  </div>}
  <div className="evidenceGapFilters"><label>Minimum priority
   <select value={minPriority} onChange={e=>setMinPriority(e.target.value)}>
    <option value="0">All candidates</option><option value="35">35+ · Standard review</option><option value="60">60+ · High review</option><option value="80">80+ · Urgent review</option>
   </select>
  </label></div>
  {error&&<div className="error">{error}</div>}
  {busy?<div className="empty">Loading evidence gaps…</div>:data&&data.items.length===0?<div className="empty">No evidence gaps match this threshold.</div>:<div className="evidenceGapList">{data?.items.map(item=><article key={item.id}>
   <div className="evidenceGapHead"><div><span>{item.kind.toUpperCase()} · {item.subtype||'Unclassified'}</span><b>{item.name}</b></div>
    <strong className={'quality-'+item.priority.band}>{item.priority.score===null?'UNASSESSED':item.priority.score+'/100'}<small>{item.priority.band.replaceAll('_',' ')}</small></strong>
   </div>
   <div className="evidenceGapMeta"><span>{item.gap_type.replaceAll('_',' ')}</span><span>{item.context_relationship_count} contextual link(s)</span><span>{date(item.timestamp)}</span></div>
   <p>{item.review_reason}</p>
   <div className="evidenceGapComponents">{Object.entries(item.priority.components).map(([key,value])=><span key={key}>{key.replaceAll('_',' ')}: <b>{value}/100</b></span>)}</div>
   <div className="evidenceGapFoot"><span>{item.source||'Source unavailable'} · evidence coverage {item.priority.coverage}%</span>{item.url&&<a href={item.url} target="_blank" rel="noreferrer">Open source ↗</a>}</div>
  </article>)}</div>}
  {data&&<div className="correlationQualityCaveats"><b>Interpretation safeguards</b><ul>{data.caveats.map((item,index)=><li key={index}>{item}</li>)}</ul></div>}
 </section>;
}
