import {useEffect,useState} from 'react';

type QualityItem={
 id:string;family:string;type:string;source:string;target:string;confidence:number|null;observation_ids:string[];
 evidence:string;provenance:string;recorded_at:string|null;observation_count:number;
 source_entity:{id:string;kind:string;name:string};target_entity:{id:string;kind:string;name:string};
 quality:{score:number|null;band:string;assessed:boolean;components?:Record<string,number>;reasons:string[];interpretation?:string};
};
type QualityResponse={
 items:QualityItem[];total:number;deduplicated_edges:number;raw_edges:number;duplicate_observations_collapsed:number;
 quality_summary:{assessed_correlations:number;weak_review_candidates:number;context_only_edges:number;average_quality_score:number|null};
 coverage:Record<string,number>;caveats:string[];
};
export default function CorrelationQuality(){
 const [data,setData]=useState<QualityResponse|null>(null);
 const [band,setBand]=useState('all');
 const [busy,setBusy]=useState(true);
 const [error,setError]=useState('');
 useEffect(()=>{let active=true;setBusy(true);const params=new URLSearchParams({limit:'150'});if(band!=='all')params.set('band',band);
  fetch('/api/analysis/quality?'+params.toString()).then(r=>{if(!r.ok)throw new Error('API');return r.json()})
   .then(d=>{if(active){setData(d);setError('')}}).catch(()=>{if(active)setError('Correlation quality API is unavailable. Check backend migration and service health.')})
   .finally(()=>{if(active)setBusy(false)});
  return()=>{active=false};
 },[band]);
 const summary=data?.quality_summary;
 return <section className="correlationQuality">
  <div className="toolbar"><div><h3>Correlation Quality & Evidence Review</h3><p>Deduplicated relationships, source provenance and explainable evidence-quality ranking.</p></div><button onClick={()=>setBand('all')}>Reset filter</button></div>
  {summary&&<div className="correlationQualityStats">
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("all")}><b>{data?.raw_edges.toLocaleString()}</b><span>RAW OBSERVATIONS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("all")}><b>{data?.deduplicated_edges.toLocaleString()}</b><span>UNIQUE RELATIONSHIPS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("all")}><b>{data?.duplicate_observations_collapsed.toLocaleString()}</b><span>DUPLICATES GROUPED</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("all")}><b>{summary.average_quality_score===null?'—':summary.average_quality_score+'/100'}</b><span>AVERAGE QUALITY INDEX</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("weak_review_candidate")}><b>{summary.weak_review_candidates.toLocaleString()}</b><span>WEAK LINKS TO REVIEW</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setBand("context_only")}><b>{summary.context_only_edges.toLocaleString()}</b><span>CONTEXT-ONLY LINKS</span></button>
  </div>}
  <div className="correlationQualityFilters">
   <label>Evidence quality
    <select value={band} onChange={e=>setBand(e.target.value)}>
     <option value="all">All evidence classes</option><option value="strong_review_candidate">Strong review candidates</option>
     <option value="moderate_review_candidate">Moderate review candidates</option><option value="weak_review_candidate">Weak review candidates</option>
     <option value="context_only">Context only / unscored</option>
    </select>
   </label>
  </div>
  {error&&<div className="error">{error}</div>}
  {busy?<div className="empty">Loading correlation quality…</div>:data&&data.items.length===0?<div className="empty">No relationships match this filter.</div>:<div className="correlationQualityList">{data?.items.map(item=><article key={item.id}>
   <div className="correlationQualityHead"><div><span>{item.family.replaceAll('_',' ').toUpperCase()} · {item.type.replaceAll('_',' ')}</span><b>{item.source_entity.name} ↔ {item.target_entity.name}</b></div>
    <strong className={'quality-'+item.quality.band}>{item.quality.score===null?'CONTEXT':item.quality.score+'/100'}<small>{item.quality.band.replaceAll('_',' ')}</small></strong>
   </div>
   <div className="correlationQualityMeta"><span>{item.observation_count} observation{item.observation_count===1?'':'s'}</span><span>{item.confidence===null?'No recorded confidence':'Recorded confidence '+item.confidence+'%'}</span><span>{item.recorded_at?new Date(item.recorded_at).toLocaleString():'Timestamp unavailable'}</span></div>
   {item.evidence&&<p>{item.evidence}</p>}
   <details><summary>Why this quality assessment?</summary><ul>{item.quality.reasons.map((reason,index)=><li key={index}>{reason}</li>)}</ul>{item.quality.components&&<div className="correlationQualityComponents">{Object.entries(item.quality.components).map(([key,value])=><span key={key}>{key.replaceAll('_',' ')}: <b>{value}/100</b></span>)}</div>}<small>Provenance: {item.provenance||'Not supplied'}</small><small>Observation IDs: {item.observation_ids.join(', ')||'Not supplied'}</small></details>
  </article>)}</div>}
  {data&&<div className="correlationQualityCaveats"><b>Interpretation safeguards</b><ul>{data.caveats.map((item,index)=><li key={index}>{item}</li>)}</ul></div>}
 </section>;
}
