import {useEffect,useMemo,useState} from 'react';

type Link={
 match_type:string;entity_type:string;entity_id:string|number|null;title:string|null;
 source_name:string|null;source_url:string|null;source_record_id:number|null;
 confidence:number;evidence:string;interpretation:string;correlation_type?:string;
 details:Record<string,unknown>;
};
type Asset={
 id:number;organization:string;asset_type:string;asset_value:string;root_domain:string|null;
 source_name:string;source_url:string|null;last_seen:string|null;status:string;
 confidence:number;exposure_score:number|null;
};
type Item={
 asset:Asset;priority:string;link_count:number;matched_cve_count:number;
 matched_ioc_count:number;context_link_count:number;links:Link[];
 signals:{kev_match:boolean;max_cvss:number|null;max_epss:number|null;max_ioc_reputation:number|null};
 assessment:{risk_score:number;risk_band:string;confidence:number;coverage_percent:number;assessed_at:string}|null;
 interpretation:string;
};
type Summary={
 total_assets:number;correlated_assets:number;unmatched_assets:number;
 priority_counts:Record<string,number>;match_counts:Record<string,number>;
 organizations:string[];scope:string;interpretation:string;
};
const API='/api/exposure-threat';
const date=(value:string|null|undefined)=>value?new Date(value).toLocaleString():'—';
const pct=(value:number|null|undefined)=>value===null||value===undefined?'—':value.toFixed(1)+'%';
const matchLabel=(value:string)=>({exact_cve:'Exact CVE overlap',exact_ioc:'Exact IOC overlap',actor_campaign:'Actor / campaign context',ioc_threat_context:'Malware / tool context',threat_event:'Linked threat event'}[value]||value.replaceAll('_',' '));
export default function ExposureThreatCorrelation(){
 const [summary,setSummary]=useState<Summary|null>(null),[items,setItems]=useState<Item[]>([]);
 const [organizations,setOrganizations]=useState<string[]>([]),[organization,setOrganization]=useState('');
 const [priority,setPriority]=useState(''),[matchType,setMatchType]=useState(''),[assetType,setAssetType]=useState('');
 const [query,setQuery]=useState(''),[selected,setSelected]=useState<Item|null>(null);
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 useEffect(()=>{
  let active=true;
  const controller=new AbortController();
  const timer=window.setTimeout(async()=>{
   setLoading(true);
   try{
    const params=new URLSearchParams({limit:'250'});
    if(organization)params.set('organization',organization);
    if(priority)params.set('priority',priority);
    if(matchType)params.set('match_type',matchType);
    if(assetType)params.set('asset_type',assetType);
    if(query.trim())params.set('q',query.trim());
    const [summaryResponse,itemsResponse]=await Promise.all([
     fetch(API+'/summary'+(organization?'?organization='+encodeURIComponent(organization):''),{signal:controller.signal}),
     fetch(API+'/correlations?'+params.toString(),{signal:controller.signal}),
    ]);
    if(!summaryResponse.ok||!itemsResponse.ok)throw new Error('Exposure-to-threat API unavailable');
    const [summaryData,itemsData]=await Promise.all([summaryResponse.json(),itemsResponse.json()]);
    if(active){
     setSummary(summaryData);setItems(itemsData.items||[]);setOrganizations(current=>current.length?current:(summaryData.organizations||[]));
     setSelected(current=>current?((itemsData.items||[]).find((item:Item)=>item.asset.id===current.asset.id)||null):null);
     setError('');
    }
   }catch(e){
    if(active&&!(e instanceof DOMException&&e.name==='AbortError'))setError(e instanceof Error?e.message:'Unable to load exposure-to-threat intelligence');
   }finally{if(active)setLoading(false)}
  },200);
  return()=>{active=false;controller.abort();window.clearTimeout(timer)};
 },[organization,priority,matchType,assetType,query]);
 const totals=useMemo(()=>({
  critical:summary?.priority_counts?.critical||0,high:summary?.priority_counts?.high||0,
  contextual:summary?.priority_counts?.contextual||0,links:Object.values(summary?.match_counts||{}).reduce((a,b)=>a+b,0),
 }),[summary]);
 function open(item:Item){setSelected(item)}
 return <section className="exposureThreatWorkspace">
  <div className="toolbar"><div><h3>Exposure-to-Threat Correlation</h3><p>Evidence-backed paths from monitored assets to vulnerabilities, indicators, events, malware, campaigns and threat actors.</p></div><span className="correlationTotal">READ-ONLY · PASSIVE DATA</span></div>
  {error&&<div className="error">{error}</div>}
  <div className="exposureThreatStats">
   <div><b>{summary?.total_assets??'—'}</b><span>MONITORED ASSETS</span></div>
   <div><b>{summary?.correlated_assets??'—'}</b><span>ASSETS WITH LINKS</span></div>
   <div><b>{totals.critical}</b><span>CRITICAL TRIAGE</span></div>
   <div><b>{totals.high}</b><span>HIGH TRIAGE</span></div>
   <div><b>{totals.contextual}</b><span>CONTEXT ONLY</span></div>
   <div><b>{totals.links}</b><span>EVIDENCE LINKS</span></div>
  </div>
  <div className="exposureThreatFilters">
   <input aria-label="Search assets and threat links" placeholder="Search asset, CVE, IOC, actor or campaign…" value={query} onChange={e=>setQuery(e.target.value)}/>
   <select aria-label="Organization filter" value={organization} onChange={e=>{setOrganization(e.target.value);setSelected(null)}}><option value="">All organizations</option>{organizations.map(value=><option key={value} value={value}>{value}</option>)}</select>
   <select aria-label="Priority filter" value={priority} onChange={e=>setPriority(e.target.value)}><option value="">All priorities</option><option value="critical">Critical</option><option value="high">High</option><option value="moderate">Moderate</option><option value="contextual">Contextual</option><option value="none">No links</option></select>
   <select aria-label="Evidence type filter" value={matchType} onChange={e=>setMatchType(e.target.value)}><option value="">All evidence types</option><option value="exact_cve">Exact CVE</option><option value="exact_ioc">Exact IOC</option><option value="actor_campaign">Actor / campaign</option><option value="ioc_threat_context">Malware / tool</option><option value="threat_event">Threat event</option></select>
   <select aria-label="Asset type filter" value={assetType} onChange={e=>setAssetType(e.target.value)}><option value="">All asset types</option><option value="domain">Domain</option><option value="subdomain">Subdomain</option><option value="certificate">Certificate</option><option value="ip">IP</option><option value="service">Service</option><option value="nameserver">Nameserver</option></select>
  </div>
  <div className="exposureThreatLayout">
   <div className="exposureThreatList">
    <div className="exposureThreatListHead"><b>Prioritized asset correlations</b><span>{items.length} shown · max 250</span></div>
    {loading?<div className="empty">Loading source-backed exposure and threat links…</div>:items.length===0?<div className="empty">No supported correlations match the current filters. Check that the passive scope has assets and CTI sources have collected indicators or CVEs.</div>:items.map(item=><button type="button" className={'exposureThreatItem '+(selected?.asset.id===item.asset.id?'selected':'')} key={item.asset.id} onClick={()=>open(item)}>
     <span className="exposureThreatItemMain"><b>{item.asset.asset_value}</b><small>{item.asset.organization} · {item.asset.asset_type}</small></span>
     <strong className={'exposureThreatBadge priority-'+item.priority}>{item.priority.toUpperCase()}</strong>
     <span className="exposureThreatCounts"><b>{item.link_count}</b><small>links</small></span>
     <span className="exposureThreatMeta">{item.matched_cve_count} CVE · {item.matched_ioc_count} IOC · {item.context_link_count} context</span>
    </button>)}
   </div>
   <aside className="exposureThreatDetail">
    {selected?<><div className="exposureThreatDetailHead"><span>{selected.asset.asset_type.toUpperCase()} · {selected.asset.organization}</span><h4>{selected.asset.asset_value}</h4><small>Last observed {date(selected.asset.last_seen)} · Asset confidence {selected.asset.confidence}%</small></div>
     <div className="exposureThreatDetailMetrics"><div><b>{selected.link_count}</b><span>LINKS</span></div><div><b>{selected.asset.exposure_score===null?'—':selected.asset.exposure_score.toFixed(1)}</b><span>EXPOSURE SCORE</span></div><div><b>{selected.assessment?selected.assessment.risk_band.toUpperCase():'—'}</b><span>ASSESSMENT BAND</span></div></div>
     <div className="exposureThreatSignalRow"><span>KEV {selected.signals.kev_match?'YES':'NO'}</span><span>CVSS {selected.signals.max_cvss??'—'}</span><span>EPSS {pct(selected.signals.max_epss===null?null:selected.signals.max_epss*100)}</span><span>IOC REP {selected.signals.max_ioc_reputation??'—'}</span></div>
     <h5>Evidence path and provenance</h5>
     {selected.links.length?selected.links.map((link,index)=><article className="exposureThreatEvidence" key={link.match_type+'-'+link.entity_id+'-'+link.source_record_id+'-'+index}>
      <div className="exposureThreatEvidenceHead"><span>{matchLabel(link.match_type)}</span><b>{link.confidence}% EVIDENCE</b></div>
      <strong>{link.title||String(link.entity_id||'Unlabelled evidence')}</strong>
      <small>{link.entity_type} · {link.source_name||'Source not recorded'}{link.correlation_type?' · '+link.correlation_type.replaceAll('_',' '):''}</small>
      <p>{link.evidence}</p><p className="exposureThreatInterpretation">{link.interpretation}</p>
      {Object.keys(link.details||{}).length>0&&<details><summary>Technical evidence</summary><pre>{JSON.stringify(link.details,null,2)}</pre></details>}
      {link.source_url&&<a href={link.source_url} target="_blank" rel="noreferrer">Open source reference ↗</a>}
     </article>):<div className="empty">No evidence links are available for this asset.</div>}
    </>:<div className="empty">Select a monitored asset to inspect its complete evidence path and source provenance.</div>}
   </aside>
  </div>
  <p className="attackFoot">{summary?.interpretation} CVE overlaps do not prove product/version applicability. IOC overlaps do not prove compromise or asset ownership. Actor and campaign paths are contextual links inherited from stored IOC correlations, never attribution.</p>
 </section>;
}
