import {useEffect,useState} from 'react';

type Enrichment={status:'complete'|'partial'|'pending'|'stale';coverage_percent:number;nvd_available:boolean;epss_available:boolean;missing_sources:string[];checked_at:string|null;age_seconds:number|null;stale_after_days:number};
type Profile={cve:string;title:string;event_count:number;sources:string[];cvss:number|null;cvss_severity:string|null;cvss_vector:string|null;cvss_version:string|null;cwe_ids:string[];nvd_description:string|null;nvd_status:string|null;nvd_published_at:string|null;nvd_last_modified:string|null;epss:number|null;epss_percentile:number|null;kev:{known_exploited:boolean;date_added:string|null;due_date:string|null;required_action:string|null;ransomware_use:string|null;record_count:number};enrichment:Enrichment;references:{source:string;url:string}[];events:{id:number;source:string;title:string;url:string;published_at:string|null}[]};
type Coverage={unique_cves:number;status_counts:Record<string,number>;with_nvd_metadata:number;with_epss:number;known_exploited:number;enrichment_coverage_percent:number|null};
const date=(v:string|null)=>v?new Date(v).toLocaleDateString():'Not supplied';
const age=(v:number|null)=>v===null?'Not checked':v<3600?Math.floor(v/60)+'m ago':v<86400?Math.floor(v/3600)+'h ago':Math.floor(v/86400)+'d ago';
export default function EnrichmentQuality(){
 const [coverage,setCoverage]=useState<Coverage|null>(null),[items,setItems]=useState<Profile[]>([]);
 const [query,setQuery]=useState(''),[status,setStatus]=useState(''),[busy,setBusy]=useState(true),[error,setError]=useState('');
 const [visibleCount,setVisibleCount]=useState(20);
 async function load(){
  setBusy(true);setError('');const params=new URLSearchParams({limit:'150'});if(query.trim())params.set('q',query.trim());if(status)params.set('status',status);
  try{
   const [c,p]=await Promise.all([fetch('/api/advanced-intel/enrichment/coverage'),fetch('/api/advanced-intel/enrichment/vulnerabilities?'+params)]);
   if(!c.ok||!p.ok)throw new Error('Enrichment API unavailable');
   const [cd,pd]=await Promise.all([c.json(),p.json()]);setCoverage(cd);setItems(pd.items||[]);
  }catch(e){setError(e instanceof Error?e.message:'Unable to load enrichment data.')}
  finally{setBusy(false)}
 }
 useEffect(()=>{setVisibleCount(20);void load()},[status]);
 return <section className="enrichmentQuality">
  <div className="toolbar"><div><h3>Threat Intelligence Enrichment 2.0</h3><p>NVD metadata, FIRST EPSS and CISA KEV evidence with field coverage and refresh status.</p></div><button onClick={()=>void load()} disabled={busy}>Refresh</button></div>
  {coverage&&<div className="enrichmentStats">
   <button type="button" className="kpiDrilldown" onClick={()=>{setStatus("");setQuery("");void load()}}><b>{coverage.unique_cves.toLocaleString()}</b><span>UNIQUE CVEs</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setStatus("partial");void load()}}><b>{coverage.enrichment_coverage_percent===null?'—':coverage.enrichment_coverage_percent+'%'}</b><span>ENRICHMENT COVERAGE</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setStatus("complete");void load()}}><b>{coverage.with_nvd_metadata.toLocaleString()}</b><span>NVD METADATA</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setStatus("complete");void load()}}><b>{coverage.with_epss.toLocaleString()}</b><span>FIRST EPSS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setStatus("");setQuery("KEV");void load()}}><b>{coverage.known_exploited.toLocaleString()}</b><span>CISA KEV</span></button>
  </div>}
  <div className="enrichmentFilters"><input value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&void load()} placeholder="Search CVE, vendor, CWE or source…"/><select value={status} onChange={e=>setStatus(e.target.value)}><option value="">All enrichment states</option><option value="complete">Complete</option><option value="partial">Partial</option><option value="pending">Pending</option><option value="stale">Stale</option></select><button onClick={()=>void load()} disabled={busy}>Search</button></div>
  {error&&<div className="error">{error}</div>}
  {busy?<div className="empty">Loading enrichment profiles…</div>:items.length===0?<div className="empty">No CVE profiles match this filter.</div>:<div className="enrichmentList">{items.slice(0,visibleCount).map(item=><article key={item.cve}>
   <div className="enrichmentHead"><div><b>{item.cve}</b><h4>{item.title}</h4></div><span className={'enrichmentState state-'+item.enrichment.status}>{item.enrichment.status.toUpperCase()} · {item.enrichment.coverage_percent}%</span></div>
   <div className="enrichmentMetrics"><span>CVSS <b>{item.cvss===null?'—':item.cvss.toFixed(1)+' '+(item.cvss_severity||'')}</b></span><span>EPSS <b>{item.epss===null?'—':(item.epss*100).toFixed(2)+'%'}</b></span><span>EPSS percentile <b>{item.epss_percentile===null?'—':(item.epss_percentile*100).toFixed(1)+'%'}</b></span><span>KEV <b>{item.kev.known_exploited?'Known exploited':'No KEV match'}</b></span></div>
   {item.nvd_description&&<p className="enrichmentDescription">{item.nvd_description}</p>}
   <div className="enrichmentDetails">{item.cvss_vector&&<span>CVSS {item.cvss_version||''}: <code>{item.cvss_vector}</code></span>}{item.cwe_ids.length>0&&<span>{item.cwe_ids.map(c=><a key={c} href={'https://cwe.mitre.org/data/definitions/'+c.replace('CWE-','')+'.html'} target="_blank" rel="noreferrer">{c}</a>)}</span>}<span>NVD modified: {date(item.nvd_last_modified)}</span><span>Enrichment checked: {age(item.enrichment.age_seconds)}</span></div>
   {item.kev.known_exploited&&<div className="kevDetails"><b>CISA KEV · Added {date(item.kev.date_added)} · Due {date(item.kev.due_date)}</b><p>{item.kev.required_action||'Required action not supplied'} · Ransomware use: {item.kev.ransomware_use||'Unknown'}</p></div>}
   <div className="enrichmentFoot"><span>{item.sources.join(' · ')} · {item.event_count} source record(s)</span><span>{item.enrichment.missing_sources.length?'Missing: '+item.enrichment.missing_sources.join(', '):'NVD + EPSS available'}</span></div>
   <details><summary>Source records and references</summary>{item.events.map(e=><div className="enrichmentEvidence" key={e.id}><b>{e.source}</b><p>{e.title}</p>{e.url&&<a href={e.url} target="_blank" rel="noreferrer">Open source ↗</a>}</div>)}{item.references.map(r=><a key={r.source} href={r.url} target="_blank" rel="noreferrer">{r.source} ↗</a>)}</details>
  </article>)}</div>}
  {!busy&&items.length>visibleCount&&<div className="enrichmentMore"><span>Showing {visibleCount} of {items.length} profiles</span><button type="button" onClick={()=>setVisibleCount(v=>Math.min(v+20,items.length))}>Show 20 more</button></div>}
  <p className="attackFoot">NVD provides vulnerability metadata and severity; FIRST EPSS is a probability estimate for exploitation activity in the next 30 days; CISA KEV identifies vulnerabilities known to be exploited. These are distinct signals. Missing KEV membership is not evidence of safety.</p>
 </section>;
}
