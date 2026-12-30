import {useEffect,useState} from 'react';
type Runtime={status:string;heartbeat_at:string|null;heartbeat_age_seconds:number|null;process_started_at:string|null;cycle_started_at:string|null;cycle_finished_at:string|null;next_cycle_at:string|null;cycle_number:number;consecutive_failures:number;last_error:string|null;last_cycle_duration_seconds:number|null;successful_sources:number;failed_sources:number;skipped_sources:number};
type Source={name:string;status:string;last_started_at:string|null;last_finished_at:string|null;age_seconds:number|null;items_before:number|null;items_after:number|null;items_added:number|null;last_error:string|null};
type QualityAssessment={score:number|null;band:string;coverage_percent:number;assessed_dimensions:number;unassessed_dimensions:string[];dimensions:Record<string,number>;findings:{code:string;severity:string;source?:string;score?:number;message:string}[];method?:string};
type Quality={events_missing_published_at:number;events_published_at_coverage:number|null;vulnerabilities_total:number;vulnerabilities_with_cvss:number;vulnerabilities_cvss_coverage:number|null;vulnerabilities_with_epss:number;vulnerabilities_epss_coverage:number|null;iocs_scored:number;iocs_scoring_coverage:number|null;iocs_fresh_30d:number;iocs_freshness_coverage:number|null;assessment?:QualityAssessment};
type Health={runtime:Runtime;database:{status:string;inventory:Record<string,number>};quality:Quality;sources:Source[];source_summary:Record<string,number>;collector_interval_seconds:number;checked_at:string;diagnostics:string[]};
const date=(v:string|null)=>v?new Date(v).toLocaleString():'—';
const age=(n:number|null)=>n===null?'Never':n<60?n+'s ago':n<3600?Math.floor(n/60)+'m ago':n<86400?Math.floor(n/3600)+'h ago':Math.floor(n/86400)+'d ago';
const label=(v:string)=>v.replaceAll('_',' ').replaceAll('-',' ');
export default function CollectorHealth(){
 const [data,setData]=useState<Health|null>(null),[error,setError]=useState(''),[loading,setLoading]=useState(true),[updated,setUpdated]=useState('');
 async function refresh(){try{const r=await fetch('/api/health/collector-runtime',{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);setData(await r.json() as Health);setError('');setUpdated(new Date().toLocaleTimeString())}catch(e){setError('Unable to retrieve collector diagnostics: '+(e instanceof Error?e.message:'API unavailable'))}finally{setLoading(false)}}
 useEffect(()=>{refresh();const t=setInterval(refresh,30000);return()=>clearInterval(t)},[]);
 const rt=data?.runtime,ss=data?.source_summary;
 return <section className="collectorHealth">
  <div className="toolbar"><div><h3>Collector & Data Quality</h3><p>Runtime heartbeat, database inventory, source execution history and freshness.</p></div><button onClick={()=>{setLoading(true);refresh()}}>Refresh now</button></div>
  {error&&<div className="error">{error}</div>}
  {loading&&!data?<div className="empty">Loading collector diagnostics…</div>:data&&rt&&ss&&<>
   <div className="collectorHealthHero">
    <div><small>COLLECTOR RUNTIME</small><strong className={'healthStatus health-'+rt.status}>{label(rt.status)}</strong><span>Heartbeat: {age(rt.heartbeat_age_seconds)}</span></div>
    <div><small>DATABASE</small><strong className={'healthStatus health-'+data.database.status}>{label(data.database.status)}</strong><span>PostgreSQL connection verified by API query</span></div>
    <div><small>COLLECTION CYCLES</small><strong>{rt.cycle_number.toLocaleString()}</strong><span>Last completed: {date(rt.cycle_finished_at)}</span></div>
    <div><small>NEXT SCHEDULED CYCLE</small><strong>{date(rt.next_cycle_at)}</strong><span>Interval: {Math.round(data.collector_interval_seconds/60)} minutes</span></div>
   </div>
   <div className="collectorHealthStats"><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{ss.success||0}</b><span>SUCCESS</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{ss.failed||0}</b><span>FAILED</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{ss.skipped||0}</b><span>SKIPPED / OPTIONAL</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{ss.stale||0}</b><span>STALE</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{ss.awaiting_first_run||0}</b><span>NOT STARTED</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("collector-inventory")?.scrollIntoView({behavior:"smooth"})}><b>{rt.consecutive_failures}</b><span>CONSECUTIVE CYCLE FAILURES</span></button></div>
   <div className="collectorQuality"><div className="collectorQualityTitle"><h4>Intelligence data quality</h4><small>Coverage reflects available fields in the current database, not the quality of the source's underlying claims.</small></div>
    <div className="collectorQualityGrid">
     <div><span>Event timestamp coverage</span><b>{data.quality.events_published_at_coverage===null?'—':data.quality.events_published_at_coverage+'%'}</b><small>{data.quality.events_missing_published_at.toLocaleString()} events without publication date</small></div>
     <div><span>Vulnerability CVSS coverage</span><b>{data.quality.vulnerabilities_cvss_coverage===null?'—':data.quality.vulnerabilities_cvss_coverage+'%'}</b><small>{data.quality.vulnerabilities_with_cvss.toLocaleString()} / {data.quality.vulnerabilities_total.toLocaleString()} vulnerabilities</small></div>
     <div><span>Vulnerability EPSS coverage</span><b>{data.quality.vulnerabilities_epss_coverage===null?'—':data.quality.vulnerabilities_epss_coverage+'%'}</b><small>{data.quality.vulnerabilities_with_epss.toLocaleString()} / {data.quality.vulnerabilities_total.toLocaleString()} vulnerabilities</small></div>
     <div><span>IOC reputation scoring</span><b>{data.quality.iocs_scoring_coverage===null?'—':data.quality.iocs_scoring_coverage+'%'}</b><small>{data.quality.iocs_scored.toLocaleString()} / {data.database.inventory.iocs.toLocaleString()} indicators scored</small></div>
     <div><span>IOC freshness · 30 days</span><b>{data.quality.iocs_freshness_coverage===null?'—':data.quality.iocs_freshness_coverage+'%'}</b><small>{data.quality.iocs_fresh_30d.toLocaleString()} / {data.database.inventory.iocs.toLocaleString()} indicators recently observed</small></div>
    </div>
    {data.quality.assessment&&<div className="collectorQualityAssessment">
     <div className="collectorQualityScore"><small>OVERALL DATA QUALITY</small><b>{data.quality.assessment.score===null?'—':data.quality.assessment.score.toFixed(1)+'/100'}</b><span className={'healthPill health-'+(data.quality.assessment.band==='degraded'?'degraded':data.quality.assessment.band==='fair'?'running':data.quality.assessment.band==='provisional'?'stale':'success')}>{label(data.quality.assessment.band)}</span><small>{data.quality.assessment.coverage_percent.toFixed(0)}% measurement coverage · {data.quality.assessment.assessed_dimensions}/6 dimensions assessed</small></div>
     <div className="collectorQualityDimensions"><small>QUALITY DIMENSIONS</small>{Object.entries(data.quality.assessment.dimensions).map(([name,value])=><div key={name}><span>{label(name)}</span><b>{value.toFixed(1)}%</b><i><em style={{width:Math.max(0,Math.min(100,value))+'%'}}/></i></div>)}{data.quality.assessment.unassessed_dimensions.length>0&&<p className="collectorQualityUnassessed">Not assessed: {data.quality.assessment.unassessed_dimensions.map(label).join(', ')}</p>}</div>
     <div className="collectorQualityFindings"><small>QUALITY FINDINGS</small>{data.quality.assessment.findings.length===0?<p>No quality degradation detected in the measured dimensions.</p>:data.quality.assessment.findings.slice(0,8).map((finding,index)=><p key={`${finding.code}-${finding.source||index}`}><b className={'healthPill health-'+(finding.severity==='high'?'failed':'stale')}>{label(finding.severity)}</b> {finding.message}</p>)}</div>
    </div>}
   </div>
   <div id="collector-inventory" className="collectorInventory"><div><h4>Database inventory</h4><small>Records currently visible to the API</small></div>{Object.entries(data.database.inventory).map(([k,v])=><div key={k}><b>{v.toLocaleString()}</b><span>{label(k)}</span></div>)}</div>
   {(rt.last_error||rt.failed_sources>0)&&<div className="collectorRuntimeError"><b>Latest runtime warning</b><p>{rt.last_error||String(rt.failed_sources)+' source task(s) failed in the latest cycle.'}</p></div>}
   <div className="collectorSourceTableWrap"><div className="collectorSourceTableTitle"><h4>Source execution status</h4><small>Stale means no completed run within twice the configured collection interval.</small></div>
    <div className="collectorSourceTable"><div className="collectorSourceHeader"><span>Source</span><span>Status</span><span>Last execution</span><span>Records added</span></div>
     {data.sources.map(x=><details className="collectorSourceRow" key={x.name}><summary><span>{x.name}</span><span className={'healthPill health-'+x.status}>{label(x.status)}</span><span>{age(x.age_seconds)}</span><span>{x.items_added===null?'—':x.items_added.toLocaleString()}</span></summary>{(x.last_error||x.last_finished_at)&&<div className="collectorSourceDetails"><span>Last finished: {date(x.last_finished_at)}</span>{x.last_error&&<p>{x.last_error}</p>}</div>}</details>)}
    </div>
   </div>
   <div className="collectorDiagnostics"><b>Diagnostic guidance</b><ul>{data.diagnostics.map(x=><li key={x}>{x}</li>)}</ul></div>
   <div className="collectorHealthFooter">Updated {updated} · Process started {date(rt.process_started_at)} · Last cycle duration {rt.last_cycle_duration_seconds===null?'—':rt.last_cycle_duration_seconds+'s'}</div>
  </>}
 </section>;
}
