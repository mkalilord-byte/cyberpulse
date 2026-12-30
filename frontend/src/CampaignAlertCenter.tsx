import {useEffect,useState} from 'react';

type Delivery={channel:string;status:string;attempts:number;delivered_at:string|null;last_error:string|null};
type AlertItem={id:number;category:string;severity:string;title:string;message:string;hypothesis_id:string|null;evidence:any[];created_at:string;priority_score:number;priority_band:string;priority_reasons:string[];occurrences:number;first_seen_at:string;last_seen_at:string;deliveries:Delivery[]};
type Lifecycle={hypothesis_id:string;label:string;status:string;confidence_score:number;risk_score:number|null;signal_count:number;first_seen_at:string;last_seen_at:string;missed_checks:number;history:any[]};
type RiskDelta={entity_key:string;entity_type:string;entity_name:string;previous_score:number|null;current_score:number;delta:number;direction:string;coverage:number;last_alerted_score:number|null;last_alerted_at:string|null;updated_at:string;history:any[]};
export default function CampaignAlertCenter(){
 const [alerts,setAlerts]=useState<AlertItem[]>([]),[lifecycle,setLifecycle]=useState<Lifecycle[]>([]);
 const [riskDeltas,setRiskDeltas]=useState<RiskDelta[]>([]),[riskSummary,setRiskSummary]=useState<any>(null);
 const [summary,setSummary]=useState<any>(null),[error,setError]=useState('');
 const [query,setQuery]=useState(''),[severityFilter,setSeverityFilter]=useState('all'),[categoryFilter,setCategoryFilter]=useState('all');
 const load=async()=>{try{
  const responses=await Promise.all([fetch('/api/fusion/alert-events?limit=100'),fetch('/api/fusion/alert-summary'),fetch('/api/fusion/campaign-lifecycle?limit=100'),fetch('/api/fusion/risk-deltas?limit=100')]);
  if(responses.some(x=>!x.ok))throw new Error('alert api');
  const [a,s,l,r]=await Promise.all(responses.map(x=>x.json()));
  setAlerts(a.items||[]);setSummary(s);setLifecycle(l.items||[]);setRiskDeltas(r.items||[]);setRiskSummary(r);setError('');
 }catch{setError('Alert Center API non disponibile. Lo storico sarà visibile quando il collector avrà creato le tabelle e completato un ciclo.')}};
 useEffect(()=>{load();const timer=setInterval(load,60000);return()=>clearInterval(timer)},[]);
 const pending=alerts.reduce((n,a)=>n+(a.deliveries||[]).filter(d=>d.status==='pending'||d.status==='failed').length,0);
 const categories=Array.from(new Set(alerts.map(a=>a.category))).sort();
 const visibleAlerts=alerts.filter(a=>(severityFilter==='all'||a.severity===severityFilter)
  &&(categoryFilter==='all'||a.category===categoryFilter)
  &&(!query.trim()||[a.title,a.message,a.category,a.hypothesis_id||'',JSON.stringify(a.evidence||[])].join(' ').toLowerCase().includes(query.trim().toLowerCase())));
 return <section className="campaignAlertCenter">
  <div className="toolbar"><div><h3>Proactive Alert Center</h3><p>Unified vulnerability, IOC and campaign alerts with evidence provenance and per-channel delivery telemetry.</p></div><button onClick={load}>Refresh alerts</button></div>
  {error&&<p className="analystError">{error}</p>}
  <div className="alertCenterStats">
   <button type="button" className="kpiDrilldown" onClick={()=>{setSeverityFilter("all");setCategoryFilter("all");setQuery("")}}><b>{summary?.total??0}</b><span>STORED ALERTS</span></button><button type="button" className="kpiDrilldown" onClick={()=>setSeverityFilter("critical")}><b>{summary?.critical??0}</b><span>CRITICAL</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>setSeverityFilter("high")}><b>{summary?.high??0}</b><span>HIGH</span></button><button type="button" className="kpiDrilldown" onClick={()=>{setSeverityFilter("all");setCategoryFilter("all");setQuery("")}}><b>{summary?.last_24h??0}</b><span>LAST 24 HOURS</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setSeverityFilter("all");setCategoryFilter("all");setQuery("");document.getElementById("alert-notification-history")?.scrollIntoView({behavior:"smooth"})}}><b>{pending}</b><span>PENDING / FAILED</span></button><button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("campaign-lifecycle-list")?.scrollIntoView({behavior:"smooth"})}><b>{lifecycle.length}</b><span>TRACKED HYPOTHESES</span></button>
  </div>
  <div className="alertFilters">
   <input aria-label="Search alerts" placeholder="Search CVE, IOC, campaign or evidence…" value={query} onChange={e=>setQuery(e.target.value)}/>
   <select aria-label="Filter alert severity" value={severityFilter} onChange={e=>setSeverityFilter(e.target.value)}><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
   <select aria-label="Filter alert category" value={categoryFilter} onChange={e=>setCategoryFilter(e.target.value)}><option value="all">All categories</option>{categories.map(x=><option key={x} value={x}>{x.replaceAll('-',' ')}</option>)}</select>
   <button onClick={()=>{setQuery('');setSeverityFilter('all');setCategoryFilter('all')}}>Clear filters</button>
  </div>
  <div className="alertChannelLegend"><span>Dashboard · persistent</span><span>Telegram · immediate</span><span>Email · detailed</span><span>Webhook · integrations</span></div>
  {summary?.deliveries?.length>0&&<div className="alertDeliveryList">{summary.deliveries.map((d:any,i:number)=><span key={d.channel+i}>{d.channel}: {d.status} · {d.count}</span>)}</div>}
  <div className="intelBlock riskDeltaPanel">
   <div className="intelHeading"><h4>Strategic Risk Movement</h4><span>{riskSummary?.increased??0} rising · {riskSummary?.decreased??0} improving</span></div>
   <p className="riskDeltaIntro">Movement in the evidence-weighted index between successful collection snapshots. Alerts accumulate material changes since the last emitted notification.</p>
   {riskDeltas.length===0?<p className="intelEmpty">Risk movement baselines will appear after the first successful strategic snapshot.</p>:<div className="riskDeltaList">{riskDeltas.slice(0,40).map(x=><article key={x.entity_key}>
    <div className="intelItemHead"><b>{x.entity_name}</b><span className={'riskDeltaDirection risk-'+x.direction}>{x.direction==='increased'?'RISING':x.direction==='decreased'?'IMPROVING':x.direction.toUpperCase()}</span></div>
    <div className="intelPills"><span>{x.entity_type.replaceAll('_',' ')}</span><span>{x.current_score.toFixed(1)}/100</span><span>{x.delta>0?'+':''}{x.delta.toFixed(1)} points latest cycle</span><span>Coverage {x.coverage.toFixed(0)}%</span></div>
    <small>Last assessed {new Date(x.updated_at).toLocaleString()} · {x.previous_score===null?'Baseline established':'Previous '+x.previous_score.toFixed(1)+' · last alert baseline '+(x.last_alerted_score===null?'—':x.last_alerted_score.toFixed(1))}{x.last_alerted_at?' · alerted '+new Date(x.last_alerted_at).toLocaleString():''}</small>
    {x.history?.length>1&&<details><summary>Movement history ({x.history.length})</summary>{x.history.slice(-6).reverse().map((h:any,i:number)=><p key={i}>{h.direction} · {h.score}/100 · {h.delta===null?'baseline':(h.delta>0?'+':'')+h.delta+' points'} · {new Date(h.at).toLocaleString()}</p>)}</details>}
   </article>)}</div>}
  </div>
  <div className="alertCenterGrid">
   <div id="alert-notification-history" className="intelBlock"><div className="intelHeading"><h4>Notification history</h4><span>{visibleAlerts.length} shown · {alerts.length} total</span></div>
    {visibleAlerts.length===0?<p className="intelEmpty">No alerts match the current filters. Monitoring runs in the collector, independently of this page.</p>:<div className="alertEventList">{visibleAlerts.map(a=><article key={a.id}>
     <div className="alertEventHead"><span className={'alertSeverity alert-'+a.severity}>{a.severity.toUpperCase()}</span><span className={'alertPriority priority-'+(a.priority_band||'low')}>PRIORITY {Number(a.priority_score||0).toFixed(0)}/100</span><small>{new Date(a.last_seen_at||a.created_at).toLocaleString()}</small></div>
     <b>{a.title}</b><p>{a.message}</p>
     {(a.occurrences||1)>1&&<small className="alertCorrelationMeta">{a.occurrences} correlated observations · first seen {new Date(a.first_seen_at||a.created_at).toLocaleString()}</small>}
     {a.priority_reasons?.length>0&&<details><summary>Priority rationale</summary>{a.priority_reasons.map((reason,i)=><p key={i}>{reason}</p>)}</details>}
     <div className="alertDeliveryList">{(a.deliveries||[]).map((d,i)=><span key={d.channel+i} className={'delivery-'+d.status}>{d.channel}: {d.status}{d.attempts?' · '+d.attempts+' attempts':''}</span>)}</div>
     {a.hypothesis_id&&<small className="alertHypothesis">{a.hypothesis_id}</small>}
     {a.evidence?.length>0&&<details><summary>Evidence ({a.evidence.length})</summary>{a.evidence.slice(0,12).map((e:any,i:number)=><p key={i}><b>{e.label||e.signal}</b> · {e.detail}{e.url&&<> · <a href={e.url} target="_blank" rel="noreferrer">source ↗</a></>}</p>)}</details>}
    </article>)}</div>}
   </div>
   <div id="campaign-lifecycle-list" className="intelBlock"><div className="intelHeading"><h4>Server-side campaign lifecycle</h4><span>{lifecycle.length} tracked</span></div>
    {lifecycle.length===0?<p className="intelEmpty">Lifecycle records appear after the first successful campaign detection run.</p>:<div className="serverLifecycleList">{lifecycle.slice(0,60).map(x=><article key={x.hypothesis_id}>
     <div className="intelItemHead"><b>{x.label}</b><span className={'lifecycleStatus lifecycle-'+x.status}>{x.status.replaceAll('-',' ').toUpperCase()}</span></div>
     <div className="intelPills"><span>Confidence {x.confidence_score}/100</span><span>Risk {x.risk_score??'—'}</span><span>{x.signal_count} signal families</span><span>Missed checks {x.missed_checks}</span></div>
     <small>First seen {new Date(x.first_seen_at).toLocaleString()} · Last seen {new Date(x.last_seen_at).toLocaleString()}</small>
     {x.history?.length>0&&<details><summary>Lifecycle history ({x.history.length})</summary>{x.history.slice(-8).reverse().map((h:any,i:number)=><div key={i}><p>{h.status} · {new Date(h.at).toLocaleString()} · {h.reason}</p>{h.actor_context?.length>0&&<p className="attackFoot">Actor context for analyst review: {h.actor_context.slice(0,3).map((a:any)=>a.actor_name+' ('+(a.score===null?'unassessed':a.score+'/100')+')').join(' · ')}. Not an attribution finding.</p>}</div>)}</details>}
    </article>)}</div>}
   </div>
  </div>
  <p className="attackFoot">Campaign confidence and risk are separate heuristic measures, not probabilities or attribution. Dormant / not currently detected means absent from successful detection refreshes; it does not prove campaign termination. Delivery retries are independent per channel.</p>
 </section>;
}
