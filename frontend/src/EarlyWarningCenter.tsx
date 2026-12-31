import {useEffect,useMemo,useState} from 'react';

type Signal={key:string;label:string;points:number;detail:string};
type Snapshot={
 id:number;created_at:string;score:number;band:string;confidence:number;coverage:number;
 metrics:Record<string,number>;signals:Signal[];alert_triggered:boolean;
 baseline_mature:boolean;method_version:string;
};
type GlobalResponse={latest:Snapshot|null;items:Snapshot[];total:number;last_24h:number;elevated:number;peak_score:number|null;methodology:string};
type Entity={
 entity_key:string;entity_type:string;entity_name:string;score:number;band:string;
 confidence:number;coverage:number;strategic_score:number|null;strategic_delta:number|null;
 metrics:Record<string,any>;signals:Signal[];evidence:{title:string;source:string;category:string;url:string|null;collected_at:string|null;severity:string;cvss_score:number|null}[];history:{at:string;score:number;band:string}[];updated_at:string;
};
type EntityResponse={items:Entity[];total:number;counts:{entity_type:string;total:number;elevated:number;peak_score:number}[];methodology:string};
type Trend={
 status:string;direction:string;sample_count:number;history_hours:number;current_score:number|null;
 trend_points_per_hour:number|null;robust_slope_points_per_hour?:number|null;ols_slope_points_per_hour?:number|null;
 acceleration_points_per_hour:number|null;projected_score:number|null;projection_lower?:number|null;projection_upper?:number|null;
 horizon_hours:number;projection_delta:number|null;confidence:number;coverage:number|null;volatility:number|null;
 model_agreement?:boolean|null;quality_grade?:string;uncertainty_half_width?:number;method?:string;
 smoothed_score?:number|null;signals:{key:string;label:string;detail:string}[];reason?:string;
 entity_key?:string;entity_type?:string;entity_name?:string;current_band?:string;
};
type PredictiveResponse={
 global:Trend;entities:Trend[];entity_count:number;horizon_hours:number;methodology:string;
 top_drivers:{key:string;label:string;assessment_persistence:number;latest_detail:string|null;latest_at:string|null;latest_points:number|null}[];
 latest_context:{score:number|null;band:string;confidence:number;coverage:number;baseline_mature:boolean;metrics:Record<string,number>;signals:Signal[];assessed_at:string|null};
 vulnerability_outlook:{series:{day:string;vulnerability_records:number;high_epss_records:number;kev_records:number;public_exploit_records:number}[];records_24h:number;high_epss_24h:number;kev_24h:number;public_exploit_24h:number;records_previous_6d:number;methodology:string};
};

const metricLabels:Record<string,string>={
 event_count_24h:'Events collected · 24h',baseline_events_daily:'Prior daily event baseline',
 kev_added_24h:'New CISA KEV entries',critical_vulns_24h:'New critical vulnerabilities',
 high_confidence_iocs_24h:'New high-reputation IOCs',high_epss_vulns_24h:'New vulnerabilities with EPSS ≥ 0.5',
 public_exploit_refs_24h:'New public exploit references',active_campaigns_24h:'Emerging / strengthening campaigns',
 rising_risk_entities_24h:'Entities with rising strategic risk',active_sources_24h:'Distinct active sources',
 signal_families_24h:'Independent signal families',
};
const bandLabel:Record<string,string>={watch:'WATCH',elevated:'ELEVATED',high:'HIGH',critical:'CRITICAL'};
const typeLabel:Record<string,string>={organization:'Organizations',sector:'Sectors',country:'Countries',technology:'Technologies'};
const dateLabel=(value:string)=>new Date(value).toLocaleString();

export default function EarlyWarningCenter(){
 const [data,setData]=useState<GlobalResponse|null>(null);
 const [entities,setEntities]=useState<EntityResponse|null>(null);
 const [prediction,setPrediction]=useState<PredictiveResponse|null>(null);
 const [entityType,setEntityType]=useState('all');
 const [search,setSearch]=useState('');
 const [horizon,setHorizon]=useState('24');
 const [error,setError]=useState('');
 const [loading,setLoading]=useState(true);
 const load=async()=>{
  try{
   const [globalResponse,entityResponse,predictiveResponse]=await Promise.all([
    fetch('/api/fusion/early-warning?limit=48'),
    fetch('/api/fusion/early-warning/entities?limit=300'),
    fetch('/api/fusion/predictive-v2?horizon_hours='+encodeURIComponent(horizon)+'&entity_limit=50')
   ]);
   if(!globalResponse.ok||!entityResponse.ok||!predictiveResponse.ok)throw new Error('API unavailable');
   const [globalPayload,entityPayload,predictivePayload]=await Promise.all([
    globalResponse.json(),entityResponse.json(),predictiveResponse.json()
   ]);
   setData(globalPayload);setEntities(entityPayload);setPrediction(predictivePayload);setError('');
  }catch{setError('Early Warning API non disponibile. Verificare il collector e la creazione delle tabelle dopo il deploy.')}
  finally{setLoading(false)}
 };
 useEffect(()=>{load();const timer=setInterval(load,60000);return()=>clearInterval(timer)},[horizon]);
 const latest=data?.latest;
 const history=data?.items||[];
 const metrics=latest?.metrics||{};
 const visibleEntities=useMemo(()=>{
  const rows=entities?.items||[];
  const q=search.trim().toLowerCase();
  return rows.filter(item=>(entityType==='all'||item.entity_type===entityType)&&(!q||item.entity_name.toLowerCase().includes(q)));
 },[entities,entityType,search]);
 const counts=entities?.counts||[];
 return <section className="earlyWarningCenter">
  <div className="toolbar">
   <div><h3>Cyber Threat Early Warning</h3><p>Global signal convergence plus entity-level exposure and acceleration across organizations, sectors, countries and technologies.</p></div>
   <button onClick={load}>Refresh assessment</button>
  </div>
  {error&&<p className="analystError">{error}</p>}
  {loading&&!data?<div className="empty">Loading early-warning history…</div>:!latest?
   <div className="earlyWarningEmpty"><b>Baseline not established</b><p>The first successful collector assessment creates the baseline. No absence of data is interpreted as absence of threat.</p></div>:
   <>
    <div className="earlyWarningHero">
     <div className="earlyWarningScore"><span>GLOBAL EARLY-WARNING INDEX</span>
      <strong>{Number(latest.score).toFixed(0)}<small>/100</small></strong>
      <i className={'earlyWarningBand band-'+latest.band}>{bandLabel[latest.band]||latest.band.toUpperCase()}</i>
     </div>
     <div className="earlyWarningGauge"><div className="earlyWarningGaugeTrack"><i style={{width:Math.max(0,Math.min(100,latest.score))+'%'}}/></div>
      <div><span>Evidence confidence <b>{latest.confidence.toFixed(0)}%</b></span><span>Signal coverage <b>{latest.coverage.toFixed(0)}%</b></span></div>
      <small>Last assessed {dateLabel(latest.created_at)} · {latest.baseline_mature?'Historical baseline mature':'Baseline still maturing'}</small>
     </div>
    </div>
    <div className="earlyWarningStats">
     <button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("early-warning-assessments")?.scrollIntoView({behavior:"smooth"})}><b>{data?.last_24h??0}</b><span>ASSESSMENTS · 24H</span></button>
     <button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("early-warning-entities")?.scrollIntoView({behavior:"smooth"})}><b>{data?.elevated??0}</b><span>HIGH / CRITICAL ASSESSMENTS</span></button>
     <button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("early-warning-assessments")?.scrollIntoView({behavior:"smooth"})}><b>{data?.peak_score===null?'—':Number(data?.peak_score||0).toFixed(0)}</b><span>HISTORICAL PEAK</span></button>
     <button type="button" className="kpiDrilldown" onClick={()=>document.getElementById("early-warning-assessments")?.scrollIntoView({behavior:"smooth"})}><b>{data?.total??0}</b><span>STORED ASSESSMENTS</span></button>
    </div>
    <div id="early-warning-assessments" className="earlyWarningGrid">
     <div className="intelBlock">
      <div className="intelHeading"><h4>Contributing global signals</h4><span>{latest.signals.length} detected</span></div>
      {latest.signals.length===0?<p className="intelEmpty">No elevated signal convergence in this assessment. Continue monitoring; this is not a clean bill of health.</p>:
       <div className="earlyWarningSignals">{latest.signals.map(signal=><article key={signal.key}>
        <div><b>{signal.label}</b><strong>+{signal.points.toFixed(1)}</strong></div><p>{signal.detail}</p>
       </article>)}</div>}
     </div>
     <div className="intelBlock">
      <div className="intelHeading"><h4>Current global evidence</h4><span>24-hour window</span></div>
      <div className="earlyWarningMetrics">{Object.entries(metricLabels).map(([key,label])=><div key={key}><span>{label}</span><b>{metrics[key]===undefined?'—':Number(metrics[key]).toLocaleString(undefined,{maximumFractionDigits:2})}</b></div>)}</div>
     </div>
    </div>
    <div className="intelBlock predictiveThreatBlock">
     <div className="intelHeading predictiveHeading"><div><h4>Predictive Threat Intelligence · {horizon}h outlook</h4><p>Robust trend ensemble on the observed early-warning index.</p></div><div className="predictiveActions"><select aria-label="Projection horizon" value={horizon} onChange={event=>setHorizon(event.target.value)}><option value="6">6 hours</option><option value="24">24 hours</option><option value="72">72 hours</option><option value="168">7 days</option></select><span>{prediction?.global.status==='available'?'TREND AVAILABLE':'HISTORY REQUIRED'}</span></div></div>
     {!prediction||prediction.global.status!=='available'?
      <p className="intelEmpty">{prediction?.global.reason||'Predictive trend is not yet available. At least three assessments spanning two hours are required; missing history is not treated as low risk.'}</p>:
      <>
       <div className="predictiveHero">
        <div><small>OBSERVED INDEX</small><b>{prediction.global.current_score?.toFixed(1)??'—'}</b></div>
        <div><small>{horizon}H PROJECTED INDEX</small><b>{prediction.global.projected_score?.toFixed(1)??'—'}</b><small className="predictiveRange">Range {prediction.global.projection_lower?.toFixed(1)??'—'}–{prediction.global.projection_upper?.toFixed(1)??'—'}</small></div>
        <div><small>TREND</small><b className={'trend-'+prediction.global.direction}>{prediction.global.direction.toUpperCase()}</b></div>
        <div><small>MODEL CONFIDENCE*</small><b>{prediction.global.confidence.toFixed(0)}%</b><small className="predictiveRange">Quality {prediction.global.quality_grade||'—'}</small></div>
       </div>
       <div className="earlyWarningMetrics">
        <div><span>Observed trend</span><b>{prediction.global.trend_points_per_hour?.toFixed(3)??'—'} points/hour</b></div>
        <div><span>Projection delta</span><b>{prediction.global.projection_delta!==null?(prediction.global.projection_delta>0?'+':'')+prediction.global.projection_delta.toFixed(1):'—'}</b></div>
        <div><span>History window</span><b>{prediction.global.history_hours.toFixed(1)} hours · {prediction.global.sample_count} samples</b></div>
        <div><span>Historical volatility</span><b>{prediction.global.volatility?.toFixed(2)??'—'}</b></div>
        <div><span>Robust / OLS agreement</span><b>{prediction.global.model_agreement===undefined?'—':prediction.global.model_agreement?'Aligned':'Disagreement'}</b></div>
        <div><span>Smoothed observed index</span><b>{prediction.global.smoothed_score?.toFixed(1)??'—'}</b></div>
       </div>
       {prediction.global.signals.length>0&&<div className="earlyWarningSignals">{prediction.global.signals.map(signal=><article key={signal.key}><b>{signal.label}</b><p>{signal.detail}</p></article>)}</div>}
       {prediction.top_drivers.length>0&&<div className="predictiveDrivers"><b>Persistent warning drivers · recent assessments</b><div>{prediction.top_drivers.slice(0,6).map(driver=><article key={driver.key}><span>{driver.label}</span><strong>{driver.assessment_persistence} cycles</strong><small>{driver.latest_detail||'No detail supplied'}</small></article>)}</div></div>}
       <div className="predictiveVulnerability">
        <b>Vulnerability trajectory · 14 days</b>
        <div className="predictiveVulnerabilityStats">
         <span>{prediction.vulnerability_outlook.records_24h} new CVE records · 24h</span>
         <span>{prediction.vulnerability_outlook.high_epss_24h} EPSS ≥ 0.5</span>
         <span>{prediction.vulnerability_outlook.kev_24h} CISA KEV</span>
         <span>{prediction.vulnerability_outlook.public_exploit_24h} public exploit references</span>
        </div>
        <div className="predictiveVulnerabilitySeries">{prediction.vulnerability_outlook.series.map(day=><div key={day.day} title={new Date(day.day).toLocaleDateString()+' · '+day.vulnerability_records+' vulnerabilities · '+day.high_epss_records+' high EPSS · '+day.kev_records+' KEV · '+day.public_exploit_records+' exploit refs'}><span>{new Date(day.day).toLocaleDateString(undefined,{month:'numeric',day:'numeric'})}</span><i><b style={{width:Math.max(2,Math.min(100,day.vulnerability_records/Math.max(1,...prediction.vulnerability_outlook.series.map(x=>x.vulnerability_records))*100))+'%'}}/></i><small>{day.vulnerability_records}</small></div>)}</div>
        <small>{prediction.vulnerability_outlook.methodology}</small>
       </div>
       <div className="predictiveEntities"><b>Entity-level projected movement</b>
        {prediction.entities.filter(item=>item.status==='available').slice(0,8).map(item=><div key={item.entity_key}>
         <span>{item.entity_name} <small>{item.entity_type}</small></span>
         <b>{item.current_score?.toFixed(0)??'—'} → {item.projected_score?.toFixed(0)??'—'}</b>
         <i className={'trend-'+item.direction}>{item.direction}</i>
        </div>)}
        {prediction.entities.every(item=>item.status!=='available')&&<p className="intelEmpty">Entity projections will appear as per-entity history accumulates.</p>}
       </div>
       <small>*Confidence is a heuristic quality indicator based on history length, coverage and fit residuals; it is not a probability that an event will occur.</small>
      </>}
     <p className="attackFoot">{prediction?.methodology||'Bounded linear extrapolation of observed index history. Not an incident probability, confirmed attack or attribution.'}</p>
    </div>
    <div className="intelBlock entityWarningBlock">
     <div id="early-warning-entities" className="intelHeading"><div><h4>Entity-level early warning</h4><p>Profiles ranked by current warning score, then strategic risk movement.</p></div><span>{entities?.total??0} tracked profiles</span></div>
     <div className="entityWarningFilters">
      <div>{['all','organization','sector','country','technology'].map(type=><button key={type} className={entityType===type?'active':''} onClick={()=>setEntityType(type)}>{type==='all'?'All':typeLabel[type]}</button>)}</div>
      <input value={search} onChange={event=>setSearch(event.target.value)} placeholder="Search organization, sector, country or technology…"/>
     </div>
     <div className="entityWarningCounts">{counts.map(item=><div key={item.entity_type}><b>{item.total}</b><span>{typeLabel[item.entity_type]||item.entity_type}</span><small>{item.elevated} high / critical</small></div>)}</div>
     {visibleEntities.length===0?<p className="intelEmpty">No assessed entities match this filter. Profiles appear when the collector finds explicit event mentions or strategic-risk movement.</p>:
      <div className="entityWarningList">{visibleEntities.map(item=><article key={item.entity_key}>
       <div className="entityWarningMain"><div><span>{typeLabel[item.entity_type]||item.entity_type}</span><b>{item.entity_name}</b></div>
        <i className={'earlyWarningBand band-'+item.band}>{bandLabel[item.band]||item.band.toUpperCase()}</i>
        <strong>{Number(item.score).toFixed(0)}<small>/100</small></strong>
       </div>
       <div className="entityWarningMeta"><span>Confidence {item.confidence.toFixed(0)}%</span><span>Coverage {item.coverage.toFixed(0)}%</span>
        {item.strategic_score!==null&&<span>Strategic risk {Number(item.strategic_score).toFixed(1)}</span>}
        {item.strategic_delta!==null&&<span>Risk delta +{Number(item.strategic_delta).toFixed(1)}</span>}
        <span>{item.metrics?.event_count_24h??0} matched events · 24h</span>
       </div>
       {item.signals.length>0?<div className="entityWarningSignals">{item.signals.map(signal=><span key={signal.key} title={signal.detail}>{signal.label} +{signal.points.toFixed(0)}</span>)}</div>:
        <p className="intelEmpty">No active acceleration signal; strategic profile is retained for context.</p>}
       {item.evidence?.length>0&&<div className="entityWarningEvidence"><b>Recent supporting records</b>{item.evidence.map((evidence,index)=><div key={index}>
        <span>{evidence.source||'Public source'} · {evidence.category||'event'}{evidence.cvss_score!==null&&evidence.cvss_score!==undefined?' · CVSS '+evidence.cvss_score:''}</span>
        {evidence.url?<a href={evidence.url} target="_blank" rel="noreferrer">{evidence.title}</a>:<strong>{evidence.title}</strong>}
       </div>)}</div>}
       <small className="entityWarningUpdated">Updated {dateLabel(item.updated_at)} · {item.metrics?.matched_event_count_7d??0} matched events / 7d</small>
      </article>)}</div>}
     <p className="attackFoot">{entities?.methodology||'Entity matching is conservative and based on explicit public-event text mentions. It does not establish compromise or attribution.'}</p>
    </div>
    <div className="intelBlock earlyWarningHistory">
     <div className="intelHeading"><h4>Global assessment history</h4><span>Latest {history.length} collection cycles</span></div>
     {history.length===0?<p className="intelEmpty">No assessment history.</p>:<div className="earlyWarningHistoryList">{history.slice(0,24).map(item=><article key={item.id}>
      <span className={'earlyWarningDot band-'+item.band}/>
      <div><b>{dateLabel(item.created_at)}</b><small>{item.signals.length} signals · confidence {item.confidence.toFixed(0)}% · coverage {item.coverage.toFixed(0)}%</small></div>
      <span className={'earlyWarningBand band-'+item.band}>{bandLabel[item.band]||item.band.toUpperCase()}</span>
      <strong>{item.score.toFixed(0)}/100</strong>
      {item.alert_triggered&&<i className="earlyWarningAlertFlag">ALERT</i>}
     </article>)}</div>}
    </div>
   </>}
  <p className="attackFoot">{data?.methodology||'Deterministic, evidence-led triage. The index is not a probability, forecast, incident confirmation or attribution. Public-source coverage and ingestion delays can materially affect results.'}</p>
 </section>;
}
