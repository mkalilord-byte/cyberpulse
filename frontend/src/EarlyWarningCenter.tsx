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

const metricLabels:Record<string,string>={
 event_count_24h:'Events collected · 24h',baseline_events_daily:'Prior daily event baseline',
 kev_added_24h:'New CISA KEV entries',critical_vulns_24h:'New critical vulnerabilities',
 high_confidence_iocs_24h:'New high-reputation IOCs',active_campaigns_24h:'Emerging / strengthening campaigns',
 rising_risk_entities_24h:'Entities with rising strategic risk',active_sources_24h:'Distinct active sources',
 signal_families_24h:'Independent signal families',
};
const bandLabel:Record<string,string>={watch:'WATCH',elevated:'ELEVATED',high:'HIGH',critical:'CRITICAL'};
const typeLabel:Record<string,string>={organization:'Organizations',sector:'Sectors',country:'Countries',technology:'Technologies'};
const dateLabel=(value:string)=>new Date(value).toLocaleString();

export default function EarlyWarningCenter(){
 const [data,setData]=useState<GlobalResponse|null>(null);
 const [entities,setEntities]=useState<EntityResponse|null>(null);
 const [entityType,setEntityType]=useState('all');
 const [search,setSearch]=useState('');
 const [error,setError]=useState('');
 const [loading,setLoading]=useState(true);
 const load=async()=>{
  try{
   const [globalResponse,entityResponse]=await Promise.all([
    fetch('/api/fusion/early-warning?limit=48'),
    fetch('/api/fusion/early-warning/entities?limit=300')
   ]);
   if(!globalResponse.ok||!entityResponse.ok)throw new Error('API unavailable');
   const [globalPayload,entityPayload]=await Promise.all([globalResponse.json(),entityResponse.json()]);
   setData(globalPayload);setEntities(entityPayload);setError('');
  }catch{setError('Early Warning API non disponibile. Verificare il collector e la creazione delle tabelle dopo il deploy.')}
  finally{setLoading(false)}
 };
 useEffect(()=>{load();const timer=setInterval(load,60000);return()=>clearInterval(timer)},[]);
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
     <div><b>{data?.last_24h??0}</b><span>ASSESSMENTS · 24H</span></div>
     <div><b>{data?.elevated??0}</b><span>HIGH / CRITICAL ASSESSMENTS</span></div>
     <div><b>{data?.peak_score===null?'—':Number(data?.peak_score||0).toFixed(0)}</b><span>HISTORICAL PEAK</span></div>
     <div><b>{data?.total??0}</b><span>STORED ASSESSMENTS</span></div>
    </div>
    <div className="earlyWarningGrid">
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
    <div className="intelBlock entityWarningBlock">
     <div className="intelHeading"><div><h4>Entity-level early warning</h4><p>Profiles ranked by current warning score, then strategic risk movement.</p></div><span>{entities?.total??0} tracked profiles</span></div>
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
