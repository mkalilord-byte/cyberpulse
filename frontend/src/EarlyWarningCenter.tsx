import {useEffect,useState} from 'react';

type Signal={key:string;label:string;points:number;detail:string};
type Snapshot={
 id:number;created_at:string;score:number;band:string;confidence:number;coverage:number;
 metrics:Record<string,number>;signals:Signal[];alert_triggered:boolean;
 baseline_mature:boolean;method_version:string;
};
type Response={latest:Snapshot|null;items:Snapshot[];total:number;last_24h:number;elevated:number;peak_score:number|null;methodology:string};

const metricLabels:Record<string,string>={
 event_count_24h:'Events collected · 24h',
 baseline_events_daily:'Prior daily event baseline',
 kev_added_24h:'New CISA KEV entries',
 critical_vulns_24h:'New critical vulnerabilities',
 high_confidence_iocs_24h:'New high-reputation IOCs',
 active_campaigns_24h:'Emerging / strengthening campaigns',
 rising_risk_entities_24h:'Entities with rising strategic risk',
 active_sources_24h:'Distinct active sources',
 signal_families_24h:'Independent signal families',
};
const bandLabel:Record<string,string>={watch:'WATCH',elevated:'ELEVATED',high:'HIGH',critical:'CRITICAL'};
const dateLabel=(value:string)=>new Date(value).toLocaleString();

export default function EarlyWarningCenter(){
 const [data,setData]=useState<Response|null>(null);
 const [error,setError]=useState('');
 const [loading,setLoading]=useState(true);
 const load=async()=>{
  try{
   const response=await fetch('/api/fusion/early-warning?limit=48');
   if(!response.ok)throw new Error('API unavailable');
   const payload=await response.json();
   setData(payload);setError('');
  }catch{setError('Early Warning API non disponibile. Il pannello si popolerà dopo il primo ciclo valido del collector.')}
  finally{setLoading(false)}
 };
 useEffect(()=>{load();const timer=setInterval(load,60000);return()=>clearInterval(timer)},[]);
 const latest=data?.latest;
 const history=data?.items||[];
 const metrics=latest?.metrics||{};
 return <section className="earlyWarningCenter">
  <div className="toolbar">
   <div><h3>Cyber Threat Early Warning</h3><p>Multi-signal convergence, emerging campaign activity and deviations from the recent collection baseline.</p></div>
   <button onClick={load}>Refresh assessment</button>
  </div>
  {error&&<p className="analystError">{error}</p>}
  {loading&&!data?<div className="empty">Loading early-warning history…</div>:!latest?
   <div className="earlyWarningEmpty"><b>Baseline not established</b><p>The first successful collector assessment creates the baseline. No absence of data is interpreted as absence of threat.</p></div>:
   <>
    <div className="earlyWarningHero">
     <div className="earlyWarningScore">
      <span>GLOBAL EARLY-WARNING INDEX</span>
      <strong>{Number(latest.score).toFixed(0)}<small>/100</small></strong>
      <i className={'earlyWarningBand band-'+latest.band}>{bandLabel[latest.band]||latest.band.toUpperCase()}</i>
     </div>
     <div className="earlyWarningGauge"><div className="earlyWarningGaugeTrack"><i style={{width:Math.max(0,Math.min(100,latest.score))+'%'}}/></div><div><span>Evidence confidence <b>{latest.confidence.toFixed(0)}%</b></span><span>Signal coverage <b>{latest.coverage.toFixed(0)}%</b></span></div><small>Last assessed {dateLabel(latest.created_at)} · {latest.baseline_mature?'Historical baseline mature':'Baseline still maturing'}</small></div>
    </div>
    <div className="earlyWarningStats">
     <div><b>{data?.last_24h??0}</b><span>ASSESSMENTS · 24H</span></div>
     <div><b>{data?.elevated??0}</b><span>HIGH / CRITICAL ASSESSMENTS</span></div>
     <div><b>{data?.peak_score===null?'—':Number(data?.peak_score||0).toFixed(0)}</b><span>HISTORICAL PEAK</span></div>
     <div><b>{data?.total??0}</b><span>STORED ASSESSMENTS</span></div>
    </div>
    <div className="earlyWarningGrid">
     <div className="intelBlock">
      <div className="intelHeading"><h4>Contributing signals</h4><span>{latest.signals.length} detected</span></div>
      {latest.signals.length===0?<p className="intelEmpty">No elevated signal convergence in this assessment. Continue monitoring; this is not a clean bill of health.</p>:
       <div className="earlyWarningSignals">{latest.signals.map(signal=><article key={signal.key}>
        <div><b>{signal.label}</b><strong>+{signal.points.toFixed(1)}</strong></div><p>{signal.detail}</p>
       </article>)}</div>}
     </div>
     <div className="intelBlock">
      <div className="intelHeading"><h4>Current evidence metrics</h4><span>24-hour window</span></div>
      <div className="earlyWarningMetrics">{Object.entries(metricLabels).map(([key,label])=><div key={key}><span>{label}</span><b>{metrics[key]===undefined?'—':Number(metrics[key]).toLocaleString(undefined,{maximumFractionDigits:2})}</b></div>)}</div>
     </div>
    </div>
    <div className="intelBlock earlyWarningHistory">
     <div className="intelHeading"><h4>Assessment history</h4><span>Latest {history.length} collection cycles</span></div>
     {history.length===0?<p className="intelEmpty">No assessment history.</p>:<div className="earlyWarningHistoryList">{history.slice(0,24).map(item=><article key={item.id}>
      <span className={'earlyWarningDot band-'+item.band}/>
      <div><b>{dateLabel(item.created_at)}</b><small>{item.signals.length} signals · confidence {item.confidence.toFixed(0)}% · coverage {item.coverage.toFixed(0)}%</small></div>
      <span className={'earlyWarningBand band-'+item.band}>{bandLabel[item.band]||item.band.toUpperCase()}</span>
      <strong>{item.score.toFixed(0)}/100</strong>
      {item.alert_triggered&&<i className="earlyWarningAlertFlag">ALERT</i>}
     </article>)}</div>}
    </div>
   </>
  }
  <p className="attackFoot">{data?.methodology||'Deterministic, evidence-led triage. The index is not a probability, forecast, incident confirmation or attribution. Public-source coverage and ingestion delays can materially affect results.'}</p>
 </section>;
}
