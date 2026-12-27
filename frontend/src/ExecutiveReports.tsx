import {useEffect,useState} from 'react';

type Finding={type:string;name:string;score:number|null;level:string;events?:number;mentions?:number;risk_signal_events?:number};
type Report={
 generated_at:string;executive_summary:string;global:{score:number|null;level:string;coverage:number;assessment_status?:string};
 coverage:{events_analyzed:number};priority_findings:Finding[];limitations:string[];
 organizations?:any[];countries?:any[];
};
type HistoryItem={generated_at:string|null;global_score:number|null;global_level:string|null};
type HistoryResponse={history:HistoryItem[];note:string};

const exportFormats=[{key:'html',label:'Print-ready HTML',detail:'Readable brief, suitable for printing or PDF via browser'},{key:'csv',label:'CSV findings',detail:'Global index and priority findings for spreadsheets'},{key:'json',label:'JSON dataset',detail:'Full structured strategic report for integrations'}];

export default function ExecutiveReports(){
 const [report,setReport]=useState<Report|null>(null);
 const [history,setHistory]=useState<HistoryResponse|null>(null);
 const [busy,setBusy]=useState(true);
 const [error,setError]=useState('');
 async function load(){
  setBusy(true);
  try{
   const [r,h]=await Promise.all([fetch('/api/strategic-risk/report'),fetch('/api/strategic-risk/history?limit=24')]);
   if(!r.ok)throw new Error('report');
   const data=await r.json() as Report;
   setReport(data);
   if(h.ok)setHistory(await h.json() as HistoryResponse);
   setError('');
  }catch{setError('Executive reporting is temporarily unavailable. Check the Strategic Risk API and try again.')}
  finally{setBusy(false)}
 }
 useEffect(()=>{void load()},[]);
 const score=report?.global.score;
 const historyItems=history?.history||[];
 const assessed=historyItems.filter(x=>x.global_score!==null);
 const max=Math.max(100,...assessed.map(x=>Number(x.global_score)||0));
 return <section className="executiveReports">
  <div className="toolbar executiveReportToolbar"><div><h3>CTI Executive Reporting</h3><p>Decision-oriented strategic brief generated from CyberPulse public-source intelligence.</p></div><button onClick={()=>void load()} disabled={busy}>{busy?'Refreshing…':'Refresh report'}</button></div>
  {error&&<div className="error">{error}</div>}
  {busy&&!report?<div className="empty">Building executive brief from current intelligence…</div>:report&&<>
   <div className="executiveReportMeta"><span>GENERATED {report.generated_at?new Date(report.generated_at).toLocaleString():'—'}</span><span>PUBLIC-SOURCE CTI · READ-ONLY</span></div>
   <div className="executiveSummary"><small>EXECUTIVE SUMMARY</small><p>{report.executive_summary}</p></div>
   <div className="executiveMetrics">
    <article><span>GLOBAL RISK INDEX</span><b>{score===null?'UNASSESSED':score+'/100'}</b><small>{report.global.level||'Evidence status unavailable'}</small></article>
    <article><span>EVIDENCE COVERAGE</span><b>{report.global.coverage??0}%</b><small>Coverage of assessed dimensions</small></article>
    <article><span>EVENTS ANALYZED</span><b>{(report.coverage.events_analyzed||0).toLocaleString()}</b><small>Public event records in scope</small></article>
    <article><span>PRIORITY FINDINGS</span><b>{report.priority_findings?.length||0}</b><small>Assessed entities highlighted</small></article>
   </div>
   <div className="executiveReportGrid">
    <article className="executiveReportPanel">
     <div className="intelHeading"><div><h4>Priority findings</h4><p>Highest-ranked assessed organization and country signals.</p></div></div>
     {report.priority_findings?.length?<div className="executiveFindings">{report.priority_findings.map((item,index)=><div key={item.type+'-'+item.name+'-'+index}><span><b>{item.name}</b><small>{item.type.replaceAll('_',' ')} · {item.events??item.mentions??0} events/mentions</small></span><strong>{item.score===null?'—':item.score+'/100'}</strong><em>{item.level}</em></div>)}</div>:<p className="intelEmpty">No assessed priority findings are available in the current snapshot.</p>}
    </article>
    <article className="executiveReportPanel">
     <div className="intelHeading"><div><h4>Strategic risk history</h4><p>Persisted global snapshots; no interpolation of missing assessments.</p></div></div>
     {assessed.length?<div className="executiveHistory">{assessed.map((item,index)=><div key={item.generated_at||index} title={item.generated_at||''}><span>{item.global_score}</span><i style={{height:Math.max(4,(Number(item.global_score)||0)/max*100)+'%'}}/><small>{item.generated_at?new Date(item.generated_at).toLocaleDateString():'—'}</small></div>)}</div>:<p className="intelEmpty">Historical snapshots will appear after successful scheduled collection cycles.</p>}
     <small className="attackFoot">{history?.note||'History starts when snapshot collection is enabled.'}</small>
    </article>
   </div>
   <article className="executiveReportPanel executiveExportPanel">
    <div className="intelHeading"><div><h4>Intelligence export</h4><p>Download the same report snapshot in a format suited to the next workflow.</p></div></div>
    <div className="executiveExportOptions">{exportFormats.map(item=><a key={item.key} href={'/api/strategic-risk/report/export?format='+item.key} download><b>{item.label}</b><small>{item.detail}</small><span>Download {item.key.toUpperCase()} ↗</span></a>)}</div>
   </article>
   <article className="executiveReportPanel">
    <div className="intelHeading"><div><h4>Methodology and limitations</h4><p>Required context for responsible interpretation and onward distribution.</p></div></div>
    <ul className="executiveLimitations">{(report.limitations||[]).map((item,index)=><li key={index}>{item}</li>)}</ul>
    <p className="attackFoot">Risk scores are evidence-weighted heuristic indices, not probabilities, loss forecasts or proof of compromise. Organization and country matches are public-text references, not confirmation of victim status or attack origin.</p>
   </article>
  </>}
 </section>;
}
