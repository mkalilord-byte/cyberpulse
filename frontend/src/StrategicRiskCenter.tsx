import {useEffect,useMemo,useState} from 'react';

type RiskRow={score:number|null;level:string;coverage:number;components:Record<string,number>;evidence?:Record<string,number>;method:string;name:string;slug?:string;code?:string;sector?:string;hq_country?:string|null;event_count?:number;mention_count?:number;vulnerability_count?:number;potentially_affected_event_count?:number;high_confidence_event_count?:number;organization_count?:number};
type Snapshot={generated_at:string;window_days:number;coverage:{events_analyzed:number;iocs_analyzed:number;correlations_analyzed:number;attack_objects_analyzed:number;corpus_limit_events:number;corpus_limit_iocs:number;corpus_limit_correlations:number;corpus_limit_attack_objects:number};global:RiskRow&{total_events:number;vulnerability_events:number;kev_events:number;critical_events:number};organizations:RiskRow[];countries:RiskRow[];sectors:RiskRow[];monthly_trend:{month:string;events:number;vulnerabilities:number;critical:number;kev:number}[];top_vulnerabilities:{cve:string|null;title:string;cvss:number|null;epss:number|null;kev:boolean;source:string;url:string;published_at:string|null}[];methodology:string;risk_method:string};
type History={history:{id:number;generated_at:string|null;global_score:number|null;global_level:string;organizations:number;countries:number}[];note:string};
const date=(v:string|null)=>v?new Date(v).toLocaleString():'—';
const pct=(v:number|null|undefined)=>v===null||v===undefined?'—':v.toFixed(1);
function download(name:string,data:unknown){const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=name;a.click();URL.revokeObjectURL(url)}
export default function StrategicRiskCenter(){
 const [data,setData]=useState<Snapshot|null>(null),[history,setHistory]=useState<History|null>(null),[report,setReport]=useState<any|null>(null);
 const [tab,setTab]=useState<'organizations'|'countries'|'sectors'>('organizations'),[query,setQuery]=useState(''),[busy,setBusy]=useState(true),[error,setError]=useState('');
 async function load(){
  try{const [a,b]=await Promise.all([fetch('/api/strategic-risk/overview'),fetch('/api/strategic-risk/history?limit=36')]);if(!a.ok||!b.ok)throw new Error('Strategic risk APIs unavailable');const [snapshot,h]=await Promise.all([a.json(),b.json()]);setData(snapshot);setHistory(h);setError('')}
  catch{setError('Strategic Risk API unavailable. The rest of CyberPulse remains accessible.')}
  finally{setBusy(false)}
 }
 useEffect(()=>{load();const id=setInterval(load,60000);return()=>clearInterval(id)},[]);
 const rows=useMemo(()=>{const list=data?.[tab]||[];const q=query.trim().toLowerCase();return q?list.filter(x=>(x.name+' '+(x.sector||'')+' '+(x.hq_country||'')).toLowerCase().includes(q)):list},[data,tab,query]);
 async function createReport(){try{const r=await fetch('/api/strategic-risk/report');if(!r.ok)throw new Error();const v=await r.json();setReport(v);download('cyberpulse-strategic-risk-brief.json',v)}catch{setError('Unable to generate the strategic report. Please retry after the next collector cycle.')}}
 const maxTrend=Math.max(1,...(data?.monthly_trend||[]).map(x=>x.events));
 return <section className="strategicRisk">
  <div className="toolbar"><div><h3>Strategic Cyber Risk Intelligence</h3><p>Executive-level risk signals across organizations, countries and sectors, grounded in collected public intelligence.</p></div><div className="strategicActions"><button onClick={load}>Refresh</button><button onClick={createReport}>Generate executive brief ↗</button></div></div>
  {error&&<div className="error">{error}</div>}
  {busy&&!data?<div className="empty">Loading strategic risk intelligence…</div>:data&&<>
   <div className="strategicHero">
    <div><small>GLOBAL EVIDENCE-WEIGHTED RISK INDEX</small><strong>{pct(data.global.score)}<i>/100</i></strong><span className={'riskLevel risk-'+data.global.level}>{data.global.level.toUpperCase()}</span><p>Coverage {data.global.coverage}% · {data.global.evidence.events.toLocaleString()} public records analyzed</p></div>
    <div className="strategicGlobalStats"><div><b>{data.global.vulnerability_events.toLocaleString()}</b><span>VULNERABILITY EVENTS</span></div><div><b>{data.global.kev_events.toLocaleString()}</b><span>CISA KEV</span></div><div><b>{data.global.critical_events.toLocaleString()}</b><span>CRITICAL EVENTS</span></div><div><b>{data.global.evidence.linked_iocs.toLocaleString()}</b><span>LINKED IOCS</span></div><div><b>{data.global.evidence.campaign_links.toLocaleString()}</b><span>CAMPAIGN LINKS</span></div></div>
   </div>
   <div className="strategicMethod"><b>INDEX MODEL</b><span>Vulnerability 45%</span><span>IOC reputation 25%</span><span>Campaign exposure 20%</span><span>Critical-event share 10%</span><small>Available components are renormalized; missing evidence is excluded, not scored as zero.</small></div>
   <div className="strategicGrid">
    <section className="strategicPanel"><div className="intelHeading"><h4>Risk evolution</h4><span>{data.monthly_trend.length} months · event volume</span></div>
     <div className="strategicTrend">{data.monthly_trend.map(x=><div key={x.month} title={x.month+': '+x.events+' events'}><div className="trendStack"><i style={{height:(x.events/maxTrend*100)+'%'}}/><b style={{height:(x.critical/maxTrend*100)+'%'}}/></div><small>{x.month.slice(2)}</small><span>{x.events}</span></div>)}</div>
     <p className="attackFoot">Monthly volume of collected records, not a historical risk-score series. Historical index snapshots begin after this feature is deployed.</p>
    </section>
    <section className="strategicPanel"><div className="intelHeading"><h4>Snapshot history</h4><span>{history?.history.length||0} snapshots</span></div>
     {!history?.history.length?<p className="intelEmpty">The first strategic snapshot will be stored after a successful collector cycle.</p>:<div className="strategicHistory">{history.history.slice(-12).reverse().map(x=><div key={x.id}><span>{date(x.generated_at)}</span><b>{pct(x.global_score)}</b><small>{(x.global_level||'').toUpperCase()}</small></div>)}</div>}
     <p className="attackFoot">Snapshots are captured automatically after successful collector cycles.</p>
    </section>
   </div>
   <section className="strategicPanel strategicRankings">
    <div className="intelHeading"><h4>Comparative exposure</h4><span>{rows.length} results</span></div>
    <div className="strategicTabs"><button className={tab==='organizations'?'active':''} onClick={()=>setTab('organizations')}>Organizations</button><button className={tab==='countries'?'active':''} onClick={()=>setTab('countries')}>Countries</button><button className={tab==='sectors'?'active':''} onClick={()=>setTab('sectors')}>Sectors</button><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="Filter results…"/></div>
    {rows.length===0?<p className="intelEmpty">No matching records in the current bounded intelligence corpus.</p>:<div className="strategicTable">{rows.slice(0,60).map((x,i)=><article key={x.slug||x.code||x.name}><div className="strategicRank">{String(i+1).padStart(2,'0')}</div><div className="strategicIdentity"><b>{x.name}</b><small>{tab==='organizations'?[x.sector,x.hq_country||'HQ not classified'].filter(Boolean).join(' · '):tab==='countries'?'Text mentions only':x.organization_count+' organizations'}</small><div className="strategicBar"><i style={{width:Math.max(0,Math.min(100,x.score||0))+'%'}}/></div></div><div className="strategicScore"><b>{pct(x.score)}</b><small>{x.level.toUpperCase()} · {x.coverage}% coverage</small></div><div className="strategicCounts"><b>{x.event_count??x.mention_count??0}</b><small>{tab==='countries'?'MENTIONS':'EVENTS'}</small></div><details><summary>Components & evidence</summary><div className="intelPills">{Object.entries(x.components||{}).map(([k,v])=><span key={k}>{k.replaceAll('_',' ')}: {v}/100</span>)}</div><small>{x.evidence?.linked_iocs||0} linked IOCs · {x.evidence?.campaign_links||0} campaign links · {x.evidence?.critical_events||0} critical events</small>{tab==='organizations'&&<small>Potentially affected-context mentions: {x.potentially_affected_event_count||0} · high-confidence mentions: {x.high_confidence_event_count||0}</small>}{tab==='countries'&&<small>Country association is based on text mentions; it does not identify attack origin or victims.</small>}</details></article>)}</div>}
   </section>
   <section className="strategicPanel"><div className="intelHeading"><h4>Priority vulnerability signals</h4><span>{data.top_vulnerabilities.length} records</span></div><div className="strategicVulns">{data.top_vulnerabilities.slice(0,12).map((v,i)=><article key={v.cve||v.title}><b>{v.cve||'Vulnerability record'}</b><span>{v.kev?'CISA KEV':'PUBLIC INTEL'}</span><p>{v.title}</p><small>CVSS {v.cvss??'—'} · EPSS {v.epss===null?'—':(v.epss*100).toFixed(2)+'%'} · {v.source}</small>{v.url&&<a href={v.url} target="_blank" rel="noreferrer">Source ↗</a>}</article>)}</div></section>
   <div className="strategicFoot"><b>DATA SCOPE & LIMITATIONS</b><p>{data.methodology}</p><p>{data.risk_method}</p><small>Generated {date(data.generated_at)} · bounded coverage: {data.coverage.events_analyzed}/{data.coverage.corpus_limit_events} events, {data.coverage.iocs_analyzed}/{data.coverage.corpus_limit_iocs} IOCs, {data.coverage.correlations_analyzed}/{data.coverage.corpus_limit_correlations} correlations and {data.coverage.attack_objects_analyzed}/{data.coverage.corpus_limit_attack_objects} ATT&CK objects.</small></div>
   {report&&<details className="strategicFoot"><summary>Last generated executive brief</summary><p>{report.executive_summary}</p><pre>{JSON.stringify(report.priority_findings,null,2)}</pre></details>}
  </>}
 </section>
}
