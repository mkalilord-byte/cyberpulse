import {useEffect,useState} from 'react';

type Metric={
 id:number;scope:string;captured_at:string;exposure_risk_score:number|null;posture_score:number|null;assessment_status?:string;
 coverage_percent:number;asset_count:number;assessed_asset_count:number;critical_assets:number;high_assets:number;
 open_cases:number;overdue_cases:number;planned_actions:number;completed_actions:number;verified_actions:number;
 ineffective_actions:number;awaiting_verification:number;verification_sample_count:number;
 verification_effectiveness_percent:number|null;
 comparison:{comparable:boolean;reason:string;matched_assets:number;risk_delta:number|null;direction:string;added_assets?:number;removed_assets?:number};
};
type Summary={status:string;latest:Metric|null;organizations:Metric[];interpretation:string};
const API='/api/risk-posture';
const date=(v:string)=>new Date(v).toLocaleString();
const delta=(m:Metric)=>m.comparison.risk_delta===null?'Not comparable':(m.comparison.risk_delta>0?'+':'')+m.comparison.risk_delta.toFixed(1);
export default function RiskPostureCenter(){
 const [summary,setSummary]=useState<Summary|null>(null),[history,setHistory]=useState<Metric[]>([]);
 const [scope,setScope]=useState(''),[loading,setLoading]=useState(true),[error,setError]=useState('');
 async function load(selected=scope){
  const [s,h]=await Promise.all([
   fetch(API+'/summary'),
   fetch(API+'/history?limit=30'+(selected?'&organization='+encodeURIComponent(selected):'')),
  ]);
  if(!s.ok||!h.ok)throw new Error('Continuous risk posture API unavailable');
  const sd=await s.json() as Summary,hd=await h.json();
  setSummary(sd);setHistory(hd.history||[]);
 }
 useEffect(()=>{
  let active=true;
  const refresh=async()=>{try{await load(scope);if(active)setError('')}catch(e){if(active)setError(e instanceof Error?e.message:'Unable to load risk posture')}finally{if(active)setLoading(false)}};
  void refresh();const timer=window.setInterval(()=>void refresh(),60000);
  return()=>{active=false;window.clearInterval(timer)};
 },[scope]);
 const latest=scope?(summary?.organizations.find(item=>item.scope===scope)||null):summary?.latest;
 const insufficient=!!latest&&(latest.assessment_status==='insufficient_evidence'||latest.coverage_percent<=0||latest.exposure_risk_score===null);
 return <section className="riskPostureWorkspace">
  <div className="toolbar"><div><h3>Continuous Risk Posture & Remediation Effectiveness</h3><p>Collector-cycle snapshots, comparable exposure trends and independently verified remediation outcomes.</p></div><span className="correlationTotal">CONTINUOUS MEASUREMENT</span></div>
  {error&&<div className="error">{error}</div>}
  {loading?<div className="empty">Loading posture history…</div>:!latest?<div className="empty">No posture snapshots yet. The first snapshot is recorded automatically after a successful collector cycle completes passive exposure assessment.</div>:<>
   <div className="postureStats">
    <div><b>{insufficient?'Insufficient evidence':latest.exposure_risk_score===null?'Unassessed':latest.exposure_risk_score.toFixed(1)+'/100'}</b><span>{insufficient?'EXPOSURE RISK · NOT ASSESSED':'EXPOSURE RISK'}</span></div>
    <div><b>{latest.coverage_percent.toFixed(1)}%</b><span>ASSESSMENT COVERAGE</span></div>
    <div><b>{latest.assessed_asset_count}/{latest.asset_count}</b><span>ASSESSED ASSETS</span></div>
    <div><b>{latest.critical_assets}</b><span>CRITICAL ASSETS</span></div>
    <div><b>{latest.open_cases}</b><span>OPEN RESPONSE CASES</span></div>
    <div><b>{latest.overdue_cases}</b><span>OVERDUE CASES</span></div>
   </div>
   <div className="postureStats postureEffectiveness">
    <div><b>{latest.verified_actions}</b><span>VERIFIED REMEDIATIONS</span></div>
    <div><b>{latest.ineffective_actions}</b><span>INEFFECTIVE OUTCOMES</span></div>
    <div><b>{latest.awaiting_verification}</b><span>AWAITING VERIFICATION</span></div>
    <div><b>{latest.verification_effectiveness_percent===null?'—':latest.verification_effectiveness_percent.toFixed(1)+'%'}</b><span>VERIFICATION SUCCESS RATE</span></div>
   </div>
   <div className="postureScopeBar"><div><b>{scope||'Global posture'}</b><small>Latest measurement: {date(latest.captured_at)}</small></div>
    <select aria-label="Risk posture organization scope" value={scope} onChange={e=>setScope(e.target.value)}>
     <option value="">Global scope</option>{summary!.organizations.map(item=><option key={item.scope} value={item.scope}>{item.scope}</option>)}
    </select>
   </div>
   {insufficient&&<div className="error postureInsufficient"><b>Insufficient evidence</b><p>Coverage is zero or no valid assessment score is available. This is not a zero-risk result and no positive posture score is reported.</p></div>}
   <div className="postureComparison">
    <div><span>OBSERVED RISK MOVEMENT</span><b>{latest.comparison.comparable?delta(latest):'Not comparable'}</b>
     <small>{latest.comparison.comparable?(String(latest.comparison.matched_assets)+' same assessed assets compared'):'Requires at least one asset assessed in both snapshots'}</small>
    </div>
    <div><span>INVENTORY CHANGE</span><b>+{latest.comparison.added_assets??0} / −{latest.comparison.removed_assets??0}</b><small>Assets added / removed since previous snapshot</small></div>
    <div><span>COMPARISON RULE</span><b>Exact asset intersection</b><small>New or removed assets do not distort the matched-set delta.</small></div>
   </div>
   <div className="postureSectionHead"><div><h4>Posture history</h4><p>{scope||'Global scope'} · latest {history.length} snapshots, chronological order</p></div></div>
   {history.length===0?<div className="empty">No history available for this scope.</div>:<div className="postureHistory">
    {history.map(item=><article key={item.id}>
     <div><b>{date(item.captured_at)}</b><small>{item.assessed_asset_count}/{item.asset_count} assets assessed · {item.coverage_percent.toFixed(1)}% coverage</small></div>
     <strong>{item.assessment_status==='insufficient_evidence'||item.coverage_percent<=0?'Insufficient evidence':item.exposure_risk_score===null?'Unassessed':item.exposure_risk_score.toFixed(1)+'/100'}</strong>
     <span className={item.comparison.direction==='decreased'?'postureBetter':item.comparison.direction==='increased'?'postureWorse':''}>
      {item.comparison.comparable?delta(item)+' risk':'First / incomparable'}
     </span>
     <small>{item.verified_actions} verified · {item.ineffective_actions} ineffective · {item.awaiting_verification} pending verification</small>
    </article>)}
   </div>}
   <div className="postureOrgSection"><div className="postureSectionHead"><div><h4>Organization posture</h4><p>Latest risk exposure assessment and verified remediation activity.</p></div></div>
    <div className="postureOrgGrid">{summary!.organizations.map(item=><button type="button" className={'postureOrgCard '+(scope===item.scope?'selected':'')} key={item.scope} onClick={()=>setScope(item.scope)}>
     <b>{item.scope}</b><strong>{item.exposure_risk_score===null?'Unassessed':item.exposure_risk_score.toFixed(1)+'/100'}</strong>
     <small>{item.assessed_asset_count}/{item.asset_count} assessed · {item.open_cases} open cases</small>
     <small>{item.verified_actions} verified · {item.awaiting_verification} pending verification</small>
    </button>)}</div>
   </div>
  </>}
  <p className="attackFoot">{summary?.interpretation||'Snapshots are recorded automatically after passive exposure reassessment.'} Risk movement is observational, not proof that an individual change caused the score to move. Only completed actions with a separate verification decision count as verified or ineffective remediation.</p>
 </section>;
}
