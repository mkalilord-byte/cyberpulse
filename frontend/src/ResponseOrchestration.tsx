import {useEffect,useMemo,useState} from 'react';

type AssetOption={id:number;asset_value:string;asset_type:string;organization:string;exposure_score:number|null};
type Action={id:number;action_key:string;category:string;title:string;description:string;status:string;requires_approval:boolean;approval_status:string;assignee:string|null;due_at:string|null;result_note:string;completed_at:string|null;verification_status:string;verified_at:string|null;verified_by:string|null;verification_note:string};
type Activity={id:number;action_id:number|null;activity_type:string;actor:string;from_value:string|null;to_value:string|null;note:string;created_at:string};
type CaseItem={id:number;case_key:string;title:string;description:string;organization:string;asset_id:number|null;asset:Record<string,unknown>;priority:string;status:string;owner:string|null;due_at:string|null;created_by:string;created_at:string;updated_at:string;resolved_at:string|null;action_count:number;evidence_snapshot?:Record<string,unknown>;actions?:Action[];activity?:Activity[]};
type Summary={total_cases:number;open_cases:number;overdue_cases:number;by_status:Record<string,number>;by_priority:Record<string,number>;write_enabled:boolean;interpretation:string};
const API='/api/response-cases';
const date=(value:string|null|undefined)=>value?new Date(value).toLocaleString():'—';
const human=(value:string)=>value.replaceAll('_',' ').replaceAll('-',' ');
export default function ResponseOrchestration(){
 const [summary,setSummary]=useState<Summary|null>(null),[cases,setCases]=useState<CaseItem[]>([]);
 const [assets,setAssets]=useState<AssetOption[]>([]),[detail,setDetail]=useState<CaseItem|null>(null);
 const [query,setQuery]=useState(''),[statusFilter,setStatusFilter]=useState('');
 const [assetId,setAssetId]=useState(''),[title,setTitle]=useState(''),[description,setDescription]=useState('');
 const [owner,setOwner]=useState(''),[dueAt,setDueAt]=useState('');
 const [caseStatus,setCaseStatus]=useState('open'),[casePriority,setCasePriority]=useState('none');
 const [caseOwner,setCaseOwner]=useState(''),[caseDueAt,setCaseDueAt]=useState(''),[caseNote,setCaseNote]=useState('');
 const [activityNote,setActivityNote]=useState('');
 const [verificationNotes,setVerificationNotes]=useState<Record<number,string>>({});
 const [writeToken,setWriteToken]=useState(''),[actor,setActor]=useState('operator');
 const [loading,setLoading]=useState(true),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const writeHeaders=()=>({'Content-Type':'application/json','X-Response-Cases-Token':writeToken,'X-Response-Actor':actor});
 async function loadDetail(id:number){
  const response=await fetch(API+'/'+id);
  if(!response.ok)throw new Error('Unable to load response case detail');
  const data=await response.json() as CaseItem;
  setDetail(data);setCaseStatus(data.status);setCasePriority(data.priority);
  setCaseOwner(data.owner||'');setCaseDueAt(data.due_at?new Date(data.due_at).toISOString().slice(0,16):'');
 }
 async function refresh(selectedId?:number|null){
  const params=new URLSearchParams({limit:'150'});
  if(query.trim())params.set('q',query.trim());
  if(statusFilter)params.set('status',statusFilter);
  const responses=await Promise.all([
   fetch(API+'/summary'),fetch(API+'?'+params.toString()),fetch('/api/surface/assets?limit=500'),
  ]);
  if(responses.some(item=>!item.ok))throw new Error('Response orchestration API unavailable');
  const data=await Promise.all(responses.map(item=>item.json()));
  setSummary(data[0]);setCases(data[1].items||[]);setAssets(data[2].items||[]);
  const id=selectedId===undefined?(detail?.id??null):selectedId;
  if(id)await loadDetail(id);else setDetail(null);
 }
 useEffect(()=>{
  let active=true;
  const timer=window.setTimeout(async()=>{
   try{await refresh(null);if(active)setError('')}
   catch(e){if(active)setError(e instanceof Error?e.message:'Unable to load response cases')}
   finally{if(active)setLoading(false)}
  },200);
  return()=>{active=false;window.clearTimeout(timer)};
 },[query,statusFilter]);
 useEffect(()=>{
  const timer=window.setInterval(()=>{void refresh().catch(()=>{})},60000);
  return()=>window.clearInterval(timer);
 },[query,statusFilter,detail?.id]);
 const priorityCounts=summary?.by_priority||{};
 const selectedAsset=useMemo(()=>assets.find(item=>String(item.id)===assetId),[assets,assetId]);
 async function createCase(event:React.FormEvent){
  event.preventDefault();if(!assetId)return;
  setBusy(true);setError('');
  try{
   const response=await fetch(API+'/from-asset/'+assetId,{method:'POST',headers:writeHeaders(),body:JSON.stringify({
    title:title.trim()||null,description,owner:owner.trim()||null,due_at:dueAt?new Date(dueAt).toISOString():null,
   })});
   const data=await response.json();if(!response.ok)throw new Error(data.detail||'Unable to create response case');
   setTitle('');setDescription('');setOwner('');setDueAt('');await refresh(data.id);
  }catch(e){setError(e instanceof Error?e.message:'Unable to create response case')}
  finally{setBusy(false)}
 }
 async function saveCase(event:React.FormEvent){
  event.preventDefault();if(!detail)return;
  setBusy(true);setError('');
  try{
   const response=await fetch(API+'/'+detail.id,{method:'PATCH',headers:writeHeaders(),body:JSON.stringify({
    status:caseStatus,priority:casePriority,owner:caseOwner.trim()||null,
    due_at:caseDueAt?new Date(caseDueAt).toISOString():null,note:caseNote.trim()||null,
   })});
   const data=await response.json();if(!response.ok)throw new Error(data.detail||'Unable to update response case');
   setCaseNote('');setDetail(data);await refresh(data.id);
  }catch(e){setError(e instanceof Error?e.message:'Unable to update case')}
  finally{setBusy(false)}
 }
 async function updateAction(action:Action,patch:Record<string,unknown>){
  if(!detail)return;
  setBusy(true);setError('');
  try{
   const response=await fetch(API+'/'+detail.id+'/actions/'+action.id,{method:'PATCH',headers:writeHeaders(),body:JSON.stringify(patch)});
   const data=await response.json();if(!response.ok)throw new Error(data.detail||'Unable to update response action');
   setDetail(data);await refresh(data.id);
  }catch(e){setError(e instanceof Error?e.message:'Unable to update response action')}
  finally{setBusy(false)}
 }
 async function verifyAction(action:Action,verificationStatus:'verified'|'ineffective'){
  if(!detail)return;
  const note=(verificationNotes[action.id]||'').trim();
  if(note.length<8){setError('Add at least 8 characters of verification evidence before recording the outcome.');return}
  setBusy(true);setError('');
  try{
   const response=await fetch(API+'/'+detail.id+'/actions/'+action.id+'/verify',{method:'POST',headers:writeHeaders(),body:JSON.stringify({verification_status:verificationStatus,note})});
   const data=await response.json();if(!response.ok)throw new Error(data.detail||'Unable to verify remediation outcome');
   setVerificationNotes(current=>({...current,[action.id]:''}));
   setDetail(data);await refresh(data.id);
  }catch(e){setError(e instanceof Error?e.message:'Unable to verify remediation outcome')}
  finally{setBusy(false)}
 }
 async function addNote(event:React.FormEvent){
  event.preventDefault();if(!detail||!activityNote.trim())return;
  setBusy(true);setError('');
  try{
   const response=await fetch(API+'/'+detail.id+'/activities',{method:'POST',headers:writeHeaders(),body:JSON.stringify({note:activityNote.trim()})});
   const data=await response.json();if(!response.ok)throw new Error(data.detail||'Unable to add activity note');
   setActivityNote('');setDetail(data);await refresh(data.id);
  }catch(e){setError(e instanceof Error?e.message:'Unable to add activity note')}
  finally{setBusy(false)}
 }
 return <section className="responseWorkspace">
  <div className="toolbar"><div><h3>Risk Response & Remediation Orchestration</h3><p>Analyst-owned cases, approval-gated action plans and an auditable activity history.</p></div><span className="correlationTotal">HUMAN-CONTROLLED</span></div>
  {error&&<div className="error">{error}</div>}
  <div className="responseStats">
   <div><b>{summary?.total_cases??'—'}</b><span>TOTAL CASES</span></div><div><b>{summary?.open_cases??'—'}</b><span>OPEN / ACTIVE</span></div>
   <div><b>{summary?.overdue_cases??'—'}</b><span>OVERDUE</span></div><div><b>{priorityCounts.critical||0}</b><span>CRITICAL</span></div>
   <div><b>{priorityCounts.high||0}</b><span>HIGH</span></div><div><b>{summary?.write_enabled?'ENABLED':'DISABLED'}</b><span>CASE WRITES</span></div>
  </div>
  <div className="responseAdmin"><div><b>Administration access</b><small>Writes require RESPONSE_CASES_WRITE_TOKEN in the API environment. The operator label is stored in the audit history.</small></div>
   <div className="responseAdminFields"><input aria-label="Response case administration token" type="password" placeholder="Response cases write token" value={writeToken} onChange={e=>setWriteToken(e.target.value)}/>
    <input aria-label="Operator audit label" placeholder="Operator label" value={actor} onChange={e=>setActor(e.target.value)}/></div>
  </div>
  <form className="responseCreate" onSubmit={createCase}>
   <div className="responseSectionHead"><div><h4>Create response case</h4><p>Start from a monitored asset. Current Phase 16 evidence is captured as a point-in-time snapshot.</p></div></div>
   <div className="responseCreateGrid">
    <select aria-label="Monitored asset" value={assetId} onChange={e=>setAssetId(e.target.value)} required><option value="">Select a monitored asset…</option>
     {assets.map(asset=><option key={asset.id} value={asset.id}>{asset.organization+' · '+asset.asset_value+' · '+asset.asset_type}</option>)}</select>
    <input aria-label="Case title" placeholder="Case title (optional)" value={title} onChange={e=>setTitle(e.target.value)}/>
    <input aria-label="Case owner" placeholder="Owner / team (optional)" value={owner} onChange={e=>setOwner(e.target.value)}/>
    <label>Due date <input type="datetime-local" value={dueAt} onChange={e=>setDueAt(e.target.value)}/></label>
   </div>
   <textarea aria-label="Case description" placeholder="Context, business impact or analyst notes (optional)" value={description} onChange={e=>setDescription(e.target.value)} rows={2}/>
   <div className="responseCreateFooter"><span>{selectedAsset?selectedAsset.asset_value+' · '+selectedAsset.organization+' · exposure '+(selectedAsset.exposure_score??'unscored'):'Select an asset to capture its current evidence snapshot.'}</span>
    <button type="submit" disabled={busy||!assetId||!writeToken.trim()}>{busy?'Working…':'Create case from asset'}</button></div>
  </form>
  <div className="responseFilters"><input aria-label="Search response cases" placeholder="Search case, asset, organization or owner…" value={query} onChange={e=>setQuery(e.target.value)}/>
   <select aria-label="Filter response cases by status" value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}><option value="">All statuses</option>
    {['open','triaged','in_progress','pending_approval','mitigated','accepted_risk','closed'].map(value=><option key={value} value={value}>{human(value)}</option>)}</select><span>{cases.length} shown · max 150</span>
  </div>
  <div className="responseLayout">
   <div className="responseCaseList"><div className="responseSectionHead"><div><h4>Response queue</h4><p>Ordered by due date and last activity.</p></div></div>
    {loading?<div className="empty">Loading response queue…</div>:cases.length===0?<div className="empty">No response cases yet. Select an asset above to create the first analyst-owned case.</div>:cases.map(item=><button type="button" className={'responseCaseCard '+(detail?.id===item.id?'selected':'')} key={item.id} onClick={()=>void loadDetail(item.id).catch(e=>setError(e.message))}>
     <span className="responseCaseCardTop"><b>{item.case_key}</b><strong className={'responsePriority priority-'+item.priority}>{human(item.priority).toUpperCase()}</strong></span>
     <b className="responseCaseTitle">{item.title}</b><small>{item.organization+' · '+String(item.asset?.asset_value||'Asset not available')}</small>
     <span className="responseCaseCardBottom"><span>{human(item.status)}</span><span>{item.action_count} actions</span><span>Due {date(item.due_at)}</span></span>
    </button>)}
   </div>
   <aside className="responseCaseDetail">
    {detail?<><div className="responseDetailHeader"><div><span>{detail.case_key+' · '+detail.organization}</span><h4>{detail.title}</h4><small>{String(detail.asset?.asset_value||'Asset reference unavailable')+' · Created '+date(detail.created_at)}</small></div><strong className={'responsePriority priority-'+detail.priority}>{human(detail.priority).toUpperCase()}</strong></div>
     <p className="responseDescription">{detail.description}</p>
     <div className="responseDetailMetrics"><div><b>{detail.actions?.length||0}</b><span>ACTIONS</span></div><div><b>{detail.actions?.filter(x=>x.status==='completed').length||0}</b><span>COMPLETED</span></div><div><b>{detail.actions?.filter(x=>x.requires_approval&&x.approval_status==='pending').length||0}</b><span>AWAITING APPROVAL</span></div></div>
     <form className="responseCaseEdit" onSubmit={saveCase}><div className="responseSectionHead"><div><h4>Case ownership & lifecycle</h4><p>Closing or accepting risk requires a documented note.</p></div></div>
      <div className="responseEditGrid">
       <label>Status<select value={caseStatus} onChange={e=>setCaseStatus(e.target.value)}>{['open','triaged','in_progress','pending_approval','mitigated','accepted_risk','closed'].map(value=><option key={value} value={value}>{human(value)}</option>)}</select></label>
       <label>Priority<select value={casePriority} onChange={e=>setCasePriority(e.target.value)}>{['critical','high','moderate','contextual','none'].map(value=><option key={value} value={value}>{human(value)}</option>)}</select></label>
       <label>Owner<input value={caseOwner} onChange={e=>setCaseOwner(e.target.value)} placeholder="Assign owner / team"/></label>
       <label>Due date<input type="datetime-local" value={caseDueAt} onChange={e=>setCaseDueAt(e.target.value)}/></label>
      </div>
      <textarea aria-label="Case update note" rows={2} placeholder="Required when closing or accepting risk; otherwise optional." value={caseNote} onChange={e=>setCaseNote(e.target.value)}/>
      <div className="responseFormFooter"><button disabled={busy||!writeToken.trim()} type="submit">Save case changes</button></div>
     </form>
     <div className="responseActions"><div className="responseSectionHead"><div><h4>Response action plan</h4><p>Approval-gated checklist. No task triggers an external action.</p></div></div>
      {(detail.actions||[]).map(action=><article className="responseAction" key={action.id}>
       <div className="responseActionHead"><span>{human(action.category)}</span><b>{human(action.status)}</b></div><strong>{action.title}</strong><p>{action.description}</p>
       {action.requires_approval&&<div className={'responseApproval approval-'+action.approval_status}><span>{'APPROVAL: '+human(action.approval_status).toUpperCase()}</span>
        {action.approval_status==='pending'&&<div><button type="button" disabled={busy||!writeToken.trim()} onClick={()=>void updateAction(action,{approval_status:'approved',note:'Approved by '+actor})}>Approve</button>
         <button type="button" className="responseReject" disabled={busy||!writeToken.trim()} onClick={()=>void updateAction(action,{approval_status:'rejected',note:'Rejected by '+actor})}>Reject</button></div>}
       </div>}
       <div className="responseActionControls">
        <label>Task status<select value={action.status} disabled={busy||!writeToken.trim()} onChange={e=>void updateAction(action,{status:e.target.value,result_note:action.result_note,note:e.target.value==='waived'?'Waived by '+actor:''})}>
         <option value="planned">Planned</option><option value="in_progress" disabled={action.requires_approval&&action.approval_status!=='approved'}>In progress</option><option value="completed" disabled={action.requires_approval&&action.approval_status!=='approved'}>Completed</option><option value="waived">Waived</option></select></label>
        <label>Assignee<input key={action.id+'-'+(action.assignee||'')} defaultValue={action.assignee||''} placeholder="Assignee" disabled={busy||!writeToken.trim()} onBlur={e=>{if(e.target.value!==(action.assignee||''))void updateAction(action,{assignee:e.target.value||null})}}/></label>
        <label>Action due date<input key={action.id+'-due-'+(action.due_at||'')} type="datetime-local" defaultValue={action.due_at?new Date(action.due_at).toISOString().slice(0,16):''} disabled={busy||!writeToken.trim()} onBlur={e=>{const value=e.target.value?new Date(e.target.value).toISOString():null;if(value!==(action.due_at||null))void updateAction(action,{due_at:value})}}/></label>
        <label>Outcome / evidence note<input key={action.id+'-note-'+action.result_note} defaultValue={action.result_note} placeholder="Record the outcome or evidence" disabled={busy||!writeToken.trim()} onBlur={e=>{if(e.target.value!==action.result_note)void updateAction(action,{result_note:e.target.value})}}/></label>
       </div>
       {action.result_note&&<small className="responseResultNote">{'Outcome: '+action.result_note}</small>}
       {action.status==='completed'&&['remediation','containment'].includes(action.category)&&<div className="responseVerification">
        <div><b>{'OUTCOME VERIFICATION: '+human(action.verification_status).toUpperCase()}</b>
         {action.verified_at&&<small>{'Recorded by '+(action.verified_by||'operator')+' · '+date(action.verified_at)}</small>}
        </div>
        {action.verification_note&&<p>{action.verification_note}</p>}
        <textarea rows={2} aria-label={'Verification evidence for '+action.title} placeholder="Record independent evidence: validation result, reference, retest or control check (minimum 8 characters)." value={verificationNotes[action.id]??action.verification_note??''} disabled={busy||!writeToken.trim()} onChange={e=>setVerificationNotes(current=>({...current,[action.id]:e.target.value}))}/>
        <div><button type="button" disabled={busy||!writeToken.trim()||(verificationNotes[action.id]??action.verification_note??'').trim().length<8} onClick={()=>void verifyAction(action,'verified')}>Mark verified</button>
         <button type="button" className="responseReject" disabled={busy||!writeToken.trim()||(verificationNotes[action.id]??action.verification_note??'').trim().length<8} onClick={()=>void verifyAction(action,'ineffective')}>Mark ineffective</button></div>
       </div>}
      </article>)}
     </div>
     <form className="responseActivityForm" onSubmit={addNote}><div className="responseSectionHead"><div><h4>Analyst activity</h4><p>{(detail.activity||[]).length} recorded entries</p></div></div>
      <textarea aria-label="New analyst note" rows={2} placeholder="Add an investigation update, decision or hand-off note…" value={activityNote} onChange={e=>setActivityNote(e.target.value)}/>
      <div className="responseFormFooter"><button type="submit" disabled={busy||!writeToken.trim()||!activityNote.trim()}>Add note to audit trail</button></div>
      <div className="responseTimeline">{(detail.activity||[]).map(item=><article key={item.id}><span>{human(item.activity_type)+' · '+item.actor}</span><p>{item.note||((item.from_value??'')+' → '+(item.to_value??''))}</p><small>{date(item.created_at)}</small></article>)}</div>
     </form>
     <details className="responseEvidenceSnapshot"><summary>Original evidence snapshot</summary><pre>{JSON.stringify(detail.evidence_snapshot||{},null,2)}</pre></details>
    </>:<div className="empty">Select a case to inspect its evidence snapshot, action plan, approvals and audit trail.</div>}
   </aside>
  </div>
  <p className="attackFoot">{summary?.interpretation} Action approval is a record of analyst governance, not an execution mechanism. CyberPulse does not patch, block, disable accounts, change firewall rules or open third-party tickets.</p>
 </section>;
}
