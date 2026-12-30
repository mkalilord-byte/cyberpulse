import {useCallback,useEffect,useState,type FormEvent} from 'react';

type Item={id:number;target_type:string;target_value:string;label:string|null;enabled:boolean};
type Watchlist={id:number;name:string;description:string;enabled:boolean;item_count:number;alert_count:number;open_alert_count:number;items:Item[];created_at:string;updated_at:string};
type Delivery={channel:string;status:string;attempts:number;delivered_at:string|null;last_error:string|null};
type Alert={id:number;watchlist_id:number;item_id:number|null;match_type:string;matched_entity_id:string;severity:string;title:string;message:string;evidence:unknown[];status:string;detected_at:string;deliveries:Delivery[]};
const API='/api/watchlists';
export default function Watchlists(){
 const [lists,setLists]=useState<Watchlist[]>([]),[alerts,setAlerts]=useState<Alert[]>([]);
 const [token,setToken]=useState(''),[name,setName]=useState(''),[description,setDescription]=useState('');
 const [targetType,setTargetType]=useState('ioc'),[targetValue,setTargetValue]=useState(''),[targetLabel,setTargetLabel]=useState('');
 const [selected,setSelected]=useState<number|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[adminEnabled,setAdminEnabled]=useState(false);
 const load=useCallback(async()=>{
  try{
   const [a,b]=await Promise.all([fetch(API),fetch(API+'/alerts?limit=100')]);
   if(!a.ok||!b.ok)throw new Error('Watchlist API unavailable');
   const data=await a.json(),history=await b.json();
   setLists(data.items||[]);setAlerts(history.items||[]);setAdminEnabled(Boolean(data.administration_enabled));
   setError('');
  }catch(e){setError(e instanceof Error?e.message:'Unable to load watchlists')}
 },[]);
 useEffect(()=>{void load();const timer=setInterval(()=>void load(),60000);return()=>clearInterval(timer)},[load]);
 const headers={'Content-Type':'application/json','X-Watchlists-Token':token.trim()};
 async function mutate(url:string,method:string,body?:unknown):Promise<boolean>{
  if(!token.trim()){setError('Enter the watchlist administration token to make changes.');return false}
  setBusy(true);setError('');
  try{
   const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
   if(!response.ok){const data=await response.json().catch(()=>({}));throw new Error(data.detail||'Watchlist operation failed')}
   await load();
   return true;
  }catch(e){setError(e instanceof Error?e.message:'Watchlist operation failed');return false}
  finally{setBusy(false)}
 }
 async function createList(e:FormEvent){
  e.preventDefault();
  if(await mutate(API,'POST',{name,description})){setName('');setDescription('')}
 }
 async function addItem(e:FormEvent){
  e.preventDefault();
  if(selected===null)return;
  if(await mutate(API+'/'+selected+'/items','POST',{target_type:targetType,target_value:targetValue,label:targetLabel||null})){setTargetValue('');setTargetLabel('')}
 }
 async function acknowledge(id:number){await mutate(API+'/alerts/'+id+'/acknowledge','POST',{})}
 const active=lists.find(x=>x.id===selected)||null;
 const date=(value:string)=>{const parsed=new Date(value);return Number.isNaN(parsed.getTime())?'Date unavailable':parsed.toLocaleString()};
 return <section className="watchlistWorkspace">
  <div className="toolbar"><div><h3>Threat Watchlists & Continuous Monitoring</h3><p>Track indicators, vulnerabilities, threat actors, campaigns, countries and sectors as new public intelligence arrives.</p></div><span className="correlationTotal">{lists.length} WATCHLISTS · {alerts.filter(x=>x.status==='new').length} OPEN ALERTS</span></div>
  {error&&<div className="error">{error}</div>}
  {!adminEnabled&&<div className="watchlistNotice">Watchlists are available in read-only mode. An administrator must configure <code>WATCHLISTS_WRITE_TOKEN</code> on the API to enable changes.</div>}
  <div className="watchlistAdminKey"><label htmlFor="watchlist-token">Administration token</label><input id="watchlist-token" type="password" autoComplete="off" placeholder="Enter token to manage shared watchlists" value={token} onChange={e=>setToken(e.target.value)}/><small>The token is held only in this page's memory and is not saved.</small></div>
  <div className="watchlistColumns">
   <div className="watchlistPanel">
    <h4>Create watchlist</h4>
    <form className="watchlistForm" onSubmit={createList}>
     <input aria-label="Watchlist name" required minLength={2} maxLength={160} placeholder="e.g. Critical infrastructure monitoring" value={name} onChange={e=>setName(e.target.value)}/>
     <textarea aria-label="Description" maxLength={2000} placeholder="Purpose and monitoring context" value={description} onChange={e=>setDescription(e.target.value)}/>
     <button disabled={busy||!adminEnabled||!token.trim()}>Create watchlist</button>
    </form>
    <h4>Watchlists</h4>
    {lists.length===0?<p className="empty">No watchlists have been created yet.</p>:<div className="watchlistList">{lists.map(row=><button type="button" key={row.id} className={selected===row.id?'selected':''} onClick={()=>setSelected(row.id)}><span><b>{row.name}</b><small>{row.item_count} targets · {row.open_alert_count} open alerts</small></span><i className={row.enabled?'enabled':'disabled'}>{row.enabled?'ACTIVE':'PAUSED'}</i></button>)}</div>}
   </div>
   <div className="watchlistPanel">
    {active?<><div className="watchlistSelectedHead"><div><h4>{active.name}</h4><p>{active.description||'No description provided.'}</p></div><button className="secondary" disabled={busy||!adminEnabled||!token.trim()} onClick={()=>void mutate(API+'/'+active.id,'PATCH',{enabled:!active.enabled})}>{active.enabled?'Pause':'Enable'}</button></div>
     <form className="watchlistForm" onSubmit={addItem}>
      <label>Target type<select value={targetType} onChange={e=>setTargetType(e.target.value)}><option value="ioc">IOC (IP / domain / URL / hash)</option><option value="cve">CVE</option><option value="actor">Threat actor</option><option value="campaign">Campaign</option><option value="country">Country mention</option><option value="sector">Sector mention</option></select></label>
      <input aria-label="Target value" required minLength={2} maxLength={500} placeholder={targetType==='cve'?'CVE-2026-12345':targetType==='ioc'?'IP, domain, URL or hash':'Exact name or text mention'} value={targetValue} onChange={e=>setTargetValue(e.target.value)}/>
      <input aria-label="Optional label" maxLength={240} placeholder="Optional analyst label" value={targetLabel} onChange={e=>setTargetLabel(e.target.value)}/>
      <button disabled={busy||!adminEnabled||!token.trim()}>Add target</button>
     </form>
     <h4>Monitored targets</h4>
     {active.items.length===0?<p className="empty">Add a target to start monitoring.</p>:<div className="watchlistTargets">{active.items.map(item=><div key={item.id}><span><b>{item.target_value}</b><small>{item.target_type.toUpperCase()}{item.label?' · '+item.label:''}</small></span><button className="secondary" disabled={busy||!adminEnabled||!token.trim()} onClick={()=>void mutate(API+'/'+active.id+'/items/'+item.id,'DELETE')}>Remove</button></div>)}</div>}
    </>:<p className="empty">Select a watchlist to inspect its targets and configure monitoring.</p>}
   </div>
  </div>
  <div className="watchlistPanel watchlistHistory"><div className="toolbar"><div><h4>Monitoring and notification history</h4><p>New matches are evaluated by the collector and queued through the shared alert delivery service.</p></div></div>
   {alerts.length===0?<p className="empty">No watchlist matches have been recorded.</p>:<div className="watchlistAlertList">{alerts.map(alert=><article key={alert.id}><div className="watchlistAlertHead"><span className={'watchlistSeverity severity-'+alert.severity}>{alert.severity.toUpperCase()}</span><b>{alert.title}</b><small>{date(alert.detected_at)}</small></div><p>{alert.message}</p><div className="watchlistAlertMeta"><span>{alert.match_type.replaceAll('_',' ')}</span><span>{alert.status}</span><span>{alert.deliveries.length?alert.deliveries.map(d=>d.channel+': '+d.status).join(' · '):'No external delivery configured'}</span></div>{alert.evidence.length>0&&<details><summary>Evidence provenance</summary><pre>{JSON.stringify(alert.evidence,null,2)}</pre></details>}{alert.status==='new'&&<button className="secondary" disabled={busy||!adminEnabled||!token.trim()} onClick={()=>void acknowledge(alert.id)}>Acknowledge</button>}</article>)}</div>}
  </div>
  <p className="attackFoot">Country and sector watchlists match text mentions in public events. They do not establish attack origin, victim location or confirmed impact. Exploit-DB references do not alone prove exploitation in the wild. Watchlist administration is shared and token-protected; read access remains public.</p>
 </section>;
}
