import {useCallback,useEffect,useState} from 'react';

type Summary={total_assets:number;total_observations:number;scored_assets:number;assessment_snapshots:number;risk_bands:Record<string,number>;by_type:Record<string,number>;by_organization:Record<string,number>;last_observed_at:string|null;shodan_assets:number;collection_mode:string};
type Asset={id:number;asset_key:string;organization:string;root_domain:string|null;asset_type:string;asset_value:string;source:string;source_url:string|null;first_seen:string;last_seen:string;status:string;confidence:number;exposure_score:number|null;exposure_band:string;metadata:Record<string,unknown>};
type Observation={id:number;observed_at:string;source:string;type:string;evidence:Record<string,unknown>;source_url:string|null};
type Assessment={id:number;asset_id:number;assessed_at:string;risk_score:number;risk_band:string;confidence:number;coverage_percent:number;factors:Record<string,number>;evidence:Record<string,unknown>};
type Detail={asset:Asset;assessment:Assessment|null;observations:Observation[];related_cves:string[];related_vulnerabilities:{id:number;cve:string;title:string;source:string;cvss:number|null;epss:number|null;kev_date_added:string|null;url:string}[];related_iocs:{id:number;ioc:string;type:string;reputation_score:number|null;confidence_score:number|null;source:string;reference:string|null}[];related_campaigns:{name:string;object_type:string;stix_id:string;confidence:number;relationship:string;evidence:string}[]};
type Organization={organization:string;asset_count:number;subdomains:number;certificates:number;ips:number;services:number;last_seen:string|null};
const API='/api/surface';
const MANAGED='/api/managed-intel';
const date=(v:string|null|undefined)=>v?new Date(v).toLocaleString():'Not available';
export default function ExternalSurface(){
 const [summary,setSummary]=useState<Summary|null>(null),[assets,setAssets]=useState<Asset[]>([]);
 const [organizations,setOrganizations]=useState<Organization[]>([]);
 const [priorities,setPriorities]=useState<{asset:Asset;assessment:Assessment}[]>([]);
 const [selectedOrg,setSelectedOrg]=useState(''),[query,setQuery]=useState(''),[type,setType]=useState('all');
 const [selected,setSelected]=useState<Detail|null>(null),[timeline,setTimeline]=useState<Observation[]>([]);
 const [loading,setLoading]=useState(true),[error,setError]=useState('');
 const [scope,setScope]=useState<{id:number;organization:string;target_type:string;target_value:string;description:string;enabled:boolean}[]>([]);
 const [managementToken,setManagementToken]=useState(''),[scopeOrg,setScopeOrg]=useState(''),[scopeType,setScopeType]=useState('domain'),[scopeValue,setScopeValue]=useState(''),[scopeBusy,setScopeBusy]=useState(false);
 const load=useCallback(async()=>{
  try{
   const params=new URLSearchParams({limit:'250'});
   if(query.trim())params.set('q',query.trim());
   if(type!=='all')params.set('asset_type',type);
   if(selectedOrg)params.set('organization',selectedOrg);
   const [s,a,o,t,p,sc]=await Promise.all([
    fetch(API+'/summary'),fetch(API+'/assets?'+params.toString()),fetch(API+'/organizations'),
    fetch(API+'/timeline?limit=80'+(selectedOrg?'&organization='+encodeURIComponent(selectedOrg):'')),fetch(API+'/prioritization?limit=12'+(selectedOrg?'&organization='+encodeURIComponent(selectedOrg):'')),fetch(MANAGED+'/scope')]);
   if(!s.ok||!a.ok||!o.ok||!t.ok||!p.ok)throw new Error('External surface API unavailable');
   const [sd,ad,od,td,pd,scd]=await Promise.all([s.json(),a.json(),o.json(),t.json(),p.json(),sc.json()]);
   setSummary(sd);setAssets(ad.items||[]);setOrganizations(od.items||[]);setTimeline(td.items||[]);setPriorities(pd.items||[]);setScope(scd.items||[]);
   if(!selectedOrg&&od.items?.length)setSelectedOrg(od.items[0].organization);
   setError('');
  }catch(e){setError(e instanceof Error?e.message:'Unable to load external surface intelligence')}
  finally{setLoading(false)}
 },[query,type,selectedOrg]);
 useEffect(()=>{setLoading(true);const timer=setTimeout(()=>void load(),250);const refresh=setInterval(()=>void load(),60000);return()=>{clearTimeout(timer);clearInterval(refresh)}},[load]);
 async function openAsset(id:number){
  try{const response=await fetch(API+'/assets/'+id);if(!response.ok)throw new Error('Asset detail unavailable');setSelected(await response.json())}
  catch(e){setError(e instanceof Error?e.message:'Unable to load asset detail')}
 }
 const count=(key:string)=>summary?.by_type?.[key]||0;
 async function addScope(e:React.FormEvent){e.preventDefault();setScopeBusy(true);try{const r=await fetch(MANAGED+'/scope',{method:'POST',headers:{'Content-Type':'application/json','X-Management-Token':managementToken},body:JSON.stringify({organization:scopeOrg,target_type:scopeType,target_value:scopeValue})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Unable to add scope');setScopeValue('');await load()}catch(e){setError(e instanceof Error?e.message:'Unable to add target')}finally{setScopeBusy(false)}}
 async function removeScope(id:number){try{const r=await fetch(MANAGED+'/scope/'+id,{method:'DELETE',headers:{'X-Management-Token':managementToken}});if(!r.ok)throw new Error('Unable to remove target');await load()}catch(e){setError(e instanceof Error?e.message:'Unable to remove target')}}
 return <section className="surfaceWorkspace">
  <div className="toolbar"><div><h3>External Attack Surface Intelligence</h3><p>Passive public-data inventory of domains, certificates, IPs and externally observed services.</p></div><span className="correlationTotal">PASSIVE OSINT ONLY</span></div>
  {error&&<div className="error">{error}</div>}
  <div className="surfacePanel" style={{marginBottom:16}}>
   <div className="toolbar"><div><h3>Managed monitoring scope</h3><p>Add an authorized domain, URL or public IP. Collection uses passive CT, RDAP and optional Shodan datasets only.</p></div><span className="correlationTotal">{scope.length} TARGETS</span></div>
   <form onSubmit={addScope} className="surfaceControls">
    <input aria-label="Management token" type="password" placeholder="Management token" value={managementToken} onChange={e=>setManagementToken(e.target.value)} required/>
    <input aria-label="Organization" placeholder="Organization" value={scopeOrg} onChange={e=>setScopeOrg(e.target.value)} required/>
    <select aria-label="Target type" value={scopeType} onChange={e=>setScopeType(e.target.value)}><option value="domain">Domain</option><option value="url">URL</option><option value="ip">Public IP</option></select>
    <input aria-label="Domain, URL or IP" placeholder="example.com / https://example.com / 8.8.8.8" value={scopeValue} onChange={e=>setScopeValue(e.target.value)} required/>
    <button type="submit" disabled={scopeBusy||!managementToken}>{scopeBusy?'Adding…':'+ Add target'}</button>
   </form>
   {scope.length>0&&<div>{scope.map(x=><div key={x.id} className="surfaceTimelineRow"><b>{x.target_value}</b><span>{x.organization} · {x.target_type} · {x.enabled?'enabled':'disabled'}</span><button type="button" onClick={()=>void removeScope(x.id)}>Remove</button></div>)}</div>}
   {!scope.length&&<p className="empty">No targets added from the dashboard yet.</p>}
  </div>
  {summary&&<div className="surfaceStats">
   <div><b>{summary.total_assets.toLocaleString()}</b><span>INVENTORIED ASSETS</span></div>
   <div><b>{count('subdomain').toLocaleString()}</b><span>SUBDOMAINS</span></div>
   <div><b>{count('certificate').toLocaleString()}</b><span>CERTIFICATES</span></div>
   <div><b>{count('ip').toLocaleString()}</b><span>IP ADDRESSES</span></div>
   <div><b>{count('service').toLocaleString()}</b><span>PASSIVE SERVICES</span></div>
   <div><b>{summary.total_observations.toLocaleString()}</b><span>OBSERVATIONS</span></div>
  </div>}
  <div className="surfaceSources">
   <span>Certificate Transparency: crt.sh</span><span>RDNS / services: {summary?.shodan_assets?summary.shodan_assets+' assets observed':'none observed'}</span><span>Last observation: {date(summary?.last_observed_at)}</span>
  </div>
  <div className="surfaceControls">
   <input aria-label="Search external assets" placeholder="Search domain, hostname, IP or certificate…" value={query} onChange={e=>setQuery(e.target.value)}/>
   <select aria-label="Organization profile" value={selectedOrg} onChange={e=>{setSelectedOrg(e.target.value);setSelected(null)}}><option value="">All organizations</option>{organizations.map(o=><option key={o.organization} value={o.organization}>{o.organization}</option>)}</select>
   <select aria-label="Asset type" value={type} onChange={e=>setType(e.target.value)}><option value="all">All asset types</option><option value="domain">Domains</option><option value="subdomain">Subdomains</option><option value="certificate">Certificates</option><option value="ip">IP addresses</option><option value="service">Services</option><option value="nameserver">Nameservers</option></select>
  </div>
  <div className="surfacePanel surfacePriorities">
   <div className="toolbar"><div><h3>Threat-informed exposure priorities</h3><p>Evidence-weighted triage using CVSS, EPSS, CISA KEV, passive service exposure, IOC reputation and ATT&amp;CK context.</p></div><span className="correlationTotal">{summary?.assessment_snapshots?.toLocaleString()||0} ASSESSMENTS</span></div>
   {priorities.length?<div className="surfacePriorityList">{priorities.map(item=><button key={item.asset.id} className="surfacePriority" onClick={()=>void openAsset(item.asset.id)}>
    <span><b>{item.asset.asset_value}</b><small>{item.asset.organization} · {item.asset.asset_type}</small></span>
    <strong className={'surfaceRiskBand band-'+item.assessment.risk_band}>{item.assessment.risk_band.replaceAll('_',' ').toUpperCase()}</strong>
    <span className="surfacePriorityScore">{item.assessment.risk_score.toFixed(1)}<small>score</small></span>
    <span className="surfacePriorityCoverage">{item.assessment.coverage_percent.toFixed(0)}%<small>coverage</small></span>
   </button>)}</div>:<p className="empty">No exposure assessments yet. Configure an authorized scope and allow the collector to complete a cycle.</p>}
   <p className="attackFoot">A provisional or insufficient-evidence result is not a low-risk verdict. CVE references from passive providers are not proof that the observed software version is vulnerable.</p>
  </div>
  <div className="surfaceLayout">
   <div className="surfaceAssetList">
    <div className="surfaceListHeader"><b>Observed assets</b><span>{assets.length} shown · max 250</span></div>
    {loading?<div className="empty">Loading passive asset intelligence…</div>:assets.length===0?<div className="empty">No external assets observed. Add an authorized domain or public IP in Managed monitoring scope above.</div>:assets.map(asset=><button key={asset.id} className={'surfaceAsset '+(selected?.asset.id===asset.id?'selected':'')} onClick={()=>void openAsset(asset.id)}>
     <span className="surfaceAssetTop"><b>{asset.asset_value}</b><i>{asset.asset_type.toUpperCase()}</i></span>
     <span className="surfaceAssetMeta">{asset.organization} · {asset.source}</span>
     <span className="surfaceAssetBottom"><span>Confidence {asset.confidence}%</span><span>{asset.exposure_score===null?'Exposure unscored':'Exposure signal '+asset.exposure_score.toFixed(0)+'/100'}</span><span>{date(asset.last_seen)}</span></span>
    </button>)}
   </div>
   <aside className="surfaceInspector">
    {selected?<><div className="surfaceDetailTitle"><span>{selected.asset.asset_type.toUpperCase()}</span><h4>{selected.asset.asset_value}</h4><small>{selected.asset.organization} · {selected.asset.source}</small></div>
     <div className="surfaceDetailGrid"><div><b>{selected.asset.confidence}%</b><span>CONFIDENCE</span></div><div><b>{selected.asset.exposure_score===null?'—':selected.asset.exposure_score.toFixed(0)}</b><span>EXPOSURE SIGNAL</span></div></div>
     {selected.assessment&&<div className="surfaceAssessment">
      <h5>Threat-informed assessment</h5>
      <div className="surfaceAssessmentTop"><b>{selected.assessment.risk_score.toFixed(1)}/100</b><strong className={'surfaceRiskBand band-'+selected.assessment.risk_band}>{selected.assessment.risk_band.replaceAll('_',' ').toUpperCase()}</strong></div>
      <p>Confidence {selected.assessment.confidence}% · Evidence coverage {selected.assessment.coverage_percent}% · Assessed {date(selected.assessment.assessed_at)}</p>
      <div className="surfaceFactors">{Object.entries(selected.assessment.factors).map(([key,value])=><div key={key}><span>{key.replaceAll('_',' ')}</span><b>{value.toFixed(1)}</b></div>)}</div>
     </div>}
     {selected.asset.root_domain&&<p>Root domain: <b>{selected.asset.root_domain}</b></p>}
     {selected.asset.metadata.registrar&&<p>Registrar: {String(selected.asset.metadata.registrar)}</p>}
     {Array.isArray(selected.asset.metadata.nameservers)&&<p>Nameservers: {(selected.asset.metadata.nameservers as string[]).join(', ')}</p>}
     {selected.asset.metadata.network_name&&<p>Network: {String(selected.asset.metadata.network_name)}</p>}
     {selected.asset.metadata.country_code&&<p>Country code: {String(selected.asset.metadata.country_code)}</p>}
     {Array.isArray(selected.asset.metadata.ports)&&<p>Observed ports: {(selected.asset.metadata.ports as number[]).join(', ')||'None'}</p>}
     {Array.isArray(selected.asset.metadata.vulnerabilities)&&<p>Passive CVE signals: {(selected.asset.metadata.vulnerabilities as string[]).join(', ')||'None'}</p>}
     {selected.asset.metadata.asn&&<p>ASN: {String(selected.asset.metadata.asn)}</p>}
     {selected.asset.metadata.org&&<p>Network organization: {String(selected.asset.metadata.org)}</p>}
     {selected.asset.source_url&&<a href={selected.asset.source_url} target="_blank" rel="noreferrer">Open source evidence ↗</a>}
     <h5>Related vulnerability intelligence</h5>
     {selected.related_vulnerabilities.length?selected.related_vulnerabilities.map(v=><div className="surfaceRelated" key={v.id}><b>{v.cve} · {v.title}</b><small>CVSS {v.cvss??'—'} · EPSS {v.epss===null?'—':(v.epss*100).toFixed(1)+'%'} · KEV {v.kev_date_added||'No'}</small><a href={v.url} target="_blank" rel="noreferrer">Source ↗</a></div>):<p>No direct CVE match in current CyberPulse vulnerability records.</p>}
     <h5>IOC overlap</h5>
     {selected.related_iocs.length?selected.related_iocs.map(i=><div className="surfaceRelated" key={i.id}><b>{i.ioc}</b><small>{i.type} · Reputation {i.reputation_score??'—'} · {i.source}</small></div>):<p>No exact IOC match in the current inventory.</p>}
     <h5>Related threat actors and campaigns</h5>
     {selected.related_campaigns.length?selected.related_campaigns.map((item,index)=><div className="surfaceRelated" key={item.stix_id+'-'+index}><b>{item.name}</b><small>{item.object_type} · {item.relationship} · Confidence {item.confidence}%</small></div>):<p>No current IOC-to-framework correlation for this asset.</p>}
     <h5>Observation history</h5>
     <div className="surfaceTimeline">{selected.observations.map(o=><div key={o.id}><b>{o.type.replaceAll('_',' ')}</b><small>{o.source} · {date(o.observed_at)}</small>{o.source_url&&<a href={o.source_url} target="_blank" rel="noreferrer">Evidence ↗</a>}</div>)}</div>
    </>:<div className="empty">Select an asset to inspect its evidence, exposure signals and related CTI.</div>}
   </aside>
  </div>
  <div className="surfacePanel"><div className="toolbar"><div><h3>Exposure change timeline</h3><p>Newly observed public records and changes from passive datasets.</p></div></div>
   {timeline.length?timeline.slice(0,40).map(item=><div className="surfaceTimelineRow" key={item.id}><b>{item.type.replaceAll('_',' ')}</b><span>{item.source}</span><strong>{String(item.evidence.name||item.evidence.hostname||item.evidence.ip||'')}</strong><small>{date(item.observed_at)}</small></div>):<p className="empty">No exposure observations recorded yet.</p>}
  </div>
  <p className="attackFoot">Scope is limited to administrator-configured domains and IP addresses. Certificate Transparency, RDAP and Shodan passive datasets are queried; CyberPulse does not scan, probe, connect to or test monitored assets. Missing observations do not establish that an asset or service is absent. Exposure scores are heuristic signals, not validated security ratings or proof of exploitability.</p>
 </section>;
}
