import {useEffect,useState} from 'react';

type ExploitItem={
 cve:string;title:string;event_count:number;cvss:number|null;epss:number|null;epss_percentile:number|null;
 priority_score:number|null;
 exploitation:{status:string;label:string;known_exploited:boolean;public_exploit_reference:boolean;kev_records:number;exploit_references:number;sources:string[];interpretation:string};
 events:{id:number;title:string;source:string;url:string;published_at:string|null;cvss:number|null;epss:number|null;kev:boolean;exploit_db:boolean}[];
 references:{source:string;url:string;title:string}[];caveat:string;
};
type MalwareItem={
 stix_id:string;external_id:string|null;name:string;type:string;aliases:string[];description:string;url:string|null;
 telemetry:{matched_ioc_count:number;scored_ioc_count:number;average_reputation:number|null;highest_reputation:number|null;sources:Record<string,number>;latest_observation:string|null;iocs:{id:number;value:string;type:string;source:string;reputation:number|null;confidence:number|null;first_seen:string|null;last_seen:string|null;reference:string|null}[];matching_semantics:string};
 documented_relationships:{name:string;type:string;external_id:string|null;url:string|null;relationship:string;source:string}[];
 assessment:string;
};
type Coverage={vulnerability_events:number;unique_cves:number;cves_with_kev:number;cves_with_public_exploit_reference:number;attack_malware_and_tools:number;malware_labelled_iocs:number};
type CampaignProfile={stix_id:string;external_id:string|null;name:string;description:string;url:string|null;assessment_status:string;recorded_confidence_max:number|null;telemetry_link_count:number;event_count:number;ioc_count:number;events:{id:number;title:string;source:string;url:string;published_at:string|null}[];iocs:{id:number;value:string;type:string;source:string;malware:string|null;reputation:number|null;reference:string|null}[];evidence:{correlation_id:number;correlation_type:string;recorded_confidence:number;evidence:string;event_id:number|null;ioc_id:number|null;event_title:string|null;ioc_value:string|null;semantics:string}[];documented_relationships:{name:string;type:string;external_id:string|null;url:string|null;relationship:string;source:string}[];assessment:string;limitations:string[]};
type AttackCoverage={total_events:number;mapped_events:number;unmapped_events:number;mapping_coverage_percent:number|null;technique_count:number;items:{id:string;name:string;description:string;url:string|null;tactics:string[];platforms:string[];event_count:number;evidence_kinds:Record<string,number>;events:{id:number;title:string;source:string;url:string;published_at:string|null;evidence:{kind:string;confidence:number|string;evidence:string;source:string}[]}[]}[];tactics:{name:string;event_mappings:number}[];limitations:string[]};
const API='/api/advanced-intel';
const date=(value:string|null)=>value?new Date(value).toLocaleString():'Not supplied';
export default function AdvancedThreatIntel(){
 const [tab,setTab]=useState<'exploits'|'malware'|'attack'|'campaigns'>('exploits');
 const [query,setQuery]=useState('');
 const [applied,setApplied]=useState('');
 const [kevOnly,setKevOnly]=useState(false);
 const [exploits,setExploits]=useState<ExploitItem[]>([]);
 const [malware,setMalware]=useState<MalwareItem[]>([]);
 const [coverage,setCoverage]=useState<Coverage|null>(null);
 const [attackCoverage,setAttackCoverage]=useState<AttackCoverage|null>(null);
 const [campaigns,setCampaigns]=useState<CampaignProfile[]>([]);
 const [busy,setBusy]=useState(true);
 const [error,setError]=useState('');
 async function load(term=applied){
  setBusy(true);setError('');
  const params=new URLSearchParams({limit:'150'});
  if(term.trim())params.set('q',term.trim());
  try{
   const [e,m,c,a,cp]=await Promise.all([
      fetch(API+'/exploits?'+params.toString()),fetch(API+'/malware?'+params.toString()),fetch(API+'/coverage'),fetch(API+'/attack-coverage?'+params.toString()),fetch(API+'/campaigns?'+params.toString())
     ]);
     if(!e.ok||!m.ok||!c.ok||!a.ok||!cp.ok)throw new Error('One or more intelligence endpoints returned an error.');
     const [ed,md,cd,ad,cpd]=await Promise.all([e.json(),m.json(),c.json(),a.json(),cp.json()]);
     setExploits(ed.items||[]);setMalware(md.items||[]);setCoverage(cd);setAttackCoverage(ad);setCampaigns(cpd.items||[]);
  }catch(err){setError(err instanceof Error?err.message:'Advanced intelligence is temporarily unavailable.')}
  finally{setBusy(false)}
 }
 useEffect(()=>{void load('')},[]);
 function search(){setApplied(query);void load(query)}
 const known=exploits.filter(x=>x.exploitation.known_exploited).length;
 const visibleExploits=kevOnly?exploits.filter(x=>x.exploitation.known_exploited):exploits;
 const publicRefs=exploits.filter(x=>x.exploitation.public_exploit_reference).length;
 return <section className="advancedThreatIntel">
  <div className="toolbar"><div><h3>Advanced Threat Intelligence</h3><p>Exploit evidence, malware telemetry and source-backed context.</p></div><span className="correlationTotal">PHASE 6</span></div>
  {coverage&&<div className="advancedThreatStats">
   <button type="button" className="kpiDrilldown" onClick={()=>{setTab("exploits");setKevOnly(false);setQuery("");setApplied("");void load("")}}><b>{coverage.unique_cves.toLocaleString()}</b><span>UNIQUE CVEs</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setTab("exploits");setKevOnly(true);setQuery("");setApplied("");void load("")}}><b>{coverage.cves_with_kev.toLocaleString()}</b><span>CISA KEV MATCHES</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setTab("exploits");setKevOnly(false);setQuery("");setApplied("");void load("")}}><b>{coverage.cves_with_public_exploit_reference.toLocaleString()}</b><span>EXPLOIT-DB REFERENCES</span></button>
   <button type="button" className="kpiDrilldown" onClick={()=>{setTab("malware");setKevOnly(false);setQuery("");setApplied("");void load("")}}><b>{coverage.malware_labelled_iocs.toLocaleString()}</b><span>MALWARE-LABELLED IOCs</span></button>
  </div>}
  <div className="advancedThreatToolbar">
   <div className="strategicTabs"><button className={tab==='exploits'?'active':''} onClick={()=>setTab('exploits')}>Exploit Intelligence</button><button className={tab==='malware'?'active':''} onClick={()=>setTab('malware')}>Malware Intelligence 2.0</button><button className={tab==='attack'?'active':''} onClick={()=>setTab('attack')}>ATT&CK Coverage</button><button className={tab==='campaigns'?'active':''} onClick={()=>setTab('campaigns')}>Campaign Context</button></div>
   <div className="advancedThreatSearch"><input value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&search()} placeholder={tab==='exploits'?'Search CVE, vendor, source…':tab==='malware'?'Search malware family, alias, ATT&CK ID…':tab==='attack'?'Search event, source or technique…':'Search campaign, actor or event…'}/><button onClick={search} disabled={busy}>Search</button></div>
  </div>
  {error&&<div className="error">{error}</div>}
  {busy?<div className="empty">Loading advanced threat intelligence…</div>:tab==='exploits'?<>
   <div className="advancedThreatSummary"><span>{exploits.length} CVE profiles</span><span>{known} known exploited</span><span>{publicRefs} public exploit references</span></div>
   {exploits.length===0?<div className="empty">No CVE profiles match the current search.</div>:<div className="advancedThreatList">{visibleExploits.map(item=><article key={item.cve}>
    <div className="advancedThreatCardHead"><div><b>{item.cve}</b><h4>{item.title}</h4></div><span className={'threatEvidence threat-'+item.exploitation.status}>{item.exploitation.label}</span></div>
    <div className="advancedThreatMetrics"><span>CVSS <b>{item.cvss===null?'—':item.cvss.toFixed(1)}</b></span><span>EPSS <b>{item.epss===null?'—':(item.epss*100).toFixed(2)+'%'}</b></span><span>EPSS percentile <b>{item.epss_percentile===null?'—':(item.epss_percentile*100).toFixed(1)+'%'}</b></span><span>Records <b>{item.event_count}</b></span></div>
    <p>{item.exploitation.interpretation}</p>
    <div className="intelPills">{item.exploitation.sources.map(source=><span key={source}>{source}</span>)}{item.exploitation.known_exploited&&<span>{item.exploitation.kev_records} KEV records</span>}{item.exploitation.public_exploit_reference&&<span>{item.exploitation.exploit_references} exploit references</span>}</div>
    <details><summary>Evidence and source records ({item.events.length})</summary>{item.events.map(event=><div className="advancedThreatEvidence" key={event.id}><b>{event.source}</b><span>{date(event.published_at)}{event.cvss!==null?' · CVSS '+event.cvss.toFixed(1):''}{event.epss!==null?' · EPSS '+(event.epss*100).toFixed(2)+'%':''}</span><p>{event.title}</p>{event.url&&<a href={event.url} target="_blank" rel="noreferrer">Open source ↗</a>}</div>)}</details>
    <small className="attackFoot">{item.caveat}</small>
   </article>)}</div>}
   <p className="attackFoot">CISA KEV means known exploitation. Exploit-DB means a public exploit reference, not confirmed in-the-wild use. Missing evidence is not evidence of safety.</p>
   </>:tab==='malware'?<>
    <div className="advancedThreatSummary"><span>{malware.length} ATT&CK software profiles</span><span>{malware.reduce((sum,x)=>sum+x.telemetry.matched_ioc_count,0)} exact IOC label matches</span><span>{coverage?.attack_malware_and_tools||0} ATT&CK objects in dataset</span></div>
   {malware.length===0?<div className="empty">No malware or tool profiles match the current search.</div>:<div className="advancedThreatList">{malware.map(item=><article key={item.stix_id}>
    <div className="advancedThreatCardHead"><div><b>{item.external_id||item.type.toUpperCase()}</b><h4>{item.name}</h4></div><span className="threatEvidence threat-context">{item.telemetry.matched_ioc_count} IOC LABEL MATCHES</span></div>
    <p>{item.description.slice(0,600)}{item.description.length>600?'…':''}</p>
    <div className="advancedThreatMetrics"><span>IOC matches <b>{item.telemetry.matched_ioc_count}</b></span><span>Avg. reputation <b>{item.telemetry.average_reputation===null?'—':item.telemetry.average_reputation.toFixed(1)}</b></span><span>Highest <b>{item.telemetry.highest_reputation===null?'—':item.telemetry.highest_reputation.toFixed(1)}</b></span><span>Last observed <b>{date(item.telemetry.latest_observation)}</b></span></div>
    {item.aliases.length>0&&<div className="intelPills">{item.aliases.slice(0,12).map(alias=><span key={alias}>{alias}</span>)}</div>}
    {Object.keys(item.telemetry.sources).length>0&&<div className="intelPills">{Object.entries(item.telemetry.sources).map(([source,count])=><span key={source}>{source}: {count}</span>)}</div>}
    {item.documented_relationships.length>0&&<div className="advancedThreatRelations"><b>Documented ATT&CK relationships</b>{item.documented_relationships.slice(0,8).map((rel,i)=><span key={i}>{rel.type}: {rel.name} ({rel.relationship})</span>)}</div>}
    <details><summary>Inspect matched IOC evidence ({item.telemetry.iocs.length})</summary>{item.telemetry.iocs.map(ioc=><div className="advancedThreatEvidence" key={ioc.id}><b>{ioc.value}</b><span>{ioc.type} · {ioc.source} · reputation {ioc.reputation===null?'—':ioc.reputation}</span><p>First seen: {date(ioc.first_seen)} · Last seen: {date(ioc.last_seen)}</p>{ioc.reference&&<a href={ioc.reference} target="_blank" rel="noreferrer">Open IOC source ↗</a>}</div>)}</details>
    <p className="attackFoot">{item.assessment}</p>{item.url&&<a href={item.url} target="_blank" rel="noreferrer">MITRE ATT&CK reference ↗</a>}
   </article>)}</div>}
   <p className="attackFoot">Profiles are enriched with exact case-insensitive malware-name and alias matches. Labels and framework relationships are contextual evidence, not proof of infection or actor attribution.</p>
    </>:tab==='attack'?<>
     {attackCoverage&&<div className="advancedThreatSummary"><span>{attackCoverage.total_events} events examined</span><span>{attackCoverage.mapped_events} mapped events</span><span>{attackCoverage.unmapped_events} without current mapping</span><span>{attackCoverage.mapping_coverage_percent===null?'—':attackCoverage.mapping_coverage_percent+'%'} intelligence mapping</span></div>}
    {!attackCoverage||attackCoverage.items.length===0?<div className="empty">No ATT&CK technique mappings were found in the selected intelligence records.</div>:<div className="advancedThreatList">{attackCoverage.items.map(item=><article key={item.id}>
     <div className="advancedThreatCardHead"><div><b>{item.id||'ATT&CK'}</b><h4>{item.name}</h4></div><span className="threatEvidence threat-context">{item.event_count} linked events</span></div>
     <p>{item.description}</p><div className="intelPills">{item.tactics.map(t=><span key={t}>{t}</span>)}{item.platforms.slice(0,6).map(p=><span key={p}>{p}</span>)}</div>
     <div className="intelPills">{Object.entries(item.evidence_kinds).map(([kind,count])=><span key={kind}>{kind.replaceAll('_',' ')}: {count}</span>)}</div>
     <details><summary>Inspect mapped events ({item.events.length})</summary>{item.events.map(event=><div className="advancedThreatEvidence" key={event.id}><b>{event.title}</b><span>{event.source} · {date(event.published_at)}</span>{event.evidence.map((e,i)=><p key={i}>{e.kind.replaceAll('_',' ')} · {String(e.confidence)} · {e.evidence}</p>)}{event.url&&<a href={event.url} target="_blank" rel="noreferrer">Open source ↗</a>}</div>)}</details>
     {item.url&&<a href={item.url} target="_blank" rel="noreferrer">MITRE ATT&CK technique ↗</a>}
    </article>)}</div>}
    {attackCoverage&&<div className="advancedThreatRelations"><b>Technique mapping by tactic</b>{attackCoverage.tactics.map(t=><span key={t.name}>{t.name}: {t.event_mappings} event mappings</span>)}</div>}
    <p className="attackFoot">This is ATT&CK mapping coverage in collected public intelligence, not defensive detection coverage. An unmapped event does not imply absence of an ATT&CK technique.</p>
   </>:<>
    <div className="advancedThreatSummary"><span>{campaigns.length} campaign profiles</span><span>{campaigns.filter(x=>x.assessment_status==='telemetry_linked').length} with telemetry links</span><span>{campaigns.filter(x=>x.assessment_status==='framework_context_only').length} framework context only</span><span>{campaigns.reduce((sum,x)=>sum+x.event_count,0)} linked events</span></div>
    {campaigns.length===0?<div className="empty">No campaign records match the current search.</div>:<div className="advancedThreatList">{campaigns.map(item=><article key={item.stix_id}>
     <div className="advancedThreatCardHead"><div><b>{item.external_id||'ATT&CK CAMPAIGN'}</b><h4>{item.name}</h4></div><span className="threatEvidence threat-context">{item.assessment_status.replaceAll('_',' ').toUpperCase()}</span></div>
     <p>{item.description.slice(0,600)}{item.description.length>600?'…':''}</p>
     <div className="advancedThreatMetrics"><span>Events <b>{item.event_count}</b></span><span>IOCs <b>{item.ioc_count}</b></span><span>Stored links <b>{item.telemetry_link_count}</b></span><span>Recorded confidence max <b>{item.recorded_confidence_max===null?'—':item.recorded_confidence_max+'/100'}</b></span></div>
     <p>{item.assessment}</p>
     {item.documented_relationships.length>0&&<div className="advancedThreatRelations"><b>Published ATT&CK relationships (framework context)</b>{item.documented_relationships.slice(0,12).map((rel,i)=><span key={i}>{rel.type}: {rel.name} · {rel.relationship}</span>)}</div>}
     <details><summary>Inspect campaign telemetry and provenance ({item.evidence.length})</summary>
      {item.events.map(event=><div className="advancedThreatEvidence" key={'event-'+event.id}><b>{event.title}</b><span>{event.source} · {date(event.published_at)}</span>{event.url&&<a href={event.url} target="_blank" rel="noreferrer">Open event ↗</a>}</div>)}
      {item.iocs.map(ioc=><div className="advancedThreatEvidence" key={'ioc-'+ioc.id}><b>{ioc.value}</b><span>{ioc.type} · {ioc.source} · reputation {ioc.reputation===null?'—':ioc.reputation}</span>{ioc.reference&&<a href={ioc.reference} target="_blank" rel="noreferrer">Open IOC source ↗</a>}</div>)}
      {item.evidence.map(e=><div className="advancedThreatEvidence" key={e.correlation_id}><b>{e.correlation_type} · {e.recorded_confidence}/100</b><span>{e.event_title||e.ioc_value||'Correlation record'} · {e.semantics}</span><p>{e.evidence}</p></div>)}
     </details>
     <p className="attackFoot">Campaign and actor relationships are not attribution. Correlation confidence is heuristic, not probability.</p>
     {item.url&&<a href={item.url} target="_blank" rel="noreferrer">MITRE ATT&CK campaign ↗</a>}
    </article>)}</div>}
   </>}
  </section>;
}
