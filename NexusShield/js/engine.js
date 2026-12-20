/* Cross-layer authorization model. Strict revocation policy, not POSIX behavior. */
(function(global){
'use strict';
const MODES=['Initial','Continuous','Periodic','Global','CRAC'],TYPES=['Descriptor','Mapping','I/O'],RIGHTS=['read','write'],rng=seed=>{let n=seed>>>0;return()=>{n=(Math.imul(1664525,n)+1013904223)>>>0;return n/4294967296}};
const key=(p,f,r)=>[p,f,r].join('|');
class Shield{
 constructor(mode='CRAC',period=5,users=3,files=4){if(!MODES.includes(mode))throw Error('Unknown mode');this.mode=mode;this.period=period;this.t=0;this.users=Array.from({length:users},(_,i)=>'P'+(i+1));this.files=Array.from({length:files},(_,i)=>'F'+(i+1));this.permissions=new Map;this.versions=new Map;this.artifacts=new Map;this.index=new Map;this.audit=[];this.history=[];this.next=1;this.contents=new Map(this.files.map(f=>[f,0]));this.stats={attempts:0,allowed:0,denied:0,unsafeAllowed:0,incorrectDenied:0,checks:0,versionChecks:0,inspected:0,invalidations:0,unrelated:0,changes:0,issueDenied:0,commits:0,missing:0};for(let p of this.users)for(let f of this.files)for(let r of RIGHTS){let k=key(p,f,r);this.permissions.set(k,true);this.versions.set(k,0)}}
 log(action,detail,result=''){this.audit.push({tick:this.t,action,detail,result})}
 valid(p,f,r){return this.permissions.get(key(p,f,r))===true}
 issue(p,f,r,type,id='A'+this.next++){if(!TYPES.includes(type)||!this.permissions.has(key(p,f,r))||this.artifacts.has(id))return null;this.stats.checks++;if(!this.valid(p,f,r)){this.stats.issueDenied++;this.log('ISSUE',p+' '+r+' '+f,'DENIED');return null}let k=key(p,f,r),a={id,p,f,r,type,k,epoch:this.versions.get(k),cached:true,dirty:false,created:this.t,state:'active'};this.artifacts.set(id,a);if(!this.index.has(k))this.index.set(k,new Set);this.index.get(k).add(id);this.log('ISSUE',id+' '+type+' '+p+' '+r+' '+f,'GRANTED');return id}
 refresh(a){this.stats.checks++;a.cached=this.permissions.get(a.k)===true;a.epoch=this.versions.get(a.k);a.dirty=false;return a.cached}
 change(p,f,r,allowed){let k=key(p,f,r);if(!this.permissions.has(k)||this.permissions.get(k)===allowed)return false;this.permissions.set(k,allowed);this.versions.set(k,this.versions.get(k)+1);this.stats.changes++;let affected=this.mode==='Global'?[...this.artifacts.values()]:this.mode==='CRAC'?[...(this.index.get(k)||[])].map(id=>this.artifacts.get(id)):[];for(let a of affected){if(!a||a.state!=='active')continue;this.stats.inspected++;this.stats.invalidations++;if(a.k!==k)this.stats.unrelated++;a.dirty=true}this.log(allowed?'GRANT':'REVOKE',p+' '+r+' '+f+' · epoch '+this.versions.get(k),'POLICY UPDATED');return true}
 close(id){let a=this.artifacts.get(id);if(!a||a.state!=='active')return false;a.state='closed';this.index.get(a.k)?.delete(id);this.log('CLOSE',id,'CLOSED');return true}
 use(id){let a=this.artifacts.get(id);if(!a||a.state!=='active'){this.stats.missing++;this.log('USE',String(id),'NO ACTIVE ARTIFACT');return null}let actual=this.permissions.get(a.k)===true,allow;this.stats.attempts++;
 if(this.mode==='Continuous')allow=this.refresh(a);
 else if(this.mode==='CRAC'){this.stats.versionChecks++;allow=(a.dirty||a.epoch!==this.versions.get(a.k))?this.refresh(a):a.cached}
 else if(this.mode==='Global')allow=a.dirty?this.refresh(a):a.cached;
 else allow=a.cached;
 this.stats[allow?'allowed':'denied']++;if(allow&&!actual)this.stats.unsafeAllowed++;if(!allow&&actual)this.stats.incorrectDenied++;
 if(allow&&a.r==='write'){this.contents.set(a.f,this.contents.get(a.f)+1);this.stats.commits++}
 let result=allow?(actual?'ALLOW':'STALE ALLOW'):(actual?'STALE DENY':'DENY');
 this.log(a.type==='I/O'?'COMPLETE I/O':a.type==='Mapping'?'MEMORY ACCESS':'FILE ACCESS',a.id+' '+a.p+' '+a.r+' '+a.f,result);
 if(a.type==='I/O'){a.state='completed';this.index.get(a.k)?.delete(id)}return {allow,actual,result}}
 advance(){this.t++;if(this.mode==='Periodic'&&this.t%this.period===0){for(let a of this.artifacts.values())if(a.state==='active'){this.stats.inspected++;this.refresh(a)}this.log('PERIODIC','All active authorizations refreshed','SYNC')}this.history.push({tick:this.t,...this.stats})}
 seed(){for(let p of this.users)for(let f of this.files)for(let r of RIGHTS)for(let type of TYPES)this.issue(p,f,r,type,[p,f,r,type].join('-'))}
 snapshot(){return {tick:this.t,mode:this.mode,...this.stats,active:[...this.artifacts.values()].filter(a=>a.state==='active').length,deniedRights:[...this.permissions.values()].filter(v=>!v).length,stale:[...this.artifacts.values()].filter(a=>a.state==='active'&&(a.epoch!==this.versions.get(a.k))).length,dependencyLinks:[...this.index.values()].reduce((n,s)=>n+s.size,0)}}
}
function trial({seed=42,events=100,users=4,files=5,period=5,profile='mixed'}={}){
 let rand=rng(seed),pick=a=>a[Math.floor(rand()*a.length)],engines=MODES.map(m=>new Shield(m,period,users,files));engines.forEach(e=>e.seed());let us=engines[0].users,fs=engines[0].files,pending=new Map;
 for(let i=0;i<events;i++){let p=pick(us),f=pick(fs),r=pick(RIGHTS),type=pick(TYPES),roll=rand(),rate=profile==='churn'?0.42:profile==='stable'?0.04:profile==='io-heavy'?0.18:0.19;
 engines.forEach(e=>e.advance());
 if(roll<rate){let granted=!engines[0].valid(p,f,r);engines.forEach(e=>e.change(p,f,r,granted));continue}
 if(profile==='io-heavy')type='I/O';
 let id=[p,f,r,type].join('-');
 if(type==='I/O'){
  let slot=id,existing=pending.get(slot)||id;
  if(engines[0].artifacts.get(existing)?.state==='active'){engines.forEach(e=>e.use(existing));pending.delete(slot)}
  else {let fresh=id+'@'+i;engines.forEach(e=>e.issue(p,f,r,type,fresh));pending.set(slot,fresh)}
 }else engines.forEach(e=>e.use(id));
 }
 return engines.map(e=>({seed,events,users,files,period,profile,...e.snapshot()}))
}
global.NS={Shield,MODES,TYPES,RIGHTS,key,rng,trial};if(typeof module!=='undefined')module.exports=global.NS;
})(typeof globalThis!=='undefined'?globalThis:this);
