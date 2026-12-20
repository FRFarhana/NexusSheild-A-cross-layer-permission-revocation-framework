/* Deterministic interactive workload, separate from the recorded benchmark trial generator. */
(function(global){
'use strict';
const {rng,TYPES,RIGHTS}=global.NS;
const PROFILES=['Revocation demo','Mixed','Permission churn','I/O heavy'];
class LiveWorkload {
  constructor(seed=42,profile='Revocation demo'){
    if(!PROFILES.includes(profile))throw Error('Unknown workload');
    this.seed=seed;this.profile=profile;this.random=rng(seed);this.steps=0;this.serial=1;
  }
  step(e){
    const i=this.steps++, pick=a=>a[Math.floor(this.random()*a.length)];
    e.advance();
    const before=e.audit.length;
    // The opening sequence guarantees a clear revocation/regrant demonstration.
    if(this.profile==='Revocation demo' && i<6){
      const p=e.users[0],f=e.files[0],r='write';
      const id=[p,f,r,'Descriptor'].join('-');
      const map=[p,f,r,'Mapping'].join('-');
      const io=[p,f,r,'I/O'].join('-');
      if(i===0)e.change(p,f,r,false);
      else if(i===1)e.use(id);
      else if(i===2)e.use(map);
      else if(i===3)e.use(io);
      else if(i===4)e.change(p,f,r,true);
      else e.use(id);
    }else{
      const rate=this.profile==='Permission churn'?0.43:this.profile==='I/O heavy'?0.14:0.2;
      const roll=this.random(),p=pick(e.users),f=pick(e.files),r=pick(RIGHTS);
      const type=this.profile==='I/O heavy'?'I/O':pick(TYPES);
      const active=[...e.artifacts.values()].filter(a=>a.state==='active'&&a.type===type);
      if(roll<rate)e.change(p,f,r,!e.valid(p,f,r));
      else if(roll<rate+0.15||!active.length)e.issue(p,f,r,type,'L'+this.serial++);
      else if(roll>0.97&&type!=='I/O')e.close(pick(active).id);
      else e.use(pick(active).id);
    }
    // Include the outcome of the operation in the cumulative history sample.
    e.history[e.history.length-1]={tick:e.t,...e.stats};
    const record=e.audit.slice(before).at(-1);
    return record?{...record}:{tick:e.t,action:'NO CHANGE',detail:'Requested state already in effect',result:'UNCHANGED'};
  }
}
global.NSLive={LiveWorkload,PROFILES};
if(typeof module!=='undefined')module.exports=global.NSLive;
})(typeof globalThis!=='undefined'?globalThis:this);
