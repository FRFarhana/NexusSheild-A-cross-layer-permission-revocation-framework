'use strict';
const assert=require('node:assert/strict');
const {Shield,MODES}=require('../js/engine');
const {LiveWorkload,PROFILES}=require('../js/live');
function simulate(mode,profile,seed,count){
  const engine=new Shield(mode,5);engine.seed();engine.advance();
  const live=new LiveWorkload(seed,profile),events=[];
  for(let i=0;i<count;i++)events.push(live.step(engine));
  return {events,stats:engine.snapshot(),audit:engine.audit,history:engine.history,steps:live.steps};
}
for(const mode of MODES){
  const r=simulate(mode,'Revocation demo',42,6);
  assert.equal(r.steps,6);
  assert.equal(r.stats.attempts,4);
  assert.equal(r.stats.changes,2);
  assert.equal(r.stats.unsafeAllowed,mode==='Initial'?3:mode==='Periodic'?2:0,mode);
  assert.equal(r.history.at(-1).attempts,r.stats.attempts);
}
for(const profile of PROFILES){
  const a=simulate('CRAC',profile,42,150),b=simulate('CRAC',profile,42,150);
  assert.deepEqual(a,b,profile);
  assert.equal(a.stats.unsafeAllowed,0);
  assert.equal(a.stats.incorrectDenied,0);
  assert.equal(a.stats.tick,151);
  assert.ok(a.stats.attempts>0);
  assert.ok(a.stats.changes>0);
}
console.log('PASS: all five policies in six-event scripted demo; deterministic 150-event workloads across four profiles; CRAC correctness, operation counts and history.');
