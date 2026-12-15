import test from 'node:test';
import assert from 'node:assert/strict';
import { Controller } from '../controller.mjs';
import { DEFAULTS, validateProfile, proxyConfig } from '../policy.mjs';

function fakeApi() {
  const data={}, scripts=new Map(), calls=[];
  let value={mode:'system'}, level='controllable_by_this_extension';
  function setting(initial) {
    let value=initial, owned=false;
    return { async get(){return {value,levelOfControl:owned?'controlled_by_this_extension':'controllable_by_this_extension'};},
      async set(x){value=x.value;owned=true;},async clear(){value=initial;owned=false;} };
  }
  const api={ calls, data, scripts,
    storage:{local:{async get(){return structuredClone(data);},async set(v){Object.assign(data,structuredClone(v));}}},
    proxy:{settings:{async get(){return {value,levelOfControl:level};},async set(v){calls.push('set-proxy');value=v.value;level='controlled_by_this_extension';},async clear(){calls.push('clear-proxy');value={mode:'system'};level='controllable_by_this_extension';}}},
    privacy:{network:{webRTCIPHandlingPolicy:setting('default'),networkPredictionEnabled:setting(true)}},
    scripting:{async getRegisteredContentScripts({ids}){return ids.map(id=>scripts.get(id)).filter(Boolean);},
      async registerContentScripts(items){items.forEach(x=>scripts.set(x.id,x));},async updateContentScripts(items){items.forEach(x=>scripts.set(x.id,x));},
      async unregisterContentScripts({ids}){ids.forEach(id=>scripts.delete(id));}},
    alarms:{async create(){calls.push('alarm');},async clear(){calls.push('clear-alarm');}},
    action:{async setBadgeText(x){calls.push(x.text);},async setBadgeBackgroundColor(){}},
    conflict(){level='controlled_by_other_extensions';},
  };
  return api;
}
const good=async()=>({ok:true,text:async()=> 'ip=203.0.113.1\n'});
async function configured(fetcher=good) {
  const api=fakeApi(), c=new Controller(api,fetcher);
  const profile=validateProfile({name:'Bridge',host:'bridge.example.com',port:443,username:'user',password:'SECRET'});
  await c.write({...structuredClone(DEFAULTS),profiles:[profile],activeProfileId:profile.id});
  return {api,c,profile};
}
test('enable persists always-on state, mandatory proxy and privacy guards',async()=>{
  const {api,c}=await configured(); await c.handle({type:'enable'});
  assert.equal(api.data.config.enabled,true);
  assert.equal((await api.proxy.settings.get()).value.pacScript.mandatory,true);
  assert.equal((await api.privacy.network.webRTCIPHandlingPolicy.get()).value,'disable_non_proxied_udp');
  assert.equal((await api.privacy.network.networkPredictionEnabled.get()).value,false);
  assert.equal(api.scripts.get('tapik-webrtc').runAt,'document_start');
  assert.equal((await c.publicState()).status.phase,'connected');
});
test('failed health check retains mandatory proxy, no clear or direct fallback',async()=>{
  const {api,c}=await configured(async()=>{throw Error('offline');});await c.handle({type:'enable'});
  assert.equal((await c.publicState()).status.phase,'blocked');
  assert.equal(api.data.config.enabled,true);assert.ok(!api.calls.includes('clear-proxy'));
});
test('proxy persists across worker recreation and startup restores guards/alarms',async()=>{
  const {api,c}=await configured();await c.handle({type:'enable'});
  const other=new Controller(api,good);await other.maintain();
  assert.equal((await other.publicState()).status.phase,'connected');assert.ok(api.calls.includes('alarm'));
});
test('credentials are supplied only for matching Basic proxy challenges',async()=>{
  const {c}=await configured();await c.handle({type:'enable'});
  const challenge={isProxy:true,scheme:'basic',requestId:'1',challenger:{host:'bridge.example.com',port:443}};
  assert.deepEqual(await c.auth({...challenge,isProxy:false}),{});
  assert.deepEqual(await c.auth({...challenge,challenger:{host:'evil.test',port:443}}),{});
  assert.deepEqual(await c.auth({...challenge,challenger:{host:'bridge.example.com',port:8443}}),{});
  assert.deepEqual(await c.auth(challenge),{authCredentials:{username:'user',password:'SECRET'}});
  assert.deepEqual(await c.auth(challenge),{cancel:true});
});
test('public UI state never returns the stored password',async()=>{
  const {c}=await configured();assert.ok(!JSON.stringify(await c.publicState()).includes('SECRET'));
});
test('active profile cannot be deleted while protection is armed',async()=>{
  const {c,profile}=await configured();await c.handle({type:'enable'});
  await assert.rejects(c.handle({type:'deleteProfile',id:profile.id}));
});
test('editing a profile with no password field preserves password',async()=>{
  const {c,profile}=await configured();const {password,...p}=profile;
  await c.handle({type:'saveProfile',profile:{...p,name:'Renamed'}});
  assert.equal((await c.read()).profiles[0].password,'SECRET');
});
test('explicit disconnect restores Chrome controls and unregisters future guards',async()=>{
  const {api,c}=await configured();await c.handle({type:'enable'});await c.handle({type:'disable'});
  assert.equal((await c.read()).enabled,false);assert.equal(api.scripts.size,0);
  assert.ok(api.calls.includes('clear-proxy'));
  assert.equal((await api.privacy.network.networkPredictionEnabled.get()).value,true);
});
test('partial protection failure installs a mandatory blocked sink',async()=>{
  const {api,c}=await configured();api.scripting.registerContentScripts=async()=>{throw Error('guard unavailable');};
  await assert.rejects(c.handle({type:'enable'}));
  const value=(await api.proxy.settings.get()).value;
  assert.equal(value.pacScript.mandatory,true);assert.ok(!value.pacScript.data.includes('DIRECT'));
  assert.ok(!api.calls.includes('clear-proxy'));
});
test('another extension owning the proxy prevents a successful status or health request',async()=>{
  let fetched=0;const {api,c}=await configured(async()=>{fetched++;return good();});
  await c.handle({type:'enable'});const before=fetched;api.conflict();await c.maintain();
  assert.equal(fetched,before);assert.equal((await c.publicState()).status.phase,'conflict');
});
test('unreadable armed configuration fails closed and remains editable',async()=>{
  const api=fakeApi();api.data.config={enabled:true,profiles:'corrupt'};
  const c=new Controller(api,good);await assert.rejects(c.maintain());
  assert.ok((await api.proxy.settings.get()).value.pacScript.data.includes('127.0.0.1:9'));
});
test('serialized operations continue after one rejects',async()=>{
  const {c}=await configured();const a=c.run(()=>Promise.reject(Error('test')));const b=c.run(()=>42);
  await assert.rejects(a);assert.equal(await b,42);
});
