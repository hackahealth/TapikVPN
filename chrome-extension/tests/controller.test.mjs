import test from 'node:test';
import assert from 'node:assert/strict';
import { Controller } from '../controller.mjs';
import { DEFAULTS, validateProfile, proxyConfig } from '../policy.mjs';
import { BLOCK_ID, PROBE_ID, OPEN_ID } from '../network-gate.mjs';

function fakeApi() {
  const data={}, scripts=new Map(), calls=[], dynamic=new Map(), session=new Map();
  let value={mode:'system'}, level='controllable_by_this_extension';
  function setting(initial) {
    let value=initial, owned=false;
    return { async get(){return {value,levelOfControl:owned?'controlled_by_this_extension':'controllable_by_this_extension'};},
      async set(x){value=x.value;owned=true;},async clear(){value=initial;owned=false;} };
  }
  function rules(map, kind) {
    return async ({removeRuleIds=[], addRules=[]}) => {
      calls.push(kind); removeRuleIds.forEach(id=>map.delete(id));
      addRules.forEach(rule=>map.set(rule.id,structuredClone(rule)));
    };
  }
  const api={ calls, data, scripts, dynamic, session,
    runtime:{id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'},
    declarativeNetRequest:{
      async getDynamicRules(){return [...dynamic.values()];}, async getSessionRules(){return [...session.values()];},
      updateDynamicRules:rules(dynamic,'dynamic-rules'),updateSessionRules:rules(session,'session-rules'),
    },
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

test('cold browser loses only session allow; persistent kill switch blocks until Bridge passes',async()=>{
  const {api,c}=await configured();
  await c.handle({type:'security',autoStart:true,killSwitch:true});
  assert.ok(api.dynamic.has(BLOCK_ID));assert.ok(api.session.has(OPEN_ID));
  api.session.clear(); // Chrome clears session rules before a new browser session.
  let release, entered;
  const waiting=new Promise(r=>{entered=r;});
  const response=new Promise(r=>{release=r;});
  const cold=new Controller(api,()=>{entered();return response;});
  const startup=cold.startup();await waiting;
  assert.ok(api.dynamic.has(BLOCK_ID));assert.ok(!api.session.has(OPEN_ID));
  assert.equal((await cold.publicState()).killSwitchEngaged,true);
  release(await good());await startup;
  assert.ok(api.session.has(OPEN_ID));assert.equal((await cold.publicState()).startupProtected,true);
});
test('offline cold startup retains always-on and closed rules without clearing proxy',async()=>{
  const {api,c}=await configured();await c.handle({type:'security',autoStart:true,killSwitch:true});
  api.session.clear();
  const cold=new Controller(api,async()=>{throw Error('offline');});await cold.startup();
  assert.ok(api.dynamic.has(BLOCK_ID));assert.ok(!api.session.has(OPEN_ID));
  assert.equal((await cold.read()).autoStart,true);assert.ok(!api.calls.includes('clear-proxy'));
});
test('worker wake preserves manual connection but a fresh browser honors disabled auto-start',async()=>{
  const {api,c}=await configured();await c.handle({type:'enable'});
  await new Controller(api,good).maintain();assert.equal((await c.read()).enabled,true);
  await new Controller(api,good).startup();assert.equal((await c.read()).enabled,false);
  assert.equal(api.dynamic.size,0);assert.equal(api.session.size,0);
});
test('legacy enabled schema resumes automatically and invalid flags fail closed',async()=>{
  const {api,c}=await configured();
  api.data.config.schema=1;api.data.config.enabled=true;delete api.data.config.autoStart;delete api.data.config.killSwitch;
  let state=await c.read();assert.equal(state.autoStart,true);assert.equal(state.killSwitch,true);
  api.data.config.autoStart='false';state=await c.read();
  assert.equal(state.configurationError,true);assert.equal(state.autoStart,true);assert.equal(state.enabled,true);
});
test('explicit disconnect also turns off future auto-start and removes only owned rules',async()=>{
  const {api,c}=await configured();api.dynamic.set(7,{id:7,action:{type:'block'}});
  await c.handle({type:'security',autoStart:true,killSwitch:true});await c.handle({type:'disable'});
  assert.equal((await c.read()).autoStart,false);assert.equal(api.dynamic.size,1);assert.ok(api.dynamic.has(7));
  assert.ok(!api.session.has(OPEN_ID));
});
test('proxy control lost during health request cannot open the network gate',async()=>{
  const {api,c}=await configured();c.fetcher=async()=>{api.conflict();return good();};
  await c.handle({type:'enable'});assert.ok(!api.session.has(OPEN_ID));
  assert.equal((await c.publicState()).status.phase,'conflict');
});
test('proxy failures close the gate; intentional DNR blocks and unselected errors do not',async()=>{
  const {api,c}=await configured();await c.handle({type:'enable'});
  await c.proxyFailure({url:'https://gemini.google.com/',error:'net::ERR_BLOCKED_BY_CLIENT'});assert.ok(api.session.has(OPEN_ID));
  await c.proxyFailure({url:'https://direct.test/',error:'net::ERR_PROXY_CONNECTION_FAILED'});assert.ok(api.session.has(OPEN_ID));
  await c.proxyFailure({url:'https://gemini.google.com/',error:'net::ERR_PROXY_CONNECTION_FAILED'});assert.ok(!api.session.has(OPEN_ID));
  assert.ok(api.dynamic.has(BLOCK_ID));assert.equal((await c.read()).enabled,true);
  await c.maintain();assert.ok(api.session.has(OPEN_ID));
});
test('DNR setup failure leaves a mandatory blocked sink and cannot report startup protection',async()=>{
  const {api,c}=await configured();api.declarativeNetRequest.updateDynamicRules=async()=>{throw Error('DNR unavailable');};
  await assert.rejects(c.handle({type:'security',autoStart:true,killSwitch:true}));
  const value=(await api.proxy.settings.get()).value;
  assert.ok(value.pacScript.data.includes('127.0.0.1:9'));assert.ok(!value.pacScript.data.includes('DIRECT'));
  assert.equal((await c.publicState()).startupProtected,false);
});
test('Kill Switch off removes extra gate while mandatory proxy retains selected no-fallback policy',async()=>{
  const {api,c}=await configured();await c.handle({type:'security',autoStart:true,killSwitch:true});
  await c.handle({type:'security',autoStart:true,killSwitch:false});
  assert.equal(api.dynamic.size,0);assert.equal(api.session.size,0);
  assert.equal((await api.proxy.settings.get()).value.pacScript.mandatory,true);
  assert.equal((await c.read()).autoStart,true);
});
test('security preferences require real booleans and auto-start requires a valid profile',async()=>{
  const {c}=await configured();await assert.rejects(c.handle({type:'security',autoStart:'true',killSwitch:true}));
  const fresh=new Controller(fakeApi(),good);
  await assert.rejects(fresh.handle({type:'security',autoStart:true,killSwitch:true}));
  assert.equal((await fresh.read()).enabled,false);
});
test('diagnose message stores a diagnosis with the last proxy error',async()=>{
  const {c}=await configured(async()=>{throw Error('Failed to fetch');});
  await c.handle({type:'enable'});
  await c.proxyFailure({error:'net::ERR_PROXY_CONNECTION_FAILED'});
  const state=await c.handle({type:'diagnose'});
  assert.equal(state.diagnosis.cause,'unreachable');
  assert.ok(state.diagnosis.rows.some(r=>r.id==='raw'));
});

test('unverified DNS request blocks activation, health, auth and diagnostics without fallback',async()=>{
  let fetched=0;
  const {api,c,profile}=await configured(async()=>{fetched++;return good();});
  await c.handle({type:'saveProfile',profile:{...profile,smartDnsChoice:'on',verified:true}});
  await assert.rejects(c.handle({type:'enable'}));
  let status=await c.publicState();
  assert.equal(status.status.phase,'blocked');
  assert.equal(status.smartDnsCapability.available,false);
  assert.equal(status.smartDnsCapability.verified,false);
  assert.equal(status.profiles[0].smartDnsChoice,'on');
  assert.ok(!JSON.stringify(status).includes('SECRET'));
  assert.equal(fetched,0);
  assert.equal((await api.proxy.settings.get()).value.pacScript.mandatory,true);
  assert.ok(!(await api.proxy.settings.get()).value.pacScript.data.includes('DIRECT'));
  assert.ok(!api.session.has(OPEN_ID));
  assert.deepEqual(await c.auth({isProxy:true,scheme:'basic',requestId:'1',
                               challenger:{host:'bridge.example.com',port:443}}),{cancel:true});
  await c.maintain();
  status=await c.handle({type:'diagnose'});
  assert.equal(status.diagnosis.cause,'smart_dns_unverified');
  assert.equal(fetched,0);
  assert.ok(!api.calls.includes('clear-proxy'));
});
test('unsupported DNS preference remains blocked with extra Kill Switch off and across restart',async()=>{
  const {api,c,profile}=await configured();
  await c.handle({type:'saveProfile',profile:{...profile,smartDnsChoice:'off'}});
  await assert.rejects(c.handle({type:'security',autoStart:true,killSwitch:false}));
  assert.ok(!(await api.proxy.settings.get()).value.pacScript.data.includes('DIRECT'));
  assert.equal(api.dynamic.size,0);
  const next=new Controller(api,async()=>{throw Error('must not probe');});
  await next.startup();
  assert.equal((await next.publicState()).status.phase,'blocked');
  assert.equal((await next.read()).enabled,true);
  // Explicitly choosing the old default is the only supported activation.
  const saved=(await next.read()).profiles[0];
  next.fetcher=good;
  await next.handle({type:'saveProfile',profile:{...saved,smartDnsChoice:'inherit'}});
  assert.equal((await next.publicState()).status.phase,'connected');
  assert.equal((await next.publicState()).smartDnsCapability.verified,false);
});

test('confirmed DNS quick preference is bound to exact active profile and fails closed',async()=>{
  let fetched=0;
  const {api,c,profile}=await configured(async()=>{fetched++;return good();});
  await c.handle({type:'enable'});
  const before=fetched;
  const {dnsPreferenceRequest}=await import('../connection-view.mjs');
  const active=(await c.publicState()).profiles[0];
  const choice=dnsPreferenceRequest(active,'on');
  assert.ok(!JSON.stringify(choice).includes('SECRET'));
  for(const request of [{...choice,confirmed:false},{...choice,host:'other.example.com'},{...choice,id:'wrong'},{...choice,previous:'off'},{...choice,choice:'fake'}])
    await assert.rejects(c.handle(request));
  assert.equal((await c.read()).profiles[0].smartDnsChoice,'inherit');
  await assert.rejects(c.handle(choice)); // saved request, but unsupported activation remains blocked
  assert.equal((await c.read()).profiles[0].password,'SECRET');
  assert.equal((await c.publicState()).profiles[0].smartDnsChoice,'on');
  assert.equal((await c.publicState()).status.phase,'blocked');
  assert.equal(fetched,before);
  assert.ok(!api.session.has(OPEN_ID));
  assert.ok(!(await api.proxy.settings.get()).value.pacScript.data.includes('DIRECT'));
  await assert.rejects(c.handle(choice)); // stale previous state
  const pending=(await c.publicState()).profiles[0];
  const next=await c.handle(dnsPreferenceRequest(pending,'inherit'));
  assert.equal(next.status.phase,'connected');
  assert.equal((await c.read()).profiles[0].password,'SECRET');
});
