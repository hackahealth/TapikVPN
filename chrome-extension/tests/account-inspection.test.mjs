import test from 'node:test';
import assert from 'node:assert/strict';
import {accountContext,inspectAccount,parseSnapshot,formatAccount,HOST} from '../account-inspection.mjs';
const state={activeProfileId:'x',profiles:[{id:'x',port:10808,host:'127.0.0.1',kind:'socks5-local'}],enabled:true,proxyOwned:true,status:{phase:'connected'}};
const context=accountContext(state), now=100, nonce='a'.repeat(32), port=10808;
const account={remaining_bytes:0,days_remaining:null,route_catalog:{version:1,bridge_default_allowed:false,smart_dns_choice:true,
  routes:[{id:'vpn',kind:'socks5',transport:'tcp-ip-only',available:true,provider:'openvpn-sidecar',health:'unknown'}]}};
const reply={version:1,status:'snapshot',nonce,port,observed_at:now,account};
test('only an owned connected, literal IPv4 companion is eligible',()=>{
  assert.equal(context.eligible,true);
  for(const s of [{proxyOwned:false},{status:{phase:'checking'}},{enabled:false},
    {profiles:[{...state.profiles[0],kind:'https'}]},{profiles:[{...state.profiles[0],host:'localhost'}]}])
    assert.equal(accountContext({...state,...s}).eligible,false);
});
test('preserves valid zero/unlimited and labels unknown sidecar health',()=>{
  const data=parseSnapshot(reply,nonce,port,now);
  assert.match(formatAccount(data).metrics,/۰ بایت/);assert.match(formatAccount(data).metrics,/بدون انقضا/);
  assert.ok(formatAccount(data).rows.some(v=>v.includes('OpenVPN')&&v.includes('سلامت بررسی نشده')));
});
test('stale, wrong binding, malformed or unsupported metadata never reaches display',()=>{
  for(const obj of [{nonce:''},{port:10809},{observed_at:84},{observed_at:101},{account:{...account,remaining_bytes:-1}},
    {account:{...account,route_catalog:{...account.route_catalog,routes:[...account.route_catalog.routes,...account.route_catalog.routes]}}},
    {account:{...account,days_remaining:undefined}},{account:{}}])
    assert.equal(parseSnapshot({...reply,...obj},nonce,port,now),null);
});
test('permission denied never contacts host; successful request carries only nonce and local port',async()=>{
  let called=0;
  const api={permissions:{request:async()=>false},runtime:{sendNativeMessage:async(host,request)=>{
    called++;assert.equal(host,HOST);assert.deepEqual(Object.keys(request).sort(),['action','nonce','port','version']);
    return {...reply,nonce:request.nonce,observed_at:Math.floor(Date.now()/1000)};
  }}};
  assert.equal(await inspectAccount(api,context),null);assert.equal(called,0);api.permissions.request=async()=>true;
  assert.equal((await inspectAccount(api,context)).remaining,0);assert.equal(called,1);
});
