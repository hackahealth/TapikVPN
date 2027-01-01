import test from 'node:test';
import assert from 'node:assert/strict';
import {activeConnectionView,dnsPreferenceRequest} from '../connection-view.mjs';
const p={id:'1',name:'Fixture',kind:'https',host:'bridge.example.com',port:443,username:'user',password:'SECRET'};
const state={profiles:[p],activeProfileId:'1',enabled:true,proxyOwned:true,status:{phase:'connected'},mode:'selected'};
test('precise browser path and native eligibility; never asserts actual upstream',()=>{
  const direct=activeConnectionView(state);
  assert.match(direct.heading,/HTTPS/);
  assert.match(direct.transport,/منتخب/);
  assert.equal(direct.canEdit,false);
  assert.match(direct.companion,/نمی‌دهد/);
  const local=activeConnectionView({...state,profiles:[{...p,kind:'socks5-local',host:'127.0.0.1',port:10808,username:''}],mode:'full'});
  assert.match(local.heading,/محلی/);assert.match(local.companion,/فقط پس از بررسی/);
  assert.equal(local.canEdit,true);
  const unsupported=activeConnectionView({...state,profiles:[{...p,kind:'socks5-local',host:'localhost',port:10808}]});
  assert.equal(unsupported.canEdit,false);
  const pending=activeConnectionView({...state,profiles:[{...p,smartDnsChoice:'on'}],status:{phase:'blocked'}});
  assert.match(pending.dns,/تأیید نشده/);
  assert.equal(pending.dnsChoice,'on');
  assert.equal(activeConnectionView({profiles:[]}).canSaveDns,false);
});
test('preference message contains neither password nor any authority claim',()=>{
  const request=dnsPreferenceRequest(p,'off');
  assert.deepEqual(request,{type:'setDnsPreference',confirmed:true,id:'1',kind:'https',host:'bridge.example.com',port:443,username:'user',previous:'inherit',choice:'off'});
  assert.ok(!JSON.stringify(request).includes('SECRET'));
  assert.throws(()=>dnsPreferenceRequest(p,'ready'));
});
