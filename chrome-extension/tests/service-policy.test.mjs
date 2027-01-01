import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {inspectEditor,parseEditor,makePolicy,stageEditor,bindPolicyPanel} from '../service-policy.mjs';
globalThis.crypto ??= webcrypto;
const ctx={eligible:true,key:'a',port:10808};
const cat={version:1,enabled:true,groups:[{id:'ai',label:'AI',routes:['block','smart']}],default_routes:['block','tor']};
const calls=[],api={permissions:{request:async()=>true,contains:async()=>true},runtime:{sendNativeMessage:async(host,r)=>{
  calls.push([host,r]);return {...r,token:'a'.repeat(32),status:r.action.startsWith('inspect')?'catalog':'staged',catalog:cat};
}}};
test('real native messages only to fixed registered host, nonces, explicit grants',async()=>{
  const editor=await inspectEditor(api,ctx);assert.deepEqual(editor.groups,cat.groups);
  assert.throws(()=>makePolicy(editor,[['ai','tor']],'tor')); assert.throws(()=>makePolicy(editor,[],'tor'));
  await stageEditor(api,ctx,editor,[['ai','smart']],'tor');
  const [host,r]=calls.at(-1);assert.equal(host,'ir.tapik.bridge_account');assert.deepEqual(r.policy,{version:1,groups:{ai:'smart'},default:'tor'});
  assert.equal(r.token,'a'.repeat(32)); assert.notEqual(calls[0][1].nonce,r.nonce);
  await assert.rejects(inspectEditor(api,{...ctx,eligible:false}));await assert.rejects(stageEditor(api,{...ctx,eligible:false},editor,[],'tor'));
  assert.throws(()=>parseEditor({catalog:cat,status:'catalog',port:10808,version:1,nonce:'wrong',token:'a'.repeat(32)},{nonce:'valid',port:10808}));
});
class E{constructor(){this.children=[];this.handlers={};} append(...c){this.children.push(...c)}replaceChildren(){this.children=[];}addEventListener(k,f){this.handlers[k]=f;}click(){return this.handlers.click();}}
test('popup controls: cancel never stages, separate groups and default; saved text is not active',async()=>{
  const els=new Map(),d={getElementById(id){if(!els.has(id))els.set(id,new E());return els.get(id)},createElement(){return new E()},createTextNode(x){return x}};
  let accepted=false;
  const sync=bindPolicyPanel(d,api,()=>ctx,async()=>ctx,()=>accepted);
  sync(ctx);await els.get('openPolicy').click();
  assert.equal(els.get('policyForm').hidden,false);
  const rows=els.get('policyRows').children;
  rows[0].children[1].value='smart';rows[1].children[1].value='tor';
  const n=calls.length;await els.get('stagePolicy').click();assert.equal(calls.length,n);
  accepted=true;await els.get('stagePolicy').click();assert.equal(calls.length,n+1);
  assert.equal(calls.at(-1)[1].policy.groups.ai,'smart');assert.match(els.get('policyNote').textContent,/نه فعال/);
  sync({...ctx,key:'https',eligible:false});assert.equal(els.get('openPolicy').hidden,true);
});

test('explicit smartdns label and block-all draft are safe, no hidden provider selection',async()=>{
  const {routeChoiceLabel}=await import('../service-policy.mjs');
  assert.match(routeChoiceLabel('smartdns'),/Smart DNS/);
  assert.ok(!routeChoiceLabel('custom-tor').includes('Tor'));
  const els=new Map(),d={getElementById(id){if(!els.has(id))els.set(id,new E());return els.get(id)},createElement(){return new E()},createTextNode(x){return x}};
  const selected={...cat,groups:[{id:'ai',label:'AI',routes:['block','smartdns']},{id:'social',label:'Social',routes:['block','vpn']}],default_routes:['block','direct']};
  const sent=[],companion={permissions:{request:async()=>true,contains:async()=>true},runtime:{sendNativeMessage:async(host,r)=>{
    sent.push([host,r]);return {...r,token:'b'.repeat(32),status:r.action.startsWith('inspect')?'catalog':'staged',catalog:selected};
  }}};
  const sync=bindPolicyPanel(d,companion,()=>ctx,async()=>ctx,()=>true);
  sync(ctx);await els.get('openPolicy').click();
  const fields=els.get('policyRows').children.map(row=>row.children[1]);
  assert.match(fields[0].children[1].textContent,/Smart DNS/);
  fields[0].value='smartdns';fields[1].value='vpn';fields[2].value='direct';
  els.get('blockAllPolicy').click();assert.deepEqual(fields.map(f=>f.value),['block','block','block']);
  assert.equal(sent.length,1); // draft only
  fields[0].value='smartdns';
  await els.get('stagePolicy').click();
  assert.deepEqual(sent[1][1].policy,{version:1,groups:{ai:'smartdns',social:'block'},default:'block'});
  assert.match(els.get('policyNote').textContent,/نه فعال/);
  assert.match(els.get('policyNote').textContent,/apply/);
});
