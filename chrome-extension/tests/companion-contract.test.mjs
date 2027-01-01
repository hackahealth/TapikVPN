import test from 'node:test';
import assert from 'node:assert/strict';
import {companionRequest,inspectCompanionReply} from '../companion-contract.mjs';

const request=companionRequest('on',18080,'0'.repeat(32));
const reply={version:1,request_id:request.request_id,status:'candidate_only',
  listener:{host:'127.0.0.1',port:18080,kind:'http-connect-authenticated'},
  generation:1,expires_at:105,ack:{version:1,mode:'on',client_choice:true,configured:true,effective_mode:'on'}};

test('matching companion candidate never activates a route by itself',()=>{
  assert.deepEqual(inspectCompanionReply(reply,request,100),
                   {status:'candidate_only',active:false,generation:1,expiresAt:105});
});
test('native contract refuses external listener, unverified choice and stale or mismatched session',()=>{
  for(const patch of [{status:'unavailable'},{request_id:'1'.repeat(32)},{expires_at:100},
    {expires_at:131},{generation:0},{listener:{...reply.listener,host:'remote.test'}},
    {listener:{...reply.listener,kind:'socks5-local'}},{listener:{...reply.listener,port:18081}},
    {ack:{...reply.ack,mode:'off'}},{ack:{...reply.ack,client_choice:false}},
    {ack:{...reply.ack,configured:false}},{token:'secret'},{verified:true}]){
    assert.deepEqual(inspectCompanionReply({...reply,...patch},request,100),{status:'unavailable',active:false});
  }
  assert.throws(()=>companionRequest('direct',18080,'0'.repeat(32)));
  assert.throws(()=>companionRequest('on',443,'0'.repeat(32)));
});
