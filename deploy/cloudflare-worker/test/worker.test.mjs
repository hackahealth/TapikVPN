import {test} from 'node:test';
import assert from 'node:assert/strict';
import {handle} from '../worker.mjs';

const env = {TAPIK_INGRESS_ENABLED:'true',TAPIK_INGRESS_HOST:'ingress.example.test',
  TAPIK_INGRESS_PATH:'/tapik',TAPIK_ORIGIN_URL:'https://origin.example.test/bridge',
  TAPIK_EDGE_AUTH:'A'.repeat(43)};
const headers = {'Upgrade':'websocket','Sec-WebSocket-Version':'13',
  'Sec-WebSocket-Key':'dGhlIHNhbXBsZSBub25jZQ==','Cookie':'sid='+'B'.repeat(80)};
const make = (patch={}, url='https://ingress.example.test/tapik', method='GET') =>
  new Request(url,{method,headers:{...headers,...patch}});
const never = async () => assert.fail('unexpected origin request');

test('disabled and missing configuration fail closed',async()=>{
  for(const cfg of [{},{...env,TAPIK_INGRESS_ENABLED:'false'},{...env,TAPIK_EDGE_AUTH:''},
    {...env,TAPIK_ORIGIN_URL:'http://origin.example.test/bridge'},
    {...env,TAPIK_ORIGIN_URL:'https://origin.example.test:8443/bridge'},
    {...env,TAPIK_ORIGIN_URL:'https://origin.example.test/bridge?path=elsewhere'},
    {...env,TAPIK_ORIGIN_URL:'https://ingress.example.test/tapik'},
    {...env,TAPIK_ORIGIN_URL:'https://user:pass@origin.example.test/bridge'}]){
    assert.equal((await handle(make(),cfg,never)).status,503);
  }
});
test('exact ingress host/path/method, no query or body',async()=>{
  for(const req of [make({},'https://other.example.test/tapik'),
    make({},'http://ingress.example.test/tapik'),make({},'https://ingress.example.test/tapik?url=https://evil.test'),
    make({},'https://ingress.example.test/tapik/'),make({},'https://ingress.example.test/other'),
    make({},undefined,'POST'),make({'content-length':'1'}),make({'transfer-encoding':'chunked'})]){
    assert.equal((await handle(req,env,never)).status,404);
  }
});
test('strict websocket and authorization shape, no extra cookies',async()=>{
  for(const patch of [{'Upgrade':'h2c'},{'Sec-WebSocket-Key':'bogus'},{'Sec-WebSocket-Version':'12'}])
    assert.equal((await handle(make(patch),env,never)).status,400);
  for(const patch of [{'Cookie':''},{'Cookie':headers.Cookie+'; other=secret'},
    {'Cookie':headers.Cookie+'; '+headers.Cookie}])
    assert.equal((await handle(make(patch),env,never)).status,403);
});
test('fixed destination, stripped caller metadata, edge secret and pass-through identity',async()=>{
  const response = {status:101,webSocket:{fixture:true}};
  const req=make({'X-Tapik-Edge-Auth':'attacker','X-Forwarded-For':'192.0.2.10',
    'CF-Connecting-IP':'192.0.2.11','Forwarded':'host=evil.example','Authorization':'fake',
    'X-Real-IP':'192.0.2.12','Origin':'https://evil.example','Host':'ingress.example.test'});
  let calls=0;
  const result=await handle(req,env,async (url,opts)=>{
    calls++;
    assert.equal(url,env.TAPIK_ORIGIN_URL);
    assert.equal(opts.redirect,'manual');
    assert.equal(opts.method,'GET');
    assert.equal(opts.headers.get('x-tapik-edge-auth'),env.TAPIK_EDGE_AUTH);
    assert.equal(opts.headers.get('cookie'),headers.Cookie);
    for(const name of ['forwarded','x-forwarded-for','cf-connecting-ip','authorization','origin','host','x-real-ip'])
      assert.equal(opts.headers.has(name),false);
    return response;
  });
  assert.equal(calls,1);
  assert.equal(result,response);
});
test('redirect/non-upgrade/upstream error never reveals backend body, headers or destination',async()=>{
  for(const status of [200,302,400,401,403,500]){
    const result=await handle(make(),env,async()=>new Response('PRIVATE_FIXTURE',{status,
      headers:{Location:'https://elsewhere.example','X-Tapik-Edge-Auth':'private'}}));
    assert.equal(result.status,[401,403].includes(status)?403:502);
    assert.equal(await result.text(),'');
    assert.equal(result.headers.get('location'),null);
    assert.equal(result.headers.get('x-tapik-edge-auth'),null);
  }
  for(const fn of [async()=>({status:101}),async()=>{throw new Error('secret')}]){
    const result=await handle(make(),env,fn);
    assert.equal(result.status,502);
    assert.equal(await result.text(),'');
  }
});
