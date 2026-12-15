// Run only in an unmanaged CI/test browser where unpacked extension installation
// is permitted. Never change administrator policy to make this test pass.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {mkdtemp, mkdir, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join, resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const output=process.env.TAPIK_BROWSER_OUTPUT || join(tmpdir(),'tapik-chrome-browser-results');
await mkdir(output,{recursive:true});
const fixture=spawn(process.env.PYTHON || 'python3',[join(root,'tests/bridge_fixture.py')],{stdio:['pipe','pipe','inherit']});
const lines=createInterface({input:fixture.stdout}), waiting=[], queued=[];
lines.on('line',line=>{const data=JSON.parse(line);if(waiting.length)waiting.shift()(data);else queued.push(data);});
const next=()=>queued.length?Promise.resolve(queued.shift()):new Promise(r=>waiting.push(r));
const request=async type=>{fixture.stdin.write(JSON.stringify({type})+'\n');return next();};
const setup=await next(), profiles=[], contexts=[], errors=[];

async function launch({dir,trust=true}={}) {
  if(!dir){dir=await mkdtemp(join(tmpdir(),'tapik-mv3-'));profiles.push(dir);}
  const args=[`--disable-extensions-except=${root}`,`--load-extension=${root}`,'--no-sandbox',
    '--disable-background-networking','--disable-component-update','--host-resolver-rules=MAP * 127.0.0.1'];
  // Fixture-only certificate trust, never an extension capability.
  if(trust)args.push(`--ignore-certificate-errors-spki-list=${setup.spki}`);
  const context=await chromium.launchPersistentContext(dir,{executablePath:process.env.CHROMIUM || chromium.executablePath(),
    channel:'chromium',headless:true,args,ignoreDefaultArgs:['--disable-extensions'],viewport:{width:1080,height:1000}});
  contexts.push(context);
  let worker=context.serviceWorkers()[0];
  if(!worker)worker=await context.waitForEvent('serviceworker',{timeout:15000});
  const id=worker.url().split('/')[2];
  const options=await context.newPage();options.on('pageerror',e=>errors.push(e.message));
  await options.goto(`chrome-extension://${id}/options.html`);
  const send=data=>options.evaluate(async message=>{
    const reply=await chrome.runtime.sendMessage(message);
    if(!reply?.ok)throw Error(reply?.error || 'No extension reply');return reply.state;
  },data);
  return {context,worker,options,id,dir,send};
}
async function profile(b) {
  await b.options.fill('#name','Test Bridge');await b.options.fill('#host','bridge.test');
  await b.options.fill('#port',String(setup.bridgePort));await b.options.fill('#username','browser');
  await b.options.fill('#password','browser-password');await b.options.click('#save');
  await b.options.waitForFunction(()=>document.getElementById('saved').textContent.includes('ذخیره'));
}
const origin=path=>`https://direct.test:${setup.originPort}/${path}`;
try {
  const first=await launch();await profile(first);
  const page=await first.context.newPage();
  // Establish that DIRECT really can reach the isolated origin before protection.
  await page.goto(origin('direct-control'),{timeout:10000});
  let state=await first.send({type:'security',autoStart:true,killSwitch:true});
  assert.equal(state.status.phase,'connected');assert.equal(state.startupProtected,true);
  await page.goto(`https://gemini.google.com:${setup.originPort}/gemini`,{timeout:10000});
  assert.equal(await page.evaluate(()=>window.rtc),'NotAllowedError');
  await page.goto(`https://accounts.google.com:${setup.originPort}/identity`,{timeout:10000});
  let records=await request('snapshot');
  assert.ok(records.targets.some(t=>t.host==='gemini.google.com'));
  assert.ok(records.targets.some(t=>t.host==='accounts.google.com'));
  assert.ok(records.requests.every(h=>!h.toLowerCase().includes('proxy-authorization:')));
  await page.goto(origin('selected-intentional-direct'),{timeout:10000});

  // Exercise the real persistent block/session allow priorities, including the
  // narrow extension-only health exception. No mocked Chrome APIs here.
  await first.worker.evaluate(()=>chrome.declarativeNetRequest.updateSessionRules({removeRuleIds:[41002]}));
  await assert.rejects(page.goto(origin('closed-gate'),{timeout:5000}),/ERR_BLOCKED_BY_CLIENT/);
  await assert.rejects(page.goto('https://www.cloudflare.com/cdn-cgi/trace',{timeout:5000}),/ERR_BLOCKED_BY_CLIENT/);
  state=await first.send({type:'check'});assert.equal(state.status.phase,'connected');
  await page.goto(origin('reopened'),{timeout:10000});
  const popup=await first.context.newPage();await popup.setViewportSize({width:410,height:1200});
  await popup.goto(`chrome-extension://${first.id}/popup.html`);
  await popup.waitForFunction(()=>document.getElementById('autoStart').checked);
  await popup.screenshot({path:join(output,'popup.png'),fullPage:true});
  await first.options.screenshot({path:join(output,'options.png'),fullPage:true});

  // Pause the Bridge health response, then cold-restart the SAME Chrome profile.
  // Persisted dynamic rules must block a locally resolvable unselected page
  // before the new worker can obtain a successful health response.
  await request('pauseChecks');await first.context.close();
  const cold=await launch({dir:first.dir});
  const coldPage=await cold.context.newPage();
  const before=await request('snapshot');
  await assert.rejects(coldPage.goto(origin('cold-start-no-leak'),{timeout:5000}),/ERR_BLOCKED_BY_CLIENT/);
  const after=await request('snapshot');
  assert.equal(after.requests.filter(h=>h.includes('/cold-start-no-leak')).length,0);
  assert.equal(after.requests.filter(h=>h.includes('/cold-start-no-leak')).length,before.requests.filter(h=>h.includes('/cold-start-no-leak')).length);
  const rules=await cold.worker.evaluate(async()=>({dynamic:await chrome.declarativeNetRequest.getDynamicRules(),session:await chrome.declarativeNetRequest.getSessionRules()}));
  assert.ok(rules.dynamic.some(r=>r.id===41000));assert.ok(!rules.session.some(r=>r.id===41002));
  await request('resumeChecks');state=await cold.send({type:'check'});
  assert.equal(state.status.phase,'connected');assert.equal(state.autoStart,true);
  await coldPage.goto(origin('cold-recovered'),{timeout:10000});

  // A real proxy shutdown must close the gate without a manual button press.
  await request('stopBridge');
  await assert.rejects(coldPage.goto(`https://gemini.google.com:${setup.originPort}/bridge-dead`,{timeout:10000}));
  await cold.options.waitForFunction(async()=>{
    const rules=await chrome.declarativeNetRequest.getSessionRules();return !rules.some(r=>r.id===41002);
  },null,{timeout:10000});
  assert.equal((await request('snapshot')).requests.filter(h=>h.includes('/bridge-dead')).length,0);
  await assert.rejects(coldPage.goto(origin('offline-no-direct'),{timeout:5000}),/ERR_BLOCKED_BY_CLIENT/);
  assert.equal((await request('snapshot')).requests.filter(h=>h.includes('/offline-no-direct')).length,0);
  state=await cold.send({type:'state'});assert.equal(state.killSwitchEngaged,true);assert.equal(state.enabled,true);

  // Explicit off is the only path here that clears both saved startup preference
  // and the network rules; DIRECT should work again, even with Bridge offline.
  state=await cold.send({type:'disable'});assert.equal(state.autoStart,false);
  await coldPage.goto(origin('explicit-off'),{timeout:10000});
  await cold.context.close();
  const off=await launch({dir:first.dir});state=await off.send({type:'state'});
  assert.equal(state.enabled,false);assert.equal(state.autoStart,false);
  const directPage=await off.context.newPage();await directPage.goto(origin('opted-out-restart'),{timeout:10000});
  assert.deepEqual(errors,[]);
  const result={success:true,scope:'Installed MV3 extension in a permitted unmanaged Chromium',cases:[
    'real HTTPS Bridge proxy authentication and Gemini identity routing','real DNR dynamic block / session allow priority',
    'exact extension health request bypasses closed gate, page navigation cannot',
    'same-profile cold browser restart blocks before health succeeds with working local destination DNS',
    'always-on recovery without opening popup','real proxy death closes gate and blocks intentional-direct targets',
    'explicit disconnect opts out of next startup','document-start WebRTC guard','no proxy credentials at origin']};
  await writeFile(join(output,'results.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));
} finally {
  for(const context of contexts)await context.close().catch(()=>{});
  fixture.stdin.end();fixture.kill('SIGTERM');lines.close();
  for(const dir of profiles)await rm(dir,{recursive:true,force:true});
}
