// Tests ordinary Chrome proxy transport and actual UI rendering without loading
// an extension. This is intentionally separate from test:browser (real MV3 APIs).
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { createServer } from 'node:http';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join, resolve, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const output=process.env.TAPIK_BROWSER_OUTPUT || '/tmp/tapik-chrome-components';
await mkdir(output,{recursive:true});
const fixture=spawn(process.env.PYTHON || 'python3',[join(root,'tests/bridge_fixture.py')],{stdio:['pipe','pipe','inherit']});
const rl=createInterface({input:fixture.stdout}), queued=[], pending=[];
rl.on('line',line=>{const value=JSON.parse(line);if(pending.length)pending.shift()(value);else queued.push(value);});
const next=()=>queued.length?Promise.resolve(queued.shift()):new Promise(r=>pending.push(r));
const request=async type=>{fixture.stdin.write(JSON.stringify({type})+'\n');return next();};
const setup=await next(), contexts=[];
const browser=await chromium.launch({executablePath:process.env.CHROMIUM || '/usr/bin/chromium',headless:true,
  args:['--no-sandbox','--disable-background-networking',
    '--host-resolver-rules=MAP bridge.test 127.0.0.1, MAP 127.0.0.1 127.0.0.1, MAP * ~NOTFOUND',
    `--ignore-certificate-errors-spki-list=${setup.spki}`]});
const server=createServer(async(req,res)=>{
  const path=resolve(root,'.'+new URL(req.url,'http://localhost').pathname);
  if(!path.startsWith(root+'/')){res.writeHead(404);res.end();return;}
  try{
    const body=await readFile(path);
    res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.css':'text/css','.png':'image/png'})[extname(path)] || 'application/octet-stream');
    res.end(body);
  }catch{res.writeHead(404);res.end();}
});
try{
  const context=await browser.newContext({proxy:{server:`https://bridge.test:${setup.bridgePort}`,username:'browser',password:'browser-password'}});contexts.push(context);
  const page=await context.newPage();
  await page.addInitScript({path:join(root,'webrtc-guard.js')});
  await page.goto(`https://gemini.google.com:${setup.originPort}/`,{timeout:10000});
  assert.equal(await page.evaluate(()=>window.rtc),'NotAllowedError');
  await page.goto(`https://accounts.google.com:${setup.originPort}/`,{timeout:10000});
  let records=await request('snapshot');
  assert.ok(records.targets.some(t=>t.host==='gemini.google.com'));
  assert.ok(records.targets.some(t=>t.host==='accounts.google.com'));
  assert.ok(records.requests.every(h=>!h.toLowerCase().includes('proxy-authorization:')));
  const local=await browser.newContext({proxy:{server:`socks5://127.0.0.1:${setup.helperPort}`}});contexts.push(local);
  const localPage=await local.newPage();
  await localPage.goto(`https://gemini.google.com:${setup.originPort}/native-helper`,{timeout:10000});
  records=await request('snapshot');assert.ok(records.targets.filter(t=>t.host==='gemini.google.com').length>=2);

  // Rendering/action tests only: Chrome APIs are mocked, not privileged APIs.
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const ui=await browser.newContext({viewport:{width:1080,height:940}});contexts.push(ui);
  await ui.addInitScript(()=>{
    const state={enabled:false,mode:'selected',groups:['ai'],customDomains:[],activeProfileId:'demo-1',
      profiles:[{id:'demo-1',name:'بریج شخصی · اروپا',host:'bridge.example.com',port:443,kind:'https',username:'demo',hasPassword:true},
        {id:'demo-2',name:'برنامهٔ همراه Tapik',host:'127.0.0.1',port:10808,kind:'socks5-local',username:'',hasPassword:false}],
      status:{phase:'idle',ip:null,message:''},proxyOwned:false};
    globalThis.chrome={runtime:{sendMessage:async msg=>{
      if(msg.type==='enable'){state.enabled=true;state.proxyOwned=true;state.status={phase:'connected',ip:'203.0.113.23',message:''};}
      if(msg.type==='configure')Object.assign(state,{mode:msg.mode,groups:msg.groups,customDomains:msg.customDomains,activeProfileId:msg.activeProfileId});
      if(msg.type==='setDnsPreference') {
        const p=state.profiles.find(v=>v.id===msg.id);if(msg.confirmed!==true||!p)throw Error('unexpected request');
        p.smartDnsChoice=msg.choice;
        if(state.enabled)state.status={phase:msg.choice==='inherit'?'connected':'blocked',ip:null,message:''};
      }
      return {ok:true,state:structuredClone(state)};
    }}};
  });
  const uiPage=await ui.newPage();const errors=[];uiPage.on('pageerror',e=>errors.push(e.message));
  const base=`http://127.0.0.1:${server.address().port}`;
  await uiPage.goto(base+'/options.html');
  assert.equal(await uiPage.locator('.profile').count(),2);
  await uiPage.screenshot({path:join(output,'options.png'),fullPage:true});
  await uiPage.setViewportSize({width:410,height:940});await uiPage.goto(base+'/popup.html');
  await uiPage.click('#power');
  await uiPage.waitForFunction(()=>document.getElementById('statusTitle').textContent==='پراکسی HTTPS بریج پاسخ داده');
  await uiPage.screenshot({path:join(output,'popup.png'),fullPage:true});
  const before=await uiPage.locator('#companionState').textContent();assert.match(before,/HTTPS/);
  uiPage.on('dialog',dialog=>dialog.accept());
  await uiPage.selectOption('#dnsPreference','on');await uiPage.click('#saveDnsPreference');
  await uiPage.waitForFunction(()=>document.getElementById('statusTitle').textContent==='ترافیک محافظت‌شده مسدود است');
  assert.match(await uiPage.locator('#dnsPreferenceNote').textContent(),/تأیید نشده/);
  await uiPage.selectOption('#dnsPreference','inherit');await uiPage.click('#saveDnsPreference');
  await uiPage.waitForFunction(()=>document.getElementById('statusTitle').textContent==='پراکسی HTTPS بریج پاسخ داده');
  await uiPage.selectOption('#profiles','demo-2');
  await uiPage.waitForFunction(()=>document.getElementById('statusTitle').textContent==='پراکسی محلی پاسخ داده');
  assert.match(await uiPage.locator('#companionState').textContent(),/فقط پس از بررسی/);
  assert.equal(await uiPage.locator('#openPolicy').isVisible(),true);

  assert.deepEqual(errors,[]);
  const stopped=await request('stopBridge');
  await assert.rejects(page.goto(`https://gemini.google.com:${setup.originPort}/after-stop`,{timeout:5000}));
  assert.equal((await request('snapshot')).requests.length,stopped.requests.length);
  const result={success:true,scope:'Browser transport and UI component tests; not installed MV3 extension',
    cases:['Chrome HTTPS proxy authentication against real Tapik Bridge','Gemini and Google identity target names received by Bridge',
      'Local target DNS unavailable; bridge resolves destination','Origin receives no proxy credentials',
      'Chrome SOCKS5 through native Tapik helper','WebRTC guard script blocks constructor before page script',
      'Actual options/popup rendering with mocked Chrome messaging','No origin request after proxy shutdown in isolated DNS environment']};
  await writeFile(join(output,'results.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));
}finally{
  for(const c of contexts)await c.close().catch(()=>{});
  await browser.close();server.close();fixture.stdin.end();fixture.kill('SIGTERM');rl.close();
}
