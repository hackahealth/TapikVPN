import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = process.env.TAPIK_BROWSER_OUTPUT || join(tmpdir(), 'tapik-chrome-browser-results');
await mkdir(output, { recursive: true });
const fixture = spawn(process.env.PYTHON || 'python3', [join(root, 'tests/bridge_fixture.py')], { stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: fixture.stdout });
const waiting = [], queued = [];
lines.on('line', line => { const data = JSON.parse(line); if (waiting.length) waiting.shift()(data); else queued.push(data); });
const next = () => queued.length ? Promise.resolve(queued.shift()) : new Promise(resolve => waiting.push(resolve));
const request = async type => { fixture.stdin.write(JSON.stringify({ type }) + '\n'); return next(); };
const setup = await next();
const profiles = [], contexts = [];
const errors = [];

async function browser({ trust = true, resolvable = false } = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'tapik-extension-')); profiles.push(dir);
  const args = [`--disable-extensions-except=${root}`, `--load-extension=${root}`, '--no-sandbox',
    '--disable-background-networking', '--disable-component-update', '--enable-unsafe-extension-debugging',
    '--host-resolver-rules=' + (resolvable ? 'MAP * 127.0.0.1' : 'MAP bridge.test 127.0.0.1, MAP direct.test 127.0.0.1, MAP * ~NOTFOUND')];
  // Test-only trust for the generated fixture certificate. Production extension
  // never adds certificate exceptions or has permission to bypass TLS validation.
  if (trust) args.push(`--ignore-certificate-errors-spki-list=${setup.spki}`);
  const context = await chromium.launchPersistentContext(dir, {
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium', headless: true, args,
    ignoreDefaultArgs: ['--disable-extensions'],
    viewport: { width: 1120, height: 900 },
  });
  contexts.push(context);
  const session = await context.browser().newBrowserCDPSession();
  const loaded = await session.send('Extensions.loadUnpacked', { path: root });
  console.log('Loaded test extension', loaded.id);
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 10000 });
  const id = worker.url().split('/')[2];
  const options = await context.newPage();
  options.on('pageerror', e => errors.push(e.message));
  await options.goto(`chrome-extension://${id}/options.html`);
  await options.fill('#name', 'Local TLS Bridge');
  await options.fill('#host', 'bridge.test'); await options.fill('#port', String(setup.bridgePort));
  await options.fill('#username', 'browser'); await options.fill('#password', 'browser-password');
  await options.click('#save'); await options.waitForFunction(() => document.getElementById('saved').textContent.includes('ذخیره'));
  const popup = await context.newPage();
  popup.on('pageerror', e => errors.push(e.message));
  await popup.goto(`chrome-extension://${id}/popup.html`); await popup.setViewportSize({ width: 410, height: 900 });
  const send = message => options.evaluate(async data => {
    const reply = await chrome.runtime.sendMessage(data);
    if (!reply.ok) throw Error(reply.error);
    return reply.state;
  }, message);
  return { context, worker, options, popup, send, id };
}

try {
  const first = await browser();
  await first.popup.click('#power');
  await first.popup.waitForFunction(() => document.getElementById('statusTitle').textContent.includes('بریج متصل'), { timeout: 15000 });
  let state = await first.send({ type: 'state' });
  assert.equal(state.status.phase, 'connected');
  assert.equal(state.status.ip, '203.0.113.23');
  const page = await first.context.newPage();
  await page.goto(`https://gemini.google.com:${setup.originPort}/`, { timeout: 10000 });
  assert.equal(await page.evaluate(() => window.rtc), 'NotAllowedError');
  const records = await request('snapshot');
  assert.ok(records.targets.some(t => t.host === 'gemini.google.com'));
  assert.ok(records.requests.every(h => !h.toLowerCase().includes('proxy-authorization:')));
  // The target cannot resolve locally in this context, yet the bridge got its name.
  await page.goto(`https://accounts.google.com:${setup.originPort}/`, { timeout: 10000 });
  const before = (await request('snapshot')).targets.length;
  await page.goto(`https://direct.test:${setup.originPort}/`, { timeout: 10000 });
  assert.equal((await request('snapshot')).targets.length, before, 'unselected domain should remain direct');
  await first.options.screenshot({ path: join(output, 'options.png'), fullPage: true });
  await first.popup.screenshot({ path: join(output, 'popup.png'), fullPage: true });
  // Persisted Chrome settings and document-start guard do not rely on an open popup.
  await first.popup.close();
  const info = await first.worker.evaluate(async () => ({
    proxy: await chrome.proxy.settings.get({ incognito: false }),
    rtc: await chrome.privacy.network.webRTCIPHandlingPolicy.get({}),
    scripts: await chrome.scripting.getRegisteredContentScripts(),
  }));
  assert.equal(info.proxy.value.pacScript.mandatory, true);
  assert.equal(info.rtc.value, 'disable_non_proxied_udp');
  assert.ok(info.scripts.some(s => s.id === 'tapik-webrtc' && s.persistAcrossSessions));

  // A second isolated Chrome context verifies rejection of an untrusted proxy cert.
  const untrusted = await browser({ trust: false });
  state = await untrusted.send({ type: 'enable' });
  assert.equal(state.status.phase, 'blocked'); assert.equal(state.enabled, true);
  await untrusted.context.close();

  // With local target DNS explicitly available, direct fallback would succeed.
  // Kill the real bridge, keep the target server alive, and require navigation to fail.
  const fallback = await browser({ resolvable: true });
  state = await fallback.send({ type: 'enable' }); assert.equal(state.status.phase, 'connected');
  const target = await fallback.context.newPage();
  await target.goto(`https://gemini.google.com:${setup.originPort}/`, { timeout: 10000 });
  const stopped = await request('stopBridge');
  await assert.rejects(target.goto(`https://gemini.google.com:${setup.originPort}/after-stop`, { timeout: 5000 }));
  assert.equal((await request('snapshot')).requests.length, stopped.requests.length, 'no target request may go direct after proxy death');
  state = await fallback.send({ type: 'check' }); assert.equal(state.status.phase, 'blocked');
  assert.equal(state.enabled, true); assert.equal(state.proxyOwned, true);
  assert.deepEqual(errors, []);
  const result = { success: true, cases: ['HTTPS proxy authentication', 'AI/Gemini and Google identity routing',
    'bridge-side destination names with local target DNS blocked', 'WebRTC blocked before page script',
    'intentional direct routing for unselected domains', 'mandatory PAC and persistent guard',
    'untrusted proxy certificate rejected', 'no direct fallback after real bridge shutdown'], errors };
  await writeFile(join(output, 'results.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
} finally {
  for (const context of contexts) await context.close().catch(() => {});
  fixture.stdin.end(); fixture.kill('SIGTERM'); lines.close();
  for (const dir of profiles) await rm(dir, { recursive: true, force: true });
}
