import test from 'node:test';
import assert from 'node:assert/strict';
import { diagnose, explainError } from '../diagnose.mjs';
import { DEFAULTS, validateProfile } from '../policy.mjs';

const profile = validateProfile({ name: 'Bridge', host: 'bridge.example.com', port: 8444, username: 'u', password: 'SECRET' });
const state = (extra = {}) => ({ ...structuredClone(DEFAULTS), profiles: [profile], activeProfileId: profile.id, enabled: true, ...extra });
const ok = async () => ({ ok: true, status: 200, text: async () => 'ip=203.0.113.9\n' });

test('Chrome proxy errors map to causes with Persian advice', () => {
  assert.equal(explainError('net::ERR_PROXY_CONNECTION_FAILED').cause, 'unreachable');
  assert.equal(explainError('net::ERR_PROXY_CERTIFICATE_INVALID').cause, 'certificate');
  assert.equal(explainError('net::ERR_TUNNEL_CONNECTION_FAILED').cause, 'tunnel');
  assert.equal(explainError('TimeoutError: signal timed out').cause, 'timeout');
  assert.equal(explainError('net::ERR_CONNECTION_RESET').cause, 'reset');
  assert.match(explainError('net::ERR_NAME_NOT_RESOLVED').fa, /IP/);
  assert.equal(explainError('weird').cause, 'unknown');
});

test('working Bridge path and the raw-check limitation row', async () => {
  let t = 1000;
  const d = await diagnose({ fetcher: ok, state: state(), proxyOwned: true, now: () => (t += 120) });
  const ids = Object.fromEntries(d.rows.map(r => [r.id, r]));
  assert.equal(ids.bridge.status, 'ok');
  assert.match(ids.bridge.fa, /203\.0\.113\.9/);
  assert.equal(ids.raw.status, 'skip');
  assert.equal(d.headlineEn, 'The browser path through the Bridge works.');
  assert.ok(!JSON.stringify(d).includes('SECRET'));
});

test('failed check is explained with the last proxy error', async () => {
  const fail = async () => { throw new TypeError('Failed to fetch'); };
  const d = await diagnose({ fetcher: fail, state: state(), proxyOwned: true, lastProxyError: 'net::ERR_PROXY_CERTIFICATE_INVALID' });
  assert.equal(d.cause, 'certificate');
  assert.equal(d.rows.find(r => r.id === 'bridge').status, 'fail');
});

test('protection off or proxy taken over is reported without fetching', async () => {
  let called = false;
  const spy = async () => { called = true; return ok(); };
  const off = await diagnose({ fetcher: spy, state: state({ enabled: false }), proxyOwned: false });
  assert.equal(off.rows.find(r => r.id === 'enabled').status, 'warn');
  const taken = await diagnose({ fetcher: spy, state: state(), proxyOwned: false });
  assert.equal(taken.rows.find(r => r.id === 'proxy').status, 'fail');
  assert.equal(called, false);
  const none = await diagnose({ fetcher: spy, state: state({ activeProfileId: null }), proxyOwned: true });
  assert.equal(none.rows[0].status, 'fail');
});

test('unsupported explicit Smart DNS request never probes or claims an active route', async () => {
  const requested=validateProfile({...profile,smartDnsChoice:'direct'},profile);
  const d=await diagnose({state:{...state(),profiles:[requested]},proxyOwned:true,
    fetcher:async()=>{throw Error('must not be called');}});
  assert.equal(d.cause,'smart_dns_unverified');
  assert.equal(d.rows.find(r=>r.id==='smart_dns').status,'fail');
  assert.ok(!d.rows.some(r=>r.id==='bridge'));
});
