import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { DEFAULTS, validateProfile, validatePolicy, normalizeDomain, buildPAC, shouldProxy, cidrMatches } from '../policy.mjs';

const profile = validateProfile({ name:'Bridge', host:'bridge.example.com', port:443, username:'user', password:'SECRET' });
const selected = { ...DEFAULTS, groups:['ai'], mode:'selected' };
function decide(state, host, target = profile) {
  const context = vm.createContext({});
  vm.runInContext(buildPAC(state,target), context);
  return context.FindProxyForURL(`https://${host}/`,host);
}

test('AI/Gemini covers Google identity, APIs, static dependencies and subdomains', () => {
  for (const host of ['gemini.google.com','accounts.google.com','oauth2.googleapis.com','www.gstatic.com','lh3.googleusercontent.com','notebooklm.google','chatgpt.com','cdn.claude.ai']) {
    assert.equal(decide(selected,host),'HTTPS bridge.example.com:443',host);
  }
});
test('suffix matching cannot be fooled by unrelated domains', () => {
  for (const host of ['notgoogle.com','google.com.evil.test','googleapis.com.attacker.test','example.com']) assert.equal(decide(selected,host),'DIRECT');
});
test('full browser has no DIRECT result or fallback', () => {
  const state={...selected,mode:'full'};
  for (const host of ['example.com','127.0.0.1','2001:db8::1']) assert.equal(decide(state,host),'HTTPS bridge.example.com:443');
  assert.ok(!buildPAC(state,profile).includes('DIRECT'));
});
test('selected destinations do not have a DIRECT fallback', () => {
  assert.ok(!decide(selected,'gemini.google.com').includes('DIRECT'));
  assert.equal(decide(selected,'www.cloudflare.com'),'HTTPS bridge.example.com:443');
});
test('PAC does not invoke local DNS and never contains passwords', () => {
  const pac=buildPAC(selected,profile);
  for (const fragment of ['SECRET','dnsResolve(','isInNet(','isResolvable(']) assert.ok(!pac.includes(fragment));
});
test('Instagram/Telegram selections and literal IPv4/IPv6 ranges', () => {
  const state={...selected,groups:['meta','telegram']};
  for (const host of ['www.instagram.com','static.cdninstagram.com','web.telegram.org','149.154.167.99','2001:b28:f23c::1']) assert.ok(decide(state,host).startsWith('HTTPS'),host);
  assert.equal(decide(state,'gemini.google.com'),'DIRECT');
});
test('CIDR boundaries and invalid prefixes', () => {
  assert.ok(cidrMatches('192.0.2.255','192.0.2.0/24'));
  assert.ok(!cidrMatches('192.0.3.0','192.0.2.0/24'));
  assert.ok(cidrMatches('2001:db8::1','2001:db8::/32'));
  assert.ok(!cidrMatches('2001:db9::1','2001:db8::/32'));
  assert.ok(!cidrMatches('192.0.2.1','192.0.2.0/33'));
  assert.ok(!cidrMatches('::1','::/129'));
});
test('normalize custom domains and reject credentials/invalid input', () => {
  assert.equal(normalizeDomain('https://Example.COM/path'),'example.com');
  assert.equal(normalizeDomain('*.example.com'),'example.com');
  assert.equal(normalizeDomain('https://user:pw@example.com'),null);
  assert.equal(normalizeDomain('bad site'),null);
  assert.equal(normalizeDomain('999.1.1.1'),null);
});
test('reject PAC injection and unsupported profile protocols', () => {
  for (const host of ['host; DIRECT','x/evil','host\nDIRECT','user@host','host:443']) assert.throws(()=>validateProfile({...profile,host}));
  assert.throws(()=>validateProfile({...profile,kind:'wireguard'}));
  assert.throws(()=>validateProfile({...profile,port:0}));
});
test('SOCKS5 requires local helper and cannot silently accept auth', () => {
  const local=validateProfile({name:'Local',kind:'socks5-local',host:'127.0.0.1',port:10808});
  assert.equal(decide(selected,'gemini.google.com',local),'SOCKS5 127.0.0.1:10808');
  assert.throws(()=>validateProfile({...local,host:'remote.example'}));
  assert.throws(()=>validateProfile({...local,username:'user',password:'pw'}));
});
test('no active profile fails closed rather than clearing the proxy', () => {
  assert.equal(decide(selected,'example.com',null),'PROXY 127.0.0.1:9');
});
test('policy requires a nonempty selected service set and valid groups', () => {
  assert.throws(()=>validatePolicy({mode:'selected',groups:[],customDomains:[]}));
  assert.throws(()=>validatePolicy({...selected,groups:['unknown'],customDomains:[]}));
  assert.ok(shouldProxy('api.custom.test',{...selected,customDomains:['custom.test']}));
});
test('Iran direct is opt-in, full mode only, and sends only domestic names DIRECT', () => {
  const full = { ...selected, mode:'full' };
  assert.equal(validatePolicy({ ...full }).iranDirect, false);
  assert.throws(() => validatePolicy({ ...full, iranDirect:'yes' }));
  assert.equal(decide(full,'www.digikala.com'),'HTTPS bridge.example.com:443');
  const on = { ...full, iranDirect:true };
  for (const host of ['shaparak.ir','www.digikala.com','aparat.com']) {
    assert.equal(decide(on,host),'DIRECT',host);
    assert.equal(shouldProxy(host,on),false,host);
  }
  for (const host of ['google.com','ir.example.com','digikala.com.evil.test','notaparat.com']) {
    assert.equal(decide(on,host),'HTTPS bridge.example.com:443',host);
    assert.equal(shouldProxy(host,on),true,host);
  }
  // selected-services mode is unchanged by the switch
  assert.equal(decide({ ...selected, iranDirect:true },'shaparak.ir'),'DIRECT');
  assert.equal(decide({ ...selected, iranDirect:true },'claude.ai'),'HTTPS bridge.example.com:443');
});

test('unverified DNS choices persist as requests but all protected modes fail closed', () => {
  for (const smartDnsChoice of ['off','on','direct']) {
    const candidate=validateProfile({...profile,smartDnsChoice,verified:true},profile);
    assert.equal(candidate.smartDnsChoice,smartDnsChoice);
    assert.equal(candidate.verified,undefined);
    for (const state of [selected,{...selected,mode:'full',iranDirect:true}]) {
      assert.equal(decide(state,'gemini.google.com',candidate),'PROXY 127.0.0.1:9');
      assert.equal(decide(state,'shaparak.ir',candidate),'PROXY 127.0.0.1:9');
      assert.ok(!buildPAC(state,candidate).includes('DIRECT'));
      assert.ok(!buildPAC(state,candidate).includes('SECRET'));
    }
  }
  assert.equal(validateProfile({name:'Legacy',host:'bridge.example.com',port:443,username:'u',password:'p'}).smartDnsChoice,'inherit');
  assert.throws(()=>validateProfile({...profile,smartDnsChoice:null}));
  assert.throws(()=>validateProfile({...profile,smartDnsChoice:'verified'}));
});
