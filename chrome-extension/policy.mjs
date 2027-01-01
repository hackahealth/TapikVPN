import { GROUPS } from './groups.mjs';
import { IR_DOMAINS, IR_CIDRS } from './ir-routing.mjs';

export const CHECK_URL = 'https://www.cloudflare.com/cdn-cgi/trace';
export const CHECK_HOST = 'www.cloudflare.com';
export const DEFAULTS = { schema: 2, profiles: [], activeProfileId: null, enabled: false, autoStart: false, killSwitch: true,
  mode: 'selected', groups: ['ai'], customDomains: [], iranDirect: false };

export function normalizeHost(host) {
  return String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

// Chrome's proxy API has no authenticated Tapik TLS/MUX Smart DNS acknowledgement.
// Persist explicit requests for future verified companion support, never assume them applied.
export const SMART_DNS_CHOICES = Object.freeze(['inherit', 'off', 'on', 'direct']);
export function smartDnsCapability(profile) {
  const choice = profile?.smartDnsChoice === undefined ? 'inherit' : profile.smartDnsChoice;
  if (profile && choice === 'inherit') return { choice, available: true, verified: false,
    labelFa: profile.kind === 'socks5-local' ? 'DNS برنامهٔ همراه (تأییدنشده)' : 'پیش‌فرض بریج (DNS تأییدنشده)',
    reasonFa: 'Chrome حالت واقعی DNS را از این پراکسی تأیید نمی‌کند.' };
  const labels = {off:'DNS عادی در بریج · در انتظار تأیید', on:'Smart DNS بریج · در انتظار تأیید',
    direct:'Smart DNS مستقیم · پشتیبانی‌نشده'};
  const labelFa = typeof choice === 'string' && Object.hasOwn(labels,choice) ? labels[choice] : 'درخواست DNS نامعتبر';
  return { choice, available: false, verified: false, labelFa,
    reasonFa: choice === 'direct'
      ? 'Chrome امکان تنظیم مستقل DNS هوشمند ندارد؛ برنامهٔ همراه تأییدشده هنوز متصل نیست.'
      : 'این انتخاب DNS در HTTPS/SOCKS5 قابل تأیید نیست؛ تا تأیید برنامهٔ همراه یا قابلیت معتبر بریج، مسیر محافظت‌شده بسته می‌ماند.' };
}

export function validateProfile(input, previous) {
  const name = String(input.name || '').trim();
  const host = normalizeHost(String(input.host || '').trim());
  if (!name || name.length > 80) throw Error('نام پروفایل باید بین ۱ تا ۸۰ کاراکتر باشد.');
  if (!host || /[\s/@?#;"'\\]/.test(host)) throw Error('فقط نام دامنه یا IP بریج را وارد کنید؛ بدون مسیر و پورت.');
  let url;
  try { url = new URL(`https://${host.includes(':') ? `[${host}]` : host}`); }
  catch { throw Error('دامنه یا IP نامعتبر است.'); }
  if (normalizeHost(url.hostname) !== host || url.port) throw Error('آدرس بریج نامعتبر است.');
  const port = Number(input.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('پورت باید بین ۱ و ۶۵۵۳۵ باشد.');
  const kind = input.kind || 'https';
  if (!['https', 'socks5-local'].includes(kind)) throw Error('این روش اتصال پشتیبانی نمی‌شود.');
  const username = String(input.username || '');
  const password = input.password === undefined ? String(previous?.password || '') : String(input.password);
  if (kind === 'https' && (!username || !password || username.includes(':') || /[\r\n]/.test(username + password))) {
    throw Error('نام کاربری و رمز بریج لازم است؛ نام کاربری نباید : داشته باشد.');
  }
  if (kind === 'socks5-local' && (!['127.0.0.1', '::1', 'localhost'].includes(host) || username || password)) {
    throw Error('SOCKS5 فقط روی loopback و بدون رمز پشتیبانی می‌شود؛ برنامهٔ همراه باید اجرا باشد.');
  }
  const smartDnsChoice = input.smartDnsChoice === undefined
    ? (previous?.smartDnsChoice === undefined ? 'inherit' : previous.smartDnsChoice)
    : input.smartDnsChoice;
  if (!SMART_DNS_CHOICES.includes(smartDnsChoice)) throw Error('انتخاب DNS نامعتبر است.');
  return { id: previous?.id || crypto.randomUUID(), name, host, port, kind, username, password, smartDnsChoice };
}

export function normalizeDomain(value) {
  let item = String(value).trim().toLowerCase().replace(/^\*\./, '');
  if (!item) return null;
  try {
    const url = new URL(item.includes('://') ? item : `https://${item}`);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    item = normalizeHost(url.hostname);
    if (/^[\d.]+$/.test(item)) return ipv4(item) === null ? null : item;
    if (item.includes(':')) return ipv6(item) ? item : null;
    return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(item) ? item : null;
  } catch { return null; }
}

export function validatePolicy(input) {
  if (!['full', 'selected'].includes(input.mode)) throw Error('حالت مسیریابی نامعتبر است.');
  if (!Array.isArray(input.groups) || input.groups.some(g => !Object.hasOwn(GROUPS, g))) throw Error('فهرست سرویس‌ها نامعتبر است.');
  if (!Array.isArray(input.customDomains) || input.customDomains.length > 200) throw Error('حداکثر ۲۰۰ دامنهٔ دلخواه قابل ثبت است.');
  const domains = input.customDomains.map(normalizeDomain);
  if (domains.some(x => !x)) throw Error('یکی از دامنه‌های دلخواه نامعتبر است.');
  if (input.mode === 'selected' && !input.groups.length && !domains.length) throw Error('حداقل یک سرویس یا دامنه انتخاب کنید.');
  if (input.iranDirect !== undefined && typeof input.iranDirect !== 'boolean') throw Error('گزینهٔ ایران مستقیم نامعتبر است.');
  return { mode: input.mode, groups: [...new Set(input.groups)], customDomains: [...new Set(domains)],
    iranDirect: input.iranDirect === true };
}

export function domainMatches(host, suffix) {
  return host === suffix || host.slice(-(suffix.length + 1)) === '.' + suffix;
}

function ipv4(value) {
  const parts = value.split('.');
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => (n * 256 + Number(p)) >>> 0, 0);
}

function ipv6(value) {
  if (!/^[\da-f:]+$/i.test(value)) return null;
  const halves = value.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.concat(right).some(v => !/^[\da-f]{1,4}$/i.test(v))) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  return left.concat(Array(halves.length === 2 ? missing : 0).fill('0'), right).map(v => parseInt(v, 16));
}

export function cidrMatches(host, cidr) {
  const parts = cidr.split('/'), bits = Number(parts[1]);
  if (!Number.isInteger(bits) || bits < 0) return false;
  if (!parts[0].includes(':')) {
    const a = ipv4(host), b = ipv4(parts[0]);
    if (a === null || b === null || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (a & mask) === (b & mask);
  }
  const a = ipv6(host), b = ipv6(parts[0]);
  if (!a || !b || bits > 128) return false;
  for (let i = 0, left = bits; left > 0; i++, left -= 16) {
    const mask = left >= 16 ? 65535 : (65535 << (16 - left)) & 65535;
    if ((a[i] & mask) !== (b[i] & mask)) return false;
  }
  return true;
}

export function destinations(state) {
  const domains = [CHECK_HOST, ...(state.customDomains || [])], cidrs = [];
  for (const id of state.groups || []) {
    const group = GROUPS[id];
    if (group) { domains.push(...group.domains); cidrs.push(...group.cidrs); }
  }
  return { domains: [...new Set(domains)], cidrs: [...new Set(cidrs)] };
}

export function domestic(host) {
  host = normalizeHost(host);
  return IR_DOMAINS.some(d => domainMatches(host, d)) || IR_CIDRS.some(n => cidrMatches(host, n));
}

export function shouldProxy(host, state) {
  host = normalizeHost(host);
  if (state.mode === 'full') return !(state.iranDirect === true && domestic(host));
  const { domains, cidrs } = destinations(state);
  return domains.some(d => domainMatches(host, d)) || cidrs.some(n => cidrMatches(host, n));
}

export function buildPAC(state, profile) {
  if (profile && !smartDnsCapability(profile).available) profile = null;
  // Passwords never enter the PAC. No dnsResolve/isInNet: destination names stay
  // names until the remote HTTPS proxy resolves them. No DIRECT proxy fallback.
  const proxy = profile
    ? `${profile.kind === 'https' ? 'HTTPS' : 'SOCKS5'} ${profile.host.includes(':') ? `[${profile.host}]` : profile.host}:${profile.port}`
    : 'PROXY 127.0.0.1:9'; // unreadable armed state: fail closed, never clear protection
  const { domains, cidrs } = destinations(state);
  return `// TapikVPN: locally bundled policy; never sends destination DNS from PAC.\n` +
    [normalizeHost, domainMatches, ipv4, ipv6, cidrMatches].map(f => f.toString()).join('\n') +
    `\nfunction FindProxyForURL(url, host) {\n` +
    ` host = normalizeHost(host);\n` +
    (!profile ? ` return ${JSON.stringify(proxy)};\n` :
    state.mode === 'full' ? (state.iranDirect === true
      // Opt-in only: domestic names (and IP-literal hosts in domestic ranges) go DIRECT, everything else to Bridge.
      ? ` var dom = ${JSON.stringify(IR_DOMAINS)}; var domNets = ${JSON.stringify(IR_CIDRS)};\n` +
        ` for (var i=0;i<dom.length;i++) if (domainMatches(host,dom[i])) return "DIRECT";\n` +
        ` for (var j=0;j<domNets.length;j++) if (cidrMatches(host,domNets[j])) return "DIRECT";\n` +
        ` return ${JSON.stringify(proxy)};\n`
      : ` return ${JSON.stringify(proxy)};\n`) :
      ` var domains = ${JSON.stringify(domains)}; var nets = ${JSON.stringify(cidrs)};\n` +
      ` for (var i=0;i<domains.length;i++) if (domainMatches(host,domains[i])) return ${JSON.stringify(proxy)};\n` +
      ` for (var j=0;j<nets.length;j++) if (cidrMatches(host,nets[j])) return ${JSON.stringify(proxy)};\n` +
      ` return "DIRECT";\n`) + `}\n`;
}

export function proxyConfig(state, profile) {
  return { mode: 'pac_script', pacScript: { data: buildPAC(state, profile), mandatory: true } };
}
