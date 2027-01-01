// Read-only one-shot snapshot. Never use this response to activate a route,
// change DNS, choose an upstream, unlock a gate or assert Chrome used it.
export const HOST = 'ir.tapik.bridge_account';
export function accountContext(state) {
  const p = state.profiles.find(v => v.id === state.activeProfileId);
  const eligible = Boolean(p && p.kind === 'socks5-local' && p.host === '127.0.0.1' &&
    Number.isInteger(p.port) && p.port >= 1024 && p.port <= 65535 &&
    state.enabled && state.proxyOwned && state.status?.phase === 'connected');
  const kind = !p ? 'none' : p.kind === 'https' ? 'https' : eligible ? 'local' : 'inactive';
  return {eligible, key:JSON.stringify([kind,p?.id,p?.host,p?.port,state.enabled,state.status?.phase]), port:p?.port,
    note:kind === 'https' ? 'پراکسی HTTPS کروم فهرست مسیرها، حجم و اعتبار حساب را گزارش نمی‌کند؛ این اطلاعات در کلاینت بومی قابل بررسی است.' :
    eligible ? 'برای دیدن مسیرها و سهمیهٔ حساب، همراه لینوکس باید روی همین پورت فعال و رابط بومی آن نصب شده باشد.' :
    'بررسی حساب فقط با همراه لینوکسِ متصل روی 127.0.0.1 در دسترس است.'};
}
const bound = n => n === null || (Number.isSafeInteger(n) && n >= 0);
export function parseSnapshot(reply, nonce, port, now) {
  if (reply?.version !== 1 || reply.nonce !== nonce || reply.port !== port || reply.status !== 'snapshot' ||
      !Number.isSafeInteger(reply.observed_at) || reply.observed_at > now || now-reply.observed_at > 15) return null;
  const a = reply.account, c = a?.route_catalog;
  if (!bound(a?.remaining_bytes) || !bound(a?.days_remaining) || c?.version !== 1 || typeof c.bridge_default_allowed !== 'boolean' ||
      typeof c.smart_dns_choice !== 'boolean' || !Array.isArray(c.routes) || c.routes.length > 64) return null;
  const seen = new Set(), rows=[];
  for (const r of c.routes) {
    if (!r || typeof r.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(r.id) || r.id === 'block' || seen.has(r.id) ||
        !['direct','tor','socks5'].includes(r.kind) || !['tcp-ip-only','tcp-ip-tor-domain'].includes(r.transport) ||
        typeof r.available !== 'boolean') return null;
    seen.add(r.id);
    rows.push({id:r.id, transport:r.transport, label: r.provider === 'openvpn-sidecar' && r.kind === 'socks5' ? 'OpenVPN' :
      ({direct:'مستقیم',tor:'Tor',socks5:'SOCKS5'})[r.kind], availability: !r.available || r.health === 'unavailable' ? 'در دسترس نیست' :
      r.health === 'ready' ? 'آماده' : 'سلامت بررسی نشده'});
  }
  return {remaining:a.remaining_bytes, days:a.days_remaining, rows, defaultAllowed:c.bridge_default_allowed,
    smartDns:c.smart_dns_choice, observed_at:reply.observed_at};
}
export async function inspectAccount(api, context) {
  if (!context?.eligible || !await api.permissions.request({permissions:['nativeMessaging']})) return null;
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map(x=>x.toString(16).padStart(2,'0')).join('');
  // Linux registered host name is fixed; no web requests or arbitrary commands.
  let timer;
  try {
    const reply = await Promise.race([
      api.runtime.sendNativeMessage(HOST,{version:1,action:'inspect_account',port:context.port,nonce}),
      new Promise(resolve => { timer=setTimeout(()=>resolve(null),8000); })
    ]);
    return parseSnapshot(reply,nonce,context.port,Math.floor(Date.now()/1000));
  } finally { clearTimeout(timer); }
}
const num = n => n.toLocaleString('fa-IR');
export function formatAccount(a) {
  const volume = a.remaining === null ? 'نامحدود' : a.remaining < 1048576 ? num(a.remaining)+' بایت' :
    num(Math.floor(a.remaining/1048576))+' MiB';
  const rows = a.rows.map(r=>r.id+' · '+r.label+' · '+r.availability+' · '+(r.transport==='tcp-ip-tor-domain'?'TCP دامنهٔ مجاز و IP':'TCP مقصد عددی؛ در Chrome به‌تنهایی تأیید نشده'));
  if (a.defaultAllowed) rows.unshift('مسیر پیش‌فرض بریج مجاز است');
  if (a.smartDns) rows.push('انتخاب DNS هوشمند روی بریج مجاز است؛ فعال بودن شکن یا مسیر فعلی تأیید نشده.');
  if (!rows.length) rows.push('هیچ گزینه‌ای برای این حساب اعلام نشده است.');
  return {rows, metrics:'حجم باقی‌مانده: '+volume+' | اعتبار: '+(a.days === null ? 'بدون انقضا' : num(a.days)+' روز')};
}
