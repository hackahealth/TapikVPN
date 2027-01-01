// Network doctor for the Chrome client (roadmap phase 4.3). Chrome gives an extension no raw sockets,
// so DNS poisoning, SNI/DPI, ports, QUIC and MTU cannot be measured here: those rows say so and point to
// the Windows/Linux/Android doctor. What Chrome can tell is whether the check request passes the
// Bridge, how long it takes, and what Chrome's proxy error means.
import { CHECK_URL, smartDnsCapability } from './policy.mjs';

const ERRORS = [
  [/ERR_PROXY_CONNECTION_FAILED|ERR_SOCKS_CONNECTION_FAILED/, 'unreachable',
    'بریج در دسترس نیست: پورت بسته است، سرور خاموش است یا اپراتور آدرس را مسدود کرده.',
    'The Bridge is unreachable: port closed, server down or the address is blocked.'],
  [/ERR_PROXY_CERTIFICATE_INVALID|ERR_CERT_|ERR_SSL_/, 'certificate',
    'گواهی TLS بریج (پورت ۸۴۴۴) پذیرفته نشد: در پنل بریج وضعیت گواهی خودکار را ببینید.',
    'The Bridge TLS certificate (port 8444) was rejected: check the automatic certificate in the Bridge panel.'],
  [/ERR_PROXY_AUTH|ERR_INVALID_AUTH|407/, 'login',
    'نام کاربری یا رمز بریج پذیرفته نشد.', 'The Bridge username or password was rejected.'],
  [/ERR_TUNNEL_CONNECTION_FAILED/, 'tunnel',
    'بریج اتصال را رد کرد: کاربر منقضی، سهمیه تمام یا مقصد برای این کاربر مجاز نیست.',
    'The Bridge refused the tunnel: user expired, quota used up or the destination is not allowed.'],
  [/ERR_CONNECTION_RESET|ERR_CONNECTION_CLOSED|ERR_EMPTY_RESPONSE/, 'reset',
    'اتصال وسط کار قطع شد (احتمالاً DPI): پروفایل دیگر یا کلاینت ویندوز/اندروید با تقسیم ClientHello را امتحان کنید.',
    'The connection was cut mid-way (likely DPI): try another profile or the Windows/Android client with ClientHello splitting.'],
  [/ERR_TIMED_OUT|ERR_CONNECTION_TIMED_OUT|TimeoutError|AbortError|timed out/i, 'timeout',
    'بریج در زمان مجاز پاسخ نداد: مسیر کند یا مسدود است.', 'The Bridge did not answer in time: the path is slow or blocked.'],
  [/ERR_NAME_NOT_RESOLVED|ERR_NAME_RESOLUTION_FAILED/, 'dns',
    'نام بریج resolve نشد: در پروفایل به‌جای نام از IP بریج استفاده کنید.',
    'The Bridge name did not resolve: use the Bridge IP in the profile.'],
  [/ERR_INTERNET_DISCONNECTED|ERR_NETWORK_CHANGED|ERR_ADDRESS_UNREACHABLE/, 'offline',
    'اینترنت دستگاه قطع است یا شبکه عوض شد.', 'This device is offline or the network changed.'],
];

export const RAW_ONLY = ['dns', 'dpi', 'ports', 'quic', 'pmtu'];

export function explainError(text = '') {
  const value = String(text);
  for (const [pattern, cause, fa, en] of ERRORS) if (pattern.test(value)) return { cause, fa, en };
  return { cause: 'unknown', fa: 'خطای ناشناخته: ' + value.slice(0, 120), en: 'Unknown error: ' + value.slice(0, 120) };
}

const row = (id, status, fa, en) => ({ id, status, fa, en });

export async function diagnose({ fetcher, state, proxyOwned, lastProxyError = '', now = () => Date.now(), timeoutMs = 8000 }) {
  const rows = [];
  const profile = state.profiles.find(p => p.id === state.activeProfileId);
  if (!profile) rows.push(row('profile', 'fail', 'پروفایل فعالی انتخاب نشده.', 'No active profile.'));
  else rows.push(row('profile', 'ok', `پروفایل: ${profile.name} (${profile.kind?.toUpperCase() || ''} ${profile.host}:${profile.port})`,
    `Profile: ${profile.name} (${profile.kind?.toUpperCase() || ''} ${profile.host}:${profile.port})`));
  if (!state.enabled) rows.push(row('enabled', 'warn', 'حفاظت خاموش است؛ برای سنجش مسیر بریج آن را روشن کنید.', 'Protection is off; turn it on to test the Bridge path.'));
  else if (!proxyOwned) rows.push(row('proxy', 'fail', 'پراکسی Chrome در کنترل افزونهٔ دیگری است.', 'Another extension controls the Chrome proxy.'));
  let cause = null;
  if (profile && !smartDnsCapability(profile).available) {
    cause = 'smart_dns_unverified';
    rows.push(row('smart_dns', 'fail', smartDnsCapability(profile).reasonFa,
      'Explicit Smart DNS/normal choice cannot be verified by this proxy interface; no probe performed.'));
  } else if (profile && state.enabled && proxyOwned) {
    const start = now();
    try {
      const response = await fetcher(CHECK_URL, { cache: 'no-store', credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
      const ms = now() - start;
      if (!response.ok) throw Error(`HTTP ${response.status}`);
      const ip = /^ip=([a-fA-F\d:.]+)$/m.exec(await response.text())?.[1];
      rows.push(row('bridge', ms > 3000 ? 'warn' : 'ok',
        `درخواست بررسی از بریج عبور کرد (${ms} ms${ip ? '، IP خروجی ' + ip : ''}).`,
        `The check request passed the Bridge (${ms} ms${ip ? ', exit IP ' + ip : ''}).`));
    } catch (error) {
      const e = explainError(`${error?.name || ''} ${error?.message || error} ${lastProxyError}`);
      cause = e.cause;
      rows.push(row('bridge', 'fail', e.fa, e.en));
    }
  }
  if (lastProxyError && cause === null) {
    const e = explainError(lastProxyError);
    rows.push(row('last_error', 'warn', 'آخرین خطای پراکسی: ' + e.fa, 'Last proxy error: ' + e.en));
  }
  rows.push(row('raw', 'skip',
    'DNS مسموم، DPI روی SNI، پورت‌ها، QUIC و MTU در Chrome قابل سنجش نیست (افزونه سوکت خام ندارد). از «عیب‌یابی شبکه» در کلاینت ویندوز، لینوکس یا اندروید استفاده کنید.',
    'DNS poisoning, SNI DPI, ports, QUIC and MTU cannot be measured in Chrome (no raw sockets). Use Network diagnostics in the Windows, Linux or Android client.'));
  const failed = rows.some(r => r.status === 'fail');
  return { rows, cause, checkedAt: now(),
    headlineFa: failed ? 'اتصال مرورگر به بریج مشکل دارد.' : 'مسیر مرورگر از بریج سالم است.',
    headlineEn: failed ? 'The browser cannot use the Bridge.' : 'The browser path through the Bridge works.' };
}
