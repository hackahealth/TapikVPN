// Presentation-only explanation of existing verified browser/native capabilities.
// Never infer provider identity or a policy grant from a route name.
import {smartDnsCapability} from './policy.mjs';
import {editorContext} from './service-policy.mjs';

export function activeConnectionView(state) {
  const profile=state?.profiles?.find(p=>p.id===state.activeProfileId);
  if (!profile) return {
    heading:'هیچ بریجی انتخاب نشده', transport:'ابتدا یک پروفایل بسازید.',
    companion:'برنامهٔ همراه تأیید نشده.', canEdit:false, canSaveDns:false,
    dns:'تنظیم DNS در دسترس نیست.', dnsChoice:'inherit'
  };
  const cap=smartDnsCapability(profile);
  const selected=state.mode==='selected';
  const scope=selected?'فقط سرویس‌های منتخب Chrome (سایر سایت‌ها مسیر عادی دارند)':'کل مرورگر Chrome';
  const checked=state.enabled && state.proxyOwned && state.status?.phase==='connected';
  const local=profile.kind==='socks5-local';
  const eligible=editorContext(state).eligible;
  const companion=local ? (eligible
    ? (checked?'آدرس پراکسی محلی پاسخ داده؛ نوع/حساب همراه فقط پس از بررسی جداگانهٔ معتبر مشخص می‌شود.':
               'برنامهٔ همراه لینوکس هنوز از روی این نشست تأیید نشده؛ ویرایش فقط با پاسخ معتبر همراه ممکن است.')
    : 'فقط همراه لینوکسِ ثبت‌شده روی 127.0.0.1:1024–65535 امکان بررسی حساب و ویرایش مسیرها را دارد.')
    : 'HTTPS مستقل، فهرست مجوزهای خروجی یا سیاست هر سرویس را به Chrome نمی‌دهد.';
  const heading=checked ? (local?'پراکسی محلی پاسخ داده':'پراکسی HTTPS بریج پاسخ داده') : (local?'پراکسی محلی انتخاب شده':'پراکسی HTTPS بریج انتخاب شده');
  return {
    heading, transport:(local?'SOCKS5 محلی بدون احراز هویت Chrome':'HTTPS به ورودی بریج')+' · '+scope,
    companion, canEdit:eligible, canSaveDns:true,
    dns:cap.available ? cap.reasonFa+' انتخاب مسیر Smart DNS هر گروه جداگانه در همراه انجام می‌شود.' :
      'درخواست DNS ذخیره شده ولی تأیید نشده است. ترافیک محافظت‌شده از این انتخاب عبور نمی‌کند. '+cap.reasonFa,
    dnsChoice:cap.choice,
  };
}

export function dnsPreferenceRequest(profile,choice) {
  if (!profile || !['inherit','off','on','direct'].includes(choice)) throw Error('پروفایل یا انتخاب DNS نامعتبر است.');
  // Bind the request to the exact selected identity+previous choice; the
  // controller only edits this preference, not saved credentials/profile data.
  const {id,kind,host,port,username}=profile;
  return {type:'setDnsPreference',confirmed:true,id,kind,host,port,username,
    previous:profile.smartDnsChoice??'inherit',choice};
}
