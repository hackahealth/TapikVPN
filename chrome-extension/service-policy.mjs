// Only the registered, user-started Linux companion handles these messages.
// Nothing in this module changes PAC, proxy, DNS, a running MUX or browser storage.
import {HOST} from './account-inspection.mjs';
import {smartDnsCapability} from './policy.mjs';
const id = s => typeof s === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(s);
const token = s => typeof s === 'string' && /^[0-9a-f]{32}$/.test(s);
const choices = xs => Array.isArray(xs) && xs.length > 0 && xs.length <= 128 &&
  xs.every(id) && new Set(xs).size === xs.length && xs.includes('block');
export function routeChoiceLabel(id) {
  if (id==='block') return 'مسدود — بدون مسیر جایگزین';
  if (id==='direct') return 'مستقیم از خود بریج';
  if (id==='smartdns') return 'Smart DNS بریج، محدود به گروه مجاز';
  return id+' · مسیر ثبت‌شده توسط مدیر';
}

const nonce = () => [...crypto.getRandomValues(new Uint8Array(16))].map(x=>x.toString(16).padStart(2,'0')).join('');
// Do not require a successful web health probe to configure the block-only
// edit session. Actual authority comes from the live same-UID companion and its
// authenticated MUX, not from a web check, Chrome state or a profile filename.
export function editorContext(state) {
  const p=state?.profiles?.find(v=>v.id===state.activeProfileId);
  const eligible=Boolean(p?.kind==='socks5-local' && p.host==='127.0.0.1' &&
    Number.isInteger(p.port) && p.port>=1024 && p.port<=65535);
  return {eligible,port:p?.port,key:JSON.stringify([eligible,p?.id,p?.host,p?.port])};
}
export function parseEditor(reply, request) {
  const cat = reply?.catalog;
  if (reply?.status !== 'catalog' || reply.version !== 1 || reply.port !== request.port || reply.nonce !== request.nonce ||
      !token(reply.token) || cat?.version !== 1 || cat.enabled !== true || !Array.isArray(cat.groups) || cat.groups.length > 32 ||
      !choices(cat.default_routes)) throw Error('unsupported service catalog');
  const ids = new Set();
  for (const g of cat.groups) {
    if (!id(g?.id) || ids.has(g.id) || typeof g.label !== 'string' || !g.label || g.label.length>120 ||
        /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/u.test(g.label) || !choices(g.routes)) throw Error('invalid group');
    ids.add(g.id);
  }
  return {token:reply.token,groups:cat.groups.map(g=>({id:g.id,label:g.label,routes:[...g.routes]})),defaults:[...cat.default_routes]};
}
async function send(api, req) {
  let timer;
  try {
    return await Promise.race([api.runtime.sendNativeMessage(HOST,req),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('timeout')),10000);})]);
  } finally {clearTimeout(timer);}
}
export async function inspectEditor(api, context) {
  if (!context?.eligible || !await api.permissions.request({permissions:['nativeMessaging']})) throw Error('no companion permission');
  const req={version:1,action:'inspect_service_policy',nonce:nonce(),port:context.port};
  return parseEditor(await send(api,req),req);
}
export function makePolicy(editor, pairs, other) {
  const assigned = new Map(pairs);
  if (pairs.length!==editor.groups.length || assigned.size!==editor.groups.length || !editor.defaults.includes(other) ||
      !editor.groups.every(g => g.routes.includes(assigned.get(g.id)))) throw Error('selection is not granted');
  return {version:1,groups:Object.fromEntries(assigned),default:other};
}
export async function stageEditor(api,context,editor,pairs,other) {
  if (!context?.eligible || !token(editor?.token) || !await api.permissions.contains({permissions:['nativeMessaging']})) throw Error('no companion permission');
  const req={version:1,action:'stage_service_policy',port:context.port,nonce:nonce(),token:editor.token,policy:makePolicy(editor,pairs,other)};
  const reply=await send(api,req);
  if (reply?.version!==1 || reply.port!==req.port || reply.nonce!==req.nonce || reply.status!=='staged') throw Error('not staged');
}

// DOM methods only: a server-supplied label is text, never markup.
export function bindPolicyPanel(doc, api, current, refresh, confirmStage) {
  const el=id=>doc.getElementById(id);
  const open=el('openPolicy'), box=el('policyForm'), rows=el('policyRows'), save=el('stagePolicy'), note=el('policyNote'), blockAll=el('blockAllPolicy');
  let key='', serial=0, editor=null, fields=[], other, timer, busy=false;
  function reset() {clearTimeout(timer);editor=null;fields=[];other=null;rows.replaceChildren();box.hidden=true;}
  function sync(context) {
    if (context.key!==key) {key=context.key;serial++;reset();busy=false;note.textContent='';}
    open.disabled=busy||!context.eligible;
    open.hidden=!context.eligible;
  }
  function select(label, options) {
    const row=doc.createElement('label'), sel=doc.createElement('select');
    row.append(doc.createTextNode(label+' '),sel);
    for(const id of options) {const opt=doc.createElement('option'); opt.value=id;opt.textContent=routeChoiceLabel(id);sel.append(opt);}
    sel.value='block'; rows.append(row); return sel;
  }
  if(blockAll) blockAll.addEventListener('click',()=>{
    if(!editor||busy)return;
    for(const [,field] of fields)field.value='block';
    other.value='block';
    note.textContent='همهٔ گروه‌ها مسدود انتخاب شدند. برای هر گروه فقط مسیر مجاز فهرست‌شده را انتخاب کنید.';
  });
  open.addEventListener('click',async()=>{
    const ctx=current(); if (!ctx?.eligible||busy) return;
    const generation=++serial;reset();busy=true;sync(ctx);note.textContent='در حال دریافت مجوزهای مسیریابی از بریج…';
    try {
      const loaded=await inspectEditor(api,ctx);
      const refreshed=await refresh();
      if(generation!==serial || refreshed.key!==ctx.key) return;
      editor=loaded;
      fields=editor.groups.map(g=>[g.id,select(g.label,g.routes)]);
      other=select('سایر مقصدهای مجاز',editor.defaults);box.hidden=false;
      note.textContent='مجوزهای همین نشست تأیید شدند. Smart DNS فقط اگر در فهرست گروه باشد قابل انتخاب است؛ اگر مدیر شکن را تنظیم کرده باشد، همین گزینه از آن استفاده می‌کند. نام ارائه‌دهنده اینجا تأیید نمی‌شود. در نشست ویرایش ترافیک همراه مسدود است.';
      timer=setTimeout(()=>{if(generation===serial){reset();note.textContent='مهلت ویرایش گذشت؛ مسیرها را دوباره بخوانید.';}},115000);
    } catch {if(generation===serial)note.textContent='ویرایش در دسترس نیست؛ همراه لینوکس را با گزینهٔ --chrome-service-policy edit اجرا و مجوزهای حساب را بررسی کنید.';}
    finally {if(generation===serial){busy=false;sync(current());}}
  });
  save.addEventListener('click',async()=>{
    const ctx=current();if(!ctx?.eligible||!editor||busy)return;
    const gen=serial, draft=editor, pairs=fields.map(([id,field])=>[id,field.value]), sel=other.value;
    if(!confirmStage('این انتخاب برای همین حساب ذخیره شود؟ مسیر نشست فعلی عوض نمی‌شود. پس از اتصال مجدد، همهٔ برنامه‌های متصل به این پورت از این سیاست استفاده می‌کنند.'))return;
    busy=true;sync(ctx);reset();note.textContent='در حال ثبت انتخاب…';
    try {
      const refreshed=await refresh();if(gen!==serial||refreshed.key!==ctx.key)return;
      await stageEditor(api,refreshed,draft,pairs,sel);
      if(gen===serial)note.textContent='ذخیره شد، نه فعال. همراه لینوکس را با همان حساب و پورت و گزینهٔ --chrome-service-policy apply دوباره اجرا کنید. برای استفاده از سیاست همراه، DNS پروفایل Chrome باید روی پیش‌فرض همراه باشد؛ خود Chrome هیچ تغییر خودکاری نمی‌دهد.';
    } catch {if(gen===serial)note.textContent='ثبت تأیید نشد؛ مسیرهای مجاز را دوباره دریافت کنید. نشست فعلی تغییری نکرده است.';}
    finally {if(gen===serial){busy=false;sync(current());}}
  });
  return sync;
}

// Presentation-only explanation of existing verified browser/native capabilities.
// Never infer provider identity or a policy grant from a route name.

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
