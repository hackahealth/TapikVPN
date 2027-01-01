import { accountContext, inspectAccount, formatAccount } from './account-inspection.mjs';
import { bindPolicyPanel, editorContext } from './service-policy.mjs';
import { smartDnsCapability } from './policy.mjs';
import { activeConnectionView,dnsPreferenceRequest } from './connection-view.mjs';
const $ = id => document.getElementById(id);
const labels = { ai: 'AI / Gemini', meta: 'Instagram / Meta', telegram: 'Telegram', youtube: 'YouTube', x: 'X' };
let state, busy = false, preferenceKey='';
const policyPanel = bindPolicyPanel(document,chrome,()=>editorContext(state),async()=>{
  const latest=await message({type:'state'});render(latest);return editorContext(latest);
},text=>confirm(text));
let ctxKey = '', accountSerial = 0, accountBusy = false, clearTimer;
function clearAccount(note) {
  clearTimeout(clearTimer);
  $('accountResult').hidden = true; $('accountMetrics').textContent = '';
  $('accountRoutes').replaceChildren(); $('accountNote').textContent = note;
}
function accountPanel(next) {
  const context = accountContext(next); policyPanel(editorContext(next));
  if (context.key !== ctxKey) {
    ctxKey = context.key; accountSerial++; accountBusy = false; clearAccount(context.note);
  }
  $('readAccount').disabled = busy || accountBusy || !context.eligible;
}
$('readAccount').addEventListener('click', async () => {
  if (!state || busy || accountBusy) return;
  const context = accountContext(state);
  if (!context.eligible) return;
  const serial = ++accountSerial;
  accountBusy = true; accountPanel(state); clearAccount('در حال دریافت از برنامهٔ همراه…');
  try {
    // Permission request must run during this explicit user gesture.
    const data = await inspectAccount(chrome, context);
    const current = await message({type:'state'}); render(current);
    if (serial !== accountSerial || accountContext(current).key !== context.key) return;
    if (!data) { clearAccount('اطلاعات تأیید نشد. همراه لینوکس، مجوز افزونه و پشتیبانی بریج از فهرست مسیرها را بررسی کنید.'); return; }
    const display = formatAccount(data);
    $('accountMetrics').textContent = display.metrics;
    $('accountRoutes').replaceChildren(...display.rows.map(t => {const li=document.createElement('li'); li.textContent=t; return li;}));
    $('accountResult').hidden = false;
    $('accountNote').textContent = 'وضعیت در ' + new Date(data.observed_at*1000).toLocaleTimeString('fa-IR') +
      ' از همراه محلی خوانده شد. این فهرست فقط نمایشی است؛ برای تنظیم خروجی هر سرویس، بخش جداگانهٔ پایین را ببینید.';
    clearTimer = setTimeout(() => clearAccount('اعتبار نمایش تمام شد؛ برای وضعیت تازه، حساب را دوباره بررسی کنید.'),
      Math.max(0, data.observed_at*1000+20000-Date.now()));
  } catch { if (serial === accountSerial) clearAccount('دسترسی به وضعیت حساب تأیید نشد.'); }
  finally { if (serial === accountSerial) {accountBusy=false; accountPanel(state);} }
});

async function message(data) {
  const reply = await chrome.runtime.sendMessage(data);
  if (!reply?.ok) throw Error(reply?.error || 'ارتباط با افزونه برقرار نشد.');
  return reply.state;
}
function render(next) {
  state = next; accountPanel(next);
  const profile = state.profiles.find(p => p.id === state.activeProfileId);
  const phase = state.enabled ? state.status.phase : 'idle';
  const view=activeConnectionView(state);
  $('transportState').textContent=view.transport;
  $('companionState').textContent=view.companion;
  $('dnsPreferenceNote').textContent=view.dns;
  const prefkey=JSON.stringify([profile?.id,profile?.host,profile?.port,profile?.kind,view.dnsChoice]);
  if(prefkey!==preferenceKey){preferenceKey=prefkey;$('dnsPreference').value=view.dnsChoice;}
  $('dnsPreference').disabled=busy||!view.canSaveDns;
  $('saveDnsPreference').disabled=busy||!view.canSaveDns||$('dnsPreference').value===view.dnsChoice;
  $('companionGuide').hidden=!view.canEdit;
  $('hero').className = 'hero ' + (phase === 'connected' ? 'connected' : ['blocked','conflict'].includes(phase) ? 'blocked' : '');
  $('statusTitle').textContent = ({ connected: view.heading, blocked: 'ترافیک محافظت‌شده مسدود است', conflict: 'حفاظت تأیید نیست', checking: 'در حال بررسی اتصال…', armed: 'حفاظت برقرار است', idle: 'آمادهٔ اتصال' })[phase] || 'در حال بررسی…';
  $('statusDetail').textContent = profile ? `${profile.name} · ${smartDnsCapability(profile).labelFa}` : 'ابتدا یک پروفایل بسازید';
  $('alwaysOn').textContent = state.enabled ? (state.autoStart ? 'همیشه‌روشن · شروع خودکار' : 'حفاظت این نشست') : 'حفاظت خاموش';
  $('powerHint').textContent = state.enabled ? 'قطع حفاظت مرورگر' : 'فعال کردن حفاظت مرورگر';
  $('power').disabled = busy || (!profile && !state.enabled);
  $('profiles').replaceChildren();
  if (!state.profiles.length) $('profiles').append(new Option('از بخش پروفایل‌ها بریج اضافه کنید', ''));
  for (const p of state.profiles) $('profiles').append(new Option(p.name, p.id, false, p.id === state.activeProfileId));
  $('selectedMode').classList.toggle('active', state.mode === 'selected');
  $('fullMode').classList.toggle('active', state.mode === 'full');
  $('groups').classList.toggle('hidden', state.mode !== 'selected');
  for (const [id] of Object.entries(labels)) $(`group-${id}`).checked = state.groups.includes(id);
  $('checkMessage').textContent = state.enabled ? state.status.message || 'مسیر بررسی از بریج عبور می‌کند.' : 'مرورگر در مسیر عادی سیستم است.';
  $('ip').textContent = state.enabled && state.status.ip ? `Check IP: ${state.status.ip}` : '';
  $('check').disabled = busy || !state.enabled;
  $('diagnose').disabled = busy;
  const d = state.diagnosis;
  $('diagHeadline').textContent = d ? d.headlineFa : '';
  $('diagRows').replaceChildren(...(d ? d.rows : []).map(r => {
    const li = document.createElement('li'); li.className = 'diag-' + r.status; li.textContent = r.fa; return li;
  }));
  $('autoStart').checked = state.autoStart;
  $('killSwitch').checked = state.killSwitch;
  $('autoStart').disabled = busy || !profile;
  $('killSwitch').disabled = busy;
  $('startupNote').textContent = state.killSwitchEngaged ? 'قفل شبکه بسته است؛ پس از تأیید بریج باز می‌شود.' :
    state.startupProtected ? 'حفاظت شروع Chrome آماده است؛ پنجرهٔ افزونه لازم نیست باز باشد.' :
    'برای حفاظت هنگام شروع، هر دو گزینه را روشن کنید. در حالت منتخب، پس از تأیید بریج سایر سایت‌ها مستقیم‌اند.';
}
async function act(data) {
  if (busy) return;
  busy = true; $('error').classList.remove('visible');
  if (state) render(state);
  try { render(await message(data)); }
  catch (error) { $('error').textContent = error.message; $('error').classList.add('visible'); render(await message({ type:'state' })); }
  finally { busy = false; if (state) render(state); }
}
function policy(mode = state.mode) {
  return { type:'configure', mode, groups:Object.keys(labels).filter(id => $(`group-${id}`).checked),
    customDomains:state.customDomains, activeProfileId:$('profiles').value };
}
for (const [id, name] of Object.entries(labels)) {
  const label = document.createElement('label'); label.className = 'chip';
  const input = document.createElement('input'); input.type = 'checkbox'; input.id = `group-${id}`;
  input.addEventListener('change', () => act(policy()));
  label.append(input, document.createTextNode(name)); $('groups').append(label);
}
$('profiles').addEventListener('change', () => act(policy()));
$('dnsPreference').addEventListener('change',()=>{if(state)render(state);});
$('saveDnsPreference').addEventListener('click',()=>{
  if(busy||!state)return;
  const p=state.profiles.find(v=>v.id===state.activeProfileId),choice=$('dnsPreference').value;
  if(!p||choice===(p.smartDnsChoice??'inherit'))return;
  const warning=choice==='inherit'
    ? 'این انتخاب، سیاست DNS یا هویت برنامهٔ همراه را تأیید نمی‌کند. درخواست استفاده از پیش‌فرض ذخیره شود؟'
    : 'این انتخاب DNS فعلاً در Chrome قابل تأیید نیست. با ذخیره آن، مسیر محافظت‌شده تا انتخاب صریح جایگزین بسته می‌ماند. درخواست ذخیره شود؟';
  if(confirm(warning))act(dnsPreferenceRequest(p,choice));
});
$('selectedMode').addEventListener('click', () => act(policy('selected')));
$('fullMode').addEventListener('click', () => act(policy('full')));
$('check').addEventListener('click', () => act({ type:'check' }));
$('diagnose').addEventListener('click', () => act({ type:'diagnose' }));
$('power').addEventListener('click', () => {
  if (state.enabled && !confirm(state.autoStart ? 'قطع حفاظت، گزینهٔ همیشه‌روشن و شروع خودکار را هم خاموش می‌کند. ادامه می‌دهید؟' : 'با قطع حفاظت، Chrome به مسیر عادی سیستم برمی‌گردد. ادامه می‌دهید؟')) return;
  act({ type:state.enabled ? 'disable' : 'enable' });
});
for (const id of ['autoStart','killSwitch']) {
  $(id).addEventListener('change', () => act({type:'security', autoStart:$('autoStart').checked, killSwitch:$('killSwitch').checked}));
}
try { render(await message({ type:'state' })); }
catch (error) { $('error').textContent = error.message; $('error').classList.add('visible'); }
