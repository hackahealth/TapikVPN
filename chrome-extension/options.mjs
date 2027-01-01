import { smartDnsCapability } from './policy.mjs';
const $ = id => document.getElementById(id);
let state, editing = null;
async function send(data) {
  const reply = await chrome.runtime.sendMessage(data);
  if (!reply?.ok) throw Error(reply?.error || 'ارتباط با افزونه برقرار نشد.');
  return reply.state;
}
function protocol() {
  const local = $('kind').value === 'socks5-local';
  $('credentials').classList.toggle('hidden', local);
  const capability = smartDnsCapability({kind:$('kind').value, smartDnsChoice:$('smartDnsChoice').value});
  $('dnsNote').textContent = capability.reasonFa + (!capability.available ? ' این درخواست ذخیره می‌شود ولی فعال نمی‌شود؛ تا انتخاب صریح حالت قابل پشتیبانی، ترافیک محافظت‌شده بسته می‌ماند.' : '');
  $('protocolNote').textContent = local
    ? 'فقط 127.0.0.1، localhost یا ::1؛ برنامهٔ همراه باید قبلاً تونل و پراکسی SOCKS5 محلی را اجرا کرده باشد. Chrome احراز هویت SOCKS5 را پشتیبانی نمی‌کند؛ پراکسی مستقل دارای نام کاربری/رمز قابل استفاده مستقیم نیست. برای سیاست هر سرویس از همراه ثبت‌شدهٔ لینوکس استفاده کنید.'
    : 'بریج ویندوز 0.9.6 گواهی IP را خودکار می‌گیرد؛ آدرس و پورت Chrome HTTPS را از پنل سرور بردارید (معمولاً 8444). اتصال دستی به گواهی معتبر و ورودی HTTP فعال نیاز دارد.';
}
function reset() {
  editing = null; $('profileForm').reset(); $('password').value = '';
  $('formTitle').textContent = 'ساخت پروفایل'; $('passwordHint').textContent = ''; $('saved').textContent = ''; protocol();
}
function render(next) {
  state = next; $('profileList').replaceChildren();
  $('customDomains').value = state.customDomains.join('\n');
  $('iranDirect').checked = state.iranDirect === true;
  if (!state.profiles.length) { const p = document.createElement('p'); p.className = 'note'; p.textContent = 'هنوز پروفایلی ندارید. اولین بریج را اضافه کنید.'; $('profileList').append(p); }
  for (const p of state.profiles) {
    const card = document.createElement('div'); card.className = 'profile';
    const title = document.createElement('strong'); title.textContent = p.name + (p.id === state.activeProfileId ? ' · انتخاب‌شده' : '');
    const target = document.createElement('div'); target.className = 'target'; target.textContent = `${p.kind === 'https' ? 'HTTPS' : 'SOCKS5 local'} · ${p.host}:${p.port}`;
    const dns = document.createElement('div'); dns.className = 'note'; dns.textContent = smartDnsCapability(p).labelFa;
    const actions = document.createElement('div'); actions.className = 'row';
    const edit = document.createElement('button'); edit.textContent = 'ویرایش'; edit.addEventListener('click', () => {
      editing = p.id; for (const key of ['name','kind','host','port','username']) $(key).value = p[key];
      $('smartDnsChoice').value = p.smartDnsChoice ?? 'inherit';
      $('password').value = ''; $('passwordHint').textContent = 'خالی = حفظ رمز قبلی'; $('formTitle').textContent = 'ویرایش پروفایل'; protocol();
    });
    const remove = document.createElement('button'); remove.textContent = 'حذف'; remove.className = 'danger'; remove.addEventListener('click', async () => {
      if (!confirm(`پروفایل «${p.name}» حذف شود؟`)) return;
      await act({ type:'deleteProfile', id:p.id });
    });
    actions.append(edit, remove); card.append(title,target,dns,actions); $('profileList').append(card);
  }
}
async function act(data) {
  $('error').classList.remove('visible'); $('save').disabled = true;
  try { render(await send(data)); return true; }
  catch (error) { $('error').textContent = error.message; $('error').classList.add('visible'); return false; }
  finally { $('save').disabled = false; }
}
$('kind').addEventListener('change', () => {
  $('port').value = $('kind').value === 'https' ? 8444 : 10808;
  if ($('kind').value === 'socks5-local') $('host').value = '127.0.0.1';
  protocol();
});
$('smartDnsChoice').addEventListener('change', protocol);
$('newProfile').addEventListener('click',reset); $('cancelEdit').addEventListener('click',reset);
$('profileForm').addEventListener('submit',async event => {
  event.preventDefault(); const local = $('kind').value === 'socks5-local';
  const profile = { id:editing, name:$('name').value, kind:$('kind').value, host:$('host').value, port:Number($('port').value), username:local ? '' : $('username').value, smartDnsChoice:$('smartDnsChoice').value };
  if (local || !editing || $('password').value) profile.password = local ? '' : $('password').value;
  if (await act({ type:'saveProfile', profile })) { reset(); $('saved').textContent = 'ذخیره شد'; }
});
$('saveDomains').addEventListener('click', () => act({ type:'configure', activeProfileId:state.activeProfileId,
  mode:state.mode, groups:state.groups, customDomains:$('customDomains').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean) }));
$('iranDirect').addEventListener('change', () => act({ type:'configure', activeProfileId:state.activeProfileId,
  mode:state.mode, groups:state.groups, customDomains:state.customDomains, iranDirect:$('iranDirect').checked }));
protocol();
try { render(await send({ type:'state' })); } catch(error) { $('error').textContent = error.message; $('error').classList.add('visible'); }
