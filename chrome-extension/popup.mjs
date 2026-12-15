const $ = id => document.getElementById(id);
const labels = { ai: 'AI / Gemini', meta: 'Instagram / Meta', telegram: 'Telegram', youtube: 'YouTube', x: 'X' };
let state, busy = false;

async function message(data) {
  const reply = await chrome.runtime.sendMessage(data);
  if (!reply?.ok) throw Error(reply?.error || 'ارتباط با افزونه برقرار نشد.');
  return reply.state;
}
function render(next) {
  state = next;
  const profile = state.profiles.find(p => p.id === state.activeProfileId);
  const phase = state.enabled ? state.status.phase : 'idle';
  $('hero').className = 'hero ' + (phase === 'connected' ? 'connected' : ['blocked','conflict'].includes(phase) ? 'blocked' : '');
  $('statusTitle').textContent = ({ connected: 'بریج متصل است', blocked: 'ترافیک محافظت‌شده مسدود است', conflict: 'حفاظت تأیید نیست', checking: 'در حال بررسی اتصال…', armed: 'حفاظت برقرار است', idle: 'آمادهٔ اتصال' })[phase] || 'در حال بررسی…';
  $('statusDetail').textContent = profile?.name || 'ابتدا یک پروفایل بسازید';
  $('alwaysOn').textContent = state.enabled ? 'همیشه‌روشن · تا قطع دستی' : 'حفاظت خاموش';
  $('powerHint').textContent = state.enabled ? 'قطع حفاظت مرورگر' : 'اتصال به بریج';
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
$('selectedMode').addEventListener('click', () => act(policy('selected')));
$('fullMode').addEventListener('click', () => act(policy('full')));
$('check').addEventListener('click', () => act({ type:'check' }));
$('power').addEventListener('click', () => {
  if (state.enabled && !confirm('با قطع حفاظت، Chrome به مسیر عادی سیستم برمی‌گردد. ادامه می‌دهید؟')) return;
  act({ type:state.enabled ? 'disable' : 'enable' });
});
try { render(await message({ type:'state' })); }
catch (error) { $('error').textContent = error.message; $('error').classList.add('visible'); }
