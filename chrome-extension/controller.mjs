import { DEFAULTS, CHECK_URL, validateProfile, validatePolicy, proxyConfig, normalizeHost, shouldProxy, smartDnsCapability, SMART_DNS_CHOICES } from './policy.mjs';
import { NetworkGate } from './network-gate.mjs';
import { diagnose } from './diagnose.mjs';

const GUARD_ID = 'tapik-webrtc';
const OWNED = new Set(['controllable_by_this_extension', 'controlled_by_this_extension']);
const copy = value => structuredClone(value);

export class Controller {
  constructor(api, fetcher = (...args) => globalThis.fetch(...args)) {
    this.api = api;
    this.gate = new NetworkGate(api);
    this.fetcher = fetcher;
    this.tail = Promise.resolve();
    this.status = { phase: 'idle', message: '', checkedAt: null, ip: null };
    this.authAttempts = new Map();
    this.lastSetupErrorAt = 0;
    this.lastProxyError = '';
    this.diagnosis = null;
  }

  run(work) {
    const result = this.tail.then(work);
    this.tail = result.catch(() => {});
    return result;
  }

  async read() {
    const { config } = await this.api.storage.local.get('config');
    if (config === undefined) return copy(DEFAULTS);
    try {
      if (!config || !Array.isArray(config.profiles)) throw Error('bad config');
      const state = { ...copy(DEFAULTS), ...config };
      state.profiles = config.profiles.map(p => {
        if (!p.id || typeof p.id !== 'string') throw Error('bad profile id');
        return validateProfile(p, p);
      });
      Object.assign(state, validatePolicy(state));
      for (const key of ['autoStart','killSwitch']) {
        if (config[key] !== undefined && typeof config[key] !== 'boolean') throw Error('bad security preference');
      }
      state.schema = 2;
      // Preserve the previous client's resume behavior when upgrading schema 1.
      state.autoStart = config.autoStart ?? (config.enabled === true);
      state.killSwitch = config.killSwitch ?? true;
      state.enabled = state.autoStart || config.enabled === true;
      return state;
    } catch {
      // An existing but unreadable config must not cause an armed browser to go direct.
      return { ...copy(DEFAULTS), enabled: true, autoStart: true, mode: 'full', configurationError: true };
    }
  }

  async write(state) { await this.api.storage.local.set({ config: state }); }

  profile(state) { return state.profiles.find(p => p.id === state.activeProfileId); }

  async guard() {
    const script = { id: GUARD_ID, matches: ['http://*/*', 'https://*/*'], js: ['webrtc-guard.js'],
      runAt: 'document_start', allFrames: true, matchOriginAsFallback: true, world: 'MAIN', persistAcrossSessions: true };
    const existing = await this.api.scripting.getRegisteredContentScripts({ ids: [GUARD_ID] });
    if (existing.length) await this.api.scripting.updateContentScripts([script]);
    else await this.api.scripting.registerContentScripts([script]);
    for (const [setting, value] of [
      [this.api.privacy.network.webRTCIPHandlingPolicy, 'disable_non_proxied_udp'],
      [this.api.privacy.network.networkPredictionEnabled, false],
    ]) {
      const before = await setting.get({});
      if (!OWNED.has(before.levelOfControl)) throw Error('Chrome اجازهٔ کنترل حفاظت حریم خصوصی را نمی‌دهد.');
      await setting.set({ value, scope: 'regular' });
      const after = await setting.get({});
      if (after.value !== value) throw Error('تنظیمات حفاظت توسط Chrome اعمال نشد.');
    }
  }

  async badge(text, color) {
    await this.api.action.setBadgeText({ text });
    await this.api.action.setBadgeBackgroundColor({ color });
  }

  async apply(state) {
    this.status = { phase: 'checking', message: '', checkedAt: null, ip: null };
    try {
      const control = await this.api.proxy.settings.get({ incognito: false });
      await this.gate.arm(state.killSwitch);
      if (!OWNED.has(control.levelOfControl)) throw Error('پراکسی Chrome در کنترل افزونه یا سیاست دیگری است.');
      const profile = this.profile(state);
      await this.api.proxy.settings.set({ value: proxyConfig(state, profile), scope:'regular' });
      await this.guard();
      if (!profile || state.configurationError) throw Error('تنظیمات قابل خواندن نیست؛ ترافیک مسدود ماند. پروفایل را اصلاح کنید.');
      if (!smartDnsCapability(profile).available) throw Error(smartDnsCapability(profile).reasonFa);
      await this.api.alarms.create('tapik-maintain', { periodInMinutes: 0.5 });
    } catch (error) {
      await this.gate.arm(state.killSwitch).catch(() => {});
      const control = await this.api.proxy.settings.get({incognito:false});
      if (OWNED.has(control.levelOfControl)) {
        await this.api.proxy.settings.set({ value: proxyConfig({mode:'full'}, null), scope:'regular' });
      }
      this.lastSetupErrorAt = Date.now();
      this.status = { phase: 'blocked', message: error.message, checkedAt: null, ip: null };
      await this.badge('!', '#BA3A45');
      throw error;
    }
    return this.check(state);
  }

  async check(state = null) {
    state ||= await this.read();
    if (!state.enabled) return;
    try {
      await this.gate.ensure(state.killSwitch);
      const current = await this.api.proxy.settings.get({ incognito: false });
      const expected = proxyConfig(state, this.profile(state));
      if (current.levelOfControl !== 'controlled_by_this_extension' || current.value?.pacScript?.data !== expected.pacScript.data) {
        throw Error('proxy ownership changed');
      }
      const capability = smartDnsCapability(this.profile(state));
      if (!capability.available) {
        await this.gate.close();
        this.status = { phase:'blocked', message:capability.reasonFa, checkedAt:null, ip:null };
        await this.badge('!', '#BA3A45');
        return; // No probe or credential exchange for an unverified DNS choice.
      }
      const response = await this.fetcher(CHECK_URL, { cache: 'no-store', credentials: 'omit',
        redirect: 'error', signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw Error('bridge check failed');
      const text = await response.text();
      const ip = /^ip=([a-fA-F\d:.]+)$/m.exec(text)?.[1];
      if (!ip) throw Error('no check address');
      const after = await this.api.proxy.settings.get({ incognito: false });
      if (after.levelOfControl !== 'controlled_by_this_extension' || after.value?.pacScript?.data !== expected.pacScript.data) throw Error('proxy changed during check');
      if (state.killSwitch) await this.gate.open();
      this.status = { phase: 'connected', message: '', checkedAt: Date.now(), ip };
      await this.badge('ON', '#079D89');
    } catch (error) {
      await this.gate.close();
      const detail = String(error?.message || error).slice(0, 120);
      this.status = { phase: 'blocked', ip: null, checkedAt: Date.now(),
        message: `بریج پاسخ نمی‌دهد یا گواهی/ورود نامعتبر است؛ مسیر مستقیم برای ترافیک انتخاب‌شده فعال نشده. [علت فنی: ${detail}]` };
      await this.badge('!', '#BA3A45');
    }
  }

  async maintain(check = true) {
    const state = await this.read();
    if (!state.enabled) return;
    await this.gate.ensure(state.killSwitch);
    await this.api.alarms.create('tapik-maintain', { periodInMinutes: 0.5 });
    if (!check && Date.now() - this.lastSetupErrorAt < 2000) return;
    const current = await this.api.proxy.settings.get({ incognito: false });
    if (current.levelOfControl === 'controlled_by_other_extensions' || current.levelOfControl === 'not_controllable') {
      await this.gate.close();
      this.status = { phase: 'conflict', message: 'کنترل پراکسی از Tapik گرفته شده؛ حفاظت تأیید نیست.', ip: null };
      await this.badge('!', '#BA3A45');
      return;
    }
    const expected = proxyConfig(state, this.profile(state));
    if (current.levelOfControl !== 'controlled_by_this_extension' || current.value?.pacScript?.data !== expected.pacScript.data) {
      await this.apply(state);
    } else if (check) {
      await this.guard();
      await this.check(state);
    }
  }

  async disconnect() {
    const state = await this.read();
    state.enabled = false;
    state.autoStart = false;
    await this.write(state);
    await this.api.proxy.settings.clear({ scope: 'regular' });
    await this.api.scripting.unregisterContentScripts({ ids: [GUARD_ID] });
    for (const setting of [this.api.privacy.network.webRTCIPHandlingPolicy, this.api.privacy.network.networkPredictionEnabled]) {
      if ((await setting.get({})).levelOfControl === 'controlled_by_this_extension') await setting.clear({ scope: 'regular' });
    }
    await this.gate.clear();
    await this.api.alarms.clear('tapik-maintain');
    this.status = { phase: 'idle', message: '', checkedAt: null, ip: null };
    await this.badge('', '#757184');
  }

  async publicState() {
    const state = await this.read();
    const control = await this.api.proxy.settings.get({ incognito: false });
    const gateOpen = await this.gate.isOpen();
    const gateInstalled = await this.gate.installed();
    const owned = control.levelOfControl === 'controlled_by_this_extension';
    let status = this.status;
    if (state.enabled && !owned) status = { phase: 'conflict', ip: null, message: 'پراکسی در کنترل Tapik نیست؛ حفاظت تأیید نیست.' };
    else if (state.enabled && this.profile(state) && !smartDnsCapability(this.profile(state)).available)
      status = { phase:'blocked', ip:null, message:smartDnsCapability(this.profile(state)).reasonFa };
    else if (state.enabled && state.killSwitch && !gateOpen) status = { phase: 'blocked', ip: null, message: this.status.message || 'Kill Switch فعال است؛ درخواست‌های وب تا تأیید بریج مسدودند.' };
    else if (state.enabled && status.phase === 'idle') status = { phase: 'armed', ip: null, message: 'حفاظت فعال است؛ بررسی اتصال را بزنید.' };
    return { ...state, profiles: state.profiles.map(({ password, ...p }) => ({ ...p, hasPassword: Boolean(password) })),
      status, smartDnsCapability: smartDnsCapability(this.profile(state)), diagnosis: this.diagnosis, proxyOwned: owned, killSwitchEngaged: state.enabled && state.killSwitch && !gateOpen,
      startupProtected: state.enabled && state.autoStart && state.killSwitch && gateInstalled && owned };
  }

  async handle(message) {
    if (message.type === 'state') return this.publicState();
    const state = await this.read();
    if (message.type === 'saveProfile') {
      const previous = state.profiles.find(p => p.id === message.profile.id);
      const profile = validateProfile(message.profile, previous);
      state.profiles = state.profiles.filter(p => p.id !== profile.id).concat(profile);
      state.activeProfileId ||= profile.id;
      if (state.configurationError) delete state.configurationError;
      await this.write(state);
      if (state.enabled) await this.apply(state);
    } else if (message.type === 'setDnsPreference') {
      const profile = this.profile(state);
      if (message.confirmed !== true || !profile ||
          !SMART_DNS_CHOICES.includes(message.choice) ||
          ['id','kind','host','port','username'].some(k=>message[k]!==profile[k]) ||
          message.previous!==(profile.smartDnsChoice??'inherit')) {
        throw Error('پروفایل تغییر کرده است؛ وضعیت تازه را بخوانید و دوباره تأیید کنید.');
      }
      // Only update the confirmed preference; preserve the private password,
      // account identity, all other saved routes, and other profiles.
      profile.smartDnsChoice = message.choice;
      await this.write(state);
      if (state.enabled) await this.apply(state); // existing pending-choice gate blocks, never silently falls back
    } else if (message.type === 'deleteProfile') {
      if (state.enabled && state.activeProfileId === message.id) throw Error('ابتدا بریج دیگری را انتخاب کنید یا حفاظت را خاموش کنید.');
      state.profiles = state.profiles.filter(p => p.id !== message.id);
      if (state.activeProfileId === message.id) state.activeProfileId = state.profiles[0]?.id || null;
      await this.write(state);
    } else if (message.type === 'configure') {
      Object.assign(state, validatePolicy({ ...message, iranDirect: message.iranDirect ?? state.iranDirect }));
      if (message.activeProfileId !== undefined) state.activeProfileId = message.activeProfileId;
      if (!this.profile(state)) throw Error('یک پروفایل معتبر انتخاب کنید.');
      await this.write(state);
      if (state.enabled) await this.apply(state);
    } else if (message.type === 'security') {
      if (typeof message.autoStart !== 'boolean' || typeof message.killSwitch !== 'boolean') throw Error('تنظیمات حفاظت نامعتبر است.');
      if (message.autoStart && (!this.profile(state) || state.configurationError)) throw Error('ابتدا یک پروفایل معتبر بسازید.');
      state.autoStart = message.autoStart;
      state.killSwitch = message.killSwitch;
      if (state.autoStart) state.enabled = true;
      await this.write(state);
      if (state.enabled) await this.apply(state);
    } else if (message.type === 'enable') {
      if (state.configurationError || !this.profile(state)) throw Error('ابتدا یک پروفایل معتبر بسازید.');
      state.enabled = true;
      await this.write(state);
      await this.apply(state);
    } else if (message.type === 'disable') await this.disconnect();
    else if (message.type === 'check') await this.maintain();
    else if (message.type === 'diagnose') {
      const control = await this.api.proxy.settings.get({ incognito: false });
      this.diagnosis = await diagnose({ fetcher: this.fetcher, state, lastProxyError: this.lastProxyError,
        proxyOwned: control.levelOfControl === 'controlled_by_this_extension' });
    }
    else throw Error('درخواست ناشناخته است.');
    return this.publicState();
  }

  async startup() {
    const state = await this.read();
    if (!state.autoStart) {
      if (state.enabled) await this.disconnect();
      return;
    }
    state.enabled = true;
    await this.write(state);
    await this.maintain();
  }

  async proxyFailure(details = {}) {
    if (details.error) this.lastProxyError = String(details.error).slice(0, 200);
    const state = await this.read();
    if (!state.enabled || !state.killSwitch || !smartDnsCapability(this.profile(state)).available) return;
    if (details.url) {
      if (!/ERR_(?:PROXY|TUNNEL|SOCKS|NO_SUPPORTED_PROXIES|INTERNET_DISCONNECTED|NETWORK_CHANGED)/.test(details.error || '')) return;
      let host;
      try { host = new URL(details.url).hostname; } catch { return; }
      if (!shouldProxy(host, state)) return;
    }
    await this.gate.arm(true);
    this.status = { phase: 'blocked', ip: null, checkedAt: Date.now(),
      message: 'Kill Switch فعال شد؛ بریج قطع است و مسیر مستقیم برای ترافیک تحت حفاظت باز نشده.' };
    await this.badge('!', '#BA3A45');
  }

  async auth(details) {
    if (!details.isProxy) return {};
    const state = await this.read(), profile = this.profile(state);
    if (!state.enabled || !profile || profile.kind !== 'https') return {};
    if (!smartDnsCapability(profile).available) return { cancel:true };
    if (normalizeHost(details.challenger?.host || '') !== profile.host || details.challenger?.port !== profile.port) return {};
    if (details.scheme?.toLowerCase() !== 'basic') return { cancel: true };
    const now = Date.now();
    for (const [key, value] of this.authAttempts) if (now - value.time > 60000) this.authAttempts.delete(key);
    const old = this.authAttempts.get(details.requestId);
    if (old) return { cancel: true };
    this.authAttempts.set(details.requestId, { time: now });
    return { authCredentials: { username: profile.username, password: profile.password } };
  }
}
