import { DEFAULTS, CHECK_URL, validateProfile, validatePolicy, proxyConfig, normalizeHost } from './policy.mjs';

const GUARD_ID = 'tapik-webrtc';
const OWNED = new Set(['controllable_by_this_extension', 'controlled_by_this_extension']);
const copy = value => structuredClone(value);

export class Controller {
  constructor(api, fetcher = globalThis.fetch) {
    this.api = api;
    this.fetcher = fetcher;
    this.tail = Promise.resolve();
    this.status = { phase: 'idle', message: '', checkedAt: null, ip: null };
    this.authAttempts = new Map();
    this.lastSetupErrorAt = 0;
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
      state.enabled = config.enabled === true;
      return state;
    } catch {
      // An existing but unreadable config must not cause an armed browser to go direct.
      return { ...copy(DEFAULTS), enabled: true, mode: 'full', configurationError: true };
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
    const control = await this.api.proxy.settings.get({ incognito: false });
    if (!OWNED.has(control.levelOfControl)) throw Error('پراکسی Chrome در کنترل افزونه یا سیاست دیگری است.');
    this.status = { phase: 'checking', message: '', checkedAt: null, ip: null };
    try {
      await this.guard();
      const profile = this.profile(state);
      await this.api.proxy.settings.set({ value: proxyConfig(state, profile), scope: 'regular' });
      if (!profile || state.configurationError) throw Error('تنظیمات قابل خواندن نیست؛ ترافیک مسدود ماند. پروفایل را اصلاح کنید.');
      await this.api.alarms.create('tapik-maintain', { periodInMinutes: 1 });
    } catch (error) {
      // Partial setup never clears the proxy. Use a mandatory local sink until repaired.
      await this.api.proxy.settings.set({ value: proxyConfig({ mode: 'full' }, null), scope: 'regular' });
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
      const current = await this.api.proxy.settings.get({ incognito: false });
      const expected = proxyConfig(state, this.profile(state));
      if (current.levelOfControl !== 'controlled_by_this_extension' || current.value?.pacScript?.data !== expected.pacScript.data) {
        throw Error('proxy ownership changed');
      }
      const response = await this.fetcher(CHECK_URL, { cache: 'no-store', credentials: 'omit',
        redirect: 'error', signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw Error('bridge check failed');
      const text = await response.text();
      const ip = /^ip=([a-fA-F\d:.]+)$/m.exec(text)?.[1];
      if (!ip) throw Error('no check address');
      this.status = { phase: 'connected', message: '', checkedAt: Date.now(), ip };
      await this.badge('ON', '#079D89');
    } catch {
      this.status = { phase: 'blocked', ip: null, checkedAt: Date.now(),
        message: 'بریج پاسخ نمی‌دهد یا گواهی/ورود نامعتبر است؛ مسیر مستقیم برای ترافیک انتخاب‌شده فعال نشده.' };
      await this.badge('!', '#BA3A45');
    }
  }

  async maintain(check = true) {
    const state = await this.read();
    if (!state.enabled) return;
    await this.api.alarms.create('tapik-maintain', { periodInMinutes: 1 });
    if (!check && Date.now() - this.lastSetupErrorAt < 2000) return;
    const current = await this.api.proxy.settings.get({ incognito: false });
    if (current.levelOfControl === 'controlled_by_other_extensions' || current.levelOfControl === 'not_controllable') {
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
    await this.write(state);
    await this.api.proxy.settings.clear({ scope: 'regular' });
    await this.api.scripting.unregisterContentScripts({ ids: [GUARD_ID] });
    for (const setting of [this.api.privacy.network.webRTCIPHandlingPolicy, this.api.privacy.network.networkPredictionEnabled]) {
      if ((await setting.get({})).levelOfControl === 'controlled_by_this_extension') await setting.clear({ scope: 'regular' });
    }
    await this.api.alarms.clear('tapik-maintain');
    this.status = { phase: 'idle', message: '', checkedAt: null, ip: null };
    await this.badge('', '#757184');
  }

  async publicState() {
    const state = await this.read();
    const control = await this.api.proxy.settings.get({ incognito: false });
    const owned = control.levelOfControl === 'controlled_by_this_extension';
    let status = this.status;
    if (state.enabled && !owned) status = { phase: 'conflict', ip: null, message: 'پراکسی در کنترل Tapik نیست؛ حفاظت تأیید نیست.' };
    else if (state.enabled && status.phase === 'idle') status = { phase: 'armed', ip: null, message: 'حفاظت فعال است؛ بررسی اتصال را بزنید.' };
    return { ...state, profiles: state.profiles.map(({ password, ...p }) => ({ ...p, hasPassword: Boolean(password) })),
      status, proxyOwned: owned };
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
    } else if (message.type === 'deleteProfile') {
      if (state.enabled && state.activeProfileId === message.id) throw Error('ابتدا بریج دیگری را انتخاب کنید یا حفاظت را خاموش کنید.');
      state.profiles = state.profiles.filter(p => p.id !== message.id);
      if (state.activeProfileId === message.id) state.activeProfileId = state.profiles[0]?.id || null;
      await this.write(state);
    } else if (message.type === 'configure') {
      Object.assign(state, validatePolicy(message));
      if (message.activeProfileId !== undefined) state.activeProfileId = message.activeProfileId;
      if (!this.profile(state)) throw Error('یک پروفایل معتبر انتخاب کنید.');
      await this.write(state);
      if (state.enabled) await this.apply(state);
    } else if (message.type === 'enable') {
      if (state.configurationError || !this.profile(state)) throw Error('ابتدا یک پروفایل معتبر بسازید.');
      state.enabled = true;
      await this.write(state);
      await this.apply(state);
    } else if (message.type === 'disable') await this.disconnect();
    else if (message.type === 'check') await this.maintain();
    else throw Error('درخواست ناشناخته است.');
    return this.publicState();
  }

  async auth(details) {
    if (!details.isProxy) return {};
    const state = await this.read(), profile = this.profile(state);
    if (!state.enabled || !profile || profile.kind !== 'https') return {};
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
