import { Controller } from './controller.mjs';

const controller = new Controller(chrome);
const ready = chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
const report = error => {
  controller.status = { phase: 'blocked', message: error.message, ip: null };
  return controller.badge('!', '#BA3A45').catch(() => {});
};

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL(''))) return false;
  controller.run(async () => { await ready; return controller.handle(message); })
    .then(state => respond({ ok: true, state }), error => respond({ ok: false, error: error.message }));
  return true;
});

chrome.webRequest.onAuthRequired.addListener((details, respond) => {
  ready.then(() => controller.auth(details)).then(respond, () => respond({ cancel: true }));
}, { urls: ['<all_urls>'] }, ['asyncBlocking']);
for (const event of [chrome.webRequest.onCompleted, chrome.webRequest.onErrorOccurred]) {
  event.addListener(d => controller.authAttempts.delete(d.requestId), { urls: ['<all_urls>'] });
}

const restore = () => controller.run(async () => { await ready; await controller.maintain(); }).catch(report);
chrome.runtime.onStartup.addListener(restore);
chrome.runtime.onInstalled.addListener(restore);
chrome.alarms.onAlarm.addListener(alarm => { if (alarm.name === 'tapik-maintain') restore(); });
chrome.proxy.settings.onChange.addListener(() => {
  // Reads actual settings; writes only when they differ, avoiding an onChange loop.
  controller.run(async () => { await ready; await controller.maintain(false); }).catch(report);
});

// Rehydrate on every worker wake. Chrome retains the PAC and registered guard
// while the worker is suspended; the alarm is for diagnostics/repair, not routing.
restore();
