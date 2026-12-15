// Dynamic BLOCK survives browser shutdown; higher-priority session ALLOW does
// not. A cold browser is closed before the worker gets a chance to probe Bridge.
import { CHECK_URL } from './policy.mjs';

export const BLOCK_ID = 41000, PROBE_ID = 41001, OPEN_ID = 41002;
const TYPES = ['main_frame','sub_frame','stylesheet','script','image','font','object',
  'xmlhttprequest','ping','csp_report','media','websocket','webtransport','webbundle','other'];
const WEB = { regexFilter: '^(https?|wss?)://', resourceTypes: TYPES };
const OPEN = { id: OPEN_ID, priority: 200, action: { type: 'allow' }, condition: WEB };

export function closedRules(extensionId) {
  return [
    { id: BLOCK_ID, priority: 100, action: { type: 'block' }, condition: WEB },
    { id: PROBE_ID, priority: 300, action: { type: 'allow' }, condition: {
      urlFilter: '|' + CHECK_URL + '|', initiatorDomains: [extensionId],
      resourceTypes: ['xmlhttprequest'], requestMethods: ['get'] } },
  ];
}

export class NetworkGate {
  constructor(api) { this.api = api; }
  async close() {
    await this.api.declarativeNetRequest.updateSessionRules({ removeRuleIds: [OPEN_ID] });
  }
  async ensure(enabled) {
    if (!enabled) { await this.clear(); return; }
    const desired = closedRules(this.api.runtime.id);
    const current = (await this.api.declarativeNetRequest.getDynamicRules()).filter(r => [BLOCK_ID,PROBE_ID].includes(r.id));
    // Chrome may serialize RuleCondition fields in a different property order.
    const canonical = value => JSON.stringify(value, (key, v) => v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(Object.keys(v).sort().map(k => [k,v[k]])) : v);
    if (canonical(current.sort((a,b)=>a.id-b.id)) !== canonical(desired)) {
      await this.close();
      await this.api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [BLOCK_ID,PROBE_ID], addRules: desired });
    }
  }
  async arm(enabled) {
    await this.close();
    await this.ensure(enabled);
  }
  async open() {
    await this.api.declarativeNetRequest.updateSessionRules({ removeRuleIds: [OPEN_ID], addRules: [OPEN] });
  }
  async isOpen() {
    return (await this.api.declarativeNetRequest.getSessionRules()).some(r => r.id === OPEN_ID && r.action.type === 'allow');
  }
  async installed() {
    return (await this.api.declarativeNetRequest.getDynamicRules()).some(r => r.id === BLOCK_ID && r.action.type === 'block');
  }
  async clear() {
    await this.close();
    await this.api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [BLOCK_ID,PROBE_ID] });
  }
}
