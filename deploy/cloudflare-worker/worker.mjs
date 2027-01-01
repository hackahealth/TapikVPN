// Fixed operator-owned Bridge ingress. Disabled unless explicitly configured.
// This worker never selects a destination from an incoming request.
const PATH = /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/;
const HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SID = /^sid=([A-Za-z0-9_-]{40,600})$/;
const EDGE = /^[A-Za-z0-9_-]{43,128}$/;
const KEY = /^[A-Za-z0-9+/]{22}==$/;

const refuse = status => new Response(null, {
  status, headers: {'Cache-Control':'no-store'}
});

function configuration(env) {
  if (!env || env.TAPIK_INGRESS_ENABLED !== 'true' ||
      typeof env.TAPIK_EDGE_AUTH !== 'string' || !EDGE.test(env.TAPIK_EDGE_AUTH) ||
      typeof env.TAPIK_INGRESS_HOST !== 'string' || !HOST.test(env.TAPIK_INGRESS_HOST) ||
      typeof env.TAPIK_INGRESS_PATH !== 'string' || !PATH.test(env.TAPIK_INGRESS_PATH) ||
      typeof env.TAPIK_ORIGIN_URL !== 'string') return null;
  let origin;
  try { origin = new URL(env.TAPIK_ORIGIN_URL); } catch { return null; }
  if (origin.protocol !== 'https:' || origin.port || origin.username || origin.password ||
      origin.search || origin.hash || !HOST.test(origin.hostname) ||
      !PATH.test(origin.pathname) || origin.hostname === env.TAPIK_INGRESS_HOST ||
      origin.href !== env.TAPIK_ORIGIN_URL) return null;
  return {origin:origin.href, host:env.TAPIK_INGRESS_HOST, path:env.TAPIK_INGRESS_PATH,
          edge:env.TAPIK_EDGE_AUTH};
}

export async function handle(request, env, upstreamFetch = fetch) {
  const cfg = configuration(env);
  if (!cfg) return refuse(503);
  let publicUrl;
  try { publicUrl = new URL(request.url); } catch { return refuse(404); }
  if (publicUrl.protocol !== 'https:' || publicUrl.hostname !== cfg.host || publicUrl.port ||
      publicUrl.pathname !== cfg.path || publicUrl.search || publicUrl.hash ||
      request.method !== 'GET' || request.body !== null ||
      request.headers.has('transfer-encoding') ||
      (request.headers.has('content-length') && request.headers.get('content-length') !== '0'))
    return refuse(404);

  const h = request.headers;
  if (h.get('upgrade')?.toLowerCase() !== 'websocket' ||
      h.get('sec-websocket-version') !== '13' || !KEY.test(h.get('sec-websocket-key') || ''))
    return refuse(400);
  // Only the Bridge credential cookie is allowed. No other cookies, arbitrary
  // auth, forwarded addresses, headers, Host or caller-provided edge marker.
  const sid = h.get('cookie') || '';
  if (!SID.test(sid)) return refuse(403);
  const headers = new Headers({
    'Upgrade':'websocket',
    'Connection':'Upgrade',
    'Sec-WebSocket-Key':h.get('sec-websocket-key'),
    'Sec-WebSocket-Version':'13',
    'Cookie':sid,
    'X-Tapik-Edge-Auth':cfg.edge
  });
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await upstreamFetch(cfg.origin, {
      method:'GET', headers, redirect:'manual', signal:controller.signal
    });
    // Workers preserve the attached WebSocket when returning the original
    // response directly. Never clone/rebuild the 101 or manually relay bytes.
    if (response.status === 101 && response.webSocket) return response;
    try { await response.body?.cancel(); } catch {}
    return refuse(response.status === 401 || response.status === 403 ? 403 : 502);
  } catch {
    // No backend error, authorization material, redirect or origin disclosure.
    return refuse(502);
  } finally {
    clearTimeout(timeout);
  }
}

export default {fetch(request, env) { return handle(request,env); }};
