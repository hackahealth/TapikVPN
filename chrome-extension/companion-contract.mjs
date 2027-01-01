// Native messaging contract only. This module does not connect to a host or
// activate a proxy. Use only after trusted host installation/identity review.
// Do not accept a response as routing authorization, even if shape is valid.
const modeOK = mode => typeof mode === 'string' && ['on','off'].includes(mode);
const nonceOK = id => typeof id === 'string' && /^[0-9a-f]{32}$/.test(id);
const portOK = port => Number.isInteger(port) && port >= 1024 && port <= 65535;
const fields = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));

export function companionRequest(mode, port, requestId) {
  if (!modeOK(mode) || !portOK(port) || !nonceOK(requestId)) throw Error('invalid companion request');
  return {version:1,action:'inspect_smart_dns',request_id:requestId,mode,port};
}

export function inspectCompanionReply(reply, request, now) {
  const unavailable = {status:'unavailable', active:false};
  if (!fields(request,['version','action','request_id','mode','port']) ||
      request.version !== 1 || request.action !== 'inspect_smart_dns' ||
      !nonceOK(request.request_id) || !modeOK(request.mode) || !portOK(request.port) ||
      !Number.isSafeInteger(now) || now < 0) return unavailable;
  if (!fields(reply,['version','request_id','status','listener','generation','expires_at','ack']) ||
      reply.version !== 1 || reply.request_id !== request.request_id || reply.status !== 'candidate_only' ||
      !fields(reply.listener,['host','port','kind']) || reply.listener.host !== '127.0.0.1' ||
      reply.listener.port !== request.port || reply.listener.kind !== 'http-connect-authenticated' ||
      !Number.isSafeInteger(reply.generation) || reply.generation < 1 ||
      !Number.isSafeInteger(reply.expires_at) || reply.expires_at <= now || reply.expires_at > now+30 ||
      !fields(reply.ack,['version','mode','client_choice','configured','effective_mode']) ||
      reply.ack.version !== 1 || reply.ack.mode !== request.mode || reply.ack.effective_mode !== request.mode ||
      reply.ack.client_choice !== true || typeof reply.ack.configured !== 'boolean' ||
      (request.mode === 'on' && reply.ack.configured !== true)) return unavailable;
  // A syntactically matched response remains inactive until the host's actual
  // installed channel, credential separation, listener and lifetime are proven.
  return {status:'candidate_only', active:false, generation:reply.generation, expiresAt:reply.expires_at};
}
