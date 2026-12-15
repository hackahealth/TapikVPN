import test from 'node:test';
import assert from 'node:assert/strict';
import { closedRules, BLOCK_ID, PROBE_ID } from '../network-gate.mjs';
import { CHECK_URL } from '../policy.mjs';

test('cold-start rule blocks HTTP, HTTPS and WebSocket including top-level pages',()=>{
  const rules=closedRules('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
  const block=rules.find(r=>r.id===BLOCK_ID);
  const regex=new RegExp(block.condition.regexFilter);
  for(const url of ['http://example.test/','https://gemini.google.com/','ws://example.test/','wss://example.test/']) assert.ok(regex.test(url));
  assert.ok(!regex.test('chrome-extension://aaaaaaaa/options.html'));
  for(const type of ['main_frame','sub_frame','xmlhttprequest','websocket','webtransport','other']) assert.ok(block.condition.resourceTypes.includes(type));
});
test('only the exact extension health GET can bypass the closed gate',()=>{
  const id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const rules=closedRules(id),probe=rules.find(r=>r.id===PROBE_ID);
  assert.deepEqual(probe.condition.initiatorDomains,[id]);
  assert.equal(probe.condition.urlFilter,'|'+CHECK_URL+'|');
  assert.deepEqual(probe.condition.resourceTypes,['xmlhttprequest']);
  assert.deepEqual(probe.condition.requestMethods,['get']);
  assert.ok(probe.priority>rules.find(r=>r.id===BLOCK_ID).priority);
});
