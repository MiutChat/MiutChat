'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const lib = () => import(path.join(__dirname, '..', 'functions/_lib/analytics-store.js'));

test('diagnose reports exactly which step failed (missing env, invalid JSON, incomplete service account)', async () => {
  const { diagnose } = await lib();
  let r = await diagnose({});
  assert.equal(r.ok, false); assert.equal(r.step, 'env');
  r = await diagnose({ FIREBASE_REGISTRY_SA_JSON: '{not json' });
  assert.equal(r.ok, false); assert.equal(r.step, 'parse');
  r = await diagnose({ FIREBASE_REGISTRY_SA_JSON: JSON.stringify({ client_email: 'a@b' }) });
  assert.equal(r.ok, false); assert.equal(r.step, 'parse');
  r = await diagnose({ FIREBASE_REGISTRY_SA_JSON: JSON.stringify({ client_email: 'a@b', private_key: 'x', project_id: 'p1' }), FIREBASE_REGISTRY_PROJECT_ID: 'p2' });
  assert.equal(r.step, 'project_match');
  assert.ok(Array.isArray(r.steps));
});

test('the diagnose endpoint is admin-only and never leaks a secret', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'functions/api/analytics.js'), 'utf8');
  const i = src.indexOf("get('action') === 'diagnose'");
  assert.ok(i > -1);
  const block = src.slice(i, i + 400);
  assert.ok(block.indexOf('authorized(request, env)') > -1 && block.indexOf('authorized(request, env)') < block.indexOf('await diagnose(env)'), 'authorise BEFORE running the self-test');
  assert.doesNotMatch(src, /Access-Control-Allow-Origin'?\s*:\s*'\*'/);
});
