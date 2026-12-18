import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../src/worker.js';

const origin = 'https://shop.example';
for (const [label, path, method, headers, flags, status, code] of [
  ['preflight', '/', 'OPTIONS', {}, {}, 204],
  ['missing product', '/', 'GET', {}, {}, 422, 'invalid'],
  ['open eligibility', '/?product_id=123', 'GET', {}, {}, 200],
  ['foreign origin', '/', 'POST', { origin: 'https://other.example' }, {}, 403, 'forbidden_origin'],
  ['unsigned proxy', '/', 'GET', {}, { PROXY_SECRET: 'test' }, 403, 'bad_signature'],
  ['buyer gate', '/?product_id=123', 'GET', {}, { REQUIRE_VERIFIED_BUYER: 'true' }, 403, 'not_logged_in'],
  ['unsupported method', '/', 'DELETE', {}, {}, 405, 'method_not_allowed'],
]) {
  test(label, async () => {
    const req = new Request(origin + path, { method, headers: { origin, ...headers } });
    const res = await worker.fetch(req, { ALLOWED_ORIGIN: origin, ...flags });
    assert.equal(res.status, status);
    if (status === 204) return;
    const body = await res.json();
    assert.equal(body.ok, status === 200);
    assert.equal(body.code, code);
  });
}
