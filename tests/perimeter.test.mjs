import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluate, isPrivateAddress, normaliseDomain } from '../skills/bouncer/scripts/lib/perimeter.mjs';
import { cli } from './helpers.mjs';

const good = {
  txt: ['v=spf1 include:_spf.example.com -all'], dmarc: ['v=DMARC1; p=reject'], caa: [{}], dnssec: true, certDays: 60,
  https: { status: 200, headers: { 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff' }, cookies: ['s=1; Secure; HttpOnly; SameSite=Lax'] },
  http: { status: 301, headers: { location: 'https://example.com/' } },
};
const status = (facts, id) => evaluate({ ...good, ...facts }).find((c) => c.id === id)?.status;

test('a healthy domain has nothing to report', () => {
  assert.ok(evaluate(good).every((c) => c.status === 'ok'));
});

test('email and DNS problems', () => {
  assert.equal(status({ txt: null }, 'spf'), 'warn');
  assert.equal(status({ txt: ['v=spf1 +all'] }, 'spf'), 'fail');
  assert.equal(status({ txt: ['v=spf1 -all', 'v=spf1 -all'] }, 'spf'), 'warn');
  assert.equal(status({ dmarc: ['v=DMARC1; p=none; sp=reject'] }, 'dmarc'), 'warn');
  assert.equal(status({ dnssec: false }, 'dnssec'), 'info');
});

test('web problems', () => {
  assert.equal(status({ http: { status: 200, headers: {} } }, 'http-redirect'), 'warn');
  assert.equal(status({ http: null }, 'http-redirect'), 'ok');
  assert.equal(status({ certDays: -1 }, 'certificate'), 'fail');
  assert.equal(status({ https: { ...good.https, headers: {} } }, 'csp'), 'warn');
  assert.equal(status({ https: { ...good.https, cookies: ['s=1'] } }, 'cookie'), 'info');
});

test('a failed lookup is "unknown", never "missing"', () => {
  const error = { error: 'ETIMEOUT' };
  const checks = evaluate({ txt: error, dmarc: error, caa: error, dnssec: error, https: error, http: error, certDays: error });
  assert.ok(checks.length >= 7 && checks.every((c) => c.status === 'unknown'));
});

test('only real public domain names', () => {
  assert.equal(normaliseDomain('Example.COM.'), 'example.com');
  for (const bad of ['localhost', 'https://example.com', '127.0.0.1', '-x.com', 'a b.com', 'example.com/path']) assert.throws(() => normaliseDomain(bad), bad);
  for (const ip of ['10.0.0.1', '127.0.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '::1', 'fd00::1', '::ffff:10.0.0.1']) assert.ok(isPrivateAddress(ip), ip);
  for (const ip of ['1.1.1.1', '172.32.0.1', '2606:4700::1111']) assert.ok(!isPrivateAddress(ip), ip);
  assert.equal(cli('perimeter-check.mjs').code, 2);
});
