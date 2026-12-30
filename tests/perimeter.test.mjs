import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { evaluate, isPrivateAddress, normaliseDomain, pinnedLookup, request } from '../skills/bouncer/scripts/lib/perimeter.mjs';
import { cli } from './helpers.mjs';

const good = {
  txt: ['v=spf1 include:_spf.example.com -all'], dmarc: ['v=DMARC1; p=reject'], caa: [{}], dnssec: true, cert: { days: 60, problem: null },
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
  assert.equal(status({ cert: { days: -1, problem: 'CERT_HAS_EXPIRED' } }, 'certificate'), 'fail');
  assert.equal(status({ cert: { days: 5, problem: null } }, 'certificate'), 'warn');
  assert.equal(status({ https: { ...good.https, headers: {} } }, 'csp'), 'warn');
  assert.equal(status({ https: { ...good.https, cookies: ['s=1'] } }, 'cookie'), 'info');
});

test('a certificate that nobody accepts is not "ok"', () => {
  for (const problem of ['DEPTH_ZERO_SELF_SIGNED_CERT', 'ERR_TLS_CERT_ALTNAME_INVALID']) {
    const facts = { cert: { days: 90, problem }, https: { error: problem } };
    assert.deepEqual([status(facts, 'certificate'), status(facts, 'https')], ['fail', 'fail'], problem);
    assert.equal(status({ ...facts, cert: { error: 'ECONNRESET' } }, 'https'), 'fail', 'the second look failed');
  }
});

test('a failed lookup is "unknown", never "missing"', () => {
  const error = { error: 'ETIMEOUT' };
  const checks = evaluate({ txt: error, dmarc: error, caa: error, dnssec: error, https: error, http: error, cert: error });
  assert.ok(checks.length >= 7 && checks.every((c) => c.status === 'unknown'));
});

test('only real public domain names', () => {
  assert.equal(normaliseDomain('Example.COM.'), 'example.com');
  for (const bad of ['localhost', 'https://example.com', '127.0.0.1', '-x.com', 'a b.com', 'example.com/path']) assert.throws(() => normaliseDomain(bad), bad);
  for (const ip of ['10.0.0.1', '127.0.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '::1', 'fd00::1', '::ffff:10.0.0.1', '::ffff:a00:1', '::ffff:7f00:1', 'fe80::1%eth0', '64:ff9b::a00:1', '2002:a00:1::', '192.0.0.8', '198.18.0.1', '255.255.255.255', 'nonsense']) assert.ok(isPrivateAddress(ip), ip);
  for (const ip of ['1.1.1.1', '172.32.0.1', '192.0.1.1', '2606:4700::1111', '::ffff:1.1.1.1']) assert.ok(!isPrivateAddress(ip), ip);
  assert.equal(cli('perimeter-check.mjs').code, 2);
});

test('a domain cannot change its address after the check', async () => {
  const answers = [[{ address: '1.1.1.1', family: 4 }], [{ address: '127.0.0.1', family: 4 }]];
  const lookup = await pinnedLookup('rebind.example', async () => answers.shift());
  for (const options of [{ all: true }, {}, { all: true }]) lookup('rebind.example', options, (error, found) => assert.equal(found[0].address ?? found, '1.1.1.1'));
  assert.equal(answers.length, 1, 'asked only once');
  await assert.rejects(pinnedLookup('rebind.example', async () => answers.shift()), /private address/);
  await assert.rejects(pinnedLookup('mixed.example', async () => [{ address: '1.1.1.1', family: 4 }, { address: '::1', family: 6 }]), /private address/);
});

test('requests go to the pinned address and do not follow redirects', async (t) => {
  const server = createServer((req, res) => res.writeHead(301, { location: 'http://other.example/', 'set-cookie': ['a=1', 'b=2'], 'x-host': req.headers.host }).end('body'));
  await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
  t.after(() => server.close());
  const { port } = server.address();
  const pinned = (name, options, done) => (options.all ? done(null, [{ address: '127.0.0.1', family: 4 }]) : done(null, '127.0.0.1', 4));
  const { status: code, headers, cookies } = await request(`http://site.example:${port}/`, pinned, 5_000);
  assert.deepEqual([code, headers.location, headers['x-host'], cookies], [301, 'http://other.example/', `site.example:${port}`, ['a=1', 'b=2']]);
  await new Promise((closed) => server.close(closed));
  assert.equal(await request(`http://site.example:${port}/`, pinned, 5_000), null);
});
