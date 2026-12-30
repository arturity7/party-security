import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';

export function normaliseDomain(input) {
  const domain = String(input).trim().toLowerCase().replace(/\.$/, '');
  if (domain.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(domain)) {
    throw new Error(`Not a domain name: ${input} (use example.com, without https://)`);
  }
  return domain;
}

// Everything that is not a normal public address. IPv4 rules also match the
// ::ffff: form of the same address.
const NOT_PUBLIC = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
]) NOT_PUBLIC.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [
  ['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['2001::', 32], ['2002::', 16], // these can wrap a private IPv4 address
  ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
]) NOT_PUBLIC.addSubnet(net, bits, 'ipv6');

export function isPrivateAddress(ip) {
  const address = String(ip).split('%')[0]; // fe80::1%eth0
  const version = isIP(address);
  return version === 0 || NOT_PUBLIC.check(address, `ipv${version}`);
}

/**
 * Looks the name up once and returns a lookup function that always gives that
 * answer. Asking again for each request would let the domain change its answer
 * to an address in your own network after the check.
 */
export async function pinnedLookup(domain, resolve = lookup) {
  const addresses = await resolve(domain, { all: true });
  if (!addresses.length || addresses.some((a) => isPrivateAddress(a.address))) throw new Error(`${domain} points to a private address; not contacting it.`);
  return (name, options, done) => (options.all ? done(null, addresses) : done(null, addresses[0].address, addresses[0].family));
}

const REFUSED = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH']);

/** Headers of one page. Does not follow redirects. Null when nobody answers. */
export const request = (url, lookupFn, timeout) => new Promise((done, fail) => {
  const { get } = url.startsWith('https:') ? https : http;
  get(url, { lookup: lookupFn, agent: false, signal: AbortSignal.timeout(timeout), headers: { 'user-agent': 'party-security-perimeter-check' } }, (res) => {
    const { 'set-cookie': cookies = [], ...headers } = res.headers;
    done({ status: res.statusCode, headers, cookies });
    res.destroy();
  }).on('error', (error) => (REFUSED.has(error.code) ? done(null) : fail(error)));
});

/** Pure evaluation, so it can be tested without a network. */
export function evaluate(facts) {
  const checks = [];
  const add = (id, status, detail) => checks.push({ id, status, detail });
  const unknown = (id, value) => {
    if (value?.error) add(id, 'unknown', `Could not check: ${value.error}`);
    return Boolean(value?.error);
  };

  if (!unknown('spf', facts.txt)) {
    const spf = (facts.txt ?? []).filter((r) => /^v=spf1(?:\s|$)/i.test(r));
    if (!spf.length) add('spf', 'warn', 'No SPF record: it is easier to send email pretending to be this domain.');
    else if (spf.length > 1) add('spf', 'warn', 'More than one SPF record: mail servers treat this as an error.');
    else if (/[+\s]all\b/i.test(spf[0]) && !/[-~?]all\b/i.test(spf[0])) add('spf', 'fail', 'SPF ends in +all: every server may send as this domain.');
    else add('spf', 'ok', spf[0]);
  }
  if (!unknown('dmarc', facts.dmarc)) {
    const dmarc = (facts.dmarc ?? []).find((r) => /^v=DMARC1/i.test(r));
    const policy = dmarc?.match(/;\s*p\s*=\s*(\w+)/i)?.[1]?.toLowerCase();
    if (!dmarc) add('dmarc', 'warn', 'No DMARC record: fake email from this domain is not rejected.');
    else if (policy === 'none' || !policy) add('dmarc', 'warn', 'DMARC only monitors (p=none). Move to quarantine or reject once reports look clean.');
    else add('dmarc', 'ok', `p=${policy}`);
  }
  if (!unknown('caa', facts.caa)) {
    if (facts.caa?.length) add('caa', 'ok', `${facts.caa.length} CAA record(s)`);
    else add('caa', 'info', 'No CAA record: any certificate authority may issue for this domain.');
  }
  if (!unknown('dnssec', facts.dnssec)) {
    if (facts.dnssec) add('dnssec', 'ok', 'The zone is signed.');
    else add('dnssec', 'info', 'DNSSEC is off: DNS answers are not signed.');
  }
  // Something answers, but with a certificate that a browser stops at. An expired one has its own message below.
  const refused = facts.cert?.problem ?? (/CERT|SELF_SIGNED|UNABLE_TO_/.test(facts.https?.error) ? facts.https.error : null);
  if (refused && facts.https?.error) add('https', 'fail', `Visitors get a warning instead of the site: the certificate is not accepted (${refused}).`);
  else if (!unknown('https', facts.https)) {
    if (!facts.https) add('https', 'fail', 'No answer over HTTPS.');
    else {
      const { status, headers, cookies } = facts.https;
      add('https', 'ok', `HTTPS answers with status ${status}`);
      const hsts = Number(headers['strict-transport-security']?.match(/max-age\s*=\s*"?(\d+)/i)?.[1] ?? 0);
      add('hsts', hsts >= 15_552_000 ? 'ok' : 'warn', hsts ? `HSTS max-age is ${hsts} seconds` : 'No Strict-Transport-Security header.');
      const csp = headers['content-security-policy'] ?? '';
      if (!csp) add('csp', 'warn', 'No Content-Security-Policy header: nothing limits an injected script.');
      else if (/script-src[^;]*'unsafe-(?:inline|eval)'/.test(csp) && !/'(?:nonce|sha\d+)-/.test(csp)) add('csp', 'warn', 'CSP allows unsafe-inline or unsafe-eval scripts.');
      else add('csp', 'ok', 'CSP is set.');
      const framed = headers['x-frame-options'] || /frame-ancestors/.test(csp);
      add('clickjacking', framed ? 'ok' : 'warn', framed ? 'Framing is restricted.' : 'Any site can put this page in a frame (no frame-ancestors or X-Frame-Options).');
      const nosniff = headers['x-content-type-options']?.toLowerCase().includes('nosniff');
      add('nosniff', nosniff ? 'ok' : 'info', nosniff ? 'nosniff is set.' : 'No X-Content-Type-Options: nosniff.');
      const leaks = ['server', 'x-powered-by', 'x-aspnet-version'].filter((h) => /\d/.test(headers[h] ?? ''));
      if (leaks.length) add('version-leak', 'info', `Software version shown in: ${leaks.join(', ')}`);
      for (const cookie of cookies) {
        const missing = ['Secure', 'HttpOnly', 'SameSite'].filter((f) => !new RegExp(`;\\s*${f}`, 'i').test(cookie));
        if (missing.length) add('cookie', 'info', `Cookie "${cookie.split('=')[0].slice(0, 60)}" has no ${missing.join(', ')}.`);
      }
    }
  }
  if (!unknown('http-redirect', facts.http)) {
    if (!facts.http) add('http-redirect', 'ok', 'Port 80 does not answer.');
    else if (facts.http.status >= 300 && facts.http.status < 400 && /^https:/i.test(facts.http.headers.location ?? '')) add('http-redirect', 'ok', 'HTTP redirects to HTTPS.');
    else add('http-redirect', 'warn', 'Plain HTTP does not redirect to HTTPS.');
  }
  if (facts.cert && !unknown('certificate', facts.cert)) {
    const { days } = facts.cert;
    if (days < 0) add('certificate', 'fail', `The certificate expired ${-days} day(s) ago.`);
    else if (refused) add('certificate', 'fail', `The certificate is not accepted (${refused}). It may be self-signed, made for another domain, or sent without its chain.`);
    else add('certificate', days < 14 ? 'warn' : 'ok', `Certificate expires in ${days} days.`);
  }
  return checks;
}
