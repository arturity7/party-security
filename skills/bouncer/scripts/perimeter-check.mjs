#!/usr/bin/env node
// Looks at a domain from the outside: DNS records, HTTPS and response headers.
// It makes the same kind of requests a browser and a mail server make. No port
// scans, no guessing paths, no logins. Only use it on a domain you own.
//
//   node perimeter-check.mjs <domain> [--out .party-security/perimeter.json]

import { resolveCaa, resolveTxt } from 'node:dns/promises';
import { connect } from 'node:tls';
import { safeWrite } from './lib/output.mjs';
import { evaluate, normaliseDomain, pinnedLookup, request } from './lib/perimeter.mjs';
import { complain, say } from './lib/text.mjs';

const TIMEOUT = 8_000;

/** Record not there -> null. Lookup broken -> throws, so we never report "missing" by mistake. */
async function records(query) {
  try {
    return await query;
  } catch (error) {
    if (error.code === 'ENODATA' || error.code === 'ENOTFOUND') return null;
    throw error;
  }
}

const certificate = (host, lookup) => new Promise((done, fail) => {
  // Read-only look at any certificate, including an invalid one: its expiry date, and why it is not accepted.
  // No data is sent over this connection.
  const socket = connect({ host, port: 443, lookup, servername: host, rejectUnauthorized: false, timeout: TIMEOUT }, () => {
    const { valid_to: end } = socket.getPeerCertificate();
    const problem = socket.authorized ? null : String(socket.authorizationError?.code ?? socket.authorizationError ?? 'unknown reason');
    socket.destroy();
    done(end ? { days: Math.floor((Date.parse(end) - Date.now()) / 86_400_000), problem } : null);
  });
  socket.on('timeout', () => socket.destroy(new Error('timeout')));
  socket.on('error', fail);
});

/** A validating resolver sets the AD flag when the zone is signed. Works for subdomains too. */
async function isSigned(domain) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=SOA&do=1`;
  const res = await fetch(url, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(TIMEOUT) });
  if (!res.ok) throw new Error(`DNS over HTTPS answered ${res.status}`);
  const body = await res.json();
  if (body.Status !== 0) throw new Error(`DNS status ${body.Status}`);
  return body.AD === true;
}

const flat = (rows) => rows?.map((parts) => parts.join('')) ?? null;

/** app.example.com inherits the DMARC policy of example.com, so look at the parents too. */
async function findDmarc(domain) {
  const labels = domain.split('.');
  for (let i = 0; i <= labels.length - 2; i += 1) {
    const found = flat(await records(resolveTxt(`_dmarc.${labels.slice(i).join('.')}`)));
    if (found?.some((r) => /^v=DMARC1/i.test(r))) return found;
  }
  return null;
}

async function collect(domain) {
  const lookup = await pinnedLookup(domain);
  const settle = (promise) => promise.catch((error) => ({ error: error.code ?? error.message }));
  const [txt, dmarc, caa, dnssec, https, http, cert] = await Promise.all([
    settle(records(resolveTxt(domain)).then(flat)),
    settle(findDmarc(domain)),
    settle(records(resolveCaa(domain))),
    settle(isSigned(domain)),
    settle(request(`https://${domain}/`, lookup, TIMEOUT)),
    settle(request(`http://${domain}/`, lookup, TIMEOUT)),
    settle(certificate(domain, lookup)),
  ]);
  return { txt, dmarc, caa, dnssec, https, http, cert };
}

async function main(argv) {
  const outAt = argv.indexOf('--out');
  const out = outAt >= 0 ? argv[outAt + 1] : null;
  const [name] = argv.filter((_, i) => outAt < 0 || (i !== outAt && i !== outAt + 1));
  if (!name || (outAt >= 0 && !out)) throw new Error('Usage: perimeter-check.mjs <domain> [--out <file>]');
  const domain = normaliseDomain(name);
  const checks = evaluate(await collect(domain));
  if (out) {
    safeWrite(out, `${JSON.stringify({ domain, checks }, null, 2)}\n`);
  }
  say(`Perimeter check: ${domain}`);
  for (const c of checks) say(`  ${c.status.padEnd(8)} ${c.id.padEnd(14)} ${c.detail}`);
}

main(process.argv.slice(2)).catch((error) => {
  complain(`perimeter-check: ${error.message}`);
  process.exitCode = 2;
});
