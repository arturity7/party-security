import { isIP } from 'node:net';

export function normaliseDomain(input) {
  const domain = String(input).trim().toLowerCase().replace(/\.$/, '');
  if (domain.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(domain)) {
    throw new Error(`Not a domain name: ${input} (use example.com, without https://)`);
  }
  return domain;
}

export function isPrivateAddress(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  const v6 = ip.toLowerCase();
  if (v6.startsWith('::ffff:')) return isPrivateAddress(v6.slice(7));
  return v6 === '::' || v6 === '::1' || /^f[cd]|^fe[89ab]/.test(v6);
}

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
  if (!unknown('https', facts.https)) {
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
  if (facts.certDays !== null && !unknown('certificate', facts.certDays)) {
    add('certificate', facts.certDays < 0 ? 'fail' : facts.certDays < 14 ? 'warn' : 'ok', `Certificate expires in ${facts.certDays} days.`);
  }
  return checks;
}
