// "x.innerHTML = ..." is a problem only when a value gets in without escaping. This
// reads the expression after the "=" and lists those values. It does not run code
// and it knows only common shapes: what it does not understand counts as not escaped.

const MAX_STEPS = 1_000_000; // for one file. A page of 700 lines needs about 50,000
const MAX_DEPTH = 40;
const TRUSTED = /^(?:DOMPurify\.sanitize|_\.escape)$/;
const NUMBER = /^(?:Number|parseInt|parseFloat|Math\.\w+)$/;
const CLOSING = { '(': ')', '[': ']', '{': '}' };

class Reader {
  constructor(text) { this.text = text; this.steps = 0; }

  tick() { if ((this.steps += 1) > MAX_STEPS) throw new Error('too long'); }

  /** Is the "/" at i the start of a regular expression? Otherwise it divides. */
  isRegex(i) {
    let at = i - 1;
    while (at >= 0 && /[ \t\r\n]/.test(this.text[at])) { this.tick(); at -= 1; }
    return at < 0 || /[(,=:[!&|?{};+<>*%~^-]/.test(this.text[at]) || /\breturn$/.test(this.text.slice(Math.max(0, at - 6), at + 1));
  }

  /** The position after the string, comment, bracket pair or single character at i. */
  skip(i, depth = 0) {
    this.tick();
    if (depth > MAX_DEPTH) throw new Error('too deep');
    const { text } = this;
    const c = text[i];
    if (c === '"' || c === "'") {
      for (let at = i + 1; at < text.length && text[at] !== '\n'; at += 1) {
        this.tick();
        if (text[at] === '\\') at += 1;
        else if (text[at] === c) return at + 1;
      }
      throw new Error('open string');
    }
    if (c === '`') return this.template(i, depth).end;
    if (c === '/' && text[i + 1] === '/') { const end = text.indexOf('\n', i); this.steps += end < 0 ? text.length - i : end - i; return end < 0 ? text.length : end; }
    if (c === '/' && text[i + 1] === '*') { const end = text.indexOf('*/', i + 2); if (end < 0) throw new Error('open comment'); this.steps += end - i; return end + 2; }
    if (c === '/' && this.isRegex(i)) {
      let inClass = false;
      for (let at = i + 1; at < text.length && text[at] !== '\n'; at += 1) {
        this.tick();
        if (text[at] === '\\') at += 1;
        else if (text[at] === '[') inClass = true;
        else if (text[at] === ']') inClass = false;
        else if (text[at] === '/' && !inClass) return at + 1;
      }
      throw new Error('open regex');
    }
    if (CLOSING[c]) {
      for (let at = i + 1; at < text.length;) {
        if (text[at] === CLOSING[c]) return at + 1;
        if (/[)\]}]/.test(text[at])) break;
        at = this.skip(at, depth + 1);
      }
      throw new Error('open bracket');
    }
    return i + 1;
  }

  /** A template: where it ends, and its ${...} parts with the plain text in front of each. */
  template(i, depth = 0) {
    const { text } = this;
    const parts = [];
    let plain = '';
    for (let at = i + 1; at < text.length;) {
      this.tick();
      if (text[at] === '`') return { end: at + 1, parts, plain };
      if (text[at] === '\\') { plain += text.slice(at, at + 2); at += 2; continue; }
      if (text[at] === '$' && text[at + 1] === '{') {
        const end = this.skip(at + 1, depth + 1);
        parts.push({ start: at + 2, end: end - 1, before: plain });
        plain += 'x';
        at = end;
        continue;
      }
      plain += text[at];
      at += 1;
    }
    throw new Error('open template');
  }

  /** Where the expression that starts at i stops. */
  end(i) {
    const { text } = this;
    let last = '';
    for (let at = i; at < text.length;) {
      const c = text[at];
      if (/[;,)\]}]/.test(c)) return at;
      if (c === '\n' && last && !/[=+?:&|(,.>!]/.test(last)) {
        const next = /[^\s]/g;
        next.lastIndex = at;
        const found = next.exec(text);
        this.steps += found ? found.index - at : text.length - at;
        if (!found || !/[+?:&|.)]/.test(found[0])) return at;
      }
      const to = this.skip(at);
      if (!/\s/.test(c) && !(c === '/' && /[/*]/.test(text[at + 1]))) last = text[to - 1];
      at = to;
    }
    return text.length;
  }

  /** The operators of this expression that are not inside brackets or strings. */
  operators(start, end) {
    const { text } = this;
    const found = [];
    for (let at = start; at < end;) {
      const two = text.slice(at, at + 2);
      const op = ['=>', '??', '||', '&&', '?.'].includes(two) ? two : /^[=!]==?|^[<>]=?/.exec(text.slice(at, at + 3))?.[0] ?? (/[?:+,]/.test(text[at]) ? text[at] : null);
      if (op) { if (op !== '?.') found.push({ op, at }); at += op.length; this.tick(); } else at = this.skip(at);
    }
    return found;
  }
}

/** Can an escaped value still do harm at this place in the HTML? Returns why, or null. */
function badPlace(before) {
  const html = before.toLowerCase();
  if (html.lastIndexOf('<script') > html.lastIndexOf('</script') || html.lastIndexOf('<style') > html.lastIndexOf('</style')) return 'inside a script or style';
  if (html.lastIndexOf('<') <= html.lastIndexOf('>')) return null;
  const tag = html.slice(html.lastIndexOf('<')).slice(-2_000);
  let open = null; // the attribute whose quotes are still open
  for (const m of tag.matchAll(/([\w:@.-]{1,60})\s{0,5}=\s{0,5}(?:"([^"]*)("?)|'([^']*)('?))/g)) open = m[3] || m[5] ? null : { name: m[1], value: m[2] ?? m[4] };
  if (!open) return 'in a tag without quotes around it';
  if (/^(?:on|@|srcdoc$|style$)/.test(open.name)) return `in "${open.name}"`;
  return /^(?:href|src|action|formaction|data|xlink:href)$/.test(open.name) && !open.value.trim() ? `as the whole "${open.name}", so it can be a javascript: address` : null;
}

/**
 * The values in the expression at "start" that reach the page without escaping:
 * [{ code, at, why }]. Adds the escaping functions it relied on to "used".
 * Null when the code is too long or too odd to follow.
 */
function unescaped(reader, start, isEscaper, used) {
  const { text } = reader;
  const found = [];
  const report = (from, to, why = null) => { found.push({ code: text.slice(from, Math.min(to, from + 200)).replace(/\s+/g, ' ').slice(0, 60), at: from, why }); };
  /** The text in front can be long, and this is asked for every value in it. */
  const danger = (before) => { reader.steps += before.length; reader.tick(); return badPlace(before); };

  /** "a.b(c).d" -> the start of each piece. Null when it is something else. */
  const chain = (from, to) => {
    const name = /[A-Za-z_$][\w$]*/y;
    let at;
    if (/[[(]/.test(text[from])) at = reader.skip(from);
    else { name.lastIndex = from; at = name.test(text) ? name.lastIndex : -1; }
    const pieces = [{ kind: 'start', from, to: at }];
    while (at >= 0 && at < to) {
      reader.tick();
      const from2 = at;
      const dot = /\s*\??\.\s*([A-Za-z_$][\w$]*)/y;
      dot.lastIndex = at;
      const m = dot.exec(text);
      if (m) { at = dot.lastIndex; pieces.push({ kind: 'dot', name: m[1], from: from2, to: at }); } else if (/[([]/.test(text[at])) { at = reader.skip(at); pieces.push({ kind: text[from2], from: from2, to: at }); } else return null;
    }
    return at === to ? pieces : null;
  };

  const returns = (from, to, before, depth) => {
    let any = false;
    for (let at = from + 1; at < to - 1;) {
      if (/^return\b/.test(text.slice(at, at + 7)) && !/[\w$.]/.test(text[at - 1])) {
        const end = reader.end(at + 6);
        any = true;
        check(at + 6, end, before, depth);
        at = end + 1;
      } else at = text[at] === '{' || text[at] === '}' ? at + 1 : reader.skip(at);
    }
    if (!any) report(from, to);
  };

  /** The function inside map(...): "(x) => html", "(x) => { return html; }" or just the name of an escaping function. */
  const mapper = (from, to, before, depth) => {
    const arrow = reader.operators(from, to).find((o) => o.op === '=>');
    if (!arrow) {
      const name = text.slice(from, to).trim();
      if (!isEscaper(name) || danger(before)) report(from, to);
      else used.add(name);
      return;
    }
    let body = arrow.at + 2;
    while (/\s/.test(text[body])) body += 1;
    if (text[body] === '{') returns(body, reader.skip(body), before, depth);
    else check(body, to, before, depth);
  };

  function check(from, to, before, depth = 0) {
    if (depth > MAX_DEPTH) throw new Error('too deep');
    while (from < to && /\s/.test(text[from])) { reader.tick(); from += 1; }
    while (to > from && /\s/.test(text[to - 1])) { reader.tick(); to -= 1; }
    if (from >= to) return;
    const down = (a, b, front = before) => check(a, b, front, depth + 1);

    const ops = reader.operators(from, to);
    const question = ops.findIndex((o) => o.op === '?');
    if (question >= 0) {
      let open = 0;
      const colon = ops.slice(question + 1).find((o) => { if (o.op === '?') open += 1; else if (o.op === ':') { if (!open) return true; open -= 1; } return false; });
      if (!colon) { report(from, to); return; }
      down(ops[question].at + 1, colon.at);
      down(colon.at + 1, to);
      return;
    }
    if (ops.some((o) => [',', '=>', ':'].includes(o.op))) { report(from, to); return; }
    const either = ops.filter((o) => o.op === '||' || o.op === '??');
    if (either.length) {
      [from, ...either.map((o) => o.at + 2)].forEach((a, i) => down(a, either[i]?.at ?? to));
      return;
    }
    const and = ops.filter((o) => o.op === '&&').at(-1);
    if (and) { down(and.at + 2, to); return; }
    if (ops.some((o) => /^[=!]=|^[<>]/.test(o.op))) return; // true or false
    const plus = ops.filter((o) => o.op === '+');
    if (plus.length) {
      let front = before;
      [from, ...plus.map((o) => o.at + 1)].forEach((a, i) => {
        const b = plus[i]?.at ?? to;
        down(a, b, front);
        const piece = text.slice(a, b).trim();
        front += /^["']/.test(piece) ? piece.slice(1, -1) : piece[0] === '`' ? reader.template(text.indexOf('`', a)).plain : 'x';
        reader.steps += piece.length;
      });
      return;
    }

    const c = text[from];
    if (c === '!' || /^\d[\d._]*$/.test(text.slice(from, Math.min(to, from + 30))) || /^(?:true|false|null|undefined)$/.test(text.slice(from, Math.min(to, from + 12)))) return;
    if ((c === '"' || c === "'") && reader.skip(from) === to) return;
    if (c === '`') {
      const { end, parts } = reader.template(from);
      if (end === to) { for (const part of parts) down(part.start, part.end, before + part.before); return; }
    }
    if (c === '(' && reader.skip(from) === to) { down(from + 1, to - 1); return; }

    const pieces = chain(from, to);
    const last = pieces?.at(-1);
    if (!pieces) { report(from, to); return; }
    if (last.kind === 'dot') { if (last.name !== 'length') report(from, to); return; }
    if (c === '[' && pieces.length === 1) { // a list, joined later
      const commas = reader.operators(from + 1, to - 1).filter((o) => o.op === ',');
      [from + 1, ...commas.map((o) => o.at + 1)].forEach((a, i) => down(a, commas[i]?.at ?? to - 1));
      return;
    }
    if (last.kind !== '(') { report(from, to); return; }
    const method = pieces.at(-2);
    if (pieces.slice(1, -1).every((p) => p.kind === 'dot') && pieces[0].kind === 'start' && /[A-Za-z_$]/.test(c)) {
      reader.steps += last.from - from;
      const name = text.slice(from, last.from).replace(/\s+/g, '');
      if (NUMBER.test(name)) return;
      if (TRUSTED.test(name) || isEscaper(name)) {
        const why = danger(before);
        if (why) report(from, to, why);
        else if (!TRUSTED.test(name)) used.add(name);
        return;
      }
    }
    if (method.kind === 'dot') {
      if (method.name === 'join') {
        down(last.from + 1, last.to - 1);
        down(from, method.from);
        return;
      }
      if (['filter', 'slice', 'trim', 'concat', 'reverse'].includes(method.name)) {
        if (method.name === 'concat') down(last.from + 1, last.to - 1);
        down(from, method.from);
        return;
      }
      if (method.name === 'map' || method.name === 'flatMap') { mapper(last.from + 1, last.to - 1, before, depth + 1); return; }
      if (method.name === 'toFixed') return;
    }
    report(from, to);
  }

  reader.steps += 50; // so that very many small ones also come to an end
  try {
    check(start, reader.end(start), '');
    return found;
  } catch {
    return null;
  }
}

const DEFINED = /\bfunction\s{1,5}([\w$]{1,60})\s{0,5}\(|\b(?:const|let|var)\s{1,5}([\w$]{1,60})\s{0,5}=\s{0,5}(?=function\b|\(|[\w$]{1,60}\s{0,5}=>)/g;

/** Functions in this file that replace the characters of HTML, also the quotes: name -> line. */
export function escapers(text) {
  const found = new Map();
  if (!/&lt;/.test(text)) return found;
  let line = 1;
  let seen = 0;
  let left = 100; // functions to look at
  for (const m of text.matchAll(DEFINED)) {
    const near = text.slice(m.index, m.index + 1_500);
    if (!/\breplace(?:All)?\(/.test(near)) continue;
    if ((left -= 1) < 0) break;
    const reader = new Reader(near);
    let body;
    try {
      if (m[1]) {
        const open = near.indexOf('{', reader.skip(near.indexOf('(')));
        body = near.slice(0, reader.skip(open));
      } else body = near.slice(0, reader.end(m[0].length));
    } catch {
      continue;
    }
    const code = body.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[\s;{}])\/\/[^\n]*/g, '$1');
    const own = /&lt;/.test(code) && /&quot;|&#0?34;|&#x22;/i.test(code);
    const table = /\breplace(?:All)?\(\s*\/\[(?=[^\]]*<)[^\]]*"[^\]]*\]/.test(code) && /&quot;|&#0?34;|&#x22;/i.test(text);
    if (!/\breplace(?:All)?\(/.test(code) || !(own || table)) continue;
    for (; seen < m.index; seen += 1) if (text[seen] === '\n') line += 1;
    const name = m[1] ?? m[2];
    if (defines(text, name) === 1) found.set(name, line); // with two of them, nobody knows which one is used
  }
  return found;
}

export const ASSIGNS_HTML = /\.(?:inner|outer)HTML\s{0,20}\+?=(?!=)/g;

/** Every "x.innerHTML = ..." in the text: { line, open: the values that are not escaped, or null, used: names of escaping functions }. */
export function assignments(text, isEscaper) {
  const reader = new Reader(text);
  const found = [];
  let line = 1;
  let seen = 0;
  for (const m of text.matchAll(ASSIGNS_HTML)) {
    for (; seen < m.index; seen += 1) if (text[seen] === '\n') line += 1;
    const used = new Set();
    found.push({ line, open: reader.steps > MAX_STEPS ? null : unescaped(reader, m.index + m[0].length, isEscaper, used), used });
  }
  return found;
}

/** How often does this file give the name a meaning? */
export const defines = (text, name) => (text.match(new RegExp(`\\b(?:function|const|let|var|class)\\s{1,20}${name.replace(/\$/g, '\\$')}(?![\\w$])`, 'g')) ?? []).length;
