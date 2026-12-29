/**
 * Text from the reviewed project, safe to show on one line. A file name can hold
 * line breaks, terminal codes or invisible characters that reorder text. Each
 * run of them becomes a "?", so a strange name still looks strange. The two
 * joiners stay: Persian, Hindi and many emoji need them.
 */
export const printable = (value) => String(value ?? '').replace(/(?:(?![\u200c\u200d])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}])+/gu, '?');

export const say = (line) => console.log(printable(line));

/** An error message can have several lines of ours; each one is cleaned. */
export const complain = (text) => console.error(String(text).split('\n').map(printable).join('\n'));
