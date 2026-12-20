const IPV4_PART = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${IPV4_PART}(?:\\.${IPV4_PART}){3}$`);

export function isIPv4(input) {
  return typeof input === 'string' && IPV4_RE.test(input);
}

export function isIPv6(input) {
  if (typeof input !== 'string' || !input.includes(':')) return false;
  if (input.length > 45 || /[^0-9a-fA-F:.]/.test(input)) return false;
  const dbl = input.split('::');
  if (dbl.length > 2) return false;

  const parseGroups = (part) => {
    if (!part) return [];
    const tokens = part.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (i === tokens.length - 1 && tok.includes('.')) {
        if (!isIPv4(tok)) return null;
        out.push('0', '0');
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(tok);
      }
    }
    return out;
  };

  if (dbl.length === 1) {
    const groups = parseGroups(dbl[0]);
    return Boolean(groups && groups.length === 8);
  }
  const left = parseGroups(dbl[0]);
  const right = parseGroups(dbl[1]);
  if (!left || !right) return false;
  return left.length + right.length < 8;
}

export function isIP(input) {
  if (isIPv4(input)) return 4;
  if (isIPv6(input)) return 6;
  return 0;
}
