import { isIPv4, isIPv6 } from './ipUtils.js';

const FEED_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

// Bogon prefixes to strip from FireHOL lists (handled separately by checkSpecialIp)
const IGNORED_BOGON_PREFIXES = new Set([
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/3',
  '224.0.0.0/4',
  '240.0.0.0/4',
]);

export function ipv4ToUint32(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function uint32ToIpv4(n) {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

export function ipv6ToBigInt(ip) {
  if (!ip || typeof ip !== 'string') return null;
  const clean = ip.trim().toLowerCase().split('%')[0];
  if (!clean.includes(':')) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let acc = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

function parseIpv6Cidr(cidrStr, meta = null) {
  const [ipPart, maskPart] = cidrStr.split('/');
  const ipVal = ipv6ToBigInt(ipPart);
  if (ipVal === null) return null;
  const prefixLen = maskPart === undefined ? 128 : Number(maskPart);
  if (Number.isNaN(prefixLen) || prefixLen < 0 || prefixLen > 128) return null;
  const mask = prefixLen === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << BigInt(128 - prefixLen)) - 1n));
  return { cidr: `${ipPart}/${prefixLen}`, net: ipVal & mask, mask, prefixLen, meta };
}

/**
 * Lazy IPv6 CIDR index:
 * Zero BigInt parsing on load (~0.5ms to count lines). On first IPv6 query, buckets lines by first 16-bit hextet
 * and compiles only the single queried hextet bucket into BigInt prefixes (<2ms total).
 */
export function buildLazyIpv6CidrIndex(text) {
  let count = 0;
  let pos = 0;
  const len = text.length;
  while (pos < len) {
    let nl = text.indexOf('\n', pos);
    if (nl === -1) nl = len;
    if (nl > pos) {
      const ch = text.charCodeAt(pos);
      if (ch !== 35 && ch !== 59 && ch !== 13 && ch !== 32) count += 1;
    }
    pos = nl + 1;
  }
  return { rawText: text, count, rawBuckets: null, compiledBuckets: new Map() };
}

export function matchLazyIpv6CidrIndex(ip, index) {
  if (!isIPv6(ip) || !index || !index.count) return null;
  const ipVal = ipv6ToBigInt(ip);
  if (ipVal === null) return null;
  const hextet = Number(ipVal >> 112n);

  if (!index.rawBuckets) {
    const rawBuckets = new Map();
    const text = index.rawText;
    let pos = 0;
    const len = text.length;
    while (pos < len) {
      let nl = text.indexOf('\n', pos);
      if (nl === -1) nl = len;
      let s = pos;
      let e = nl;
      pos = nl + 1;
      while (s < e && (text.charCodeAt(s) === 32 || text.charCodeAt(s) === 9)) s += 1;
      while (e > s && (text.charCodeAt(e - 1) === 13 || text.charCodeAt(e - 1) === 32)) e -= 1;
      if (s >= e) continue;
      const c0 = text.charCodeAt(s);
      if (c0 === 35 || c0 === 59) continue;
      const line = text.slice(s, e);
      const colon = line.indexOf(':');
      if (colon === -1) continue;
      const h = colon === 0 ? 0 : parseInt(line.slice(0, colon), 16);
      if (Number.isNaN(h)) continue;
      let arr = rawBuckets.get(h);
      if (!arr) {
        arr = [];
        rawBuckets.set(h, arr);
      }
      arr.push(line);
    }
    index.rawBuckets = rawBuckets;
  }

  let compiled = index.compiledBuckets.get(hextet);
  if (!compiled) {
    const rawLines = index.rawBuckets.get(hextet) || [];
    compiled = [];
    for (const line of rawLines) {
      const semi = line.indexOf(';');
      const left = (semi === -1 ? line : line.slice(0, semi)).trim();
      const meta = semi === -1 ? null : line.slice(semi + 1).trim() || null;
      const token = left.split(/\s+/, 1)[0];
      const parsed = parseIpv6Cidr(token, meta);
      if (parsed) compiled.push(parsed);
    }
    index.compiledBuckets.set(hextet, compiled);
  }

  for (const entry of compiled) {
    if ((ipVal & entry.mask) === entry.net) {
      return { cidr: entry.cidr, meta: entry.meta };
    }
  }
  return null;
}

/**
 * Zero-parse O(log N) binary search over a numerically-sorted IPv4 text blob (e.g. AbuseIPDB 100% 30d blocklist, 193k lines).
 * Load cost: ~0.005ms (no splitting or arrays); lookup cost: ~0.02ms (18 probes).
 */
export function binarySearchSortedIpv4Blob(text, ip) {
  if (!text || !isIPv4(ip)) return false;
  const target = ipv4ToUint32(ip);
  if (target === null) return false;

  const len = text.length;
  let dataStart = 0;
  while (dataStart < len) {
    const ch = text.charCodeAt(dataStart);
    if (ch >= 48 && ch <= 57) break;
    const nl = text.indexOf('\n', dataStart);
    if (nl === -1) return false;
    dataStart = nl + 1;
  }

  const readIpAtLineStart = (lineStart) => {
    let i = lineStart;
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 35) break;
      i += 1;
    }
    if (i <= lineStart) return null;
    return ipv4ToUint32(text.slice(lineStart, i));
  };

  let lo = dataStart;
  let hi = len - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    let lineStart = mid <= dataStart ? dataStart : text.lastIndexOf('\n', mid - 1) + 1;
    if (lineStart < dataStart) lineStart = dataStart;
    let lineEnd = text.indexOf('\n', lineStart);
    if (lineEnd === -1) lineEnd = len;

    const val = readIpAtLineStart(lineStart);
    if (val === null) {
      if (lineEnd >= hi) break;
      lo = lineEnd + 1;
      continue;
    }
    if (val === target) return true;
    if (val < target) {
      lo = lineEnd + 1;
    } else {
      hi = lineStart - 1;
    }
  }
  return false;
}

/**
 * Zero-parse O(log N) binary search over a strictly-sorted non-overlapping IPv4 CIDR netset blob (e.g. FireHOL abusers 30d, 174k entries).
 * Supports both bare IPs (`1.2.3.4`) and CIDRs (`1.2.3.0/24`). Load cost: ~0.005ms; lookup cost: ~0.02ms.
 */
export function binarySearchSortedIpv4CidrBlob(text, ip) {
  if (!text || !isIPv4(ip)) return null;
  const target = ipv4ToUint32(ip);
  if (target === null) return null;

  const len = text.length;
  let dataStart = 0;
  while (dataStart < len) {
    const ch = text.charCodeAt(dataStart);
    if (ch >= 48 && ch <= 57) break;
    const nl = text.indexOf('\n', dataStart);
    if (nl === -1) return null;
    dataStart = nl + 1;
  }

  const parseLineRange = (lineStart, lineEnd) => {
    let i = lineStart;
    while (i < lineEnd) {
      const ch = text.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 13 || ch === 35 || ch === 59) break;
      i += 1;
    }
    if (i <= lineStart) return null;
    const token = text.slice(lineStart, i);
    const slash = token.indexOf('/');
    const ipPart = slash === -1 ? token : token.slice(0, slash);
    const plen = slash === -1 ? 32 : Number(token.slice(slash + 1));
    if (Number.isNaN(plen) || plen < 8 || plen > 32) return null;
    const base = ipv4ToUint32(ipPart);
    if (base === null) return null;
    const mask = plen === 32 ? 0xffffffff : ((0xffffffff << (32 - plen)) >>> 0);
    const start = (base & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;
    return { start, end, plen };
  };

  let lo = dataStart;
  let hi = len - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    let lineStart = mid <= dataStart ? dataStart : text.lastIndexOf('\n', mid - 1) + 1;
    if (lineStart < dataStart) lineStart = dataStart;
    let lineEnd = text.indexOf('\n', lineStart);
    if (lineEnd === -1) lineEnd = len;

    const range = parseLineRange(lineStart, lineEnd);
    if (range === null) {
      if (lineEnd >= hi) break;
      lo = lineEnd + 1;
      continue;
    }
    if (target >= range.start && target <= range.end) {
      return { cidr: `${uint32ToIpv4(range.start)}/${range.plen}` };
    }
    if (target > range.end) {
      lo = lineEnd + 1;
    } else {
      hi = lineStart - 1;
    }
  }
  return null;
}

function getPrefix24(ip) {
  if (!isIPv4(ip)) return null;
  const lastDot = ip.lastIndexOf('.');
  return lastDot > 0 ? ip.slice(0, lastDot) : null;
}

function addPrefixIndex(prefixMap, ip, tag) {
  const p = getPrefix24(ip);
  if (!p) return;
  let arr = prefixMap.get(p);
  if (!arr) {
    arr = [];
    prefixMap.set(p, arr);
  }
  if (arr.length < 16) arr.push({ ip, tag });
}

function parseCidrEntry(cidrStr, meta = null) {
  const [ipPart, maskPart] = cidrStr.split('/');
  if (!isIPv4(ipPart)) return null;
  const prefixLen = maskPart === undefined ? 32 : Number(maskPart);
  if (Number.isNaN(prefixLen) || prefixLen < 0 || prefixLen > 32) return null;
  const ipInt = ipv4ToUint32(ipPart);
  if (ipInt === null) return null;
  const mask = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0);
  const network = (ipInt & mask) >>> 0;
  return { cidr: `${ipPart}/${prefixLen}`, network, mask, prefixLen, meta };
}

function matchCidrList(ip, entries) {
  if (!isIPv4(ip) || !entries.length) return null;
  const ipInt = ipv4ToUint32(ip);
  if (ipInt === null) return null;
  for (const entry of entries) {
    if (((ipInt & entry.mask) >>> 0) === entry.network) {
      return entry;
    }
  }
  return null;
}

function matchIpv6CidrList(ip, entries) {
  if (!isIPv6(ip) || !entries.length) return null;
  const val = ipv6ToBigInt(ip);
  if (val === null) return null;
  for (const entry of entries) {
    if ((val & entry.mask) === entry.net) {
      return entry;
    }
  }
  return null;
}

/**
 * Zero-sort 256-bucket first-octet Uint32Array CIDR index.
 * Parses 88,000+ IPv4 CIDRs in ~4–10ms with minimal allocations and resolves lookups in ~2 microseconds.
 */
export function buildBucketedCidrIndex(text, { ignoreBogons = false } = {}) {
  const len = text.length;
  let estLines = 16;
  for (let i = 0; i < len; i += 1) {
    if (text.charCodeAt(i) === 10) estLines += 1;
  }
  const tmpStarts = new Uint32Array(estLines);
  const tmpEnds = new Uint32Array(estLines);
  const tmpLens = new Uint8Array(estLines);
  const counts = new Uint32Array(256);

  let n = 0;
  let pos = 0;
  while (pos < len) {
    let nl = text.indexOf('\n', pos);
    if (nl === -1) nl = len;

    let a = 0;
    let b = 0;
    let c = 0;
    let d = 0;
    let plen = 0;
    let part = 0;
    let hasDigit = false;
    let valid = true;

    for (let i = pos; i < nl; i += 1) {
      const ch = text.charCodeAt(i);
      if (ch === 13 || ch === 32 || ch === 9) {
        if (hasDigit && part >= 3) break;
        continue;
      }
      if (ch === 35 || ch === 59) {
        if (!hasDigit) valid = false;
        break;
      }
      if (ch >= 48 && ch <= 57) {
        const digit = ch - 48;
        hasDigit = true;
        if (part === 0) a = a * 10 + digit;
        else if (part === 1) b = b * 10 + digit;
        else if (part === 2) c = c * 10 + digit;
        else if (part === 3) d = d * 10 + digit;
        else plen = plen * 10 + digit;
      } else if (ch === 46 && part < 3) {
        part += 1;
      } else if (ch === 47 && part === 3) {
        part = 4;
      } else {
        if (!hasDigit) valid = false;
        break;
      }
    }

    pos = nl + 1;
    if (!valid || !hasDigit || part < 3) continue;
    if (a > 255 || b > 255 || c > 255 || d > 255) continue;
    if (part === 3) plen = 32;
    if (plen < 8 || plen > 32) continue;

    if (ignoreBogons) {
      if (a === 0 || a === 10 || a === 127 || a >= 224) continue;
      if (a === 100 && b >= 64 && b <= 127) continue;
      if (a === 169 && b === 254) continue;
      if (a === 172 && b >= 16 && b <= 31) continue;
      if (a === 192 && b === 168) continue;
      if (a === 198 && (b === 18 || b === 19)) continue;
    }

    const mask = plen === 32 ? 0xffffffff : ((0xffffffff << (32 - plen)) >>> 0);
    const start = ((((a << 24) | (b << 16) | (c << 8) | d) >>> 0) & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;

    tmpStarts[n] = start;
    tmpEnds[n] = end;
    tmpLens[n] = plen;
    counts[a] += 1;
    n += 1;
  }

  const offsets = new Uint32Array(257);
  for (let o = 0; o < 256; o += 1) {
    offsets[o + 1] = offsets[o] + counts[o];
  }
  const cursor = new Uint32Array(offsets.subarray(0, 256));
  const starts = new Uint32Array(n);
  const ends = new Uint32Array(n);
  const lens = new Uint8Array(n);

  for (let i = 0; i < n; i += 1) {
    const bucket = tmpStarts[i] >>> 24;
    const dst = cursor[bucket];
    cursor[bucket] = dst + 1;
    starts[dst] = tmpStarts[i];
    ends[dst] = tmpEnds[i];
    lens[dst] = tmpLens[i];
  }

  return { starts, ends, lens, offsets, count: n };
}

export function matchBucketedCidrIndex(ip, index) {
  if (!isIPv4(ip) || !index || !index.count) return null;
  const ipInt = ipv4ToUint32(ip);
  if (ipInt === null) return null;
  const bucket = ipInt >>> 24;
  const lo = index.offsets[bucket];
  const hi = index.offsets[bucket + 1];
  const { starts, ends, lens } = index;
  for (let i = lo; i < hi; i += 1) {
    if (ipInt >= starts[i] && ipInt <= ends[i]) {
      return { cidr: `${uint32ToIpv4(starts[i])}/${lens[i]}` };
    }
  }
  return null;
}

/**
 * Parse IPcat named datacenter CSV (`startIp,endIp,vendorName,url`) into a sorted Uint32Array range table for O(log N) binary search.
 */
export function parseIpcatCsv(text) {
  const rows = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const c1 = line.indexOf(',');
    if (c1 === -1) continue;
    const c2 = line.indexOf(',', c1 + 1);
    if (c2 === -1) continue;
    const c3 = line.indexOf(',', c2 + 1);
    const startStr = line.slice(0, c1).trim();
    const endStr = line.slice(c1 + 1, c2).trim();
    const vendor = (c3 === -1 ? line.slice(c2 + 1) : line.slice(c2 + 1, c3)).trim();
    const s = ipv4ToUint32(startStr);
    const e = ipv4ToUint32(endStr);
    if (s === null || e === null || s > e || !vendor) continue;
    rows.push({ s, e, vendor });
  }
  rows.sort((a, b) => a.s - b.s || a.e - b.e);
  const count = rows.length;
  const starts = new Uint32Array(count);
  const ends = new Uint32Array(count);
  const vendors = new Array(count);
  for (let i = 0; i < count; i += 1) {
    starts[i] = rows[i].s;
    ends[i] = rows[i].e;
    vendors[i] = rows[i].vendor;
  }
  return { starts, ends, vendors, count };
}

export function matchIpcatIndex(ip, index) {
  if (!isIPv4(ip) || !index || !index.count) return null;
  const v = ipv4ToUint32(ip);
  if (v === null) return null;
  const { starts, ends, vendors, count } = index;
  let lo = 0;
  let hi = count - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (starts[mid] <= v) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  for (let i = candidate; i >= 0 && i >= candidate - 4; i -= 1) {
    if (v >= starts[i] && v <= ends[i]) {
      return {
        listed: true,
        vendor: vendors[i],
        range: `${uint32ToIpv4(starts[i])} - ${uint32ToIpv4(ends[i])}`,
      };
    }
  }
  return null;
}

/**
 * Parse C2IntelFeeds 30-day active C2 CSV (`ip,ioc`, e.g. Cobalt Strike / Metasploit / Sliver C2).
 */
export function parseC2IntelCsv(text) {
  const byIp = new Map();
  const byPrefix24 = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const comma = line.indexOf(',');
    const ipStr = (comma === -1 ? line : line.slice(0, comma)).trim();
    const ioc = (comma === -1 ? 'Active C2 Server' : line.slice(comma + 1)).trim() || 'Active C2 Server';
    if (!isIPv4(ipStr)) continue;
    byIp.set(ipStr, ioc);
    addPrefixIndex(byPrefix24, ipStr, 'C2Intel');
  }
  return { byIp, byPrefix24, count: byIp.size };
}

/**
 * 256-bucket IPv4 Uint32Array + lazy IPv6 index for official public cloud regional IP registries
 * (Google Cloud, Oracle Cloud, DigitalOcean). O(1) bucketed IPv4 lookup, zero-CPU lazy IPv6 load.
 */
export function buildCloudRegionIndex(v4Rows, v6RawRows = []) {
  const n = v4Rows.length;
  const counts = new Uint32Array(256);
  const tmpStarts = new Uint32Array(n);
  const tmpEnds = new Uint32Array(n);
  const tmpLens = new Uint8Array(n);
  const tmpRegions = new Array(n);
  let valid = 0;

  for (let i = 0; i < n; i += 1) {
    const row = v4Rows[i];
    const cidrStr = row?.cidr;
    if (!cidrStr) continue;
    const slash = cidrStr.indexOf('/');
    const ipPart = slash === -1 ? cidrStr : cidrStr.slice(0, slash);
    const plen = slash === -1 ? 32 : Number(cidrStr.slice(slash + 1));
    if (Number.isNaN(plen) || plen < 8 || plen > 32) continue;
    const ipInt = ipv4ToUint32(ipPart);
    if (ipInt === null) continue;
    const mask = plen === 32 ? 0xffffffff : ((0xffffffff << (32 - plen)) >>> 0);
    const start = (ipInt & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;
    tmpStarts[valid] = start;
    tmpEnds[valid] = end;
    tmpLens[valid] = plen;
    tmpRegions[valid] = row.region || null;
    counts[start >>> 24] += 1;
    valid += 1;
  }

  const offsets = new Uint32Array(257);
  for (let o = 0; o < 256; o += 1) {
    offsets[o + 1] = offsets[o] + counts[o];
  }
  const cursor = new Uint32Array(offsets.subarray(0, 256));
  const starts = new Uint32Array(valid);
  const ends = new Uint32Array(valid);
  const lens = new Uint8Array(valid);
  const regions = new Array(valid);

  for (let i = 0; i < valid; i += 1) {
    const bucket = tmpStarts[i] >>> 24;
    const dst = cursor[bucket];
    cursor[bucket] = dst + 1;
    starts[dst] = tmpStarts[i];
    ends[dst] = tmpEnds[i];
    lens[dst] = tmpLens[i];
    regions[dst] = tmpRegions[i];
  }

  return {
    starts,
    ends,
    lens,
    regions,
    offsets,
    v4Count: valid,
    v6Raw: v6RawRows,
    v6CompiledBuckets: null,
    count: valid + v6RawRows.length,
  };
}

export function matchCloudRegionIndex(ip, index, providerName) {
  if (!index || !index.count) return null;
  if (isIPv4(ip)) {
    const ipInt = ipv4ToUint32(ip);
    if (ipInt === null) return null;
    const bucket = ipInt >>> 24;
    const lo = index.offsets[bucket];
    const hi = index.offsets[bucket + 1];
    const { starts, ends, lens, regions } = index;
    let bestIdx = -1;
    let bestLen = -1;
    for (let i = lo; i < hi; i += 1) {
      if (ipInt >= starts[i] && ipInt <= ends[i] && lens[i] > bestLen) {
        bestIdx = i;
        bestLen = lens[i];
      }
    }
    if (bestIdx !== -1) {
      return {
        listed: true,
        provider: providerName,
        region: regions[bestIdx] || null,
        cidr: `${uint32ToIpv4(starts[bestIdx])}/${lens[bestIdx]}`,
      };
    }
    return null;
  }

  if (isIPv6(ip) && index.v6Raw.length > 0) {
    const ipVal = ipv6ToBigInt(ip);
    if (ipVal === null) return null;
    const hextet = Number(ipVal >> 112n);
    if (!index.v6CompiledBuckets) {
      const buckets = new Map();
      for (const row of index.v6Raw) {
        const c = row.cidr;
        const colon = c.indexOf(':');
        if (colon === -1) continue;
        const h = colon === 0 ? 0 : parseInt(c.slice(0, colon), 16);
        if (Number.isNaN(h)) continue;
        let arr = buckets.get(h);
        if (!arr) {
          arr = [];
          buckets.set(h, arr);
        }
        arr.push(row);
      }
      index.v6CompiledBuckets = { raw: buckets, compiled: new Map() };
    }
    let compiled = index.v6CompiledBuckets.compiled.get(hextet);
    if (!compiled) {
      compiled = [];
      for (const row of index.v6CompiledBuckets.raw.get(hextet) || []) {
        const parsed = parseIpv6Cidr(row.cidr, row.region || null);
        if (parsed) compiled.push(parsed);
      }
      index.v6CompiledBuckets.compiled.set(hextet, compiled);
    }
    for (const entry of compiled) {
      if ((ipVal & entry.mask) === entry.net) {
        return {
          listed: true,
          provider: providerName,
          region: entry.meta || null,
          cidr: entry.cidr,
        };
      }
    }
  }
  return null;
}

// =========================================================================
// WAVE 1 (CORE — 18 upstream fetches -> 47 cold subrequests total < 50 limit)
// =========================================================================
const ipFeeds = {
  torExit: { label: 'Tor', url: 'https://check.torproject.org/torbulkexitlist', blob: '', count: 0, updatedAt: 0, loading: null },
  blocklistDe: { label: 'Blocklist.de', url: 'https://lists.blocklist.de/lists/all.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  cinsArmy: { label: 'CINS', url: 'https://cinsscore.com/list/ci-badguys.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  emergingThreats: { label: 'ET-Compromised', url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  ipsum: { label: 'IPsum-L2+', url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/2.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  greenSnow: { label: 'GreenSnow', url: 'https://blocklist.greensnow.co/greensnow.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  feodoC2: { label: 'Feodo-C2', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', blob: '', count: 0, updatedAt: 0, loading: null },
};

const proxyFeeds = {
  monosans: { label: 'Proxy-Monosans', format: 'url', url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  proxifly: { label: 'Proxy-Proxifly', format: 'url', url: 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  fireholSocks30d: { label: 'Proxy-SOCKS30d', format: 'ip', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
};

const mullvadFeed = { url: 'https://api.mullvad.net/www/relays/all/', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };
const nordvpnFeed = { url: 'https://api.nordvpn.com/v1/servers?limit=0&fields[servers.station]&fields[servers.hostname]', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };
const ivpnFeed = { url: 'https://api.ivpn.net/v5/servers.json', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };

// Official Spamhaus DROP+EDROP merged NDJSON (1,760+ CIDRs) + FireHOL L1 + X4BNet VPN
const cidrFeeds = {
  spamhausDrop: { url: 'https://www.spamhaus.org/drop/drop_v4.json', format: 'spamhaus_json', entries: [], updatedAt: 0, loading: null },
  fireholL1: { url: 'https://iplists.firehol.org/files/firehol_level1.netset', format: 'cidr', entries: [], updatedAt: 0, loading: null },
  x4bnetVpn: { url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt', format: 'cidr', entries: [], updatedAt: 0, loading: null },
};

const bucketedCidrFeeds = {
  globalDcCidr: { url: 'https://raw.githubusercontent.com/josephrocca/is-vpn/main/vpn-or-datacenter-ipv4-ranges.txt', ignoreBogons: false, index: null, updatedAt: 0, loading: null },
  fireholL2: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
};

// =========================================================================
// WAVE 2A (HEAVY BLACKLISTS, C2 & COMPROMISED — 16 fetches, 0 redirects)
// =========================================================================
const extIpFeeds = {
  romain40k: { label: 'Malicious-40k', url: 'https://raw.githubusercontent.com/romainmarcoux/malicious-ip/main/full-40k.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  cleantalk30d: { label: 'CleanTalk-30d', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cleantalk_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  threatviewHigh: { label: 'ThreatView', url: 'https://threatview.io/Downloads/IP-High-Confidence-Feed.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  binaryDefense: { label: 'BinaryDefense', url: 'https://binarydefense.com/banlist.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  bruteforceBlocker: { label: 'BruteForceBlocker', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/bruteforceblocker.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  botScout30d: { label: 'BotScout-30d', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  cybercrime: { label: 'Cybercrime', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cybercrime.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  criticalPathCompromised: { label: 'CritPath-Comp', url: 'https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master/compromised-ips.txt', blob: '', count: 0, updatedAt: 0, loading: null },
};

// Active 30-day Cobalt Strike / C2 Intel CSV feed (ip,ioc)
const c2Intel30dFeed = {
  url: 'https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv',
  byIp: new Map(),
  byPrefix24: new Map(),
  count: 0,
  updatedAt: 0,
  loading: null,
};

// Strictly sorted 249k+ AbuseIPDB 100%-confidence 60d feed (zero-parse O(log N) binary search)
const abuseipdbS100Feed = {
  url: 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-60d.ipv4',
  text: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

// Strictly sorted 280k+ StopForumSpam 180d ipset (zero-parse O(log N) binary search)
const stopforumspam180dFeed = {
  url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/stopforumspam_180d.ipset',
  text: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

// Strictly sorted 174k+ FireHOL Abusers 30d aggregated netset (zero-parse O(log N) CIDR binary search)
const fireholAbusers30dFeed = {
  url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_abusers_30d.netset',
  text: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

// Strictly sorted 172k+ FireHOL Level 4 extended attack/hijack/spyware netset (zero-parse O(log N) CIDR binary search)
const fireholLevel4Feed = {
  url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level4.netset',
  text: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

// FireHOL Level 3 (15k+ 30d attack CIDRs), FireHOL Webserver (web exploits), FireHOL Webclient (malware/phishing)
const extBucketedCidrFeeds = {
  fireholL3: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
  fireholWebserver: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webserver.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
  fireholWebclient: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webclient.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
};

// =========================================================================
// WAVE 2B (IPv6, OFFICIAL VPN/RELAYS, PROXIES, CLOUD REGIONS & DSHIELD — 15 fetches, 0 redirects)
// =========================================================================
const torAllNodesFeed = {
  label: 'Tor-Relay',
  url: 'https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-nodes.lst',
  blob: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

const extProxyFeeds = {
  fireholSslProxies30d: { label: 'Proxy-SSL30d', format: 'ip', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/sslproxies_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  jetkai: { label: 'Proxy-JetKai', format: 'hostport', url: 'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  proxyScrape: { label: 'Proxy-ProxyScrape', format: 'hostport', url: 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=all&timeout=10000&country=all&ssl=all&anonymity=all', blob: '', count: 0, updatedAt: 0, loading: null },
  speedxSocks5: { label: 'Proxy-SpeedX', format: 'hostport', protoOverride: 'SOCKS5', url: 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt', blob: '', count: 0, updatedAt: 0, loading: null },
};

const riseupVpnFeed = {
  url: 'https://api.black.riseup.net/3/config/eip-service.json',
  byIp: new Map(),
  byPrefix24: new Map(),
  updatedAt: 0,
  loading: null,
};

const tailscaleDerpFeed = {
  url: 'https://controlplane.tailscale.com/derpmap/default',
  byIp: new Map(),
  byPrefix24: new Map(),
  updatedAt: 0,
  loading: null,
};

const ipcatFeed = { url: 'https://raw.githubusercontent.com/client9/ipcat/master/datacenters.csv', index: null, updatedAt: 0, loading: null };

// Full IPv6 Threat, Commercial VPN & Global Datacenter CIDR Databases (35,600+ IPv6 CIDRs)
const ipv6CidrFeeds = {
  spamhausDropV6: { url: 'https://www.spamhaus.org/drop/dropv6.txt', index: null, updatedAt: 0, loading: null },
  x4bnetVpnV6: { url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt', index: null, updatedAt: 0, loading: null },
  globalDcV6: { url: 'https://raw.githubusercontent.com/josephrocca/is-vpn/main/vpn-or-datacenter-ipv6-ranges.txt', index: null, updatedAt: 0, loading: null },
};

// Official First-Party Public Cloud Regional IP Registries (Google Cloud, Oracle Cloud, DigitalOcean — 14.5k+ regional CIDRs)
const officialCloudFeeds = {
  gcpCloud: { provider: 'Google Cloud (GCP)', format: 'gcp_json', url: 'https://www.gstatic.com/ipranges/cloud.json', index: null, updatedAt: 0, loading: null },
  oracleCloud: { provider: 'Oracle Cloud (OCI)', format: 'oracle_json', url: 'https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json', index: null, updatedAt: 0, loading: null },
  digitalOcean: { provider: 'DigitalOcean', format: 'do_csv', url: 'https://www.digitalocean.com/geo/google.csv', index: null, updatedAt: 0, loading: null },
};

const dshieldTop20Feed = {
  url: 'https://feeds.dshield.org/block.txt',
  entries: [],
  updatedAt: 0,
  loading: null,
};

// =========================================================================
// WAVE 2C (OFFICIAL WHITELISTS + VERIFIED CRAWLERS — 18 fetches, 0 redirects)
// =========================================================================
// Verified Official Search & AI Crawlers (9 authoritative JSON registries)
const crawlerFeeds = {
  googlebot: { name: 'Googlebot / Google Crawler', url: 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  googleSpecial: { name: 'Google Special Crawler', url: 'https://developers.google.com/static/crawling/ipranges/special-crawlers.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  bingbot: { name: 'Bingbot', url: 'https://www.bing.com/toolbox/bingbot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  applebot: { name: 'Applebot', url: 'https://search.developer.apple.com/applebot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  gptbot: { name: 'OpenAI GPTBot', url: 'https://openai.com/gptbot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  oaiSearchBot: { name: 'OpenAI OAI-SearchBot', url: 'https://openai.com/searchbot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  chatgptUser: { name: 'OpenAI ChatGPT-User', url: 'https://openai.com/chatgpt-user.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  perplexityBot: { name: 'PerplexityBot', url: 'https://www.perplexity.ai/perplexitybot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  ahrefsBot: { name: 'AhrefsBot', url: 'https://api.ahrefs.com/v3/public/crawler-ip-ranges', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
};

// Official First-Party Platform, Payment, Monitoring & CDN Edge Whitelist Registries (9 feeds)
const whitelistInfraFeeds = {
  cloudflareV4: { name: 'Cloudflare Official Edge', category: 'cdn', format: 'lines_v4', url: 'https://www.cloudflare.com/ips-v4', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  cloudflareV6: { name: 'Cloudflare Official Edge', category: 'cdn', format: 'lines_v6', url: 'https://www.cloudflare.com/ips-v6', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  fastly: { name: 'Fastly Official CDN', category: 'cdn', format: 'fastly_json', url: 'https://api.fastly.com/public-ip-list', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  github: { name: 'GitHub Official Infrastructure', category: 'platform', format: 'github_meta', url: 'https://api.github.com/meta', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  googleFirstParty: { name: 'Google Official Services', category: 'platform', format: 'prefixes_json', url: 'https://www.gstatic.com/ipranges/goog.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  telegram: { name: 'Telegram Official Datacenters', category: 'platform', format: 'mixed_lines', url: 'https://core.telegram.org/resources/cidr.txt', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  stripeApi: { name: 'Stripe Official API', category: 'platform', format: 'stripe_json', jsonKey: 'API', url: 'https://stripe.com/files/ips/ips_api.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  stripeWebhooks: { name: 'Stripe Official Webhooks', category: 'platform', format: 'stripe_json', jsonKey: 'WEBHOOKS', url: 'https://stripe.com/files/ips/ips_webhooks.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  uptimeRobot: { name: 'UptimeRobot Official Monitoring', category: 'monitoring', format: 'lines_v4', url: 'https://uptimerobot.com/inc/files/ips/IPv4.txt', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
};

function blobHasIp(blob, ip) {
  if (!blob) return false;
  return blob.includes(`\n${ip}\n`);
}

function findOpenProxyInUrlBlob(blob, ip, source) {
  if (!blob) return null;
  const needle = `://${ip}:`;
  const idx = blob.indexOf(needle);
  if (idx === -1) return null;
  const lineStart = blob.lastIndexOf('\n', idx) + 1;
  const lineEnd = blob.indexOf('\n', idx);
  const line = blob.slice(lineStart, lineEnd === -1 ? undefined : lineEnd).trim();
  const proto = line.slice(0, line.indexOf('://')).toUpperCase();
  const port = line.slice(line.lastIndexOf(':') + 1);
  return { protocol: proto || 'PROXY', port: Number(port) || null, source };
}

function findOpenProxyInHostPortBlob(blob, ip, source, protoOverride = 'PROXY') {
  if (!blob) return null;
  const needle = `\n${ip}:`;
  const idx = blob.indexOf(needle);
  if (idx === -1) return null;
  const portStart = idx + needle.length;
  const lineEnd = blob.indexOf('\n', portStart);
  const portStr = blob.slice(portStart, lineEnd === -1 ? undefined : lineEnd).trim();
  return { protocol: protoOverride || 'PROXY', port: Number(portStr) || null, source };
}

function collectPrefixHitsFromBlob(blob, prefixDot, selfIp, tag, neighborMap) {
  if (!blob) return;
  const needle = `\n${prefixDot}`;
  let pos = blob.indexOf(needle);
  let guard = 0;
  while (pos !== -1 && guard < 40) {
    guard += 1;
    const start = pos + 1;
    const end = blob.indexOf('\n', start);
    if (end === -1) break;
    const candidate = blob.slice(start, end);
    if (candidate !== selfIp && isIPv4(candidate)) {
      let arr = neighborMap.get(candidate);
      if (!arr) {
        arr = [];
        neighborMap.set(candidate, arr);
      }
      if (!arr.includes(tag)) arr.push(tag);
    }
    pos = blob.indexOf(needle, end);
  }
}

function collectProxyNeighborsFromUrlBlob(blob, prefixDot, selfIp, tag, proxyNeighborMap) {
  if (!blob) return;
  const needle = `://${prefixDot}`;
  let pos = blob.indexOf(needle);
  let guard = 0;
  while (pos !== -1 && guard < 40) {
    guard += 1;
    const ipStart = pos + 3;
    const colon = blob.indexOf(':', ipStart);
    const nl = blob.indexOf('\n', ipStart);
    if (colon === -1 || (nl !== -1 && colon > nl)) {
      pos = blob.indexOf(needle, ipStart);
      continue;
    }
    const candidate = blob.slice(ipStart, colon);
    if (candidate !== selfIp && isIPv4(candidate)) {
      let arr = proxyNeighborMap.get(candidate);
      if (!arr) {
        arr = [];
        proxyNeighborMap.set(candidate, arr);
      }
      if (!arr.includes(tag)) arr.push(tag);
    }
    pos = blob.indexOf(needle, colon + 1);
  }
}

function collectProxyNeighborsFromHostPortBlob(blob, prefixDot, selfIp, tag, proxyNeighborMap) {
  if (!blob) return;
  const needle = `\n${prefixDot}`;
  let pos = blob.indexOf(needle);
  let guard = 0;
  while (pos !== -1 && guard < 40) {
    guard += 1;
    const ipStart = pos + 1;
    const colon = blob.indexOf(':', ipStart);
    const nl = blob.indexOf('\n', ipStart);
    if (colon === -1 || (nl !== -1 && colon > nl)) {
      pos = blob.indexOf(needle, ipStart);
      continue;
    }
    const candidate = blob.slice(ipStart, colon);
    if (candidate !== selfIp && isIPv4(candidate)) {
      let arr = proxyNeighborMap.get(candidate);
      if (!arr) {
        arr = [];
        proxyNeighborMap.set(candidate, arr);
      }
      if (!arr.includes(tag)) arr.push(tag);
    }
    pos = blob.indexOf(needle, colon + 1);
  }
}

async function loadGenericIpFeed(feed, allowEmpty = false) {
  const now = Date.now();
  if (feed.blob && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed;
      const text = await res.text();
      const normalized = `\n${text.replace(/\r/g, '').trim()}\n`;
      let approx = 0;
      let idx = 0;
      while ((idx = normalized.indexOf('\n', idx)) !== -1) {
        const nextChar = normalized.charCodeAt(idx + 1);
        if (nextChar >= 48 && nextChar <= 57) approx += 1;
        idx += 1;
      }
      if (approx > 0 || allowEmpty) {
        feed.blob = normalized;
        feed.count = approx;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed;
  })();

  return feed.loading;
}

async function loadGenericProxyFeed(feed) {
  const now = Date.now();
  if (feed.blob && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 14400, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return feed;
      const text = await res.text();
      const normalized = `\n${text.replace(/\r/g, '').trim()}\n`;
      let count = 0;
      let idx = 0;
      while ((idx = normalized.indexOf('\n', idx)) !== -1) {
        const c = normalized.charCodeAt(idx + 1);
        if (c && c !== 35 && c !== 10) count += 1;
        idx += 1;
      }
      if (count > 0) {
        feed.blob = normalized;
        feed.count = count;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed;
  })();

  return feed.loading;
}

async function loadSortedBlobFeed(feed, headerRegex, bytesPerLineFallback = 16) {
  const now = Date.now();
  if (feed.text && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/4.0' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7500),
      });
      if (!res.ok) return feed;
      const text = await res.text();
      const m = text.slice(0, 1600).match(headerRegex);
      const count = m ? Number(m[1]) : Math.max(0, Math.round(text.length / bytesPerLineFallback));
      if (count > 0) {
        feed.text = text;
        feed.count = count;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed;
  })();

  return feed.loading;
}

async function loadC2Intel30dFeed() {
  const now = Date.now();
  if (c2Intel30dFeed.count > 0 && now - c2Intel30dFeed.updatedAt < FEED_TTL_MS) return c2Intel30dFeed;
  if (c2Intel30dFeed.loading) return c2Intel30dFeed.loading;

  c2Intel30dFeed.loading = (async () => {
    try {
      const res = await fetch(c2Intel30dFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/4.0' },
        cf: { cacheTtl: 14400, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return c2Intel30dFeed;
      const text = await res.text();
      const parsed = parseC2IntelCsv(text);
      if (parsed.count > 0) {
        c2Intel30dFeed.byIp = parsed.byIp;
        c2Intel30dFeed.byPrefix24 = parsed.byPrefix24;
        c2Intel30dFeed.count = parsed.count;
        c2Intel30dFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      c2Intel30dFeed.loading = null;
    }
    return c2Intel30dFeed;
  })();

  return c2Intel30dFeed.loading;
}

async function loadRiseupVpnFeed() {
  const now = Date.now();
  if (riseupVpnFeed.byIp.size > 0 && now - riseupVpnFeed.updatedAt < FEED_TTL_MS) return riseupVpnFeed;
  if (riseupVpnFeed.loading) return riseupVpnFeed.loading;

  riseupVpnFeed.loading = (async () => {
    try {
      const res = await fetch(riseupVpnFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/4.0', Accept: 'application/json' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return riseupVpnFeed;
      const data = await res.json();
      const next = new Map();
      const prefixMap = new Map();
      for (const gw of data?.gateways || []) {
        if (gw.ip_address && isIPv4(gw.ip_address)) {
          next.set(gw.ip_address, {
            hostname: gw.host || null,
            provider: 'Riseup VPN',
            location: gw.location || null,
          });
          addPrefixIndex(prefixMap, gw.ip_address, 'RiseupVPN');
        }
      }
      if (next.size > 0) {
        riseupVpnFeed.byIp = next;
        riseupVpnFeed.byPrefix24 = prefixMap;
        riseupVpnFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      riseupVpnFeed.loading = null;
    }
    return riseupVpnFeed;
  })();

  return riseupVpnFeed.loading;
}

async function loadTailscaleDerpFeed() {
  const now = Date.now();
  if (tailscaleDerpFeed.byIp.size > 0 && now - tailscaleDerpFeed.updatedAt < FEED_TTL_MS) return tailscaleDerpFeed;
  if (tailscaleDerpFeed.loading) return tailscaleDerpFeed.loading;

  tailscaleDerpFeed.loading = (async () => {
    try {
      const res = await fetch(tailscaleDerpFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/4.0', Accept: 'application/json' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return tailscaleDerpFeed;
      const data = await res.json();
      const next = new Map();
      const prefixMap = new Map();
      for (const region of Object.values(data?.Regions || {})) {
        const regionName = region.RegionName || region.RegionCode || null;
        for (const node of region.Nodes || []) {
          const info = {
            hostname: node.HostName || node.Name || null,
            provider: 'Tailscale DERP Relay',
            regionCode: region.RegionCode || null,
            regionName,
          };
          if (node.IPv4 && isIPv4(node.IPv4)) {
            next.set(node.IPv4, info);
            addPrefixIndex(prefixMap, node.IPv4, 'Tailscale-DERP');
          }
          if (node.IPv6 && isIPv6(node.IPv6)) {
            next.set(node.IPv6.toLowerCase(), info);
          }
        }
      }
      if (next.size > 0) {
        tailscaleDerpFeed.byIp = next;
        tailscaleDerpFeed.byPrefix24 = prefixMap;
        tailscaleDerpFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      tailscaleDerpFeed.loading = null;
    }
    return tailscaleDerpFeed;
  })();

  return tailscaleDerpFeed.loading;
}

async function loadOfficialCloudFeed(key) {
  const feed = officialCloudFeeds[key];
  const now = Date.now();
  if (feed.index && feed.index.count > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed.index;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/4.0', Accept: 'application/json,text/plain' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed.index;
      const v4Rows = [];
      const v6RawRows = [];

      if (feed.format === 'gcp_json') {
        const data = await res.json();
        for (const p of data?.prefixes || []) {
          const region = p.scope || null;
          if (p.ipv4Prefix) v4Rows.push({ cidr: p.ipv4Prefix, region });
          else if (p.ipv6Prefix) v6RawRows.push({ cidr: p.ipv6Prefix, region });
        }
      } else if (feed.format === 'oracle_json') {
        const data = await res.json();
        for (const reg of data?.regions || []) {
          const region = reg.region || null;
          for (const c of reg.cidrs || []) {
            if (!c.cidr) continue;
            if (c.cidr.includes(':')) v6RawRows.push({ cidr: c.cidr, region });
            else v4Rows.push({ cidr: c.cidr, region });
          }
        }
      } else if (feed.format === 'do_csv') {
        const text = await res.text();
        for (const rawLine of text.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line || line.startsWith('#')) continue;
          const cols = line.split(',');
          const cidr = (cols[0] || '').trim();
          if (!cidr) continue;
          const cc = (cols[1] || '').trim();
          const city = (cols[3] || '').trim();
          const region = [city, cc].filter(Boolean).join(', ') || null;
          if (cidr.includes(':')) v6RawRows.push({ cidr, region });
          else v4Rows.push({ cidr, region });
        }
      }

      const idx = buildCloudRegionIndex(v4Rows, v6RawRows);
      if (idx.count > 0) {
        feed.index = idx;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed.index;
  })();

  return feed.loading;
}

async function loadDshieldTop20Feed() {
  const now = Date.now();
  if (dshieldTop20Feed.entries.length > 0 && now - dshieldTop20Feed.updatedAt < FEED_TTL_MS) return dshieldTop20Feed.entries;
  if (dshieldTop20Feed.loading) return dshieldTop20Feed.loading;

  dshieldTop20Feed.loading = (async () => {
    try {
      const res = await fetch(dshieldTop20Feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 14400, cacheEverything: true },
        signal: AbortSignal.timeout(5500),
      });
      if (!res.ok) return dshieldTop20Feed.entries;
      const text = await res.text();
      const entries = [];
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('Start')) continue;
        const cols = trimmed.split('\t');
        if (cols.length >= 3 && isIPv4(cols[0])) {
          const plen = Number(cols[2]) || 24;
          const parsed = parseCidrEntry(`${cols[0]}/${plen}`, cols[4] || null);
          if (parsed) entries.push(parsed);
        }
      }
      if (entries.length > 0) {
        dshieldTop20Feed.entries = entries;
        dshieldTop20Feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      dshieldTop20Feed.loading = null;
    }
    return dshieldTop20Feed.entries;
  })();

  return dshieldTop20Feed.loading;
}

async function loadMullvadFeed() {
  const now = Date.now();
  if (mullvadFeed.byIp.size > 0 && now - mullvadFeed.updatedAt < FEED_TTL_MS) return mullvadFeed;
  if (mullvadFeed.loading) return mullvadFeed.loading;

  mullvadFeed.loading = (async () => {
    try {
      const res = await fetch(mullvadFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9', Accept: 'application/json' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return mullvadFeed;
      const relays = await res.json();
      if (Array.isArray(relays)) {
        const next = new Map();
        const prefixMap = new Map();
        for (const r of relays) {
          const info = {
            hostname: r.hostname || null,
            provider: r.provider || 'Mullvad VPN',
            type: r.type || 'vpn',
            city: r.city_name || null,
          };
          if (r.ipv4_addr_in && isIPv4(r.ipv4_addr_in)) {
            next.set(r.ipv4_addr_in, info);
            addPrefixIndex(prefixMap, r.ipv4_addr_in, 'Mullvad');
          }
          if (r.ipv6_addr_in && isIPv6(r.ipv6_addr_in)) {
            next.set(r.ipv6_addr_in.toLowerCase(), info);
          }
        }
        if (next.size > 0) {
          mullvadFeed.byIp = next;
          mullvadFeed.byPrefix24 = prefixMap;
          mullvadFeed.updatedAt = Date.now();
        }
      }
    } catch {
      // keep previous cache
    } finally {
      mullvadFeed.loading = null;
    }
    return mullvadFeed;
  })();

  return mullvadFeed.loading;
}

async function loadNordVpnFeed() {
  const now = Date.now();
  if (nordvpnFeed.byIp.size > 0 && now - nordvpnFeed.updatedAt < FEED_TTL_MS) return nordvpnFeed;
  if (nordvpnFeed.loading) return nordvpnFeed.loading;

  nordvpnFeed.loading = (async () => {
    try {
      const res = await fetch(nordvpnFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9', Accept: 'application/json' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return nordvpnFeed;
      const servers = await res.json();
      if (Array.isArray(servers)) {
        const next = new Map();
        const prefixMap = new Map();
        for (const s of servers) {
          if (s.station && isIPv4(s.station)) {
            next.set(s.station, { hostname: s.hostname || null, provider: 'NordVPN' });
            addPrefixIndex(prefixMap, s.station, 'NordVPN');
          }
        }
        if (next.size > 0) {
          nordvpnFeed.byIp = next;
          nordvpnFeed.byPrefix24 = prefixMap;
          nordvpnFeed.updatedAt = Date.now();
        }
      }
    } catch {
      // keep previous cache
    } finally {
      nordvpnFeed.loading = null;
    }
    return nordvpnFeed;
  })();

  return nordvpnFeed.loading;
}

async function loadIvpnFeed() {
  const now = Date.now();
  if (ivpnFeed.byIp.size > 0 && now - ivpnFeed.updatedAt < FEED_TTL_MS) return ivpnFeed;
  if (ivpnFeed.loading) return ivpnFeed.loading;

  ivpnFeed.loading = (async () => {
    try {
      const res = await fetch(ivpnFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9', Accept: 'application/json' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return ivpnFeed;
      const data = await res.json();
      const next = new Map();
      const prefixMap = new Map();
      for (const proto of ['wireguard', 'openvpn']) {
        for (const srv of data?.[proto] || []) {
          for (const h of srv.hosts || []) {
            if (h.host && isIPv4(h.host)) {
              next.set(h.host, {
                hostname: h.hostname || srv.gateway || null,
                provider: 'IVPN',
                type: proto,
                city: srv.city || null,
              });
              addPrefixIndex(prefixMap, h.host, 'IVPN');
            }
          }
        }
      }
      if (next.size > 0) {
        ivpnFeed.byIp = next;
        ivpnFeed.byPrefix24 = prefixMap;
        ivpnFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      ivpnFeed.loading = null;
    }
    return ivpnFeed;
  })();

  return ivpnFeed.loading;
}

async function loadCidrFeed(key) {
  const feed = cidrFeeds[key];
  const now = Date.now();
  if (feed.entries.length > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed.entries;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed.entries;
      const text = await res.text();
      const entries = [];
      if (feed.format === 'spamhaus_json') {
        for (const line of text.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (!trimmed || !trimmed.startsWith('{')) continue;
          try {
            const obj = JSON.parse(trimmed);
            if (!obj.cidr || IGNORED_BOGON_PREFIXES.has(obj.cidr)) continue;
            const parsed = parseCidrEntry(obj.cidr, obj.sblid || null);
            if (parsed) entries.push(parsed);
          } catch {
            // ignore metadata line
          }
        }
      } else {
        for (const line of text.split(/\r?\n/)) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
          const [cidrRaw, comment] = trimmed.split(';').map((s) => s.trim());
          const cidrToken = cidrRaw.split(/\s+/)[0];
          if (IGNORED_BOGON_PREFIXES.has(cidrToken)) continue;
          const parsed = parseCidrEntry(cidrToken, comment || null);
          if (parsed) entries.push(parsed);
        }
      }
      if (entries.length > 0) {
        feed.entries = entries;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed.entries;
  })();

  return feed.loading;
}

async function loadGenericBucketedCidrFeed(feed) {
  const now = Date.now();
  if (feed.index && feed.index.count > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed.index;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed.index;
      const text = await res.text();
      const idx = buildBucketedCidrIndex(text, { ignoreBogons: feed.ignoreBogons });
      if (idx.count > 0) {
        feed.index = idx;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed.index;
  })();

  return feed.loading;
}

async function loadIpv6CidrFeed(key) {
  const feed = ipv6CidrFeeds[key];
  const now = Date.now();
  if (feed.index && feed.index.count > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed.index;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed.index;
      const text = await res.text();
      const idx = buildLazyIpv6CidrIndex(text);
      if (idx.count > 0) {
        feed.index = idx;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed.index;
  })();

  return feed.loading;
}

async function loadIpcatFeed() {
  const now = Date.now();
  if (ipcatFeed.index && ipcatFeed.index.count > 0 && now - ipcatFeed.updatedAt < FEED_TTL_MS) return ipcatFeed.index;
  if (ipcatFeed.loading) return ipcatFeed.loading;

  ipcatFeed.loading = (async () => {
    try {
      const res = await fetch(ipcatFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(6500),
      });
      if (!res.ok) return ipcatFeed.index;
      const text = await res.text();
      const idx = parseIpcatCsv(text);
      if (idx.count > 0) {
        ipcatFeed.index = idx;
        ipcatFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      ipcatFeed.loading = null;
    }
    return ipcatFeed.index;
  })();

  return ipcatFeed.loading;
}

async function loadCrawlerFeed(key) {
  const feed = crawlerFeeds[key];
  const now = Date.now();
  if (feed.count > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9', Accept: 'application/json' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(5500),
      });
      if (!res.ok) return feed;
      const data = await res.json();
      const v4 = [];
      const v6 = [];
      for (const p of data?.prefixes || []) {
        if (p.ipv4Prefix) {
          const parsed = parseCidrEntry(p.ipv4Prefix, feed.name);
          if (parsed) v4.push(parsed);
        }
        if (p.ipv6Prefix) {
          const parsed = parseIpv6Cidr(p.ipv6Prefix, feed.name);
          if (parsed) v6.push(parsed);
        }
      }
      if (v4.length + v6.length > 0) {
        feed.v4 = v4;
        feed.v6 = v6;
        feed.count = v4.length + v6.length;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed;
  })();

  return feed.loading;
}

async function loadWhitelistInfraFeed(key) {
  const feed = whitelistInfraFeeds[key];
  const now = Date.now();
  if (feed.count > 0 && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.9', Accept: 'application/json,text/plain' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(5500),
      });
      if (!res.ok) return feed;
      const v4 = [];
      const v6 = [];
      const addToken = (tok, meta = feed.name) => {
        const s = String(tok || '').trim();
        if (!s || s.startsWith('#') || s.startsWith(';')) return;
        if (s.includes(':')) {
          const p = parseIpv6Cidr(s, meta);
          if (p) v6.push(p);
        } else {
          const p = parseCidrEntry(s, meta);
          if (p) v4.push(p);
        }
      };

      if (feed.format === 'lines_v4' || feed.format === 'lines_v6' || feed.format === 'mixed_lines') {
        const text = await res.text();
        for (const line of text.split(/\r?\n/)) addToken(line);
      } else if (feed.format === 'fastly_json') {
        const data = await res.json();
        for (const c of data?.addresses || []) addToken(c);
        for (const c of data?.ipv6_addresses || []) addToken(c);
      } else if (feed.format === 'prefixes_json') {
        const data = await res.json();
        for (const p of data?.prefixes || []) {
          if (p.ipv4Prefix) addToken(p.ipv4Prefix);
          if (p.ipv6Prefix) addToken(p.ipv6Prefix);
        }
      } else if (feed.format === 'github_meta') {
        const data = await res.json();
        // Whitelist first-party GitHub services (web/api/git/hooks/pages/packages) — excludes user-controlled Actions runners
        for (const svc of ['web', 'api', 'git', 'hooks', 'pages', 'packages']) {
          for (const c of data?.[svc] || []) addToken(c, `GitHub (${svc})`);
        }
      } else if (feed.format === 'stripe_json') {
        const data = await res.json();
        for (const c of data?.[feed.jsonKey] || []) addToken(c, feed.name);
      }

      if (v4.length + v6.length > 0) {
        feed.v4 = v4;
        feed.v6 = v6;
        feed.count = v4.length + v6.length;
        feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      feed.loading = null;
    }
    return feed;
  })();

  return feed.loading;
}

function matchDualStackFeed(ip, feed) {
  if (!feed || !feed.count) return null;
  if (isIPv4(ip)) {
    const m = matchCidrList(ip, feed.v4);
    return m ? { listed: true, name: m.meta || feed.name, category: feed.category || 'crawler', cidr: m.cidr } : null;
  }
  if (isIPv6(ip)) {
    const m = matchIpv6CidrList(ip, feed.v6);
    return m ? { listed: true, name: m.meta || feed.name, category: feed.category || 'crawler', cidr: m.cidr } : null;
  }
  return null;
}

export function areFeedsWarm() {
  const now = Date.now();
  return (
    Boolean(ipFeeds.torExit.blob) &&
    now - ipFeeds.torExit.updatedAt < FEED_TTL_MS &&
    Boolean(bucketedCidrFeeds.globalDcCidr.index?.count)
  );
}

export function areWave2AWarm() {
  const now = Date.now();
  return (
    Boolean(abuseipdbS100Feed.text) &&
    now - abuseipdbS100Feed.updatedAt < FEED_TTL_MS &&
    Boolean(stopforumspam180dFeed.text) &&
    Boolean(fireholLevel4Feed.text)
  );
}

export function areWave2BWarm() {
  const now = Date.now();
  return (
    Boolean(ipv6CidrFeeds.globalDcV6.index?.count) &&
    now - ipv6CidrFeeds.globalDcV6.updatedAt < FEED_TTL_MS &&
    Boolean(officialCloudFeeds.gcpCloud.index?.count)
  );
}

export function areWave2CWarm() {
  const now = Date.now();
  return (
    crawlerFeeds.googlebot.count > 0 &&
    now - crawlerFeeds.googlebot.updatedAt < FEED_TTL_MS &&
    whitelistInfraFeeds.cloudflareV4.count > 0
  );
}

export function areExtendedFeedsWarm() {
  return areWave2AWarm() && areWave2BWarm() && areWave2CWarm();
}

export async function warmWave2A() {
  await Promise.allSettled([
    loadSortedBlobFeed(abuseipdbS100Feed, /Number of ips:\s*(\d+)/i, 55),
    loadSortedBlobFeed(stopforumspam180dFeed, /Entries\s*:\s*(\d+)/i, 14),
    loadSortedBlobFeed(fireholAbusers30dFeed, /Entries\s*:\s*(\d+)/i, 15),
    loadSortedBlobFeed(fireholLevel4Feed, /Entries\s*:\s*(\d+)/i, 15),
    loadGenericBucketedCidrFeed(extBucketedCidrFeeds.fireholL3),
    loadGenericBucketedCidrFeed(extBucketedCidrFeeds.fireholWebserver),
    loadGenericBucketedCidrFeed(extBucketedCidrFeeds.fireholWebclient),
    ...Object.values(extIpFeeds).map((f) => loadGenericIpFeed(f)),
    loadC2Intel30dFeed(),
  ]);
}

export async function warmWave2B() {
  await Promise.allSettled([
    loadGenericIpFeed(torAllNodesFeed),
    loadIpv6CidrFeed('spamhausDropV6'),
    loadIpv6CidrFeed('x4bnetVpnV6'),
    loadIpv6CidrFeed('globalDcV6'),
    ...Object.values(extProxyFeeds).map((f) => loadGenericProxyFeed(f)),
    loadRiseupVpnFeed(),
    loadTailscaleDerpFeed(),
    loadIpcatFeed(),
    loadOfficialCloudFeed('gcpCloud'),
    loadOfficialCloudFeed('oracleCloud'),
    loadOfficialCloudFeed('digitalOcean'),
    loadDshieldTop20Feed(),
  ]);
}

export async function warmWave2C() {
  await Promise.allSettled([
    ...Object.keys(crawlerFeeds).map((k) => loadCrawlerFeed(k)),
    ...Object.keys(whitelistInfraFeeds).map((k) => loadWhitelistInfraFeed(k)),
  ]);
}

export async function warmExtendedFeeds() {
  await Promise.allSettled([warmWave2A(), warmWave2B(), warmWave2C()]);
}

export function warmThreatFeeds() {
  Promise.allSettled([
    ...Object.entries(ipFeeds).map(([k, f]) => loadGenericIpFeed(f, k === 'feodoC2')),
    ...Object.values(proxyFeeds).map((f) => loadGenericProxyFeed(f)),
    ...Object.keys(cidrFeeds).map((k) => loadCidrFeed(k)),
    ...Object.values(bucketedCidrFeeds).map((f) => loadGenericBucketedCidrFeed(f)),
    loadMullvadFeed(),
    loadNordVpnFeed(),
    loadIvpnFeed(),
    warmExtendedFeeds(),
  ]);
}

function analyzeSubnetContamination(ip, loadedThreatFeeds, proxyListFeeds, vpnFeeds, dropMatch, fireholMatch) {
  if (!isIPv4(ip)) {
    return {
      supported: false,
      cidr24: null,
      pollutedNeighbors: 0,
      torNeighbors: 0,
      attackNeighbors: 0,
      proxyNeighbors: 0,
      vpnNeighbors: 0,
      sampleNeighbors: [],
      level: 'unknown',
      label: 'IPv6',
      detail: 'IPv4 /24 only',
    };
  }

  const prefix24 = getPrefix24(ip);
  const prefixDot = `${prefix24}.`;
  const cidr24 = `${prefix24}.0/24`;

  const neighborMap = new Map();
  for (const f of loadedThreatFeeds) {
    if (f?.blob) collectPrefixHitsFromBlob(f.blob, prefixDot, ip, f.label, neighborMap);
  }

  const proxyNeighborMap = new Map();
  for (const pf of proxyListFeeds) {
    if (!pf?.blob) continue;
    if (pf.format === 'url') {
      collectProxyNeighborsFromUrlBlob(pf.blob, prefixDot, ip, pf.label, proxyNeighborMap);
    } else if (pf.format === 'hostport') {
      collectProxyNeighborsFromHostPortBlob(pf.blob, prefixDot, ip, pf.label, proxyNeighborMap);
    } else if (pf.format === 'ip') {
      collectPrefixHitsFromBlob(pf.blob, prefixDot, ip, pf.label, proxyNeighborMap);
    }
  }

  const vpnNeighborMap = new Map();
  for (const vf of vpnFeeds) {
    const bucket = vf.byPrefix24.get(prefix24) || [];
    for (const item of bucket) {
      if (item.ip === ip) continue;
      let arr = vpnNeighborMap.get(item.ip);
      if (!arr) {
        arr = [];
        vpnNeighborMap.set(item.ip, arr);
      }
      if (!arr.includes(item.tag)) arr.push(item.tag);
    }
  }

  let torNeighbors = 0;
  let attackNeighbors = 0;
  const sampleNeighbors = [];

  for (const [neighborIp, hits] of neighborMap.entries()) {
    if (hits.includes('Tor') || hits.includes('Tor-Relay')) torNeighbors += 1;
    if (hits.some((tag) => tag !== 'Tor' && tag !== 'Tor-Relay')) attackNeighbors += 1;
    if (sampleNeighbors.length < 10) {
      sampleNeighbors.push({ ip: neighborIp, feeds: hits });
    }
  }

  const proxyNeighbors = proxyNeighborMap.size;
  const vpnNeighbors = vpnNeighborMap.size;

  for (const [neighborIp, hits] of vpnNeighborMap.entries()) {
    if (sampleNeighbors.length >= 10) break;
    if (!sampleNeighbors.some((s) => s.ip === neighborIp)) {
      sampleNeighbors.push({ ip: neighborIp, feeds: hits });
    }
  }
  for (const [neighborIp, hits] of proxyNeighborMap.entries()) {
    if (sampleNeighbors.length >= 10) break;
    if (!sampleNeighbors.some((s) => s.ip === neighborIp)) {
      sampleNeighbors.push({ ip: neighborIp, feeds: hits });
    }
  }

  const pollutedNeighbors = neighborMap.size;
  let level = 'clean';
  if (dropMatch) level = 'critical';
  else if (pollutedNeighbors >= 10 || proxyNeighbors >= 5) level = 'high';
  else if (fireholMatch && (pollutedNeighbors >= 1 || proxyNeighbors >= 1 || vpnNeighbors >= 1)) level = 'high';
  else if (pollutedNeighbors >= 3 || proxyNeighbors >= 2 || vpnNeighbors >= 2) level = 'medium';
  else if (pollutedNeighbors >= 1 || proxyNeighbors >= 1 || vpnNeighbors >= 1) level = 'low';

  return {
    supported: true,
    cidr24,
    pollutedNeighbors,
    torNeighbors,
    attackNeighbors,
    proxyNeighbors,
    vpnNeighbors,
    sampleNeighbors,
    level,
    label: '',
    detail: '',
  };
}

export async function checkThreatFeeds(ip, { includeWave2A = true, includeWave2B = true, includeWave2C = true } = {}) {
  const wave1Promise = Promise.all([
    loadGenericIpFeed(ipFeeds.torExit),
    loadGenericIpFeed(ipFeeds.blocklistDe),
    loadGenericIpFeed(ipFeeds.cinsArmy),
    loadGenericIpFeed(ipFeeds.emergingThreats),
    loadGenericIpFeed(ipFeeds.ipsum),
    loadGenericIpFeed(ipFeeds.greenSnow),
    loadGenericIpFeed(ipFeeds.feodoC2, true),
    loadGenericProxyFeed(proxyFeeds.monosans),
    loadGenericProxyFeed(proxyFeeds.proxifly),
    loadGenericProxyFeed(proxyFeeds.fireholSocks30d),
    loadMullvadFeed(),
    loadNordVpnFeed(),
    loadIvpnFeed(),
    loadCidrFeed('spamhausDrop'),
    loadCidrFeed('fireholL1'),
    loadCidrFeed('x4bnetVpn'),
    loadGenericBucketedCidrFeed(bucketedCidrFeeds.globalDcCidr),
    loadGenericBucketedCidrFeed(bucketedCidrFeeds.fireholL2),
  ]);

  const wave2APromise = includeWave2A ? warmWave2A() : Promise.resolve();
  const wave2BPromise = includeWave2B ? warmWave2B() : Promise.resolve();
  const wave2CPromise = includeWave2C ? warmWave2C() : Promise.resolve();

  const [
    [
      torExit,
      blocklistDe,
      cinsArmy,
      emergingThreats,
      ipsum,
      greenSnow,
      feodoC2,
      monosans,
      proxifly,
      fireholSocks30d,
      mullvadLoaded,
      nordvpnLoaded,
      ivpnLoaded,
      spamhausDropEntries,
      fireholL1Entries,
      x4bnetVpnEntries,
      globalDcIndex,
      fireholL2Index,
    ],
  ] = await Promise.all([wave1Promise, wave2APromise, wave2BPromise, wave2CPromise]);

  const ipLower = ip.toLowerCase();
  const isV6 = isIPv6(ip);
  const isWarpRange = ipLower.startsWith('104.28.') || /^2a09:bac[0-7]:/i.test(ipLower);

  // IPv4 + IPv6 unified Blacklist / Threat / VPN / DC / Official Cloud matching
  const spamhausDropMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.spamhausDropV6.index)
    : matchCidrList(ip, spamhausDropEntries);
  const fireholL1Match = matchCidrList(ip, fireholL1Entries);
  const fireholL2Match = matchBucketedCidrIndex(ip, fireholL2Index);
  const fireholL3Match = matchBucketedCidrIndex(ip, extBucketedCidrFeeds.fireholL3.index);
  const fireholL4Match = binarySearchSortedIpv4CidrBlob(fireholLevel4Feed.text, ip);
  const fireholWebserverMatch = matchBucketedCidrIndex(ip, extBucketedCidrFeeds.fireholWebserver.index);
  const fireholWebclientMatch = matchBucketedCidrIndex(ip, extBucketedCidrFeeds.fireholWebclient.index);
  const fireholAbusers30dMatch = binarySearchSortedIpv4CidrBlob(fireholAbusers30dFeed.text, ip);
  const dshieldTop20Match = matchCidrList(ip, dshieldTop20Feed.entries);
  const x4bnetVpnMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.x4bnetVpnV6.index)
    : matchCidrList(ip, x4bnetVpnEntries);
  const globalDcMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.globalDcV6.index)
    : matchBucketedCidrIndex(ip, globalDcIndex);
  const ipcatMatch = matchIpcatIndex(ip, ipcatFeed.index);
  const officialCloudMatch =
    matchCloudRegionIndex(ip, officialCloudFeeds.gcpCloud.index, officialCloudFeeds.gcpCloud.provider) ||
    matchCloudRegionIndex(ip, officialCloudFeeds.oracleCloud.index, officialCloudFeeds.oracleCloud.provider) ||
    matchCloudRegionIndex(ip, officialCloudFeeds.digitalOcean.index, officialCloudFeeds.digitalOcean.provider) ||
    null;

  // Official Crawlers Whitelist (9 official registries)
  let verifiedCrawlerMatch = null;
  for (const feed of Object.values(crawlerFeeds)) {
    const m = matchDualStackFeed(ip, feed);
    if (m) {
      verifiedCrawlerMatch = { listed: true, bot: m.name, cidr: m.cidr };
      break;
    }
  }

  // Official CDN, Platform, Payment & Monitoring Whitelist (excluding Cloudflare WARP VPN egress & GCP customer VMs)
  const officialInfraMatches = [];
  for (const [key, feed] of Object.entries(whitelistInfraFeeds)) {
    if ((key === 'cloudflareV4' || key === 'cloudflareV6') && isWarpRange) continue;
    // Per Google's official IP-range specification: first-party Google services = goog.json minus cloud.json (customer VMs)
    if (key === 'googleFirstParty' && officialCloudMatch?.provider === 'Google Cloud (GCP)') continue;
    const m = matchDualStackFeed(ip, feed);
    if (m) {
      officialInfraMatches.push({
        id: key,
        name: m.name,
        category: feed.category,
        cidr: m.cidr,
      });
    }
  }

  const mullvadMatch = mullvadLoaded.byIp.get(ipLower) || null;
  const nordvpnMatch = nordvpnLoaded.byIp.get(ip) || null;
  const ivpnMatch = ivpnLoaded.byIp.get(ip) || null;
  const riseupMatch = riseupVpnFeed.byIp.get(ip) || null;
  const tailscaleDerpMatch = tailscaleDerpFeed.byIp.get(ipLower) || null;
  const c2IntelIoc = c2Intel30dFeed.byIp.get(ip) || null;

  const openProxyMatch =
    findOpenProxyInUrlBlob(monosans.blob, ip, 'Monosans') ||
    findOpenProxyInUrlBlob(proxifly.blob, ip, 'Proxifly') ||
    findOpenProxyInHostPortBlob(extProxyFeeds.jetkai.blob, ip, 'JetKai') ||
    findOpenProxyInHostPortBlob(extProxyFeeds.proxyScrape.blob, ip, 'ProxyScrape') ||
    findOpenProxyInHostPortBlob(extProxyFeeds.speedxSocks5.blob, ip, 'TheSpeedX', 'SOCKS5') ||
    (blobHasIp(fireholSocks30d.blob, ip) ? { protocol: 'SOCKS', port: null, source: 'FireHOL-SOCKS30d' } : null) ||
    (blobHasIp(extProxyFeeds.fireholSslProxies30d.blob, ip) ? { protocol: 'HTTPS/SSL', port: null, source: 'FireHOL-SSL30d' } : null) ||
    null;

  const loadedThreatFeeds = [
    torExit,
    blocklistDe,
    cinsArmy,
    emergingThreats,
    ipsum,
    greenSnow,
    feodoC2,
    extIpFeeds.romain40k,
    extIpFeeds.threatviewHigh,
    extIpFeeds.binaryDefense,
    extIpFeeds.bruteforceBlocker,
    extIpFeeds.cybercrime,
    extIpFeeds.criticalPathCompromised,
    torAllNodesFeed,
  ];
  const loadedProxyFeeds = [
    monosans,
    proxifly,
    fireholSocks30d,
    extProxyFeeds.fireholSslProxies30d,
    extProxyFeeds.jetkai,
    extProxyFeeds.proxyScrape,
    extProxyFeeds.speedxSocks5,
  ];
  const loadedVpnFeeds = [mullvadLoaded, nordvpnLoaded, ivpnLoaded, riseupVpnFeed, tailscaleDerpFeed];
  const subnetContamination = analyzeSubnetContamination(
    ip,
    loadedThreatFeeds,
    loadedProxyFeeds,
    loadedVpnFeeds,
    spamhausDropMatch,
    fireholL1Match
  );

  const openProxyTotalCount =
    monosans.count +
    proxifly.count +
    fireholSocks30d.count +
    extProxyFeeds.fireholSslProxies30d.count +
    extProxyFeeds.jetkai.count +
    extProxyFeeds.proxyScrape.count +
    extProxyFeeds.speedxSocks5.count;
  const officialVpnTotalCount =
    mullvadLoaded.byIp.size +
    nordvpnLoaded.byIp.size +
    ivpnLoaded.byIp.size +
    riseupVpnFeed.byIp.size +
    tailscaleDerpFeed.byIp.size;
  const globalDcV4Count = globalDcIndex?.count || 0;
  const globalDcV6Count = ipv6CidrFeeds.globalDcV6.index?.count || 0;
  const x4bnetVpnV6Count = ipv6CidrFeeds.x4bnetVpnV6.index?.count || 0;
  const spamhausDropV6Count = ipv6CidrFeeds.spamhausDropV6.index?.count || 0;
  const fireholL2Count = fireholL2Index?.count || 0;
  const fireholL3Count = extBucketedCidrFeeds.fireholL3.index?.count || 0;
  const fireholL4Count = fireholLevel4Feed.count;
  const fireholWebserverCount = extBucketedCidrFeeds.fireholWebserver.index?.count || 0;
  const fireholWebclientCount = extBucketedCidrFeeds.fireholWebclient.index?.count || 0;
  const fireholAbusers30dCount = fireholAbusers30dFeed.count;
  const dshieldTop20Count = dshieldTop20Feed.entries.length;
  const ipcatCount = ipcatFeed.index?.count || 0;
  const officialCloudCount =
    (officialCloudFeeds.gcpCloud.index?.count || 0) +
    (officialCloudFeeds.oracleCloud.index?.count || 0) +
    (officialCloudFeeds.digitalOcean.index?.count || 0);
  const crawlerTotalCount = Object.values(crawlerFeeds).reduce((acc, f) => acc + f.count, 0);
  const whitelistInfraTotalCount = Object.values(whitelistInfraFeeds).reduce((acc, f) => acc + f.count, 0);
  const abuseipdbS100Count = abuseipdbS100Feed.count;
  const sfs180dCount = stopforumspam180dFeed.count;
  const romain40kCount = extIpFeeds.romain40k.count;
  const criticalPathCount = extIpFeeds.criticalPathCompromised.count;
  const c2IntelCount = c2Intel30dFeed.count;
  const cleantalk30dCount = extIpFeeds.cleantalk30d.count;
  const threatviewCount = extIpFeeds.threatviewHigh.count;
  const binaryDefenseCount = extIpFeeds.binaryDefense.count;
  const bruteforceBlockerCount = extIpFeeds.bruteforceBlocker.count;
  const botScout30dCount = extIpFeeds.botScout30d.count;
  const cybercrimeCount = extIpFeeds.cybercrime.count;
  const torAllNodesCount = torAllNodesFeed.count;
  const stopforumspam180dListed = binarySearchSortedIpv4Blob(stopforumspam180dFeed.text, ip);

  return {
    torExitListed: blobHasIp(torExit.blob, ip),
    torRelayListed: blobHasIp(torAllNodesFeed.blob, ip),
    blocklistDeActiveAttacker: blobHasIp(blocklistDe.blob, ip),
    cinsArmyThreatActor: blobHasIp(cinsArmy.blob, ip),
    emergingThreatsCompromised: blobHasIp(emergingThreats.blob, ip),
    ipsumListed: blobHasIp(ipsum.blob, ip),
    greenSnowAttacker: blobHasIp(greenSnow.blob, ip),
    feodoBotnetC2: blobHasIp(feodoC2.blob, ip),
    c2Intel: c2IntelIoc ? { listed: true, ioc: c2IntelIoc } : { listed: false, ioc: null },
    abuseipdbS100Listed: binarySearchSortedIpv4Blob(abuseipdbS100Feed.text, ip),
    stopforumspam180dListed,
    stopforumspam30dListed: stopforumspam180dListed,
    romain40kListed: blobHasIp(extIpFeeds.romain40k.blob, ip),
    criticalPathCompromisedListed: blobHasIp(extIpFeeds.criticalPathCompromised.blob, ip),
    cleantalk30dListed: blobHasIp(extIpFeeds.cleantalk30d.blob, ip),
    threatviewListed: blobHasIp(extIpFeeds.threatviewHigh.blob, ip),
    binaryDefenseListed: blobHasIp(extIpFeeds.binaryDefense.blob, ip),
    bruteforceBlockerListed: blobHasIp(extIpFeeds.bruteforceBlocker.blob, ip),
    botScout30dListed: blobHasIp(extIpFeeds.botScout30d.blob, ip),
    cybercrimeListed: blobHasIp(extIpFeeds.cybercrime.blob, ip),
    spamhausDrop: spamhausDropMatch
      ? { listed: true, cidr: spamhausDropMatch.cidr, sbl: spamhausDropMatch.meta || null }
      : { listed: false, cidr: null, sbl: null },
    fireholL1: fireholL1Match ? { listed: true, cidr: fireholL1Match.cidr } : { listed: false, cidr: null },
    fireholL2: fireholL2Match ? { listed: true, cidr: fireholL2Match.cidr } : { listed: false, cidr: null },
    fireholL3: fireholL3Match ? { listed: true, cidr: fireholL3Match.cidr } : { listed: false, cidr: null },
    fireholL4: fireholL4Match ? { listed: true, cidr: fireholL4Match.cidr } : { listed: false, cidr: null },
    fireholWebserver: fireholWebserverMatch ? { listed: true, cidr: fireholWebserverMatch.cidr } : { listed: false, cidr: null },
    fireholWebclient: fireholWebclientMatch ? { listed: true, cidr: fireholWebclientMatch.cidr } : { listed: false, cidr: null },
    fireholAbusers30d: fireholAbusers30dMatch ? { listed: true, cidr: fireholAbusers30dMatch.cidr } : { listed: false, cidr: null },
    dshieldTop20: dshieldTop20Match ? { listed: true, cidr: dshieldTop20Match.cidr, org: dshieldTop20Match.meta || null } : { listed: false, cidr: null, org: null },
    x4bnetVpn: x4bnetVpnMatch ? { listed: true, cidr: x4bnetVpnMatch.cidr } : { listed: false, cidr: null },
    x4bnetDc: globalDcMatch ? { listed: true, cidr: globalDcMatch.cidr } : { listed: false, cidr: null },
    ipcatDc: ipcatMatch
      ? { listed: true, vendor: ipcatMatch.vendor, range: ipcatMatch.range }
      : { listed: false, vendor: null, range: null },
    officialCloud: officialCloudMatch || { listed: false, provider: null, region: null, cidr: null },
    verifiedCrawler: verifiedCrawlerMatch || { listed: false, bot: null, cidr: null },
    officialWhitelistInfra: officialInfraMatches,
    mullvadVpn: mullvadMatch
      ? { listed: true, ...mullvadMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
    nordVpn: nordvpnMatch ? { listed: true, ...nordvpnMatch } : { listed: false, hostname: null, provider: null },
    ivpn: ivpnMatch
      ? { listed: true, ...ivpnMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
    riseupVpn: riseupMatch
      ? { listed: true, ...riseupMatch }
      : { listed: false, hostname: null, provider: null, location: null },
    tailscaleDerp: tailscaleDerpMatch
      ? { listed: true, ...tailscaleDerpMatch }
      : { listed: false, hostname: null, provider: null, regionCode: null, regionName: null },
    openProxy: openProxyMatch
      ? { listed: true, ...openProxyMatch }
      : { listed: false, protocol: null, port: null, source: null },
    subnetContamination,
    extendedLoaded: areExtendedFeedsWarm(),
    feedStats: {
      torExitCount: torExit.count,
      torAllNodesCount,
      blocklistDeCount: blocklistDe.count,
      cinsArmyCount: cinsArmy.count,
      emergingThreatsCount: emergingThreats.count,
      ipsumCount: ipsum.count,
      greenSnowCount: greenSnow.count,
      feodoC2Count: feodoC2.count,
      c2IntelCount,
      abuseipdbS100Count,
      fireholAbusers30dCount,
      stopforumspam180dCount: sfs180dCount,
      stopforumspam30dCount: sfs180dCount,
      romain40kCount,
      criticalPathCount,
      cleantalk30dCount,
      threatviewCount,
      binaryDefenseCount,
      bruteforceBlockerCount,
      botScout30dCount,
      cybercrimeCount,
      spamhausDropCount: spamhausDropEntries.length + spamhausDropV6Count,
      fireholL1Count: fireholL1Entries.length,
      fireholL2Count,
      fireholL3Count,
      fireholL4Count,
      fireholWebserverCount,
      fireholWebclientCount,
      dshieldTop20Count,
      x4bnetVpnCount: x4bnetVpnEntries.length + x4bnetVpnV6Count,
      x4bnetDcCount: globalDcV4Count + globalDcV6Count,
      globalDcV6Count,
      ipcatDcCount: ipcatCount,
      officialCloudCount,
      crawlerCount: crawlerTotalCount,
      whitelistInfraCount: whitelistInfraTotalCount,
      mullvadCount: mullvadLoaded.byIp.size,
      nordVpnCount: nordvpnLoaded.byIp.size,
      ivpnCount: ivpnLoaded.byIp.size,
      riseupVpnCount: riseupVpnFeed.byIp.size,
      tailscaleDerpCount: tailscaleDerpFeed.byIp.size,
      officialVpnCount: officialVpnTotalCount,
      openProxyCount: openProxyTotalCount,
      totalEntries:
        torExit.count +
        torAllNodesCount +
        blocklistDe.count +
        cinsArmy.count +
        emergingThreats.count +
        ipsum.count +
        greenSnow.count +
        feodoC2.count +
        c2IntelCount +
        abuseipdbS100Count +
        fireholAbusers30dCount +
        sfs180dCount +
        romain40kCount +
        criticalPathCount +
        cleantalk30dCount +
        threatviewCount +
        binaryDefenseCount +
        bruteforceBlockerCount +
        botScout30dCount +
        cybercrimeCount +
        spamhausDropEntries.length +
        spamhausDropV6Count +
        fireholL1Entries.length +
        fireholL2Count +
        fireholL3Count +
        fireholL4Count +
        fireholWebserverCount +
        fireholWebclientCount +
        dshieldTop20Count +
        x4bnetVpnEntries.length +
        x4bnetVpnV6Count +
        globalDcV4Count +
        globalDcV6Count +
        ipcatCount +
        officialCloudCount +
        crawlerTotalCount +
        whitelistInfraTotalCount +
        officialVpnTotalCount +
        openProxyTotalCount,
    },
  };
}

export function getFeedSummary() {
  return {
    torExit: { count: ipFeeds.torExit.count, updatedAt: ipFeeds.torExit.updatedAt },
    torAllNodes: { count: torAllNodesFeed.count, updatedAt: torAllNodesFeed.updatedAt },
    blocklistDe: { count: ipFeeds.blocklistDe.count, updatedAt: ipFeeds.blocklistDe.updatedAt },
    cinsArmy: { count: ipFeeds.cinsArmy.count, updatedAt: ipFeeds.cinsArmy.updatedAt },
    emergingThreats: { count: ipFeeds.emergingThreats.count, updatedAt: ipFeeds.emergingThreats.updatedAt },
    ipsum: { count: ipFeeds.ipsum.count, updatedAt: ipFeeds.ipsum.updatedAt },
    greenSnow: { count: ipFeeds.greenSnow.count, updatedAt: ipFeeds.greenSnow.updatedAt },
    feodoC2: { count: ipFeeds.feodoC2.count, updatedAt: ipFeeds.feodoC2.updatedAt },
    c2Intel: { count: c2Intel30dFeed.count, updatedAt: c2Intel30dFeed.updatedAt },
    abuseipdbS100: { count: abuseipdbS100Feed.count, updatedAt: abuseipdbS100Feed.updatedAt },
    fireholAbusers30d: { count: fireholAbusers30dFeed.count, updatedAt: fireholAbusers30dFeed.updatedAt },
    fireholL4: { count: fireholLevel4Feed.count, updatedAt: fireholLevel4Feed.updatedAt },
    stopforumspam180d: { count: stopforumspam180dFeed.count, updatedAt: stopforumspam180dFeed.updatedAt },
    romain40k: { count: extIpFeeds.romain40k.count, updatedAt: extIpFeeds.romain40k.updatedAt },
    criticalPathCompromised: { count: extIpFeeds.criticalPathCompromised.count, updatedAt: extIpFeeds.criticalPathCompromised.updatedAt },
    cleantalk30d: { count: extIpFeeds.cleantalk30d.count, updatedAt: extIpFeeds.cleantalk30d.updatedAt },
    threatviewHigh: { count: extIpFeeds.threatviewHigh.count, updatedAt: extIpFeeds.threatviewHigh.updatedAt },
    binaryDefense: { count: extIpFeeds.binaryDefense.count, updatedAt: extIpFeeds.binaryDefense.updatedAt },
    bruteforceBlocker: { count: extIpFeeds.bruteforceBlocker.count, updatedAt: extIpFeeds.bruteforceBlocker.updatedAt },
    botScout30d: { count: extIpFeeds.botScout30d.count, updatedAt: extIpFeeds.botScout30d.updatedAt },
    cybercrime: { count: extIpFeeds.cybercrime.count, updatedAt: extIpFeeds.cybercrime.updatedAt },
    spamhausDrop: { count: cidrFeeds.spamhausDrop.entries.length + (ipv6CidrFeeds.spamhausDropV6.index?.count || 0), updatedAt: cidrFeeds.spamhausDrop.updatedAt },
    fireholL1: { count: cidrFeeds.fireholL1.entries.length, updatedAt: cidrFeeds.fireholL1.updatedAt },
    fireholL2: { count: bucketedCidrFeeds.fireholL2.index?.count || 0, updatedAt: bucketedCidrFeeds.fireholL2.updatedAt },
    fireholL3: { count: extBucketedCidrFeeds.fireholL3.index?.count || 0, updatedAt: extBucketedCidrFeeds.fireholL3.updatedAt },
    fireholWebserver: { count: extBucketedCidrFeeds.fireholWebserver.index?.count || 0, updatedAt: extBucketedCidrFeeds.fireholWebserver.updatedAt },
    fireholWebclient: { count: extBucketedCidrFeeds.fireholWebclient.index?.count || 0, updatedAt: extBucketedCidrFeeds.fireholWebclient.updatedAt },
    dshieldTop20: { count: dshieldTop20Feed.entries.length, updatedAt: dshieldTop20Feed.updatedAt },
    x4bnetVpn: { count: cidrFeeds.x4bnetVpn.entries.length + (ipv6CidrFeeds.x4bnetVpnV6.index?.count || 0), updatedAt: cidrFeeds.x4bnetVpn.updatedAt },
    globalDcCidr: { count: (bucketedCidrFeeds.globalDcCidr.index?.count || 0) + (ipv6CidrFeeds.globalDcV6.index?.count || 0), updatedAt: bucketedCidrFeeds.globalDcCidr.updatedAt },
    ipcatDc: { count: ipcatFeed.index?.count || 0, updatedAt: ipcatFeed.updatedAt },
    officialCloud: {
      count:
        (officialCloudFeeds.gcpCloud.index?.count || 0) +
        (officialCloudFeeds.oracleCloud.index?.count || 0) +
        (officialCloudFeeds.digitalOcean.index?.count || 0),
    },
    verifiedCrawlers: { count: Object.values(crawlerFeeds).reduce((acc, f) => acc + f.count, 0) },
    whitelistInfra: { count: Object.values(whitelistInfraFeeds).reduce((acc, f) => acc + f.count, 0) },
    mullvad: { count: mullvadFeed.byIp.size, updatedAt: mullvadFeed.updatedAt },
    nordVpn: { count: nordvpnFeed.byIp.size, updatedAt: nordvpnFeed.updatedAt },
    ivpn: { count: ivpnFeed.byIp.size, updatedAt: ivpnFeed.updatedAt },
    riseupVpn: { count: riseupVpnFeed.byIp.size, updatedAt: riseupVpnFeed.updatedAt },
    tailscaleDerp: { count: tailscaleDerpFeed.byIp.size, updatedAt: tailscaleDerpFeed.updatedAt },
    openProxies: {
      count:
        proxyFeeds.monosans.count +
        proxyFeeds.proxifly.count +
        proxyFeeds.fireholSocks30d.count +
        extProxyFeeds.fireholSslProxies30d.count +
        extProxyFeeds.jetkai.count +
        extProxyFeeds.proxyScrape.count +
        extProxyFeeds.speedxSocks5.count,
    },
  };
}

export async function getLiveAttackerSample() {
  const [blocklistFeed, cinsFeed] = await Promise.all([
    loadGenericIpFeed(ipFeeds.blocklistDe),
    loadGenericIpFeed(ipFeeds.cinsArmy),
  ]);
  const lines = blocklistFeed.blob.split('\n');
  const pool = [];
  for (let i = 0; i < lines.length && pool.length < 30; i += 1) {
    const ip = lines[i];
    if (isIPv4(ip) && blobHasIp(cinsFeed.blob, ip)) {
      pool.push(ip);
    }
  }
  if (pool.length === 0) return null;
  return pool[Math.floor(Math.random() * pool.length)];
}
