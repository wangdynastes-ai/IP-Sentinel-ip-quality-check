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
 * Zero-parse O(log N) binary search over a numerically-sorted IPv4 text blob (e.g. AbuseIPDB 100% 7d blocklist, 128k lines).
 * Load cost: ~0.005ms (no splitting or arrays); lookup cost: ~0.02ms (17 probes).
 */
export function binarySearchSortedIpv4Blob(text, ip) {
  if (!text || !isIPv4(ip)) return false;
  const target = ipv4ToUint32(ip);
  if (target === null) return false;

  const len = text.length;
  // Skip header comment lines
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
      // Advance past malformed/trailing blank line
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

// =========================================================================
// WAVE 1 (CORE — 20 upstream fetches, fits safely in CF Workers Free cold budget)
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
  fireholSslProxies30d: { label: 'Proxy-SSL30d', format: 'ip', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/sslproxies_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
};

const mullvadFeed = { url: 'https://api.mullvad.net/www/relays/all/', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };
const nordvpnFeed = { url: 'https://api.nordvpn.com/v1/servers?limit=0&fields[servers.station]&fields[servers.hostname]', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };
const ivpnFeed = { url: 'https://api.ivpn.net/v5/servers.json', byIp: new Map(), byPrefix24: new Map(), updatedAt: 0, loading: null };

const cidrFeeds = {
  spamhausDrop: { url: 'https://www.spamhaus.org/drop/drop.txt', entries: [], updatedAt: 0, loading: null },
  fireholL1: { url: 'https://iplists.firehol.org/files/firehol_level1.netset', entries: [], updatedAt: 0, loading: null },
  x4bnetVpn: { url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt', entries: [], updatedAt: 0, loading: null },
};

const bucketedCidrFeeds = {
  globalDcCidr: { url: 'https://raw.githubusercontent.com/josephrocca/is-vpn/main/vpn-or-datacenter-ipv4-ranges.txt', ignoreBogons: false, index: null, updatedAt: 0, loading: null },
  fireholL2: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
};

const ipcatFeed = { url: 'https://raw.githubusercontent.com/client9/ipcat/master/datacenters.csv', index: null, updatedAt: 0, loading: null };

// =========================================================================
// WAVE 2 (EXTENDED — 17 additional databases, pre-warmed via /api/self waitUntil & warm requests; always loaded on Node.js)
// =========================================================================
const extIpFeeds = {
  stopforumspam30d: { label: 'SFS-30d', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/stopforumspam_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  cleantalk30d: { label: 'CleanTalk-30d', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cleantalk_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  threatviewHigh: { label: 'ThreatView', url: 'https://threatview.io/Downloads/IP-High-Confidence-Feed.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  binaryDefense: { label: 'BinaryDefense', url: 'https://www.binarydefense.com/banlist.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  bruteforceBlocker: { label: 'BruteForceBlocker', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/bruteforceblocker.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  botScout30d: { label: 'BotScout-30d', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_30d.ipset', blob: '', count: 0, updatedAt: 0, loading: null },
  torAllNodes: { label: 'Tor-Relay', url: 'https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-nodes.lst', blob: '', count: 0, updatedAt: 0, loading: null },
};

const extProxyFeeds = {
  jetkai: { label: 'Proxy-JetKai', format: 'hostport', url: 'https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies.txt', blob: '', count: 0, updatedAt: 0, loading: null },
  proxyScrape: { label: 'Proxy-ProxyScrape', format: 'hostport', url: 'https://api.proxyscrape.com/v2/?request=displayproxies&protocol=all&timeout=10000&country=all&ssl=all&anonymity=all', blob: '', count: 0, updatedAt: 0, loading: null },
};

// Sorted 128k+ AbuseIPDB 100%-confidence 7d feed (zero-parse O(log N) binary search on raw string)
const abuseipdbS100Feed = {
  url: 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4',
  text: '',
  count: 0,
  updatedAt: 0,
  loading: null,
};

// FireHOL Level 3 (15k+ 30-day active attack/exploit/spyware CIDRs)
const extBucketedCidrFeeds = {
  fireholL3: { url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset', ignoreBogons: true, index: null, updatedAt: 0, loading: null },
};

// Full IPv6 Threat, Commercial VPN & Global Datacenter CIDR Databases (35,600+ IPv6 CIDRs)
const ipv6CidrFeeds = {
  spamhausDropV6: { url: 'https://www.spamhaus.org/drop/dropv6.txt', index: null, updatedAt: 0, loading: null },
  x4bnetVpnV6: { url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt', index: null, updatedAt: 0, loading: null },
  globalDcV6: { url: 'https://raw.githubusercontent.com/josephrocca/is-vpn/main/vpn-or-datacenter-ipv6-ranges.txt', index: null, updatedAt: 0, loading: null },
};

// Verified Official Search & AI Crawler IP Ranges (Googlebot, Bingbot, OpenAI GPTBot)
const crawlerFeeds = {
  googlebot: { name: 'Googlebot', url: 'https://developers.google.com/static/search/apis/ipranges/googlebot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  bingbot: { name: 'Bingbot', url: 'https://www.bing.com/toolbox/bingbot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
  gptbot: { name: 'OpenAI GPTBot', url: 'https://openai.com/gptbot.json', v4: [], v6: [], count: 0, updatedAt: 0, loading: null },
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

function findOpenProxyInHostPortBlob(blob, ip, source) {
  if (!blob) return null;
  const needle = `\n${ip}:`;
  const idx = blob.indexOf(needle);
  if (idx === -1) return null;
  const portStart = idx + needle.length;
  const lineEnd = blob.indexOf('\n', portStart);
  const portStr = blob.slice(portStart, lineEnd === -1 ? undefined : lineEnd).trim();
  return { protocol: 'PROXY', port: Number(portStr) || null, source };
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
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

async function loadAbuseIpdbS100Feed() {
  const now = Date.now();
  if (abuseipdbS100Feed.text && now - abuseipdbS100Feed.updatedAt < FEED_TTL_MS) return abuseipdbS100Feed;
  if (abuseipdbS100Feed.loading) return abuseipdbS100Feed.loading;

  abuseipdbS100Feed.loading = (async () => {
    try {
      const res = await fetch(abuseipdbS100Feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return abuseipdbS100Feed;
      const text = await res.text();
      // Read exact count directly from header `# Number of ips: 128549` (0.005ms CPU)
      const m = text.slice(0, 600).match(/Number of ips:\s*(\d+)/i);
      const count = m ? Number(m[1]) : Math.max(0, Math.round(text.length / 55));
      if (count > 0) {
        abuseipdbS100Feed.text = text;
        abuseipdbS100Feed.count = count;
        abuseipdbS100Feed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      abuseipdbS100Feed.loading = null;
    }
    return abuseipdbS100Feed;
  })();

  return abuseipdbS100Feed.loading;
}

async function loadMullvadFeed() {
  const now = Date.now();
  if (mullvadFeed.byIp.size > 0 && now - mullvadFeed.updatedAt < FEED_TTL_MS) return mullvadFeed;
  if (mullvadFeed.loading) return mullvadFeed.loading;

  mullvadFeed.loading = (async () => {
    try {
      const res = await fetch(mullvadFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.8', Accept: 'application/json' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8', Accept: 'application/json' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8', Accept: 'application/json' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return feed.entries;
      const text = await res.text();
      const entries = [];
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
        const [cidrRaw, comment] = trimmed.split(';').map((s) => s.trim());
        const cidrToken = cidrRaw.split(/\s+/)[0];
        if (IGNORED_BOGON_PREFIXES.has(cidrToken)) continue;
        const parsed = parseCidrEntry(cidrToken, comment || null);
        if (parsed) entries.push(parsed);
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.8', Accept: 'application/json' },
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

function matchCrawlerFeed(ip, feed) {
  if (!feed || !feed.count) return null;
  if (isIPv4(ip)) {
    const m = matchCidrList(ip, feed.v4);
    return m ? { listed: true, bot: feed.name, cidr: m.cidr } : null;
  }
  if (isIPv6(ip)) {
    const val = ipv6ToBigInt(ip);
    if (val === null) return null;
    for (const entry of feed.v6) {
      if ((val & entry.mask) === entry.net) {
        return { listed: true, bot: feed.name, cidr: entry.cidr };
      }
    }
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

export function areExtendedFeedsWarm() {
  const now = Date.now();
  return (
    Boolean(abuseipdbS100Feed.text) &&
    now - abuseipdbS100Feed.updatedAt < FEED_TTL_MS &&
    Boolean(extIpFeeds.torAllNodes.blob) &&
    Boolean(ipv6CidrFeeds.globalDcV6.index?.count)
  );
}

export async function warmExtendedFeeds() {
  await Promise.allSettled([
    loadAbuseIpdbS100Feed(),
    loadGenericBucketedCidrFeed(extBucketedCidrFeeds.fireholL3),
    ...Object.values(extIpFeeds).map((f) => loadGenericIpFeed(f)),
    ...Object.values(extProxyFeeds).map((f) => loadGenericProxyFeed(f)),
    loadIpv6CidrFeed('spamhausDropV6'),
    loadIpv6CidrFeed('x4bnetVpnV6'),
    loadIpv6CidrFeed('globalDcV6'),
    loadCrawlerFeed('googlebot'),
    loadCrawlerFeed('bingbot'),
    loadCrawlerFeed('gptbot'),
  ]);
}

export function warmThreatFeeds() {
  Promise.allSettled([
    ...Object.entries(ipFeeds).map(([k, f]) => loadGenericIpFeed(f, k === 'feodoC2')),
    ...Object.values(proxyFeeds).map((f) => loadGenericProxyFeed(f)),
    ...Object.keys(cidrFeeds).map((k) => loadCidrFeed(k)),
    ...Object.values(bucketedCidrFeeds).map((f) => loadGenericBucketedCidrFeed(f)),
    loadIpcatFeed(),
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
  else if (fireholMatch || pollutedNeighbors >= 10 || proxyNeighbors >= 5) level = 'high';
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

export async function checkThreatFeeds(ip, { includeExtended = true } = {}) {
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
    loadGenericProxyFeed(proxyFeeds.fireholSslProxies30d),
    loadMullvadFeed(),
    loadNordVpnFeed(),
    loadIvpnFeed(),
    loadCidrFeed('spamhausDrop'),
    loadCidrFeed('fireholL1'),
    loadCidrFeed('x4bnetVpn'),
    loadGenericBucketedCidrFeed(bucketedCidrFeeds.globalDcCidr),
    loadGenericBucketedCidrFeed(bucketedCidrFeeds.fireholL2),
    loadIpcatFeed(),
  ]);

  const wave2Promise = includeExtended ? warmExtendedFeeds() : Promise.resolve();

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
      fireholSslProxies30d,
      mullvadLoaded,
      nordvpnLoaded,
      ivpnLoaded,
      spamhausDropEntries,
      fireholL1Entries,
      x4bnetVpnEntries,
      globalDcIndex,
      fireholL2Index,
      ipcatIndex,
    ],
  ] = await Promise.all([wave1Promise, wave2Promise]);

  const ipLower = ip.toLowerCase();
  const isV6 = isIPv6(ip);

  // IPv4 + IPv6 unified CIDR matching
  const spamhausDropMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.spamhausDropV6.index)
    : matchCidrList(ip, spamhausDropEntries);
  const fireholL1Match = matchCidrList(ip, fireholL1Entries);
  const fireholL2Match = matchBucketedCidrIndex(ip, fireholL2Index);
  const fireholL3Match = matchBucketedCidrIndex(ip, extBucketedCidrFeeds.fireholL3.index);
  const x4bnetVpnMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.x4bnetVpnV6.index)
    : matchCidrList(ip, x4bnetVpnEntries);
  const globalDcMatch = isV6
    ? matchLazyIpv6CidrIndex(ip, ipv6CidrFeeds.globalDcV6.index)
    : matchBucketedCidrIndex(ip, globalDcIndex);
  const ipcatMatch = matchIpcatIndex(ip, ipcatIndex);

  const verifiedCrawlerMatch =
    matchCrawlerFeed(ip, crawlerFeeds.googlebot) ||
    matchCrawlerFeed(ip, crawlerFeeds.bingbot) ||
    matchCrawlerFeed(ip, crawlerFeeds.gptbot) ||
    null;

  const mullvadMatch = mullvadLoaded.byIp.get(ipLower) || null;
  const nordvpnMatch = nordvpnLoaded.byIp.get(ip) || null;
  const ivpnMatch = ivpnLoaded.byIp.get(ip) || null;

  const openProxyMatch =
    findOpenProxyInUrlBlob(monosans.blob, ip, 'Monosans') ||
    findOpenProxyInUrlBlob(proxifly.blob, ip, 'Proxifly') ||
    findOpenProxyInHostPortBlob(extProxyFeeds.jetkai.blob, ip, 'JetKai') ||
    findOpenProxyInHostPortBlob(extProxyFeeds.proxyScrape.blob, ip, 'ProxyScrape') ||
    (blobHasIp(fireholSocks30d.blob, ip) ? { protocol: 'SOCKS', port: null, source: 'FireHOL-SOCKS30d' } : null) ||
    (blobHasIp(fireholSslProxies30d.blob, ip) ? { protocol: 'HTTPS/SSL', port: null, source: 'FireHOL-SSL30d' } : null) ||
    null;

  const loadedThreatFeeds = [
    torExit,
    blocklistDe,
    cinsArmy,
    emergingThreats,
    ipsum,
    greenSnow,
    feodoC2,
    extIpFeeds.threatviewHigh,
    extIpFeeds.binaryDefense,
    extIpFeeds.bruteforceBlocker,
    extIpFeeds.torAllNodes,
  ];
  const loadedProxyFeeds = [
    monosans,
    proxifly,
    fireholSocks30d,
    fireholSslProxies30d,
    extProxyFeeds.jetkai,
    extProxyFeeds.proxyScrape,
  ];
  const loadedVpnFeeds = [mullvadLoaded, nordvpnLoaded, ivpnLoaded];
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
    fireholSslProxies30d.count +
    extProxyFeeds.jetkai.count +
    extProxyFeeds.proxyScrape.count;
  const officialVpnTotalCount = mullvadLoaded.byIp.size + nordvpnLoaded.byIp.size + ivpnLoaded.byIp.size;
  const globalDcV4Count = globalDcIndex?.count || 0;
  const globalDcV6Count = ipv6CidrFeeds.globalDcV6.index?.count || 0;
  const x4bnetVpnV6Count = ipv6CidrFeeds.x4bnetVpnV6.index?.count || 0;
  const spamhausDropV6Count = ipv6CidrFeeds.spamhausDropV6.index?.count || 0;
  const fireholL2Count = fireholL2Index?.count || 0;
  const fireholL3Count = extBucketedCidrFeeds.fireholL3.index?.count || 0;
  const ipcatCount = ipcatIndex?.count || 0;
  const crawlerTotalCount = crawlerFeeds.googlebot.count + crawlerFeeds.bingbot.count + crawlerFeeds.gptbot.count;
  const abuseipdbS100Count = abuseipdbS100Feed.count;
  const sfs30dCount = extIpFeeds.stopforumspam30d.count;
  const cleantalk30dCount = extIpFeeds.cleantalk30d.count;
  const threatviewCount = extIpFeeds.threatviewHigh.count;
  const binaryDefenseCount = extIpFeeds.binaryDefense.count;
  const bruteforceBlockerCount = extIpFeeds.bruteforceBlocker.count;
  const botScout30dCount = extIpFeeds.botScout30d.count;
  const torAllNodesCount = extIpFeeds.torAllNodes.count;

  return {
    torExitListed: blobHasIp(torExit.blob, ip),
    torRelayListed: blobHasIp(extIpFeeds.torAllNodes.blob, ip),
    blocklistDeActiveAttacker: blobHasIp(blocklistDe.blob, ip),
    cinsArmyThreatActor: blobHasIp(cinsArmy.blob, ip),
    emergingThreatsCompromised: blobHasIp(emergingThreats.blob, ip),
    ipsumListed: blobHasIp(ipsum.blob, ip),
    greenSnowAttacker: blobHasIp(greenSnow.blob, ip),
    feodoBotnetC2: blobHasIp(feodoC2.blob, ip),
    abuseipdbS100Listed: binarySearchSortedIpv4Blob(abuseipdbS100Feed.text, ip),
    stopforumspam30dListed: blobHasIp(extIpFeeds.stopforumspam30d.blob, ip),
    cleantalk30dListed: blobHasIp(extIpFeeds.cleantalk30d.blob, ip),
    threatviewListed: blobHasIp(extIpFeeds.threatviewHigh.blob, ip),
    binaryDefenseListed: blobHasIp(extIpFeeds.binaryDefense.blob, ip),
    bruteforceBlockerListed: blobHasIp(extIpFeeds.bruteforceBlocker.blob, ip),
    botScout30dListed: blobHasIp(extIpFeeds.botScout30d.blob, ip),
    spamhausDrop: spamhausDropMatch
      ? { listed: true, cidr: spamhausDropMatch.cidr, sbl: spamhausDropMatch.meta || null }
      : { listed: false, cidr: null, sbl: null },
    fireholL1: fireholL1Match ? { listed: true, cidr: fireholL1Match.cidr } : { listed: false, cidr: null },
    fireholL2: fireholL2Match ? { listed: true, cidr: fireholL2Match.cidr } : { listed: false, cidr: null },
    fireholL3: fireholL3Match ? { listed: true, cidr: fireholL3Match.cidr } : { listed: false, cidr: null },
    x4bnetVpn: x4bnetVpnMatch ? { listed: true, cidr: x4bnetVpnMatch.cidr } : { listed: false, cidr: null },
    x4bnetDc: globalDcMatch ? { listed: true, cidr: globalDcMatch.cidr } : { listed: false, cidr: null },
    ipcatDc: ipcatMatch
      ? { listed: true, vendor: ipcatMatch.vendor, range: ipcatMatch.range }
      : { listed: false, vendor: null, range: null },
    verifiedCrawler: verifiedCrawlerMatch
      ? { listed: true, bot: verifiedCrawlerMatch.bot, cidr: verifiedCrawlerMatch.cidr }
      : { listed: false, bot: null, cidr: null },
    mullvadVpn: mullvadMatch
      ? { listed: true, ...mullvadMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
    nordVpn: nordvpnMatch ? { listed: true, ...nordvpnMatch } : { listed: false, hostname: null, provider: null },
    ivpn: ivpnMatch
      ? { listed: true, ...ivpnMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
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
      abuseipdbS100Count,
      stopforumspam30dCount: sfs30dCount,
      cleantalk30dCount,
      threatviewCount,
      binaryDefenseCount,
      bruteforceBlockerCount,
      botScout30dCount,
      spamhausDropCount: spamhausDropEntries.length + spamhausDropV6Count,
      fireholL1Count: fireholL1Entries.length,
      fireholL2Count,
      fireholL3Count,
      x4bnetVpnCount: x4bnetVpnEntries.length + x4bnetVpnV6Count,
      x4bnetDcCount: globalDcV4Count + globalDcV6Count,
      globalDcV6Count,
      ipcatDcCount: ipcatCount,
      crawlerCount: crawlerTotalCount,
      mullvadCount: mullvadLoaded.byIp.size,
      nordVpnCount: nordvpnLoaded.byIp.size,
      ivpnCount: ivpnLoaded.byIp.size,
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
        abuseipdbS100Count +
        sfs30dCount +
        cleantalk30dCount +
        threatviewCount +
        binaryDefenseCount +
        bruteforceBlockerCount +
        botScout30dCount +
        spamhausDropEntries.length +
        spamhausDropV6Count +
        fireholL1Entries.length +
        fireholL2Count +
        fireholL3Count +
        x4bnetVpnEntries.length +
        x4bnetVpnV6Count +
        globalDcV4Count +
        globalDcV6Count +
        ipcatCount +
        crawlerTotalCount +
        officialVpnTotalCount +
        openProxyTotalCount,
    },
  };
}

export function getFeedSummary() {
  return {
    torExit: { count: ipFeeds.torExit.count, updatedAt: ipFeeds.torExit.updatedAt },
    torAllNodes: { count: extIpFeeds.torAllNodes.count, updatedAt: extIpFeeds.torAllNodes.updatedAt },
    blocklistDe: { count: ipFeeds.blocklistDe.count, updatedAt: ipFeeds.blocklistDe.updatedAt },
    cinsArmy: { count: ipFeeds.cinsArmy.count, updatedAt: ipFeeds.cinsArmy.updatedAt },
    emergingThreats: { count: ipFeeds.emergingThreats.count, updatedAt: ipFeeds.emergingThreats.updatedAt },
    ipsum: { count: ipFeeds.ipsum.count, updatedAt: ipFeeds.ipsum.updatedAt },
    greenSnow: { count: ipFeeds.greenSnow.count, updatedAt: ipFeeds.greenSnow.updatedAt },
    feodoC2: { count: ipFeeds.feodoC2.count, updatedAt: ipFeeds.feodoC2.updatedAt },
    abuseipdbS100: { count: abuseipdbS100Feed.count, updatedAt: abuseipdbS100Feed.updatedAt },
    stopforumspam30d: { count: extIpFeeds.stopforumspam30d.count, updatedAt: extIpFeeds.stopforumspam30d.updatedAt },
    cleantalk30d: { count: extIpFeeds.cleantalk30d.count, updatedAt: extIpFeeds.cleantalk30d.updatedAt },
    threatviewHigh: { count: extIpFeeds.threatviewHigh.count, updatedAt: extIpFeeds.threatviewHigh.updatedAt },
    binaryDefense: { count: extIpFeeds.binaryDefense.count, updatedAt: extIpFeeds.binaryDefense.updatedAt },
    bruteforceBlocker: { count: extIpFeeds.bruteforceBlocker.count, updatedAt: extIpFeeds.bruteforceBlocker.updatedAt },
    botScout30d: { count: extIpFeeds.botScout30d.count, updatedAt: extIpFeeds.botScout30d.updatedAt },
    spamhausDrop: { count: cidrFeeds.spamhausDrop.entries.length + (ipv6CidrFeeds.spamhausDropV6.index?.count || 0), updatedAt: cidrFeeds.spamhausDrop.updatedAt },
    fireholL1: { count: cidrFeeds.fireholL1.entries.length, updatedAt: cidrFeeds.fireholL1.updatedAt },
    fireholL2: { count: bucketedCidrFeeds.fireholL2.index?.count || 0, updatedAt: bucketedCidrFeeds.fireholL2.updatedAt },
    fireholL3: { count: extBucketedCidrFeeds.fireholL3.index?.count || 0, updatedAt: extBucketedCidrFeeds.fireholL3.updatedAt },
    x4bnetVpn: { count: cidrFeeds.x4bnetVpn.entries.length + (ipv6CidrFeeds.x4bnetVpnV6.index?.count || 0), updatedAt: cidrFeeds.x4bnetVpn.updatedAt },
    globalDcCidr: { count: (bucketedCidrFeeds.globalDcCidr.index?.count || 0) + (ipv6CidrFeeds.globalDcV6.index?.count || 0), updatedAt: bucketedCidrFeeds.globalDcCidr.updatedAt },
    ipcatDc: { count: ipcatFeed.index?.count || 0, updatedAt: ipcatFeed.updatedAt },
    verifiedCrawlers: { count: crawlerFeeds.googlebot.count + crawlerFeeds.bingbot.count + crawlerFeeds.gptbot.count },
    mullvad: { count: mullvadFeed.byIp.size, updatedAt: mullvadFeed.updatedAt },
    nordVpn: { count: nordvpnFeed.byIp.size, updatedAt: nordvpnFeed.updatedAt },
    ivpn: { count: ivpnFeed.byIp.size, updatedAt: ivpnFeed.updatedAt },
    openProxies: {
      count:
        proxyFeeds.monosans.count +
        proxyFeeds.proxifly.count +
        proxyFeeds.fireholSocks30d.count +
        proxyFeeds.fireholSslProxies30d.count +
        extProxyFeeds.jetkai.count +
        extProxyFeeds.proxyScrape.count,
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
